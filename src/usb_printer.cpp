#include "usb_printer.h"
#include "printer_db.h"
#include "crashlog.h"
#include <string.h>
#include "esp_task_wdt.h"   // _awaitXfer must reset the watchdog during long waits so a blocked loop() doesn't trigger a panic reboot

static inline size_t szmin(size_t a, size_t b) { return a < b ? a : b; }

// ---------------------------------------------------------------------------
// Printer identification -- generic design, not tied to any brand
//
// Priority: known VID:PID model DB -> IEEE 1284 Device ID -> USB strings -> vendor VID -> generic name.
// Skip extra EP0 probing when the model DB has a name; Q_NO_CTRL models don't actively probe the control channel.
// SDK timeout_ms is not yet supported; after an EP0 software wait timeout the request must be kept until the real completion callback.
// ---------------------------------------------------------------------------
UsbPrinter::UsbPrinter()
  : _state(PRINTER_DISCONNECTED),
    _portStatus(0), _portStatusValid(false),
    _lastStatusMs(0), _lastPollMs(0), _txErrors(0),
    _clientHandle(nullptr), _deviceHandle(nullptr),
    _epOut(0), _epIn(0), _ifaceNum(0),
    _epOutMps(64), _epInMps(64),
    _idxMfg(0), _idxProd(0), _idxSer(0),
    _usbLock(nullptr),
    _ctrlHung(false), _leakedXfers(0), _portPollDisabled(false),
    _lastReidentMs(0),
    _ippIface(false),
    _inXfer(nullptr), _inBusy(false), _inStreamDisabled(false), _inRetryAtMs(0),
    _rxBuf(nullptr), _rxHead(0), _rxTail(0), _rxTotal(0),
    _consecTimeouts(0), _stallUntilMs(0),
    _recoverTrigger(0), _recoverInJob(0), _recoverCount(0), _recoverOk(0),
    _otaClosePending(false), _otaCloseDone(true),
    _openPendingAddr(0), _openPending(false), _closePending(false) {
  memset(&_ui, 0, sizeof(_ui));
}

// ---------------------------------------------------------------
bool UsbPrinter::begin() {
  _usbLock = xSemaphoreCreateMutex();
  _infoLock = xSemaphoreCreateMutex();
  if (_usbLock == nullptr) {
    Serial.println("[USB] Failed to create mutex");
    return false;
  }

#if ENABLE_BIDIR_PASSTHROUGH
  // Bidirectional readback ring buffer. No dynamic allocation in the constructor (global objects are constructed before the heap is ready),
  // so it's done in begin().
  if (_rxBuf == nullptr) {
    _rxBuf = (uint8_t*)malloc(USB_RX_BUFFER_SIZE);
    if (_rxBuf == nullptr) Serial.println("[USB] IN readback buffer allocation failed, bidirectional status unavailable");
  }
#endif

  usb_host_config_t hostConfig = {
    .skip_phy_setup = false,
    .intr_flags = ESP_INTR_FLAG_LEVEL1,
  };
  esp_err_t err = usb_host_install(&hostConfig);
  if (err != ESP_OK) {
    Serial.printf("[USB] Host install failed: %s\n", esp_err_to_name(err));
    return false;
  }

  // ⚠️ This IDF version's usb_host_client_config_t only supports **async** mode:
  //    the header's comment on is_synchronous explicitly says "Set to false for now",
  //    and that union has only the async member (no field for sync mode).
  //    -> sync mode simply doesn't exist on this IDF; don't try again.
  usb_host_client_config_t clientConfig = {
    .is_synchronous = false,
    .max_num_event_msg = 5,
    .async = {
      .client_event_callback = _clientEventCallback,
      .callback_arg = this,
    }
  };
  err = usb_host_client_register(&clientConfig, &_clientHandle);
  if (err != ESP_OK) {
    Serial.printf("[USB] Client registration failed: %s\n", esp_err_to_name(err));
    return false;
  }

  Serial.println("[USB] Host ready, waiting for a printer...");
  return true;
}

// ---------------------------------------------------------------
// Runs only in the USB Host task. If the lock isn't available, skip this round --
// never call usb_host_client_handle_events() concurrently with the forwarding task.
// ---------------------------------------------------------------
// Disconnect the printer while OTA writes flash (v2.6.6)
//
// Why disconnect: flash cache is disabled while writing flash; fetching instructions from flash then panics.
// USB driver code is in flash -- any USB-side activity (even just
// reading the event queue in usb_host_client_handle_events) may hit it.
// After disconnecting, IDF's internal usbHostTask has no device to handle, greatly reducing panic odds.
//
// ⚠️ Must be closed by the USB Host task itself:
//    - calling _closeDevice() directly from another task -> concurrent usb_host API calls with the USB task, breaks
//    - suspending the USB task then closing -> it may hold _usbLock, suspending deadlocks
//    So only a flag is set here; task() performs it in USB task context.
// ---------------------------------------------------------------
void UsbPrinter::requestCloseForOta() {
  _otaCloseDone = false;
  _otaClosePending = true;
}

void UsbPrinter::task() {
  if (_clientHandle == nullptr) {
    vTaskDelay(pdMS_TO_TICKS(20));
    return;
  }

  if (xSemaphoreTake(_usbLock, 0) != pdTRUE) {
    vTaskDelay(pdMS_TO_TICKS(2));
    return;
  }

  // Close retries must also pump library events and client callbacks, else unplug/cancel completion may never converge.
  uint32_t evFlags = 0;
  markStageQ("ev-lib", __LINE__);
  usb_host_lib_handle_events(0, &evFlags);
  markStageQ("ev-cli", __LINE__);
  usb_host_client_handle_events(_clientHandle, 0);

  // OTA requested device disconnect: handle close first, no recovery or new transfers.
  if (_otaClosePending) {
    _closeDevice();
    _otaCloseDone = (_deviceHandle == nullptr);
    _otaClosePending = !_otaCloseDone;
    xSemaphoreGive(_usbLock);
    vTaskDelay(pdMS_TO_TICKS(5));
    return;
  }

  // Perform open/close in task context, never in the event callback (see _handleClientEvent)
  if (_closePending) {
    _closeDevice();
  } else if (_openPending) {
    _openPending = false;
    markStage("open-begin", __LINE__);
    _openDevice(_openPendingAddr);
  } else {
    _clearBulkHalt();
    _resumeInStream();
    markStageQ("ev-poll", __LINE__);
    _pollStatusIfNeeded();
    // Control channel timed out earlier but a late completion callback arrived. If the printer name is still empty,
    // retry identification every 60 s so models that should answer Device ID (e.g. HP) can, after recovery,
    // show the correct model again without replugging.
    if (!_inStreamSuspended && _state == PRINTER_READY && !_ctrlHung && ctrlAllowed() &&
        _deviceHandle != nullptr && _pi.mdl.length() == 0) {
      unsigned long now = millis();
      if (now - _lastReidentMs > 60000) {
        _lastReidentMs = now;
        Serial.println("[USB] Control channel recovered, retrying printer identification...");
        _resolveIdentity();
      }
    }

    // IN readback retry (v2.6.4): resume on expiry after a STALL/CRC abort.
    // EJL 1284.4 is a bidirectional protocol; the printer returns an ACK for every packet; if the host doesn't read,
    // the printer's ACK buffer fills up and then it NAKs bulk OUT, and the job hangs.
    // Must clear endpoint HALT before retrying, otherwise it STALLs again right after submission.
    if (!_inStreamSuspended && !_inStopping && !_closing && !_closePending && !_bulkXfer &&
        !_bulkClearEp && _inStreamDisabled && _inRetryAtMs != 0 &&
        (long)(millis() - _inRetryAtMs) >= 0 && _inXfer == nullptr) {
      _inRetryAtMs = millis() + IN_STREAM_RETRY_MS;
      if (_deviceHandle && _epIn &&
          usb_host_endpoint_halt(_deviceHandle, _epIn) == ESP_OK) {
        _inHalted = true;
        usb_host_endpoint_flush(_deviceHandle, _epIn);
        if (usb_host_endpoint_clear(_deviceHandle, _epIn) == ESP_OK) {
          _inHalted = false;
          _inStreamDisabled = false;
          _startInStream();
        }
      }
    }
    markStageQ("ev-idle", __LINE__);
  }

  xSemaphoreGive(_usbLock);
  vTaskDelay(pdMS_TO_TICKS(5));
}

// ---------------------------------------------------------------
void UsbPrinter::_clientEventCallback(const usb_host_client_event_msg_t* m, void* arg) {
  ((UsbPrinter*)arg)->_handleClientEvent(m);
}

void UsbPrinter::_handleClientEvent(const usb_host_client_event_msg_t* m) {
  switch (m->event) {
    case USB_HOST_CLIENT_EVENT_NEW_DEV:
      Serial.printf("[USB] New device detected, address %d\n", m->new_dev.address);
      markStage("new-dev", __LINE__);
      // Only set a flag; the actual open is deferred to the task() loop.
      // Reason: this callback is fired from inside usb_host_client_handle_events(); synchronously running
      // _openDevice() here (which itself calls usb_host_client_handle_events to wait for transfer
      // completion) would re-enter, corrupt USB host internal state, and later ISR/task accesses to bad data
      // cause a panic reboot. So it must go back to the task main-loop context.
      if (_state == PRINTER_DISCONNECTED && _deviceHandle == nullptr && !_closing && !_openPending) {
        _openPendingAddr = m->new_dev.address;
        _openPending = true;
      }
      break;
    case USB_HOST_CLIENT_EVENT_DEV_GONE:
      Serial.println("[USB] Device unplugged");
      markStage("dev-gone", __LINE__);
      if (m->dev_gone.dev_hdl != _deviceHandle) break;
      _closing = true;
      _ui.attached = false;
      _state = PRINTER_DISCONNECTED;
      _closePending = true;
      break;
    default:
      break;
  }
}

// ---------------------------------------------------------------
bool UsbPrinter::_openDevice(uint8_t devAddr) {
  if (_deviceHandle != nullptr || _closing) return false;
  markStage("open-start", __LINE__);
  esp_err_t err = usb_host_device_open(_clientHandle, devAddr, &_deviceHandle);
  if (err != ESP_OK) {
    _ui.lastError = (int)err;
    Serial.printf("[USB] Failed to open device: %s\n", esp_err_to_name(err));
    return false;
  }

  _state = PRINTER_CONNECTED;
  markStage("open-ok", __LINE__);
  _ui.enumCount++;
  _ui.lastError = 0;
  _portStatusValid = false;
  _clearDeviceInfo();
  const uint32_t enumCount = _ui.enumCount;
  memset(&_ui, 0, sizeof(_ui));
  _ui.enumCount = enumCount;
  _ui.attached = true;
  _ui.devAddr  = devAddr;

  const usb_device_desc_t* dd = nullptr;
  if (usb_host_get_device_descriptor(_deviceHandle, &dd) == ESP_OK) {
    _ui.vid    = dd->idVendor;
    _ui.pid    = dd->idProduct;
    _ui.bcdUsb = dd->bcdUSB;
    _ui.bcdDevice = dd->bcdDevice;
    _ui.deviceClass = dd->bDeviceClass;
    _ui.deviceSubClass = dd->bDeviceSubClass;
    _ui.deviceProtocol = dd->bDeviceProtocol;
    _ui.numConfigurations = dd->bNumConfigurations;
    _idxMfg    = dd->iManufacturer;
    _idxProd   = dd->iProduct;
    _idxSer    = dd->iSerialNumber;
    Serial.printf("[USB] addr=%d VID=0x%04X PID=0x%04X bcdUSB=0x%04X\n",
                  devAddr, _ui.vid, _ui.pid, _ui.bcdUsb);
  } else {
    _closeDevice();
    return false;
  }
  markStage("desc-ok", __LINE__);

  // Clear the string descriptor cache. Real identification happens after claiming the interface,
  // handled uniformly by priority in _resolveIdentity().
  _strMfg = _strProd = _strSer = "";

  if (!_findPrinterInterface()) {
    Serial.println("[USB] No printer-class interface found (maybe not a printer, or it uses a vendor-specific protocol)");
    markStage("iface-fail", __LINE__);
    _closeDevice();
    return false;
  }
  markStage("iface-ok", __LINE__);

  if (!_claimInterface()) {
    markStage("claim-fail", __LINE__);
    _closeDevice();
    return false;
  }
  markStage("claim-ok", __LINE__);

  // Identification is done after claiming the interface: GET_DEVICE_ID's wIndex needs the interface number.
  // Order matters -- the old code read string descriptors first; one printer NAK set _ctrlHung,
  // causing the Device ID request that would actually yield the model to be skipped. Now a single entry point.
  _resolveIdentity();
  markStage("ident-ok", __LINE__);

#if ENABLE_PORT_STATUS_POLL
  // When this model is registered as "doesn't answer control transfers", don't send port status requests either.
  if (ctrlAllowed()) _getPortStatus();
#else
  _portPollDisabled = true;   // raw printing doesn't need IEEE1284 status; by default don't touch this optional request
#endif
  markStage("port-ok", __LINE__);

  // Identification/status queries dispatch events; if unplugged meanwhile, must not write READY back.
  if (_closing || _closePending || !_ui.attached) {
    _closeDevice();
    return false;
  }
  _startInStream();           // start IN readback (unidirectional printers without IN endpoint are skipped automatically)
  markStage("in-ok", __LINE__);

  _state = PRINTER_READY;
  markStage("ready", __LINE__);
  Serial.printf("[USB] Printer ready: %s %s\n", _pi.mfg.c_str(), _pi.mdl.c_str());
  return true;
}

// ---------------------------------------------------------------
// ---------------------------------------------------------------
// Interface selection: multi-level candidates + scoring, no longer fixated on standard printer class 0x07.
//
// Why relax it -- accepting only 0x07 would reject "genuine printers with non-standard descriptors" outright.
// The hardest evidence comes from Linux ipp-usb source: some HP MFPs (LaserJet MFP M426fdn,
// Color LaserJet MFP M278-M281 etc.) use a **non-standard** combination for IPP-over-USB:
// 255/9/1. They are real printers but don't match 07/01/xx.
//
// We must also avoid grabbing the wrong interface on composite devices: MFPs often also have HID buttons,
// Mass Storage card readers, Imaging (PTP) scanner heads, vendor firmware update ports.
// These classes are explicitly excluded; only interfaces with "real printer credentials" may be selected.
// ---------------------------------------------------------------
struct IfaceCandidate {
  uint8_t  num;
  uint8_t  cls, sub, proto;
  uint8_t  epOut, epIn;
  uint16_t outMps, inMps;
  int      score;
};

// Interface classes that clearly cannot carry printing (the most common "hitchhiker" interfaces in composite devices)
static bool isDefinitelyNotPrinterClass(uint8_t cls) {
  switch (cls) {
    case 0x01:  // Audio
    case 0x02:  // Communications / CDC
    case 0x03:  // HID (physical buttons, touchscreen)
    case 0x06:  // Imaging (PTP/MTP -- scanner head / camera)
    case 0x08:  // Mass Storage (card reader)
    case 0x09:  // Hub
    case 0x0A:  // CDC Data
    case 0x0B:  // Smart Card
    case 0x0D:  // Content Security (firmware dongle)
    case 0x0E:  // Video
    case 0x10:  // Audio/Video
      return true;
    default:
      return false;
  }
}

bool UsbPrinter::_findPrinterInterface() {
  const usb_config_desc_t* cfg = nullptr;
  if (usb_host_get_active_config_descriptor(_deviceHandle, &cfg) != ESP_OK) {
    Serial.println("[USB] Failed to read configuration descriptor");
    return false;
  }

  _ifaceCount = 0;
  _ui.configurationValue = cfg->bConfigurationValue;
  if (cfg->wTotalLength < sizeof(usb_config_desc_t)) return false;
  bool seen[256] = {};
  const uint8_t* p = (const uint8_t*)cfg;
  uint16_t totalLen = cfg->wTotalLength;
  int offset = 0;

  // Authorized to take over vendor-specific interfaces: requires both "model DB allows it" and "is a known printer vendor";
  // dual credentials prevent non-printer devices from being taken over by mistake.
  const bool allowVendor = printerTestFlag(_ui.vid, _ui.pid, Q_VENDOR_IFACE, false) &&
                           isKnownPrinterVendor(_ui.vid);

  IfaceCandidate best;
  memset(&best, 0, sizeof(best));
  best.score = -1;
  int ippCount = 0;

  while (offset + 2 <= totalLen) {
    const usb_standard_desc_t* d = (const usb_standard_desc_t*)(p + offset);
    if (d->bLength < 2 || offset + d->bLength > totalLen) return false;

    if (d->bDescriptorType == USB_B_DESCRIPTOR_TYPE_INTERFACE) {
      if (d->bLength < sizeof(usb_intf_desc_t)) return false;
      const usb_intf_desc_t* itf = (const usb_intf_desc_t*)d;

      // DEVLIST records each interface only once; current claim supports only alternate setting 0.
      if (itf->bAlternateSetting != 0) { offset += d->bLength; continue; }
      if (!seen[itf->bInterfaceNumber] && _ifaceCount < 255) {
        seen[itf->bInterfaceNumber] = true;
        _ifaces[_ifaceCount].cls   = itf->bInterfaceClass;
        _ifaces[_ifaceCount].sub   = itf->bInterfaceSubClass;
        _ifaces[_ifaceCount].proto = itf->bInterfaceProtocol;
        _ifaceCount++;
      }

      IfaceCandidate c;
      memset(&c, 0, sizeof(c));
      c.num   = itf->bInterfaceNumber;
      c.cls   = itf->bInterfaceClass;
      c.sub   = itf->bInterfaceSubClass;
      c.proto = itf->bInterfaceProtocol;

      // scan endpoints under this interface until the next interface descriptor
      int eo = offset + d->bLength;
      int found = 0;
      while (eo + 2 <= totalLen && found < itf->bNumEndpoints) {
        const usb_standard_desc_t* d2 = (const usb_standard_desc_t*)(p + eo);
        if (d2->bLength < 2 || eo + d2->bLength > totalLen) return false;
        if (d2->bDescriptorType == USB_B_DESCRIPTOR_TYPE_INTERFACE) break;

        if (d2->bDescriptorType == USB_B_DESCRIPTOR_TYPE_ENDPOINT) {
          if (d2->bLength < sizeof(usb_ep_desc_t)) return false;
          const usb_ep_desc_t* ep = (const usb_ep_desc_t*)d2;
          if ((ep->bmAttributes & USB_BM_ATTRIBUTES_XFERTYPE_MASK) == USB_BM_ATTRIBUTES_XFER_BULK) {
            if (ep->bEndpointAddress & 0x80) {
              c.epIn  = ep->bEndpointAddress;
              c.inMps = ep->wMaxPacketSize;
            } else {
              c.epOut  = ep->bEndpointAddress;
              c.outMps = ep->wMaxPacketSize;
            }
          }
          found++;
        }
        eo += d2->bLength;
      }

      // --- Scoring: the score decides which one gets claimed ---
      int score;
      if (c.epOut == 0)                              score = 0;    // no Bulk OUT, nothing to discuss
      else if (c.cls == USB_CLASS_PRINTER)           score = (c.proto == USB_PROTOCOL_IPPUSB) ? 100 : 90;
      else if (isDefinitelyNotPrinterClass(c.cls))   score = 0;
      else if (c.cls == 0xFF && allowVendor)         score = 60;   // HP MFP 255/9/1 and similar
      else if (allowVendor)                          score = 20;   // other unknown classes, only tried for authorized vendors
      else                                           score = 0;
      c.score = score;

      if (c.cls == USB_CLASS_PRINTER && c.proto == USB_PROTOCOL_IPPUSB) ippCount++;

      Serial.printf("[USB] Interface #%d class=%02X/%02X/%02X OUT=0x%02X(%uB) IN=0x%02X(%uB) -> score %d%s\n",
                    c.num, c.cls, c.sub, c.proto,
                    c.epOut, (unsigned)c.outMps, c.epIn, (unsigned)c.inMps,
                    score,
                    score == 0    ? " skipped" :
                    score >= 90   ? " standard printer interface" : " candidate (vendor-specific)");

      if (score > best.score) best = c;
    }
    offset += d->bLength;
  }

  if (offset != totalLen || _ifaceCount != cfg->bNumInterfaces) return false;
  if (best.score <= 0 || best.epOut == 0) {
    Serial.printf("[USB] No usable print interface found, VID=%04X PID=%04X"
                  "(maybe not a printer, or it uses a vendor-specific protocol not yet supported)\n", _ui.vid, _ui.pid);
    return false;
  }

  _ifaceNum         = best.num;
  _ui.ifaceNum      = best.num;
  _ui.ifaceClass    = best.cls;
  _ui.ifaceSubClass = best.sub;
  _ui.ifaceProtocol = best.proto;
  _ui.ippIfaces     = (uint8_t)(ippCount > 255 ? 255 : ippCount);
  _epOut    = best.epOut;  _epOutMps = best.outMps ? best.outMps : 64;
  _epIn     = best.epIn;   _epInMps  = best.inMps  ? best.inMps  : 64;
  _ui.epOut = _epOut;  _ui.epIn = _epIn;
  _ui.epOutMps = _epOutMps; _ui.epInMps = _epInMps;
  _ippIface = (best.cls == USB_CLASS_PRINTER && best.proto == USB_PROTOCOL_IPPUSB) ||
              printerTestFlag(_ui.vid, _ui.pid, Q_IPP_OVER_USB, false);

  if (best.cls == USB_CLASS_PRINTER && best.sub != USB_SUBCLASS_PRINTER) {
    Serial.printf("[USB] Note: interface subclass=0x%02X (non-standard, expected 0x01), trying to claim anyway\n", best.sub);
  }

  Serial.printf("[USB] Selected interface #%d class=%02X/%02X/%02X(%s) OUT=0x%02X(%uB) IN=0x%02X(%uB) score=%d\n",
                _ifaceNum, best.cls, best.sub, best.proto,
                _ippIface            ? "IPP-over-USB" :
                best.proto == USB_PROTOCOL_BIDIR  ? "bidirectional" :
                best.proto == USB_PROTOCOL_UNIDIR ? "unidirectional" :
                best.proto == USB_PROTOCOL_1284   ? "1284.4" : "vendor-specific",
                _epOut, (unsigned)_epOutMps, _epIn, (unsigned)_epInMps, best.score);
  return true;
}

// ---------------------------------------------------------------
bool UsbPrinter::_claimInterface() {
  esp_err_t err = usb_host_interface_claim(_clientHandle, _deviceHandle, _ifaceNum, 0);
  if (err != ESP_OK) {
    _ui.lastError = (int)err;
    Serial.printf("[USB] Failed to claim interface: %s\n", esp_err_to_name(err));
    return false;
  }
  _ifaceClaimed = true;
  Serial.printf("[USB] Claimed interface #%d\n", _ifaceNum);
  return true;
}

// ---------------------------------------------------------------
void UsbPrinter::_closeDevice() {
  _closing = true;
  _ui.attached = false;
  _state = PRINTER_DISCONNECTED;
  _stopInStream();
  if (_deviceHandle != nullptr) {
    if (_ifaceClaimed) {
      if (_epOut) {
        usb_host_endpoint_halt(_deviceHandle, _epOut);
        usb_host_endpoint_flush(_deviceHandle, _epOut);
      }
      if (_epIn) {
        usb_host_endpoint_halt(_deviceHandle, _epIn);
        usb_host_endpoint_flush(_deviceHandle, _epIn);
      }
    }
    unsigned long start = millis();
    while ((_ctrlXfer || _bulkXfer || _inXfer) && millis() - start < 100) {
      uint32_t flags = 0;
      usb_host_lib_handle_events(0, &flags);
      usb_host_client_handle_events(_clientHandle, pdMS_TO_TICKS(5));
    }
    // Can't free without a completion callback, nor drop the device handle; next round keeps dispatching and closing.
    if (_ctrlXfer || _bulkXfer || _inXfer) { _closePending = true; return; }
    if (_ifaceClaimed) {
      if (usb_host_interface_release(_clientHandle, _deviceHandle, _ifaceNum) != ESP_OK) {
        _closePending = true;
        return;
      }
      _ifaceClaimed = false;
    }
    if (usb_host_device_close(_clientHandle, _deviceHandle) != ESP_OK) {
      _closePending = true;
      return;
    }
    _deviceHandle = nullptr;
  }
  _closePending = false;
  _closing = false;
  _ctrlHung = false;
  _inStopping = false;
  _inHalted = false;
  _bulkClearEp = 0;
  _inStreamDisabled = false;
  _inRetryAtMs = 0;
  _portStatusValid = false;
  _epOut = _epIn = 0;
  _ui.epOut = _ui.epIn = 0;
  _ifaceCount = 0;
  _clearDeviceInfo();
  _rxHead = _rxTail = 0;
  _consecTimeouts = 0;
  _stallUntilMs = 0;
#if ENABLE_PORT_STATUS_POLL
  _portPollDisabled = false;
#endif
  Serial.println("[USB] Device disconnected");
}

void UsbPrinter::_clearDeviceInfo() {
  if (_infoLock) xSemaphoreTake(_infoLock, portMAX_DELAY);
  _pi.deviceId = "";
  _pi.mfg = ""; _pi.mdl = ""; _pi.cmd = "";
  _pi.cls = ""; _pi.des = ""; _pi.sern = "";
  if (_infoLock) xSemaphoreGive(_infoLock);
  _strMfg = ""; _strProd = ""; _strSer = "";
}

// All calls and callback dispatch are under _usbLock; callbacks only match their own transfer.
static int transferErrno(usb_transfer_status_t status) {
  switch (status) {
    case USB_TRANSFER_STATUS_COMPLETED: return 0;
    case USB_TRANSFER_STATUS_STALL: return -32;
    case USB_TRANSFER_STATUS_TIMED_OUT: return -110;
    case USB_TRANSFER_STATUS_NO_DEVICE: return -19;
    case USB_TRANSFER_STATUS_OVERFLOW: return -75;
    default: return -5;
  }
}

static int submitErrno(esp_err_t err) {
  if (err == ESP_ERR_NO_MEM) return -12;
  if (err == ESP_ERR_TIMEOUT) return -110;
  if (err == ESP_ERR_NOT_FOUND) return -19;
  return -5;
}

esp_err_t UsbPrinter::_submitXfer(usb_transfer_t* t, bool control) {
  usb_transfer_t*& active = control ? _ctrlXfer : _bulkXfer;
  if (active != nullptr || _closing || _closePending || !_deviceHandle) return ESP_ERR_INVALID_STATE;
  if (!control && !_clearBulkHalt()) return ESP_ERR_INVALID_STATE;
  t->context = this;
  t->callback = [](usb_transfer_t* x) { ((UsbPrinter*)x->context)->_onXferDone(x); };
  esp_err_t err = control ? usb_host_transfer_submit_control(_clientHandle, t)
                          : usb_host_transfer_submit(t);
  if (err == ESP_OK) {
    active = t;
    (control ? _ctrlDone : _bulkDone) = false;
    (control ? _ctrlDetached : _bulkDetached) = false;
  }
  return err;
}

bool UsbPrinter::_isXferDone(usb_transfer_t* t) const {
  return (t == _ctrlXfer && _ctrlDone) || (t == _bulkXfer && _bulkDone);
}

void UsbPrinter::_onXferDone(usb_transfer_t* t) {
  bool control = (t == _ctrlXfer);
  if (!control && t != _bulkXfer) return;
  (control ? _ctrlDone : _bulkDone) = true;
  if (control ? _ctrlDetached : _bulkDetached) {
    // bulk HALT is left for the task/submit path to clear; completion callback doesn't call blocking endpoint APIs.
    (control ? _ctrlXfer : _bulkXfer) = nullptr;
    (control ? _ctrlDetached : _bulkDetached) = false;
    if (control) _ctrlHung = false;
    if (_leakedXfers) --_leakedXfers;
    usb_host_transfer_free(t);
  }
}

bool UsbPrinter::_awaitXfer(usb_transfer_t* t, uint32_t timeout_ms, bool requireCompleted) {
  unsigned long start = millis();
  while (!_isXferDone(t) && millis() - start < timeout_ms) {
    uint32_t flags = 0;
    usb_host_lib_handle_events(0, &flags);
    usb_host_client_handle_events(_clientHandle, pdMS_TO_TICKS(5));
    yield();
    esp_task_wdt_reset();
  }
  return _isXferDone(t) && (!requireCompleted || t->status == USB_TRANSFER_STATUS_COMPLETED);
}

void UsbPrinter::_releaseXfer(usb_transfer_t* t) {
  bool control = (t == _ctrlXfer);
  if (!control && t != _bulkXfer) {
    // Submit failed: never entered the driver queue, not counted as pending reclaim.
    usb_host_transfer_free(t);
    return;
  }
  if (_isXferDone(t)) {
    (control ? _ctrlXfer : _bulkXfer) = nullptr;
    usb_host_transfer_free(t);
    return;
  }
  bool& detached = control ? _ctrlDetached : _bulkDetached;
  if (!detached) { detached = true; ++_leakedXfers; }
  if (control) _ctrlHung = true;
  // EP0 has no public cancel API; don't fake a cancel with endpoint_clear.
}

bool UsbPrinter::_clearBulkHalt() {
  if (!_bulkClearEp) return true;
  if (_bulkXfer || !_deviceHandle || _closing || _closePending) return false;
  if (usb_host_endpoint_clear(_deviceHandle, _bulkClearEp) != ESP_OK) return false;
  _bulkClearEp = 0;
  return true;
}

void UsbPrinter::_releaseBulkXfer(usb_transfer_t* t) {
  if (t == _bulkXfer && !_bulkDone && _deviceHandle != nullptr) {
    const uint8_t ep = t->bEndpointAddress;
    if (usb_host_endpoint_halt(_deviceHandle, ep) == ESP_OK) {
      _bulkClearEp = ep;
      usb_host_endpoint_flush(_deviceHandle, ep);
    }
    _awaitXfer(t, 500, false);
  }
  _releaseXfer(t);
  _clearBulkHalt();
}

// Whether to send ZLP is decided by existing model policy; the SDK also offers an optional ZERO_PACK flag.
bool UsbPrinter::_sendZlp() {
  if (_deviceHandle == nullptr || _epOut == 0 || _bulkXfer || _closing) return false;
  usb_transfer_t* t = nullptr;
  if (usb_host_transfer_alloc(64, 0, &t) != ESP_OK) return false;
  t->device_handle = _deviceHandle;
  t->bEndpointAddress = _epOut;
  t->num_bytes = 0;
  if (_submitXfer(t, false) != ESP_OK) { usb_host_transfer_free(t); return false; }
  bool ok = _awaitXfer(t, 1000);
  _releaseBulkXfer(t);
  return ok;
}

bool UsbPrinter::_getStringDesc(uint8_t idx, String& out) {
  if (!idx || !ctrlAllowed()) return false;
  uint8_t data[126];
  int got = _controlTransferLocked(0x80, USB_B_REQUEST_GET_DESCRIPTOR,
                                  (USB_B_DESCRIPTOR_TYPE_STRING << 8) | idx,
                                  0x0409, data, sizeof(data), 1000);
  if (got < 2 || data[1] != USB_B_DESCRIPTOR_TYPE_STRING || data[0] < 2 ||
      data[0] > got || (data[0] & 1)) return false;
  out = "";
  for (int i = 2; i + 1 < data[0]; i += 2) {
    if (data[i + 1] == 0 && data[i] >= 0x20 && data[i] < 0x7F) out += (char)data[i];
  }
  return out.length() > 0;
}

// ---------------------------------------------------------------
bool UsbPrinter::_getDeviceId() {
  if (!ctrlAllowed()) return false;
  uint8_t data[256];
  int got = _controlTransferLocked(0xA1, USB_PRINTER_GET_DEVICE_ID,
                                  0, _ifaceNum, data, sizeof(data), 1500);
  if (got < 2) return false;
  int len = (data[0] << 8) | data[1];
  if (len <= 2 || len > got) return false;
  _pi.deviceId = String((char*)data + 2, len - 2);
  _parseDeviceId();
  return _pi.deviceId.length() > 0;
}

// ---------------------------------------------------------------
void UsbPrinter::_parseDeviceId() {
  // e.g.: MFG:EPSON;CMD:ESCPL2,BDC,D4;MDL:Stylus Photo 1390;CLS:PRINTER;DES:...
  _pi.mfg = _pi.mdl = _pi.cmd = _pi.cls = _pi.des = _pi.sern = "";

  int start = 0;
  while (start < (int)_pi.deviceId.length()) {
    int sc = _pi.deviceId.indexOf(';', start);
    if (sc < 0) sc = _pi.deviceId.length();
    String kv = _pi.deviceId.substring(start, sc);
    int c = kv.indexOf(':');
    if (c > 0) {
      String k = kv.substring(0, c); k.trim(); k.toUpperCase();
      String v = kv.substring(c + 1); v.trim();
      if      (k == "MFG")                 _pi.mfg  = v;
      else if (k == "MDL")                 _pi.mdl  = v;
      else if (k == "CMD")                 _pi.cmd  = v;
      else if (k == "CLS")                 _pi.cls  = v;
      else if (k == "DES")                 _pi.des  = v;
      else if (k == "SN" || k == "SERN")   _pi.sern = v;
    }
    start = sc + 1;
  }

  // Fallbacks (vendor VID / string descriptors / generic name) are all handled by _resolveIdentity(),
  // this only parses the Device ID key-value pairs.
}

// ---------------------------------------------------------------
// Unified "manufacturer / model" resolution; generic priority described at the top of this file.
// Must be called after claiming the interface: GET_DEVICE_ID's wIndex needs the interface number.
// ---------------------------------------------------------------
void UsbPrinter::_resolveIdentity() {
  // Hold _infoLock throughout: other tasks read _pi via getPrinterInfoCopy().
  // Control transfers may take ~1.5s meanwhile; readers that can't get the lock use their last copy.
  if (_infoLock) xSemaphoreTake(_infoLock, portMAX_DELAY);
  const char* profName = printerProfileName(_ui.vid, _ui.pid);
  bool gotModel = false;

  // Avoid extra EP0 probing when the model DB has a name; a control timeout blocks later requests until real completion.
  if (profName) {
    _pi.mdl = String(profName);
    gotModel = true;
    Serial.printf("[USB] Identified by printer DB: %s\n", _pi.mdl.c_str());
  }

  // 2) IEEE 1284 Device ID -- try reading standard identity info when the model DB has no entry.
  //    Skip models registered as "doesn't answer control transfers", to avoid needlessly hanging a transfer.
  if (!gotModel && ctrlAllowed() && !_ctrlHung) {
    if (_getDeviceId() && _pi.mdl.length()) {
      gotModel = true;
      Serial.printf("[USB] Identified by Device ID: %s %s\n", _pi.mfg.c_str(), _pi.mdl.c_str());
    }
  }

  // 3) USB string descriptors (only if the control channel is still healthy and the model allows control transfers)
  if (!gotModel && ctrlAllowed() && !_ctrlHung) {
    if (_idxProd) _getStringDesc(_idxProd, _strProd);
    if (_idxMfg)  _getStringDesc(_idxMfg,  _strMfg);
    if (_idxSer)  _getStringDesc(_idxSer,  _strSer);
    if (_strProd.length()) {
      _pi.mdl = _strProd;
      gotModel = true;
      Serial.printf("[USB] Identified by string descriptor: %s\n", _strProd.c_str());
    }
  }

  // 4) Manufacturer fallback: Device ID MFG -> string descriptor -> vendor VID table -> VID:xxxx
  if (_pi.mfg.length() == 0)
    _pi.mfg = _strMfg.length() ? _strMfg : _guessVendor(_ui.vid);

  // 5) Model fallback: at least show VID:PID so the user can add it to printer_db.cpp
  if (_pi.mdl.length() == 0) {
    char buf[32];
    snprintf(buf, sizeof(buf), "USB Printer %04X:%04X", _ui.vid, _ui.pid);
    _pi.mdl = String(buf);
    Serial.printf("[USB] Model not identified, shown as: %s\n", buf);
  }
  if (_infoLock) xSemaphoreGive(_infoLock);
}

String UsbPrinter::_guessVendor(uint16_t vid) {
  const char* n = guessVendorName(vid);
  if (n) return String(n);
  char buf[16];
  snprintf(buf, sizeof(buf), "VID:%04X", vid);
  return String(buf);
}

// ---------------------------------------------------------------
bool UsbPrinter::_getPortStatus() {
  if (_portPollDisabled || !ctrlAllowed()) return false;
  uint8_t status;
  int got = _controlTransferLocked(0xA1, USB_PRINTER_GET_PORT_STATUS,
                                  0, _ifaceNum, &status, 1, 1000);
  if (got != 1) { _portPollDisabled = true; return false; }
  _portStatus = status;
  _portStatusValid = true;
  _lastStatusMs = millis();
  return true;
}

void UsbPrinter::_pollStatusIfNeeded() {
  unsigned long now = millis();
  if (now - _lastPollMs < STATUS_POLL_MS) return;
  _lastPollMs = now;
  if (!_inStreamSuspended && (_state == PRINTER_READY || _state == PRINTER_BUSY)) {
    // A few models don't support this request; on failure silently degrade, web page shows "status unreadable"
    _getPortStatus();
  }
}

// Single-chunk bulk write. Caller must already hold _usbLock.
// Extracted because: self-recovery writes a few tail bytes with a "short wait", while real jobs use
// the long USB_XFER_TIMEOUT_MS wait -- same logic, only the wait limit differs.
bool UsbPrinter::_writeChunk(const uint8_t* data, size_t len, size_t& sentOut,
                             int& stOut, uint32_t waitMs) {
  sentOut = 0;
  stOut   = 0;
  if (_deviceHandle == nullptr || _epOut == 0 || len == 0 || _bulkXfer || _closing) return false;

  usb_transfer_t* t = nullptr;
  if (usb_host_transfer_alloc(len, 0, &t) != ESP_OK) return false;

  memcpy(t->data_buffer, data, len);
  t->device_handle    = _deviceHandle;
  t->bEndpointAddress = _epOut;
  t->num_bytes        = len;
  t->timeout_ms       = waitMs;

  esp_err_t e = _submitXfer(t, false);
  if (e != ESP_OK) {
    usb_host_transfer_free(t);
    return false;
  }

  bool ok = _awaitXfer(t, waitMs);
  int st = _isXferDone(t) ? (int)t->status : (int)USB_TRANSFER_STATUS_TIMED_OUT;
  if (ok && t->actual_num_bytes >= 0 && t->actual_num_bytes <= (int)len) {
    sentOut = (size_t)t->actual_num_bytes;
  } else { ok = false; }
  _releaseBulkXfer(t);
  stOut = st;
  return ok;
}

// ---------------------------------------------------------------
int UsbPrinter::sendData(const uint8_t* data, size_t length, uint32_t timeoutMs) {
  if (_deviceHandle == nullptr || _epOut == 0 || _state == PRINTER_DISCONNECTED) return -1;
  if (_usbLock == nullptr) return -1;
  if (length == 0) return 0;

  // Cooldown when the printer "won't answer": fail immediately, never wait 30 s again blocking loop().
  // Otherwise Windows keeps retrying failed jobs in the background, making web / API / OTA unresponsive for long.
  if (_stallUntilMs != 0) {
    if ((long)(_stallUntilMs - millis()) > 0) {
      _txErrors++;
      _setLastError(String("Printer not responding, in protection mode (retry in ") +
                   String((int)((_stallUntilMs - millis()) / 1000)) + " s)");
      return -5;
    }
    _stallUntilMs = 0;
  }

  // Only holding the lock means exclusive USB client access, avoiding concurrency with the usb task
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(2000)) != pdTRUE) {
    _txErrors++;
    _setLastError("USB bus busy, lock timeout");
    return -2;
  }

  if (!_deviceHandle || !_epOut || _closing || _closePending || _bulkXfer || _inStreamSuspended) {
    xSemaphoreGive(_usbLock);
    return -1;
  }
  _state = PRINTER_BUSY;
  size_t total = 0;
  int rc = 0;

  // Reset the self-recovery budget for each job
  _recoverInJob = 0;

  while (total < length) {
    if (!_deviceHandle || !_epOut || _closing || _closePending) { rc = -1; break; }

    size_t chunk = szmin((size_t)USB_XFER_CHUNK, length - total);
    if (chunk == 0) break;

    size_t sent = 0;
    int    st   = 0;
    bool   ok   = _writeChunk(data + total, chunk, sent, st, timeoutMs);

    // Can't write? Don't declare it dead yet: most likely the printer is stuck on a previous half-finished job.
    // On reaching the threshold self-recover once, then **retry this chunk in place** -- if recovered, the job continues,
    // fully transparent to the user (else only a power cycle helps; this is the core pain point this version solves).
    //
    // Note: once failure is determined below we break out of this job, so too high a threshold means
    // "a job never accumulates enough attempts, and the first failing job is always sacrificed".
    // USB_RECOVER_AFTER must stay 1: self-recover and retry as soon as a write stalls.
    if (!ok) {
      _recoverTrigger++;
#if USB_RECOVER_ENABLED && USB_RECOVER_RETRY
      if (_recoverTrigger >= USB_RECOVER_AFTER &&
          _recoverInJob < USB_RECOVER_MAX_PER_JOB) {
        _recoverTrigger = 0;
        _recoverInJob++;
        // On successful self-recovery retry this chunk in place: if recovered the job continues, fully transparent to the user.
        // (lock already held, so the lock-free version _recoverLocked is called)
        if (_recoverLocked()) {
          ok = _writeChunk(data + total, chunk, sent, st, timeoutMs);
        }
      }
#endif
    }

    if (!ok) {
      _txErrors++;
      _setLastError(String("USB transfer failed, status=") + String(st) +
                   (_recoverCount ? " (auto-recovery attempted)" : ""));
      _consecTimeouts++;
      if (_consecTimeouts >= USB_STALL_MAX_TIMEOUTS) {
        _consecTimeouts = 0;
        _stallUntilMs = millis() + USB_STALL_COOLDOWN_MS;
        Serial.printf("[USB] Printer unresponsive several times in a row, entering %lus fail-fast protection (keeps the web UI responsive)\n",
                      (unsigned long)(USB_STALL_COOLDOWN_MS / 1000));
      }
      rc = -4;
      break;
    }
    _consecTimeouts = 0;   // any successful chunk means the printer is considered back to normal
    _recoverTrigger = 0;
    total += sent;
    if (sent == 0) break;   // safety guard against an infinite loop

    // When data length is a multiple of the endpoint packet size (MPS), append a ZLP to end this bulk transfer (see _sendZlp comment).
    // Note: must judge by the requested chunk, not the actually returned sent.
    // A few old models treat ZLP as an error; those registered with Q_NO_ZLP in the model DB are skipped.
    if (wantsZlp() && (chunk % _epOutMps == 0)) {
      _sendZlp();
    }
  }

  if (_state == PRINTER_BUSY) {
    _state = (!_deviceHandle || _closing || _closePending)
                 ? PRINTER_DISCONNECTED : PRINTER_READY;
  }
  xSemaphoreGive(_usbLock);
  return (rc == 0) ? (int)total : rc;
}

// ---------------------------------------------------------------
// Web soft reset honors Q_NO_CTRL; unresponsive EP0 requests are kept until completion, new control requests blocked meanwhile.
bool UsbPrinter::softReset() {
  if (_deviceHandle == nullptr || _ctrlHung) return false;
  if (!ctrlAllowed()) {
    // _lastError is protected by the same _usbLock as the other write points in sendData(),
    // so the lock must be held here too, else concurrent writes to the same String with the print task crash.
    if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(1000)) == pdTRUE) {
      _setLastError("This printer model does not respond to control transfers (listed in printer DB), soft reset unavailable; "
                   "power-cycle the printer to recover");
      xSemaphoreGive(_usbLock);
    }
    Serial.println("[USB] Soft reset skipped: this model does not answer control transfers (Q_NO_CTRL)");
    return false;
  }
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(1000)) != pdTRUE) return false;
  bool ok = !_inStreamSuspended && _classSoftResetLocked();
  xSemaphoreGive(_usbLock);
  return ok;
}

// Printer-class soft reset: send IEEE-1284 SOFT_RESET (bRequest=0x02) via EP0.
// Request goes over EP0, independent of bulk OUT; whether print state recovers depends on the device.
// Caller must already hold _usbLock.
bool UsbPrinter::_classSoftResetLocked() {
  if (!ctrlAllowed()) return false;
  return _controlTransferLocked(0x21, USB_PRINTER_SOFT_RESET, 0, _ifaceNum,
                                nullptr, 0, USB_RECOVER_MAX_WAIT_MS) == 0;
}

// ---------------------------------------------------------------
// Fault self-recovery.
//
// Why needed: a printer stuck on a "half-finished job" keeps NAKing bulk OUT -- it thinks the job isn't fully received,
// data sits in the input FIFO neither printed nor discarded, so nothing can be written. Previously the only fix was
// manually pulling power, which is painful: the user sees "printing broken", and the admin UI goes down with it.
//
// Three steps, from "least intrusive" to "most aggressive":
//   1. Clear endpoint HALT -- a previously cancelled transfer may have left a STALL on the device; remove it;
//   2. Send printer-class SOFT_RESET on EP0 -- doesn't touch the jammed bulk pipe, standard command,
//      used to clear dangling jobs, reset the page state machine, release the input FIFO.
//      Honors ctrlAllowed() and _ctrlHung, doesn't bypass control channel protection.
//   3. If the bulk pipe accepts writes, append a "tail sequence":
//      UEL -> @PJL EOJ -> UEL -> ESC E(PCL reset) -> ESC @(ESC/P init).
//      Half-finished PJL/PCL jobs are the most common hang cause on host-based (GDI) printers -- explicitly giving
//      "end of job" lets them finish. Note this doesn't conflict with "don't send ESC @ at job start":
//      that rule prevents polluting a normal job stream; here we clean up after the job is already dead.
//      ⚠️ Only for models not flagged Q_NO_ESC_RESET: HP @PJL streams, Epson EJL 1284.4
//         packet stream bytes carry semantics; injecting these PJL/PCL bytes only breaks frame sync.
//         For such models step 2's SOFT_RESET is enough.
//
// Caller must already hold _usbLock (sendData calls this while holding the lock; can't acquire again).
// ---------------------------------------------------------------
bool UsbPrinter::_recoverLocked() {
#if !USB_RECOVER_ENABLED
  return false;
#else
  if (!_deviceHandle || !_epOut || !_ifaceClaimed || _closing || _closePending ||
      _bulkXfer || _ctrlXfer || _inStreamSuspended) return false;
  if (!failRecoverAllowed() || !_clearBulkHalt()) return false;

  _recoverCount++;
  Serial.println("[USB] Printer unresponsive, attempting auto-recovery (no power cycle)...");
  markStage("recover", __LINE__);

  // First stop resident IN so cancel callbacks can't resubmit during recovery; if not yet complete, leave it to task.
  _stopInStream();
  if (_inXfer || _closing || _closePending) return false;
  if (usb_host_endpoint_halt(_deviceHandle, _epOut) != ESP_OK) return false;
  _bulkClearEp = _epOut;
  if (usb_host_endpoint_flush(_deviceHandle, _epOut) != ESP_OK || !_clearBulkHalt()) return false;

  // EP0 soft reset honors model policy and hang guard; a software timeout doesn't mean cancel or permanent leak.
  bool clsOk = false;
  if (!_ctrlHung && ctrlAllowed()) {
    clsOk = _classSoftResetLocked();
  }
  // Subsequent writes still hold the lock; can't wait for task to restore the resident IN needed to receive ACKs in parallel.
  _resumeInStream();

  // --- Step 3: if the bulk pipe accepts writes, append a tail sequence ---
  // ⚠️ Only for models that "accept raw ESC bytes". Q_NO_ESC_RESET (HP @PJL streams, the 1390's
  //    EJL 1284.4 / Remote Mode) byte streams are self-describing/framed; injecting UEL /
  //    @PJL EOJ / ESC E / ESC @ only breaks frame sync, making the hung machine even more dead.
  //    Such models rely entirely on step 2's SOFT_RESET.
  // ⚠️ Pure passthrough models (Q_PASSTHROUGH) **skip even step 3** -- firmware may not add a single byte.
  //    The 1390 uses EJL 1284.4; pouring PJL/PCL bytes in is mixing garbage into the packet stream.
  static const uint8_t kUel[]     = {0x1B, '%', '-', '1', '2', '3', '4', '5', 'X'};
  static const uint8_t kPjlEoj[]  = "@PJL EOJ\n";
  static const uint8_t kPclReset[] = {0x1B, 'E'};   // PCL printer reset
  static const uint8_t kEscAt[]    = {0x1B, '@'};   // ESC/P printer init

  bool   injectOk = !printerTestFlag(_ui.vid, _ui.pid, Q_NO_ESC_RESET, false)
                     && !passthrough();
  size_t sent = 0;
  int    st   = 0;
  bool   wrote = false;
  if (injectOk) {
    wrote = _writeChunk(kUel, sizeof(kUel), sent, st, USB_RECOVER_MAX_WAIT_MS);
    if (wrote) {
      _writeChunk(kPjlEoj, sizeof(kPjlEoj) - 1, sent, st, USB_RECOVER_MAX_WAIT_MS);
      _writeChunk(kUel,    sizeof(kUel),        sent, st, USB_RECOVER_MAX_WAIT_MS);
      _writeChunk(kPclReset, sizeof(kPclReset), sent, st, USB_RECOVER_MAX_WAIT_MS);
      _writeChunk(kEscAt,    sizeof(kEscAt),    sent, st, USB_RECOVER_MAX_WAIT_MS);
    }
  } else {
    Serial.println("[USB] Skipping tail sequence injection: this model uses a packetized/self-describing data stream or pure passthrough mode");
  }

  // Regardless of outcome, clear the fast-fail cooldown so the next job/retry can try immediately
  _consecTimeouts = 0;
  _recoverTrigger = 0;
  _stallUntilMs   = 0;

  bool ok = clsOk || wrote;
  if (ok) _recoverOk++;
  const char* tailMsg = injectOk ? (wrote ? "sent" : "write failed") : "skipped";
  Serial.printf("[USB] Auto-recovery finished: class soft reset=%s tail sequence=%s (total %u, recovered %u)\n",
                clsOk ? "OK" : "no reply", tailMsg,
                (unsigned)_recoverCount, (unsigned)_recoverOk);
  return ok;
#endif
}

bool UsbPrinter::recover() {
#if !USB_RECOVER_ENABLED
  return false;
#else
  if (_deviceHandle == nullptr || _usbLock == nullptr) return false;
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(2000)) != pdTRUE) return false;
  bool ok = _recoverLocked();
  xSemaphoreGive(_usbLock);
  return ok;
#endif
}

bool UsbPrinter::failRecoverAllowed() const {
  return !printerTestFlag(_ui.vid, _ui.pid, Q_NO_FAIL_RECOVER, false);
}

// ---------------------------------------------------------------
// --- Bidirectional readback: fetch printer replies from the Bulk IN endpoint ---
int UsbPrinter::readData(uint8_t* buf, size_t maxLen) {
  if (_rxBuf == nullptr || maxLen == 0) return 0;
  // If the lock isn't available return 0 immediately: readback must never block the main forwarding flow.
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(5)) != pdTRUE) return 0;
  size_t n = 0;
  while (n < maxLen && _rxTail != _rxHead) {
    buf[n++] = _rxBuf[_rxTail];
    _rxTail = (_rxTail + 1) % USB_RX_BUFFER_SIZE;
  }
  xSemaphoreGive(_usbLock);
  return (int)n;
}

void UsbPrinter::_startInStream() {
#if ENABLE_BIDIR_PASSTHROUGH
  if (_deviceHandle == nullptr || _epIn == 0 || _closing || _closePending || _inStopping) return;
  if (!bidirAllowed() || _inXfer != nullptr || _bulkXfer || _bulkClearEp || _inHalted) return;
  // Don't let the resident IN stream restart while USB/IP has taken over (the endpoint is reserved for URBs)
  if (_inStreamSuspended) return;
  // Allow re-arming when "previously disabled but retry time has come"
  if (_inStreamDisabled && _inRetryAtMs == 0) return;

  size_t sz = _epInMps;
  if (sz < 64) sz = 64;
  if (sz > 512) sz = 512;
  if (usb_host_transfer_alloc(sz, 0, &_inXfer) != ESP_OK) { _inXfer = nullptr; return; }

  _inXfer->device_handle    = _deviceHandle;
  _inXfer->bEndpointAddress = _epIn;
  _inXfer->num_bytes        = sz;
  _inXfer->callback  = [](usb_transfer_t* x) { ((UsbPrinter*)x->context)->_onInDone(x); };
  _inXfer->context   = (void*)this;

  if (usb_host_transfer_submit(_inXfer) != ESP_OK) {
    usb_host_transfer_free(_inXfer);
    _inXfer = nullptr;
    return;
  }
  _inBusy = true;
  _inStreamDisabled = false;
  _inRetryAtMs = 0;
  Serial.printf("[USB] IN readback enabled (EP 0x%02X, %uB)\n", _epIn, (unsigned)sz);
#endif
}

void UsbPrinter::_onInDone(usb_transfer_t* t) {
  if (t != _inXfer) return;
  _inBusy = false;
  const int status = (int)t->status;
  const int n = t->actual_num_bytes;
  bool valid = status == USB_TRANSFER_STATUS_COMPLETED && n >= 0 && n <= t->num_bytes;
  bool stopping = _inStopping || _inStreamSuspended || _closing || _closePending;
  if (valid && !stopping && _rxBuf) {
    for (int i = 0; i < n; ++i) {
      int next = (_rxHead + 1) % USB_RX_BUFFER_SIZE;
      if (next == _rxTail) break;
      _rxBuf[_rxHead] = t->data_buffer[i];
      _rxHead = next;
    }
    _rxTotal += n;
  }
  if (valid && !stopping && _deviceHandle && !_inStreamDisabled && bidirAllowed() &&
      usb_host_transfer_submit(t) == ESP_OK) {
    _inBusy = true;
    return;
  }
  _inXfer = nullptr;
  usb_host_transfer_free(t);
  if (!stopping) {
    _inStreamDisabled = true;
    _inRetryAtMs = millis() + IN_STREAM_RETRY_MS;
    Serial.printf("[USB] IN readback interrupted, status=%d, will retry\n", status);
  }
}

void UsbPrinter::_stopInStream() {
  _inStopping = true;
  _inRetryAtMs = 0;
  if (_inXfer && _inBusy && _deviceHandle && _epIn) {
    if (usb_host_endpoint_halt(_deviceHandle, _epIn) == ESP_OK) {
      _inHalted = true;
      usb_host_endpoint_flush(_deviceHandle, _epIn);
    }
    unsigned long start = millis();
    while (_inXfer && _inBusy && millis() - start < 200) {
      uint32_t flags = 0;
      usb_host_lib_handle_events(0, &flags);
      usb_host_client_handle_events(_clientHandle, pdMS_TO_TICKS(5));
    }
    if (!_inXfer && !_closing && !_closePending && _inHalted &&
        usb_host_endpoint_clear(_deviceHandle, _epIn) == ESP_OK) _inHalted = false;
  }
  // The callback may have freed and cleared it; if still in flight, keep the pointer until the late callback.
  if (_inXfer && !_inBusy) {
    usb_host_transfer_free(_inXfer);
    _inXfer = nullptr;
  }
  _rxHead = _rxTail = 0;
}

// --- Behavior switches driven by the model quirk DB ---
// Unregistered models fall back to config.h global defaults, so "unknown still won't break".
//
// Pure passthrough mode (Q_PASSTHROUGH): firmware may not inject a single byte into the printer.
// For high-precision models with their own full job-end protocol (tested: Epson 1390 uses EJL 1284.4 /
// ESC/P2 Remote Mode; the driver itself sends "REMOTE1" + "JE BC=1 00" + ESC 00 00 00).
// One extra raw FF from firmware means "another page after the job ended" -- what the user sees is
// "a sheet comes out with nothing on it".
bool UsbPrinter::passthrough() const {
  return printerTestFlag(_ui.vid, _ui.pid, Q_PASSTHROUGH, false);
}
bool UsbPrinter::wantsEscReset() const {
  if (passthrough()) return false;          // pure passthrough: no ESC @ inserted at job start
  return printerTriFlag(_ui.vid, _ui.pid, Q_WANT_ESC_RESET, Q_NO_ESC_RESET,
                        JOB_RESET_ON_CONNECT != 0);
}
bool UsbPrinter::wantsFormfeed() const {
  if (passthrough()) return false;          // pure passthrough: no FF appended at job end
  return printerTriFlag(_ui.vid, _ui.pid, Q_WANT_FORMFEED, Q_NO_FORMFEED,
                        JOB_APPEND_FORMFEED != 0);
}
PrinterTailPolicy UsbPrinter::tailPolicy() const {
  // pure passthrough: append nothing at job end (driver handles the tail)
  if (passthrough()) return TAIL_NONE;
  uint16_t f = 0;
  if (printerFlags(_ui.vid, _ui.pid, &f)) {
    if (f & Q_TAIL_NONE) return TAIL_NONE;
    if (f & Q_TAIL_FF)   return TAIL_FF;
  }
  return TAIL_AUTO;
}
bool UsbPrinter::textTestPageSupported() const {
  if (printerTestFlag(_ui.vid, _ui.pid, Q_NO_TEXT_TESTPAGE, false)) return false;
  // Tail strategy TAIL_NONE means "driver handles the tail" -- i.e. page description language types (PCLm/PDF/PS/PJL),
  // such host-based models never accept plain text; sending the test page would just jam them.
  return tailPolicy() != TAIL_NONE;
}
// Note: Q_NO_* "forbid" flags must default to false -- when the model isn't found
// it means "no reason to disable", not "disable".
bool UsbPrinter::wantsZlp() const {
  return !printerTestFlag(_ui.vid, _ui.pid, Q_NO_ZLP, false);
}
bool UsbPrinter::ctrlAllowed() const {
  return !printerTestFlag(_ui.vid, _ui.pid, Q_NO_CTRL, false);
}
bool UsbPrinter::bidirAllowed() const {
#if ENABLE_BIDIR_PASSTHROUGH
  return !printerTestFlag(_ui.vid, _ui.pid, Q_NO_BIDIR, false);
#else
  return false;
#endif
}

String UsbPrinter::getStallReason() const {
  if (!isStalled()) return String("");
  return String("Printer not responding, in protection mode (retry in ") +
         String((int)((_stallUntilMs - millis()) / 1000)) + " s)";
}

String UsbPrinter::getStateText() const {
  switch (_state) {
    case PRINTER_DISCONNECTED: return "Not connected";
    case PRINTER_CONNECTED:    return "Connected (initializing)";
    case PRINTER_READY:        return "Ready";
    case PRINTER_BUSY:         return "Printing";
    case PRINTER_ERROR:        return "Error";
  }
  return "Unknown";
}

String UsbPrinter::getStatusText() const {
  if (_state == PRINTER_DISCONNECTED) return "Not connected";
  if (_state == PRINTER_CONNECTED)    return "Initializing";
  if (!_portStatusValid)              return "Ready (status unreadable)";
  if (_portStatus & PS_PAPER_EMPTY)   return "Out of paper";
  if (!(_portStatus & PS_NOT_ERROR))  return "Printer error";
  if (!(_portStatus & PS_SELECTED))   return "Offline / not selected";
  if (_state == PRINTER_BUSY)         return "Printing";
  return "Ready";
}


// ===============================================================
//  USB/IP control/bulk forwarding experimental path; Linux/CUPS end-to-end acceptance not yet done.
// ===============================================================

bool UsbPrinter::getIfaceInfo(int idx, uint8_t& cls, uint8_t& sub, uint8_t& proto) const {
  if (idx < 0 || idx >= (int)_ifaceCount) return false;
  cls   = _ifaces[idx].cls;
  sub   = _ifaces[idx].sub;
  proto = _ifaces[idx].proto;
  return true;
}

void UsbPrinter::_resumeInStream() {
  if (!_inStopping || _inStreamSuspended || _inXfer || _bulkXfer || _bulkClearEp ||
      !_deviceHandle || _closing || _closePending) return;
  if (_inHalted) {
    if (usb_host_endpoint_clear(_deviceHandle, _epIn) != ESP_OK) return;
    _inHalted = false;
  }
  _inStopping = false;
  _inStreamDisabled = false;
  _startInStream();
}

bool UsbPrinter::setInStreamSuspended(bool on) {
  if (!_usbLock || xSemaphoreTake(_usbLock, pdMS_TO_TICKS(5000)) != pdTRUE) return false;
  _inStreamSuspended = on;
  bool ok = true;
  if (on) {
    _stopInStream();
    ok = (!_inXfer && !_inHalted && !_bulkXfer && !_ctrlXfer && !_ctrlHung &&
          !_closing && !_closePending && _deviceHandle && _clearBulkHalt());
  } else {
    // While raw bulk isn't reclaimed yet keep the stop guard, avoiding contention with resident IN for the same endpoint.
    _clearBulkHalt();
    _resumeInStream();
  }
  xSemaphoreGive(_usbLock);
  return ok;
}

// Generic control transfer: USB/IP URB control transfers call this directly.
// Key point: must **not** hardcode bmRequestType/wValue like _getStringDesc --
// Linux sends all kinds of requests (GET_DESCRIPTOR / SET_CONFIGURATION / GET_STATUS ...).
int UsbPrinter::controlTransferRaw(uint8_t bmRequestType, uint8_t bRequest,
                                   uint16_t wValue, uint16_t wIndex,
                                   uint8_t* data, uint16_t wLength, uint32_t timeoutMs) {
  if (!_usbLock || !_clientHandle) return -19;
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(5000)) != pdTRUE) return -110;
  int rc = _controlTransferLocked(bmRequestType, bRequest, wValue, wIndex,
                                   data, wLength, timeoutMs);
  xSemaphoreGive(_usbLock);
  return rc;
}

int UsbPrinter::_controlTransferLocked(uint8_t bmRequestType, uint8_t bRequest,
                                       uint16_t wValue, uint16_t wIndex,
                                       uint8_t* data, uint16_t wLength, uint32_t timeoutMs) {
  if (!_deviceHandle || _closing || _closePending) return -19;
  if (_ctrlHung || _ctrlXfer) return -110;
  if (wLength > 4096) return -75;
  if (wLength && !data) return -22;
  const bool isIn = (bmRequestType & 0x80) != 0;
  const int setupLen = sizeof(usb_setup_packet_t);
  const int totalLen = setupLen + wLength;
  usb_transfer_t* t = nullptr;
  if (usb_host_transfer_alloc(totalLen, 0, &t) != ESP_OK) return -12;
  usb_setup_packet_t setup = {};
  setup.bmRequestType = bmRequestType;
  setup.bRequest = bRequest;
  setup.wValue = wValue;
  setup.wIndex = wIndex;
  setup.wLength = wLength;
  memcpy(t->data_buffer, &setup, setupLen);
  if (!isIn && wLength) memcpy(t->data_buffer + setupLen, data, wLength);
  t->device_handle = _deviceHandle;
  t->bEndpointAddress = isIn ? 0x80 : 0;
  t->num_bytes = totalLen;  // SDK control transfers use a single SETUP + DATA buffer.
  t->timeout_ms = timeoutMs;  // not yet supported by SDK, recorded only; waiting is timed by the event loop.
  esp_err_t err = _submitXfer(t, true);
  if (err != ESP_OK) {
    usb_host_transfer_free(t);  // not submitted, not in flight, not counted as retained.
    return submitErrno(err);
  }
  bool done = _awaitXfer(t, timeoutMs, false);
  int rc = -110;
  if (done) {
    rc = transferErrno(t->status);
    if (rc == 0) {
      const int actual = t->actual_num_bytes;
      if (actual < setupLen) rc = -5;
      else if (actual > totalLen) rc = -75;
      else {
        rc = actual - setupLen;
        // Copy only if COMPLETED and actual is within SETUP..SETUP+wLength, and copy before freeing.
        if (isIn && rc) memcpy(data, t->data_buffer + setupLen, rc);
      }
    }
  }
  _releaseXfer(t);
  if (rc < 0) _setLastError(String("Control transfer errno=") + String(rc));
  char diag[32];
  snprintf(diag, sizeof(diag), "ct:rc%d,len%u", rc, (unsigned)wLength);
  markIppDiag(diag);
  return rc;
}

// Perform exactly one bulk transfer per URB (independent of the resident IN stream).
int UsbPrinter::bulkTransferRaw(uint8_t ep, uint8_t* data, uint16_t len, bool isIn,
                                uint32_t timeoutMs) {
  if (!_usbLock || !_clientHandle) return -19;
  if (xSemaphoreTake(_usbLock, pdMS_TO_TICKS(5000)) != pdTRUE) return -110;
  int rc = -19;
  if (!_deviceHandle || _closing || _closePending) { xSemaphoreGive(_usbLock); return rc; }
  if (_bulkXfer || (isIn && _inXfer)) { xSemaphoreGive(_usbLock); return -110; }
  if (ep != (isIn ? _epIn : _epOut) || !(ep & 0x0F) ||
      bool(ep & 0x80) != isIn || (len && !data)) { xSemaphoreGive(_usbLock); return -22; }
  // Don't enlarge the host request for alignment, to avoid swallowing data beyond the URB length.
  if (isIn && (!_epInMps || len % _epInMps)) { xSemaphoreGive(_usbLock); return -22; }
  usb_transfer_t* t = nullptr;
  if (usb_host_transfer_alloc(len ? len : 1, 0, &t) != ESP_OK) {
    xSemaphoreGive(_usbLock); return -12;
  }
  if (!isIn && len) memcpy(t->data_buffer, data, len);
  t->device_handle = _deviceHandle;
  t->bEndpointAddress = ep;
  t->num_bytes = len;
  t->timeout_ms = timeoutMs;
  esp_err_t err = _submitXfer(t, false);
  if (err != ESP_OK) {
    usb_host_transfer_free(t);
    rc = submitErrno(err);
  } else {
    rc = -110;
    if (_awaitXfer(t, timeoutMs, false)) {
      rc = transferErrno(t->status);
      if (!rc) {
        int actual = t->actual_num_bytes;
        if (actual < 0) rc = -5;
        else if (actual > len) rc = -75;
        else {
          if (isIn && actual) memcpy(data, t->data_buffer, actual);
          rc = actual;
        }
      }
    }
    _releaseBulkXfer(t);
  }
  xSemaphoreGive(_usbLock);
  return rc;
}
