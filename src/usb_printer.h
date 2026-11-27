#ifndef USB_PRINTER_H
#define USB_PRINTER_H

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "usb/usb_host.h"
#include "config.h"

// --- USB Printer Class ---
#define USB_CLASS_PRINTER       0x07
#define USB_SUBCLASS_PRINTER    0x01
#define USB_PROTOCOL_UNIDIR     0x01  // unidirectional
#define USB_PROTOCOL_BIDIR      0x02  // bidirectional
#define USB_PROTOCOL_1284       0x03  // IEEE 1284.4
#define USB_PROTOCOL_IPPUSB     0x04  // IPP over USB (new interface for driver/driverless printing)

#define USB_PRINTER_GET_DEVICE_ID   0x00
#define USB_PRINTER_GET_PORT_STATUS 0x01
#define USB_PRINTER_SOFT_RESET      0x02

// --- Job tail strategy ---
// Whether firmware appends anything after a job depends on the print language; no one-size-fits-all.
// See Q_TAIL_NONE / Q_TAIL_FF notes in printer_db.h.
enum PrinterTailPolicy {
  TAIL_AUTO = 0,  // auto-detect from the job's trailing bytes (default, safest)
  TAIL_NONE = 1,  // append nothing -- PCLm/PDF, PostScript, PJL family
  TAIL_FF   = 2   // always append FF -- ESC/P, ESC/POS, legacy GDI raw streams
};

// --- IEEE 1284 port status bits ---
#define PS_PAPER_EMPTY  0x20   // 1 = paper empty
#define PS_SELECTED     0x10   // 1 = selected/online
#define PS_NOT_ERROR    0x08   // 1 = no error

enum PrinterState {
  PRINTER_DISCONNECTED = 0,
  PRINTER_CONNECTED    = 1,   // enumerated, initializing
  PRINTER_READY        = 2,
  PRINTER_BUSY         = 3,
  PRINTER_ERROR        = 4
};

// USB link info (shown on web page)
struct UsbInfo {
  bool     attached;
  uint8_t  devAddr;
  uint16_t vid;
  uint16_t pid;
  uint16_t bcdUsb;
  uint16_t bcdDevice;
  uint8_t  deviceClass, deviceSubClass, deviceProtocol;
  uint8_t  configurationValue, numConfigurations;
  uint8_t  ifaceNum;
  uint8_t  ifaceClass;
  uint8_t  ifaceSubClass;
  uint8_t  ifaceProtocol;
  uint8_t  epOut;
  uint8_t  epIn;
  uint16_t epOutMps;
  uint16_t epInMps;
  uint8_t  ippIfaces; // number of IPP-over-USB (7/1/4) interfaces on this device
  uint32_t enumCount;   // cumulative plug/re-enumeration count
  int      lastError;   // most recent esp_err
};

// IEEE 1284 Device ID parse result
struct PrinterInfo {
  String deviceId;   // raw string
  String mfg;        // MFG  manufacturer
  String mdl;        // MDL  model
  String cmd;        // CMD  supported page description languages
  String cls;        // CLS  device class
  String des;        // DES  description
  String sern;       // SN   serial number
};

class UsbPrinter {
public:
  UsbPrinter();

  bool begin();
  void task();                                    // call only from the USB Host task
  // Write data to Bulk OUT. timeoutMs is the per-chunk wait limit, default USB_XFER_TIMEOUT_MS(30s),
  // for large data streams; **small control writes (ESC @, FF) must pass a short value** (see CTRL_WRITE_TIMEOUT_MS),
  // otherwise when the printer is dead even these 2-3 bytes can block task() for 30 s -- tested, this is
  // the direct cause of "after an interrupted print, :9100 neither accepts nor reads data".
  int  sendData(const uint8_t* data, size_t len,
                uint32_t timeoutMs = USB_XFER_TIMEOUT_MS);
  // Fetch printer replies from the Bulk IN endpoint (non-blocking, returns available bytes immediately; 0 if no data)
  int  readData(uint8_t* buf, size_t maxLen);
  bool softReset();

  // Self-recovery: a printer stuck on a half-finished job keeps NAKing bulk OUT (previously only a power cycle helped).
  // Does three things: clear endpoint HALT -> send printer-class SOFT_RESET on EP0 -> send tail sequence.
  // Returns true if "worth retrying the write"; false if not recovered (then only a power cycle helps).
  // Job tail strategy: whether to append anything after the job (see Q_TAIL_* in printer_db.h)
  PrinterTailPolicy tailPolicy() const;
  // Whether the firmware's built-in plain-text test page can be used (always false for host-based models, see Q_NO_TEXT_TESTPAGE)
  bool textTestPageSupported() const;

  bool recover();
  uint32_t getRecoverCount() const { return _recoverCount; }
  uint32_t getRecoverOk()    const { return _recoverOk;    }

  // Disconnect the printer while OTA writes flash (v2.6.6).
  // Flash cache is disabled while writing flash; USB driver code lives in flash, touching it panics.
  // After disconnecting, IDF's internal usbHostTask has nothing to do, greatly reducing panic odds.
  //
  // ⚠️ Must be closed by the USB Host task itself (requestCloseForOta + wait for otaCloseFinished),
  //    do not call directly from another task: _closeDevice() internally calls usb_host_client_handle_events(),
  //    calling usb_host API concurrently with the USB task breaks things;
  //    conversely, suspending the USB task first and then closing also fails -- it may hold _usbLock, suspending deadlocks.
  void requestCloseForOta();
  bool otaCloseFinished() const { return _otaCloseDone; }

  PrinterState getState() const { return _state; }
  bool isConnected() const { return _state != PRINTER_DISCONNECTED; }
  bool isReady() const { return _state == PRINTER_READY; }
  bool hasBulkIn() const { return _epIn != 0; }
  bool isIppDevice() const { return _ippIface; }
  uint32_t getRxBytes() const { return _rxTotal; }
  // Cooldown after consecutive printer non-response: forwarding fails immediately during it, to avoid blocking loop()
  bool isStalled() const { return _stallUntilMs != 0 && ((long)(_stallUntilMs - millis())) > 0; }
  String getStallReason() const;
  // Diagnostics: whether the IN readback channel is still open (some models get stuck on a resident IN request; need to see if it closed)
  bool isBidirActive() const { return _inXfer != nullptr && !_inStreamDisabled; }
  // Whether readback is currently "paused, awaiting retry" (retried periodically since v2.6.4, for troubleshooting)
  bool isBidirStalled() const { return _inStreamDisabled; }

  // --- Behavior switches set by the model quirk DB (unregistered models fall back to config.h global defaults) ---
  bool passthrough() const;    // pure passthrough mode: not a single byte may be injected into the printer
  bool wantsEscReset() const;    // send ESC @ at job start?
  bool wantsFormfeed() const;    // append FF at job end?
  bool wantsZlp() const;         // append zero-length packet?
  bool ctrlAllowed() const;      // may control transfers be sent (Device ID / string descriptors / port status)
  bool bidirAllowed() const;     // read back Bulk IN?
  bool failRecoverAllowed() const;  // allow self-recovery attempts when the printer refuses data

  const UsbInfo&     getUsbInfo() const { return _ui; }
  const PrinterInfo& getPrinterInfo() const { return _pi; }   // USB task internal use only
  // v2.9.7: use this for cross-task reads (Web / print task). _pi is all String; when the USB task re-identifies
  // they are reallocated, so a concurrent copy from another task is use-after-free. Returns false without the lock, out untouched.
  bool getPrinterInfoCopy(PrinterInfo& out, uint32_t waitMs = 200) const {
    if (!_infoLock || xSemaphoreTake(_infoLock, pdMS_TO_TICKS(waitMs)) != pdTRUE) return false;
    out = _pi;
    xSemaphoreGive(_infoLock);
    return true;
  }

  // --- USB/IP export (v2.8.0) ---
  // Forwards control/bulk URBs, stops resident IN while taken over; Linux/CUPS end-to-end acceptance not yet done.
  // Only supports endpoints of the currently claimed printer interface; not a full multi-interface USB virtualization.

  // Generic control transfer. data/wLength are interpreted by bmRequestType direction:
  //   DIR_IN  -> data is the receive buffer, wLength is the max requested length
  //   DIR_OUT -> data is the data to send, wLength is its length
  // Returns actual data byte count (excluding SETUP); negative Linux errno on failure.
  int controlTransferRaw(uint8_t bmRequestType, uint8_t bRequest,
                         uint16_t wValue, uint16_t wIndex,
                         uint8_t* data, uint16_t wLength,
                         uint32_t timeoutMs = 1000);

  // Perform exactly one bulk transfer per URB. ep is the **endpoint address** (incl. direction bit).
  // isIn=true  -> read up to len bytes from printer into data, returns bytes read
  // isIn=false -> send len bytes of data to printer, returns bytes actually written
  // <0 on failure.
  int bulkTransferRaw(uint8_t ep, uint8_t* data, uint16_t len, bool isIn,
                      uint32_t timeoutMs = USB_XFER_TIMEOUT_MS);

  // Stop/start resident Bulk IN stream in USB/IP mode (otherwise it competes with URBs for the endpoint).
  bool setInStreamSuspended(bool on);


  // class/subclass/protocol of all interfaces on the device
  // (interface array only in DEVLIST, not in IMPORT).
  int  getIfaceCount() const { return _ifaceCount; }
  bool getIfaceInfo(int idx, uint8_t& cls, uint8_t& sub, uint8_t& proto) const;

  // IEEE 1284 port status
  uint8_t       getPortStatus() const { return _portStatus; }
  bool          portStatusValid() const { return _portStatusValid; }
  unsigned long portStatusAge() const { return millis() - _lastStatusMs; }
  bool          isPaperOut() const { return _portStatusValid && (_portStatus & PS_PAPER_EMPTY); }
  bool          isSelected() const { return _portStatusValid && (_portStatus & PS_SELECTED); }
  bool          hasError() const { return _portStatusValid && !(_portStatus & PS_NOT_ERROR); }
  String        getStatusText() const;
  String        getStateText() const;

  uint32_t getTxErrors() const { return _txErrors; }
  // v2.9.7: char[] instead of String -- multiple tasks (print/IPP/usbip write, Web read) run concurrently,
  // interleaved String realloc and copy is use-after-free; a fixed buffer at worst reads half-written text.
  String   getLastError() const { char b[sizeof(_lastErrorBuf)]; memcpy(b, (const void*)_lastErrorBuf, sizeof(b)); b[sizeof(b) - 1] = 0; return String(b); }

  // Diagnostics: whether EP0 is hung, count of sync control/bulk awaiting late-callback reclaim (excl. resident IN)
  bool     isCtrlHung() const { return _ctrlHung; }
  uint32_t getLeakedXfers() const { return _leakedXfers; }

private:
  PrinterState _state;
  UsbInfo      _ui;
  PrinterInfo  _pi;

  uint8_t       _portStatus;
  bool          _portStatusValid;
  unsigned long _lastStatusMs;
  unsigned long _lastPollMs;
  uint32_t      _txErrors;
  volatile char _lastErrorBuf[160] = {0};
  SemaphoreHandle_t _infoLock = nullptr;   // protects _pi (cross-task reads)
  void          _setLastError(const String& s) {
    size_t n = s.length() < sizeof(_lastErrorBuf) - 1 ? s.length() : sizeof(_lastErrorBuf) - 1;
    for (size_t i = 0; i < n; i++) _lastErrorBuf[i] = s[i];
    _lastErrorBuf[n] = 0;
  }

  usb_host_client_handle_t _clientHandle;
  usb_device_handle_t      _deviceHandle;
  uint8_t  _epOut, _epIn, _ifaceNum;
  uint16_t _epOutMps, _epInMps;
  // class/subclass/protocol of all interfaces on the device (USB/IP DEVLIST interface array)
  struct IfaceBrief { uint8_t cls, sub, proto; };
  IfaceBrief _ifaces[256];
  uint8_t   _ifaceCount = 0;
  // pause resident Bulk IN stream in USB/IP mode (avoid competing with URBs for the endpoint)
  bool      _inStreamSuspended = false;
  // descriptor cache (v2.9.4)
  uint8_t  _idxMfg, _idxProd, _idxSer;
  String   _strMfg, _strProd, _strSer;

  SemaphoreHandle_t _usbLock;   // ensures only one task calls the client API at a time

  // Each sync pipe tracked independently; after timeout ownership passes to the matching late callback.
  usb_transfer_t* _ctrlXfer = nullptr;
  usb_transfer_t* _bulkXfer = nullptr;
  bool _ctrlDone = false, _bulkDone = false;
  bool _ctrlDetached = false, _bulkDetached = false;
  bool _closing = false, _ifaceClaimed = false;
  bool _inStopping = false;
  bool _inHalted = false;
  void _resumeInStream();
  uint8_t _bulkClearEp = 0;  // endpoint pending HALT clear after bulk timeout; endpoints are not touched in completion callbacks
  bool _clearBulkHalt();
  esp_err_t _submitXfer(usb_transfer_t* t, bool control);
  void _onXferDone(usb_transfer_t* t);
  bool _isXferDone(usb_transfer_t* t) const;
  int _controlTransferLocked(uint8_t bmRequestType, uint8_t bRequest,
                             uint16_t wValue, uint16_t wIndex,
                             uint8_t* data, uint16_t wLength, uint32_t timeoutMs);

  // SDK does not support timeout_ms; an EP0 timeout is not a cancel, must wait for the real completion callback.
  bool     _ctrlHung;         // blocks new control requests while an EP0 request is outstanding
  uint32_t _leakedXfers;      // number of requests currently handed to late-callback reclaim; not a historical leak count
  bool     _portPollDisabled; // this model doesn't support/respond to port status requests; stop polling
  unsigned long _lastReidentMs; // timestamp of last re-identification attempt (for retry after control channel recovers)
  bool     _ippIface;         // currently claimed interface is IPP-over-USB

  // --- Bidirectional readback (Bulk IN) ---
  // Keep one resident IN transfer: with no data the device may NAK continuously, polled by hardware;
  // on completion the callback writes into the ring buffer, readData() then takes it.
  usb_transfer_t* _inXfer;
  bool            _inBusy;            // whether the transfer is still in flight
  bool            _inStreamDisabled;  // pause resubmission after an IN endpoint error
  unsigned long   _inRetryAtMs;       // next time the IN stream tries to resume (0 = no retry)
  uint8_t*        _rxBuf;
  volatile int    _rxHead;            // ring buffer write pointer (written by callback in USB task context)
  int             _rxTail;            // read pointer (read by readData in loop task)
  uint32_t        _rxTotal;

  uint8_t       _consecTimeouts;   // consecutive "transfer without callback" count
  unsigned long _stallUntilMs;     // cooldown deadline (non-zero = in fast-fail protection period)
  uint8_t       _recoverTrigger;   // no-callback count accumulated since last self-recovery
  uint8_t       _recoverInJob;     // self-recoveries already done in this job (avoid repeated waits on a dead machine)
  uint32_t      _recoverCount;     // self-recovery attempt count
  uint32_t      _recoverOk;        // count of successful writes after self-recovery
  // request/done flags for disconnecting the device during OTA (handled by the USB task itself, see requestCloseForOta)
  volatile bool _otaClosePending;
  volatile bool _otaCloseDone;

  // Single-chunk bulk write. waitMs is this chunk's max wait; on ok sentOut is bytes actually written,
  // stOut returns the USB transfer status (for error messages). Caller must already hold _usbLock.
  bool _writeChunk(const uint8_t* data, size_t len, size_t& sentOut,
                   int& stOut, uint32_t waitMs);
  // Printer-class soft reset (via EP0, doesn't touch the bulk pipe). Caller must already hold _usbLock.
  // Honors Q_NO_CTRL; after a software timeout keep the request until completion; never force free or bypass the hang guard.
  bool _classSoftResetLocked();
  // Self-recovery main flow. Caller must already hold _usbLock (called by sendData while holding the lock).
  bool _recoverLocked();
  void _startInStream();
  void _stopInStream();
  void _onInDone(usb_transfer_t* t);

  // Actions deferred to the task loop (avoid re-entering usb_host_client_handle_events from event callbacks)
  uint8_t  _openPendingAddr;
  bool     _openPending;
  bool     _closePending;

  static void _clientEventCallback(const usb_host_client_event_msg_t* m, void* arg);
  void _handleClientEvent(const usb_host_client_event_msg_t* m);
  bool _openDevice(uint8_t devAddr);
  bool _findPrinterInterface();
  bool _claimInterface();
  void _closeDevice();
  bool _getDeviceId();
  bool _getPortStatus();
  bool _getStringDesc(uint8_t idx, String& out);
  // Wait for the given transfer's callback; while incomplete do not read status/data or free it.
  bool _awaitXfer(usb_transfer_t* t, uint32_t timeout_ms, bool requireCompleted = true);
  void _releaseXfer(usb_transfer_t* t);
  // Only bulk can halt/flush; if still incomplete keep the pointer for late-callback reclaim.
  void _releaseBulkXfer(usb_transfer_t* t);
  // Send ZLP only per existing model policy; not all bulk protocols require ZLP.
  bool _sendZlp();
  void _parseDeviceId();
  // Unified manufacturer / model resolution (generic priority, see comment at top of usb_printer.cpp)
  void _resolveIdentity();
  void _pollStatusIfNeeded();
  void _clearDeviceInfo();
  String _guessVendor(uint16_t vid);
};

#endif // USB_PRINTER_H
