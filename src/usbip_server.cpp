#include "usbip_server.h"
#include "crashlog.h"
#include <lwip/sockets.h>
#include <lwip/inet.h>
#include <string.h>

// ============================================================
//  USB/IP server (v2.8.0)
//  See the detailed comments in usbip_server.h for the protocol format.
//  USB/IP headers are network big-endian; 16-bit fields of the embedded raw USB SETUP are little-endian.
// ============================================================

#define USBIP_VERSION        0x0111
#define OP_REQ_DEVLIST       0x8005
#define OP_REP_DEVLIST       0x0005
#define OP_REQ_IMPORT        0x8003
#define OP_REP_IMPORT        0x0003

#define USBIP_CMD_SUBMIT     0x0001
#define USBIP_CMD_UNLINK      0x0002
#define USBIP_RET_SUBMIT     0x0003
#define USBIP_RET_UNLINK      0x0004

#define ST_OK                0x00000000
#define ST_NA                0x00000001

#define USBIP_DIR_OUT        0
#define USBIP_DIR_IN         1

// URB header is 48 bytes
#define URB_HDR_LEN          48
// Upper limit for the control transfer data stage (Linux enumeration's GET_DESCRIPTOR(config) commonly uses 4096)
#define USBIP_CTRL_MAX_LEN   4096
// RET_SUBMIT / RET_UNLINK headers are also 48 bytes
#define RET_HDR_LEN          48

// Fixed device info part is 312 bytes + 4 bytes per interface
#define DEVINFO_FIXED_LEN    312
#define IFACE_INFO_LEN       4

// --- Big-endian write helpers ---
static inline void put16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v);
}
static inline void put32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline uint16_t get16(const uint8_t* p) {
  return (uint16_t)((p[0] << 8) | p[1]);
}
static inline uint16_t get16le(const uint8_t* p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t get32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

// ---------------------------------------------------------------
bool UsbIpServer::begin(uint16_t port) {
  _port = port;
  _listenFd = socket(AF_INET, SOCK_STREAM, 0);
  if (_listenFd < 0) { Serial.println("[USBIP] socket failed"); return false; }
  int yes = 1;
  setsockopt(_listenFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(_port);
  if (bind(_listenFd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    Serial.printf("[USBIP] failed to bind port %u\n", (unsigned)_port);
    close(_listenFd); _listenFd = -1;
    return false;
  }
  if (listen(_listenFd, 2) < 0) {
    Serial.println("[USBIP] listen failed");
    close(_listenFd); _listenFd = -1;
    return false;
  }
  fcntl(_listenFd, F_SETFL, fcntl(_listenFd, F_GETFL, 0) | O_NONBLOCK);
  Serial.printf("[USBIP] USB/IP service started :%u (experimental USB/IP path, end-to-end not yet verified)\n", (unsigned)_port);
  return true;
}

void UsbIpServer::task() {
  if (_listenFd < 0) return;
  if (_clientFd < 0) {
    _acceptClient();
    return;
  }
  // Read one message when a client is connected
  uint8_t peek;
  int r = recv(_clientFd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
  if (r == 0) { _closeClient(); return; }
  if (r < 0) { if (errno != EAGAIN && errno != EWOULDBLOCK) _closeClient(); return; }
  if (_attached) _handleUrb();
  else         _handleOperation();
}

bool UsbIpServer::_acceptClient() {
  struct sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  int fd = accept(_listenFd, (struct sockaddr*)&peer, &plen);
  if (fd < 0) return false;
  struct timeval tv = { 20, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  _clientFd = fd;
  _attached = false;
  char ip[16] = {0};
  strncpy(ip, inet_ntoa(peer.sin_addr), sizeof(ip) - 1);
  Serial.printf("[USBIP] Client connected %s\n", ip);
  return true;
}

void UsbIpServer::_closeClient() {
  if (_clientFd >= 0) { close(_clientFd); _clientFd = -1; }
  if (_attached) {
    // Give the Bulk IN endpoint back to the printer (resume the resident read-back stream)
    _printer.setInStreamSuspended(false);
    _attached = false;
    Serial.println("[USBIP] Client disconnected, USB returned to print service");
  }
}

bool UsbIpServer::_readExact(uint8_t* buf, size_t len, uint32_t timeoutMs) {
  size_t got = 0;
  unsigned long start = millis();
  while (got < len) {
    if (millis() - start > timeoutMs) return false;
    int n = recv(_clientFd, buf + got, len - got, 0);
    if (n <= 0) {
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { delay(2); continue; }
      return false;
    }
    got += (size_t)n;
  }
  return true;
}

bool UsbIpServer::_writeAll(const uint8_t* buf, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    int n = send(_clientFd, buf + sent, len - sent, 0);
    if (n <= 0) {
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { delay(2); continue; }
      return false;
    }
    sent += (size_t)n;
  }
  return true;
}

// ---------------------------------------------------------------
//  Device info block: 312-byte fixed part + 4 bytes per interface
// ---------------------------------------------------------------
uint32_t UsbIpServer::_buildDeviceInfo(uint8_t* out, uint32_t outCap, bool includeInterfaces) {
  if (outCap < DEVINFO_FIXED_LEN) return 0;
  memset(out, 0, DEVINFO_FIXED_LEN);
  const UsbInfo& ui = _printer.getUsbInfo();

  // path[256]: empty is fine, Linux doesn't use it
  // busid[32]: must match the busid in the IMPORT request
  char busid[32] = {0};
  snprintf(busid, sizeof(busid), "%d-%d", 1, (int)ui.devAddr);
  memcpy(out + 256, busid, strnlen(busid, 32));

  put32(out + 288, 1);          // busnum
  put32(out + 292, ui.devAddr);  // devnum
  // speed: Full-Speed = 2
  put32(out + 296, 2);  // ESP32-S3 exports this link as FullSpeed, independent of bcdUSB.
  put16(out + 300, ui.vid);
  put16(out + 302, ui.pid);
  put16(out + 304, ui.bcdDevice);
  out[306] = ui.deviceClass;
  out[307] = ui.deviceSubClass;
  out[308] = ui.deviceProtocol;
  out[309] = ui.configurationValue;
  out[310] = ui.numConfigurations;
  const int n = _printer.getIfaceCount();
  out[311] = (uint8_t)n;
  uint32_t used = DEVINFO_FIXED_LEN;
  if (!includeInterfaces) return used;
  if (used + n * IFACE_INFO_LEN > outCap) return 0;
  for (int i = 0; i < n; ++i) {
    uint8_t c, sub, proto;
    if (!_printer.getIfaceInfo(i, c, sub, proto)) return 0;
    out[used++] = c;
    out[used++] = sub;
    out[used++] = proto;
    out[used++] = 0;
  }
  return used;
}

bool UsbIpServer::getExportInfo(uint16_t& vid, uint16_t& pid, int& ifaces) {
  const UsbInfo& ui = _printer.getUsbInfo();
  vid = ui.vid; pid = ui.pid; ifaces = _printer.getIfaceCount();
  return _printer.isConnected();
}

// ---------------------------------------------------------------
//  Operation messages (not-attached phase)
// ---------------------------------------------------------------
void UsbIpServer::_handleOperation() {
  uint8_t hdr[8];
  if (!_readExact(hdr, 8, 10000)) { _closeClient(); return; }
  uint16_t version = get16(&hdr[0]);
  uint16_t command = get16(&hdr[2]);
  uint32_t status = get32(&hdr[4]);
  (void)status;

  if (version != USBIP_VERSION) {
    Serial.printf("[USBIP] Version mismatch: 0x%04X (expected 0x%04X)\n", version, USBIP_VERSION);
    uint8_t rep[8];
    put16(&rep[0], USBIP_VERSION);
    put16(&rep[2], OP_REP_DEVLIST);
    put32(&rep[4], ST_NA);
    _writeAll(rep, 8);
    _closeClient();
    return;
  }

  if (command == OP_REQ_DEVLIST) {
    Serial.println("[USBIP] OP_REQ_DEVLIST");
    _sendDevlist();
    return;
  }
  if (command == OP_REQ_IMPORT) {
    char busid[32];
    if (!_readExact((uint8_t*)busid, 32, 10000)) { _closeClient(); return; }
    char expected[32] = {};
    snprintf(expected, sizeof(expected), "1-%u", (unsigned)_printer.getUsbInfo().devAddr);
    const bool validBusid = memchr(busid, 0, sizeof(busid)) != nullptr &&
                            strcmp(busid, expected) == 0;
    const bool healthy = !_printer.isCtrlHung() && _printer.getLeakedXfers() == 0;
    bool canExport = validBusid && _printer.isReady() && _printer.getUsbInfo().attached &&
                     _printer.ctrlAllowed() && healthy;
    // Before a successful IMPORT, confirm the resident IN has really finished cancelling, so it doesn't compete with URBs for the endpoint.
    if (canExport) {
      canExport = _printer.setInStreamSuspended(true);
      if (!canExport) _printer.setInStreamSuspended(false);
    }
    if (!_sendImportReply(canExport)) {
      if (canExport) _printer.setInStreamSuspended(false);
      _closeClient();
      return;
    }
    if (canExport) {
      _attached = true;
      Serial.println("[USBIP] Device exported, entering URB mode (end-to-end not yet verified)");
    }
    return;
  }
  Serial.printf("[USBIP] Unknown command 0x%04X\n", command);
  _closeClient();
}

void UsbIpServer::_sendDevlist() {
  uint8_t hdr[8];
  put16(&hdr[0], USBIP_VERSION);
  put16(&hdr[2], OP_REP_DEVLIST);
  put32(&hdr[4], ST_OK);
  _writeAll(hdr, 8);

  const bool has = _printer.isReady() && _printer.getUsbInfo().attached;
  uint8_t cnt[4];
  put32(cnt, has ? 1 : 0);
  _writeAll(cnt, 4);
  if (!has) return;

  uint8_t buf[DEVINFO_FIXED_LEN + 255 * IFACE_INFO_LEN];
  uint32_t n = _buildDeviceInfo(buf, sizeof(buf), true);
  if (n == 0 || !_writeAll(buf, n)) _closeClient();
}

bool UsbIpServer::_sendImportReply(bool ok) {
  uint8_t hdr[8];
  put16(&hdr[0], USBIP_VERSION);
  put16(&hdr[2], OP_REP_IMPORT);
  put32(&hdr[4], ok ? ST_OK : ST_NA);
  if (!_writeAll(hdr, sizeof(hdr))) return false;
  if (!ok) return true;
  uint8_t buf[DEVINFO_FIXED_LEN];
  uint32_t n = _buildDeviceInfo(buf, sizeof(buf), false);
  return n == DEVINFO_FIXED_LEN && _writeAll(buf, n);
}

// ---------------------------------------------------------------
//  URB messages (after attach)
// ---------------------------------------------------------------
void UsbIpServer::_handleUrb() {
  uint8_t h[URB_HDR_LEN];
  if (!_readExact(h, URB_HDR_LEN, 20000)) { _closeClient(); return; }

  uint32_t command = get32(&h[0]);
  uint32_t seqnum  = get32(&h[4]);
  uint32_t devid   = get32(&h[8]);
  uint32_t dir     = get32(&h[12]);
  uint32_t ep      = get32(&h[16]);
  uint32_t xferLen = get32(&h[24]);
  (void)devid;

  if (command == USBIP_CMD_UNLINK) {
    Serial.printf("[USBIP] UNLINK seq=%u\n", (unsigned)seqnum);
    _sendRetUnlink(seqnum, 0);
    return;
  }
  if (command != USBIP_CMD_SUBMIT) {
    _errCount++;
    _closeClient();
    return;
  }

  if (dir > USBIP_DIR_IN || ep > 15 || xferLen > 64 * 1024) {
    ++_errCount;
    _sendRetSubmit(seqnum, -22, NULL, 0);
    _closeClient();  // Cannot safely determine/consume the message payload; disconnect to prevent frame misalignment.
    return;
  }
  // OUT direction: consume the bounded payload first; rejecting the request afterwards then leaves no data to corrupt the next frame.
  // ISO descriptor trailers are unsupported; close the connection directly, the trailer must not be treated as the next URB.
  uint32_t packets = get32(&h[32]);
  if (packets != 0 && packets != 0xFFFFFFFF) {
    ++_errCount;
    _sendRetSubmit(seqnum, -95, NULL, 0);
    _closeClient();
    return;
  }
  // OUT direction: the message is followed by transfer_buffer_length bytes of data
  uint8_t* outBuf = NULL;
  if (dir == USBIP_DIR_OUT && xferLen > 0) {
    outBuf = (uint8_t*)malloc(xferLen);
    if (outBuf == NULL) { _errCount++; _closeClient(); return; }
    if (!_readExact(outBuf, xferLen, 20000)) {
      free(outBuf); _errCount++; _closeClient(); return;
    }
  }

  _urbCount++;
  if (ep == 0) {
    // ---- Control transfer ----
    // Linux-side format (drivers/usb/usbip/vhci_tx.c + usbip_common.h):
    //   base.ep     = usb_pipeendpoint(urb->pipe)  → **endpoint number, without direction bit** (EP0 = 0)
    //   base.direction = usb_pipein(...) ? USBIP_DIR_IN : USBIP_DIR_OUT → direction is a separate field
    //   cmd_submit.setup[8] → 8-byte SETUP packet (offset 40)
    const uint8_t* setup = &h[40];
    uint8_t bmRequestType = setup[0];
    uint8_t bRequest      = setup[1];
    uint16_t wValue       = get16le(&setup[2]);
    uint16_t wIndex       = get16le(&setup[4]);
    uint16_t wLength      = get16le(&setup[6]);
    const bool isIn = (bmRequestType & 0x80) != 0;   // 0x80 = IN direction bit

    int invalid = 0;
    if ((dir == USBIP_DIR_IN) != isIn || xferLen != wLength) invalid = -22;
    else if (wLength > USBIP_CTRL_MAX_LEN) invalid = -75;
    if (invalid) {
      ++_errCount;
      if (outBuf) free(outBuf);
      _sendRetSubmit(seqnum, invalid, NULL, 0);
      return;
    }
    // Do not rewrite the SETUP wLength, and do not truncate the original request.
    const uint16_t want = wLength;
    uint8_t* resp = NULL;
    if (isIn && want > 0) {
      resp = (uint8_t*)malloc(want);
      if (resp == NULL) {
        _errCount++;
        if (outBuf) free(outBuf);
        _sendRetSubmit(seqnum, -12 /*ENOMEM*/, NULL, 0);
        return;
      }
    }

    // Software waits at most 3 seconds, servicing USB events meanwhile; a timeout does not mean the underlying EP0 has been cancelled.
    int rc = _printer.controlTransferRaw(bmRequestType, bRequest, wValue, wIndex,
                                         isIn ? resp : outBuf, want, 3000);
    if (rc < 0) {
      _errCount++;
      if (resp) free(resp);
      if (outBuf) free(outBuf);
      _sendRetSubmit(seqnum, rc, NULL, 0);  // Preserve the negative Linux errno.
      return;
    }
    if (outBuf) free(outBuf);
    _sendRetSubmit(seqnum, 0, isIn ? resp : NULL, (uint32_t)rc);
    if (resp) free(resp);
    return;
  }

  // ---- Bulk transfer ----
  uint8_t  epAddr = (uint8_t)(ep & 0x7F);
  const bool isIn = (dir == USBIP_DIR_IN);
  if (isIn) epAddr |= 0x80;

  // static: the usbip service is single-task single-connection; 4KB on the stack plus the usb_host call chain risks stack overflow
  static uint8_t buf[4096];
  if (xferLen > sizeof(buf)) {
    if (outBuf) free(outBuf);
    ++_errCount;
    _sendRetSubmit(seqnum, -75, NULL, 0);
    return;  // Do not disguise an oversized bulk request as a successful short request.
  }
  uint16_t len = (uint16_t)xferLen;
  if (isIn) {
    int rc = _printer.bulkTransferRaw(epAddr, buf, len, true, 5000);
    if (rc < 0) { _errCount++; _sendRetSubmit(seqnum, rc, NULL, 0); return; }
    _sendRetSubmit(seqnum, 0, buf, (uint32_t)rc);
  } else {
    // A zero-length OUT must also be submitted; success must not be reported without sending the ZLP.
    int rc = _printer.bulkTransferRaw(epAddr, outBuf, len, false, 15000);
    free(outBuf);
    if (rc < 0) { _errCount++; _sendRetSubmit(seqnum, rc, NULL, 0); return; }
    _sendRetSubmit(seqnum, 0, NULL, (uint32_t)rc);
  }
}

void UsbIpServer::_sendRetSubmit(uint32_t seqnum, int32_t status,
                                 const uint8_t* data, uint32_t len) {
  uint8_t h[RET_HDR_LEN];
  memset(h, 0, sizeof(h));
  put32(&h[0],  USBIP_RET_SUBMIT);
  put32(&h[4],  seqnum);
  put32(&h[8],  0);              // devid
  put32(&h[12], 0);              // direction
  put32(&h[16], 0);              // ep
  put32(&h[20], (uint32_t)status);
  put32(&h[24], len);            // actual_length
  put32(&h[28], 0);              // start_frame
  put32(&h[32], 0xFFFFFFFF);     // number_of_packets (non-ISO)
  put32(&h[36], 0);              // error_count
  // h[40..47] setup -- unused in replies, all 0
  _writeAll(h, sizeof(h));
  if (data != NULL && len > 0) _writeAll(data, len);
}

void UsbIpServer::_sendRetUnlink(uint32_t seqnum, int32_t status) {
  uint8_t h[RET_HDR_LEN];
  memset(h, 0, sizeof(h));
  put32(&h[0],  USBIP_RET_UNLINK);
  put32(&h[4],  seqnum);
  put32(&h[20], (uint32_t)status);
  _writeAll(h, sizeof(h));
}
