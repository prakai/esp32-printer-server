#ifndef USBIP_SERVER_H
#define USBIP_SERVER_H

// ============================================================
//  USB/IP server (v2.8.0)
//
//  Goal: forward control and bulk URBs over USB/IP; Linux/CUPS end-to-end acceptance not yet done.
//  URBs are currently handled serially, real asynchronous UNLINK is not implemented; not to be considered full Linux support.
//
//  Protocol format (Linux kernel drivers/usbip + uapi/linux/usbip.h, **big-endian/network byte order**):
//
//  1) Operation messages (8-byte header) -- state: not attached
//     0x00 version(2)=0x0111 | 0x02 command(2) | 0x04 status(4)
//     command: OP_REQ_DEVLIST=0x8005  OP_REP_DEVLIST=0x0005
//              OP_REQ_IMPORT =0x8003  OP_REP_IMPORT =0x0003
//
//  2) OP_REP_DEVLIST: 8-byte header + u32 ndevs + ndevs x (312-byte device info + 4 x interface count)
//
//  3) OP_REQ_IMPORT: 8-byte header + 32-byte busid
//     OP_REP_IMPORT: on success 8-byte header + 312-byte fixed device info, no interface array appended
//     ⚠️ The IMPORT response **does not contain USB descriptors** -- Linux fetches them itself via control transfer
//        GET_DESCRIPTOR, so we don't need to cache descriptors.
//
//  4) After attach, switch to the URB format (48-byte header):
//     0x00 command(4)  1=SUBMIT 2=UNLINK
//     0x04 seqnum(4)
//     0x08 devid(4)
//     0x0C direction(4)  0=OUT 1=IN
//     0x10 ep(4)          0=control transfer
//     0x14 transfer_flags(4)
//     0x18 transfer_buffer_length(4)
//     0x1C start_frame(4)
//     0x20 number_of_packets(4)
//     0x24 interval(4)
//     0x28 setup[8]       raw USB SETUP packet (16-bit fields are little-endian)
//     followed (OUT direction only) by transfer_buffer_length bytes of data
//
//  5) Replies:
//     USBIP_RET_SUBMIT(3)  48-byte header (includes status/actual_length) + IN data
//     USBIP_RET_UNLINK(4)  48-byte header
//
//  Capability limits: only control transfers + Bulk IN/OUT of the current printer interface; no ISO / Interrupt.
//  Mutually exclusive with "print server" mode: while USB/IP has taken over, our resident IN stream must stop
//  (otherwise both compete for the Bulk IN endpoint).
// ============================================================

#include <Arduino.h>
#include "usb_printer.h"

class UsbIpServer {
public:
  explicit UsbIpServer(UsbPrinter& printer) : _printer(printer) {}

  bool begin(uint16_t port = 3240);
  void task();                     // Each call handles one round of reads/writes on the connection

  uint16_t getPort() const { return _port; }
  bool     isClientAttached() const { return _attached; }
  uint32_t getUrbCount()  const { return _urbCount; }
  uint32_t getErrorCount() const { return _errCount; }
  // Exported device info (shown by /api/status)
  bool getExportInfo(uint16_t& vid, uint16_t& pid, int& ifaces);

private:
  UsbPrinter& _printer;
  uint16_t    _port = 3240;
  int         _listenFd = -1;
  int         _clientFd = -1;
  bool        _attached = false;
  uint32_t    _urbCount = 0;
  uint32_t    _errCount = 0;

  // --- socket helpers ---
  bool _acceptClient();
  void _closeClient();
  bool _readExact(uint8_t* buf, size_t len, uint32_t timeoutMs);
  bool _writeAll(const uint8_t* buf, size_t len);

  // --- Protocol handling ---
  void _handleOperation();          // Operation messages before attach
  void _handleUrb();               // URB messages after attach
  void _sendDevlist();
  bool _sendImportReply(bool ok);
  void _sendRetSubmit(uint32_t seqnum, int32_t status,
                      const uint8_t* data, uint32_t len);
  void _sendRetUnlink(uint32_t seqnum, int32_t status);
  // Fill the device info block (312 bytes + interface array)
  uint32_t _buildDeviceInfo(uint8_t* out, uint32_t outCap, bool includeInterfaces);
};

#endif // USBIP_SERVER_H
