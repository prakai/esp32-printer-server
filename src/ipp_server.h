#ifndef IPP_SERVER_H
#define IPP_SERVER_H

// ============================================================
//  IPP / AirPrint server (v2.7.0)
//
//  Why it is needed: Raw 9100 only works for PCs with a driver installed; phones (iOS / Android)
//  only speak AirPrint / IPP, so for them to print, the device itself must act as a print server.
//
//  Key design decisions (they shape the whole implementation):
//
//  1) **Parse HTTP + IPP ourselves, do not reuse Arduino's WebServer**.
//     In an IPP Print-Job request body, the "attribute section" and the "file data section" must be separated
//     (multipart/related is split on the boundary, non-multipart is split on the
//     end-of-attributes-tag). Arduino WebServer, at the parsing layer, either breaks up
//     multipart or buffers the whole body in memory (a photo of tens of MB won't fit,
//     the S3 only has 2MB PSRAM). Only our own parser can "forward to USB while receiving".
//
//  2) **Listen on port 631 separately** (the standard IPP port), not mixed with the port-80 admin page.
//     The mDNS advertisement points here with rp=/ipp/print; clients follow the advertisement.
//
//  3) **No rendering of our own**. In an IPP/AirPrint data stream the client has already rendered the document into
//     a bitmap (Apple Raster / PWG Raster) or sends PDF directly; the server only does protocol wrapping
//     and forwarding. Only when the printer supports neither direct PDF printing nor bitmaps would a
//     simplified RIP be needed (that is for v2.7.1).
//
//  Protocol references: RFC 8010 (IPP encoding and transport), RFC 8011 (IPP model and semantics).
// ============================================================

#include <Arduino.h>
#include "usb_printer.h"
#include "print_server.h"

// Job states (match job-state in RFC 8011)
enum IppJobState : uint8_t {
  IPP_JOB_PENDING          = 3,
  IPP_JOB_PROCESSING       = 5,
  IPP_JOB_CANCELED         = 7,
  IPP_JOB_ABORTED          = 8,
  IPP_JOB_COMPLETED        = 9,
};

class IppServer {
public:
  IppServer(UsbPrinter& printer, PrintServer& printSvr);

  bool begin();
  // Called from tasks other than USB Host: handle one newly created connection
  void task();

  uint16_t getPort() const { return _port; }
  // Number of jobs currently printing (only one allowed at a time, same as :9100)
  bool isBusy() const { return _jobActive; }
  uint32_t getJobsAccepted() const { return _jobsAccepted; }
  uint32_t getJobsFailed()  const { return _jobsFailed; }
  // Used by the mDNS advertisement and the status page
  String getPrinterUri() const;

private:
  UsbPrinter&  _printer;
  PrintServer& _printSvr;
  uint16_t     _port;
  int          _listenFd = -1;

  // --- Job state (IPP side) ---
  bool        _jobActive = false;
  int32_t     _jobId = 0;
  uint8_t     _jobState = IPP_JOB_PENDING;
  char        _jobName[64] = {0};
  char        _clientIP[16] = {0};
  size_t      _jobBytes = 0;
  uint32_t    _jobsAccepted = 0;
  uint32_t    _jobsFailed = 0;
  unsigned long _jobStartMs = 0;

  // Handle one accepted connection (controls the socket lifetime internally)
  void _handleConnection(int fd);
  // Parse and handle one HTTP request; returns true if a response was sent
  bool _handleHttp(int fd, const char* method, const char* path,
                   const char* contentType, const char* boundary,
                   size_t contentLength, String& headerBlob);
  // Parse the IPP request header; returns operation-id / request-id
  bool _parseIppRequest(const uint8_t* p, size_t n,
                        uint16_t& opId, uint32_t& reqId);
  // Walk attributes one by one to find end-of-attributes-tag; returns data start (-1 incomplete, -2 malformed)
  static long _findIppDataStart(const uint8_t* p, size_t n);
  // Build the IPP response and write it back to the socket
  void _sendIppResponse(int fd, uint16_t statusCode, uint32_t reqId,
                         const String& body);
  // Generate the attribute body for Get-Printer-Attributes
  String _buildPrinterAttributes(uint32_t reqId, const String& requested);
  // Generate job status attributes
  String _buildJobAttributes(uint32_t reqId, int32_t jobId);
  // Handle Print-Job: stream file data to the printer
  bool _handlePrintJob(int fd, uint32_t reqId, const char* contentType,
                       const char* boundary, size_t contentLength,
                       const String& headerBlob);
  // Read the remaining HTTP body bytes, splitting on multipart boundaries while reading, and forward to the printer
  int  _streamJobData(int fd, const char* boundary, size_t contentLength,
                      const String& headerBlob);
  // Write data to the printer (forwarding); returns the number of bytes actually written
  size_t _writeToPrinter(const uint8_t* buf, size_t len);

  String _localIp() const;
};

#endif // IPP_SERVER_H
