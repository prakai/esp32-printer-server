#include "ipp_server.h"
#include "crashlog.h"
#include <lwip/sockets.h>
#include <lwip/inet.h>
#include <esp_netif.h>

// ============================================================
//  IPP / AirPrint server (v2.7.0)
//  Protocol: RFC 8010 (encoding), RFC 8011 (semantics)
// ============================================================

// --- Operation IDs (RFC 8011) ---
#define IPP_OP_PRINT_JOB                0x0002
#define IPP_OP_PRINT_URI                0x0003
#define IPP_OP_VALIDATE_JOB             0x0004
#define IPP_OP_CREATE_JOB               0x0005
#define IPP_OP_GET_JOBS                 0x0007
#define IPP_OP_CANCEL_JOB               0x0008
#define IPP_OP_GET_JOB_ATTRIBUTES       0x0009
#define IPP_OP_GET_PRINTER_ATTRIBUTES   0x000B

// --- Status codes ---
#define IPP_STATUS_OK                   0x0000
#define IPP_STATUS_OK_IGNORED           0x0001
#define IPP_STATUS_BAD_REQUEST          0x0400
#define IPP_STATUS_NOT_FOUND            0x0406
#define IPP_STATUS_SERVER_ERROR         0x0500
#define IPP_STATUS_OP_NOT_SUPPORTED     0x0501
#define IPP_STATUS_BUSY                 0x0507

// --- Attribute group tags ---
#define IPP_TAG_OPERATION_ATTRS         0x01
#define IPP_TAG_JOB_ATTRS               0x02
#define IPP_TAG_END                     0x03
#define IPP_TAG_PRINTER_ATTRS           0x04

// --- Value types (RFC 8010 §3.5.2) ---
#define IPP_VAL_INT                     0x21
#define IPP_VAL_BOOLEAN                 0x22
#define IPP_VAL_ENUM                    0x23
#define IPP_VAL_TEXT                    0x41
#define IPP_VAL_NAME                    0x42
#define IPP_VAL_KEYWORD                 0x44
#define IPP_VAL_URI                     0x45
#define IPP_VAL_CHARSET                 0x47
#define IPP_VAL_LANG                    0x48
#define IPP_VAL_MIMETYPE                0x49

// --- Attribute names (RFC 8010 §3.1.4: attribute names are strings, not numbers) ---
// v2.9.7: the old version wrote attribute names as a 2-byte "numeric name tag", then stuffed an extra layer before the value tag --
// that is not valid IPP encoding; no client (CUPS / iOS / Windows) could parse the response.
#define IPP_A_JOB_ID                    "job-id"
#define IPP_A_JOB_STATE                 "job-state"
#define IPP_A_JOB_STATE_REASONS         "job-state-reasons"
#define IPP_A_JOB_URI                   "job-uri"
#define IPP_A_ATTR_CHARSET              "attributes-charset"
#define IPP_A_ATTR_NATURAL_LANGUAGE     "attributes-natural-language"
#define IPP_A_CHARSET_CONFIGURED        "charset-configured"
#define IPP_A_CHARSET_SUPPORTED         "charset-supported"
#define IPP_A_NATURAL_LANG_CONFIGURED   "natural-language-configured"
#define IPP_A_GEN_NATURAL_LANG_SUPP     "generated-natural-language-supported"
#define IPP_A_COMPRESSION_SUPPORTED     "compression-supported"
#define IPP_A_DOC_FORMAT_DEFAULT        "document-format-default"
#define IPP_A_DOC_FORMAT_SUPPORTED      "document-format-supported"
#define IPP_A_PRINTER_ACCEPTING_JOBS    "printer-is-accepting-jobs"
#define IPP_A_PRINTER_NAME              "printer-name"
#define IPP_A_PRINTER_STATE             "printer-state"
#define IPP_A_PRINTER_STATE_REASONS     "printer-state-reasons"
#define IPP_A_PRINTER_URI_SUPPORTED     "printer-uri-supported"
#define IPP_A_PRINTER_UPTIME            "printer-up-time"
#define IPP_A_URI_SECURITY_SUPPORTED    "uri-security-supported"
#define IPP_A_URI_AUTH_SUPPORTED        "uri-authentication-supported"
#define IPP_A_PRINTER_INFO              "printer-info"
#define IPP_A_PRINTER_MAKE_MODEL        "printer-make-and-model"
#define IPP_A_COLOR_SUPPORTED           "color-supported"
#define IPP_A_IPP_VERSIONS              "ipp-versions-supported"
#define IPP_A_OPS_SUPPORTED             "operations-supported"
#define IPP_A_PDL_OVERRIDE              "pdl-override-supported"
#define IPP_A_MEDIA_SUPPORTED           "media-supported"
#define IPP_A_MEDIA_DEFAULT             "media-default"
#define IPP_A_SIDES_SUPPORTED           "sides-supported"
#define IPP_A_JOB_NAME                  "job-name"

// --- Printer states (RFC 8011) ---
#define IPP_PRINTER_IDLE                3
#define IPP_PRINTER_PROCESSING           4
#define IPP_PRINTER_STOPPED             5

static const uint16_t IPP_PORT = 631;

// ---------------------------------------------------------------
//  Small utilities
// ---------------------------------------------------------------
// Byte-level substring search.
// ⚠️ Don't use Arduino String::indexOf: it is unreliable for **short markers containing \0** (e.g. IPP's
//    single-byte end-of-attributes-tag 0x03) -- in testing it always returned -1,
//    showing up as "not a single byte of job data forwarded" or "only 5 bytes forwarded each time"
//    (keep = markLen+4 truncated pending to 5 bytes).
static int findBytes(const String& hay, const char* needle, size_t nlen) {
  if (needle == NULL || nlen == 0) return -1;
  size_t hl = hay.length();
  if (hl < nlen) return -1;
  for (size_t i = 0; i + nlen <= hl; i++) {
    bool ok = true;
    for (size_t j = 0; j < nlen; j++) {
      if ((uint8_t)hay[i + j] != (uint8_t)needle[j]) { ok = false; break; }
    }
    if (ok) return (int)i;
  }
  return -1;
}

// Case-insensitive substring search (Arduino's String::toLowerCase() modifies in place + returns void)
static int _indexOfCI(const String& hay, const char* needle) {
  int n = strlen(needle);
  int hl = hay.length();
  for (int i = 0; i + n <= hl; i++) {
    bool ok = true;
    for (int j = 0; j < n; j++) {
      char a = hay[i + j], b = needle[j];
      if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
      if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
      if (a != b) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

static void appendU16(String& s, uint16_t v) {
  s += (char)((v >> 8) & 0xFF);
  s += (char)(v & 0xFF);
}
static void appendU32(String& s, uint32_t v) {
  s += (char)((v >> 24) & 0xFF);
  s += (char)((v >> 16) & 0xFF);
  s += (char)((v >> 8) & 0xFF);
  s += (char)(v & 0xFF);
}

// RFC 8010 §3.1.4: value-tag(1) name-length(2) name value-length(2) value
static void addAttrRaw(String& s, uint8_t valTag, const char* name, const char* v, uint16_t vl) {
  s += (char)valTag;
  uint16_t nl = name ? (uint16_t)strlen(name) : 0;
  appendU16(s, nl);
  if (nl) s.concat(name, nl);
  appendU16(s, vl);
  if (vl) s.concat(v, vl);
}
static void addStrAttr(String& s, uint8_t valTag, const char* name, const char* v) {
  addAttrRaw(s, valTag, name, v, (uint16_t)strlen(v));
}

// 2nd+ value of a multi-valued attribute: name-length = 0
static void addExtraValue(String& s, uint8_t valTag, const char* val) {
  addAttrRaw(s, valTag, nullptr, val, (uint16_t)strlen(val));
}

static void addInt4(String& s, uint8_t tag, const char* name, int32_t v) {
  char b[4] = { (char)((v >> 24) & 0xFF), (char)((v >> 16) & 0xFF),
                (char)((v >> 8) & 0xFF), (char)(v & 0xFF) };
  addAttrRaw(s, tag, name, b, 4);
}
static void addIntAttr(String& s, const char* name, int32_t v)  { addInt4(s, IPP_VAL_INT, name, v); }
static void addEnumAttr(String& s, const char* name, int32_t v) { addInt4(s, IPP_VAL_ENUM, name, v); }
static void addEnumExtra(String& s, int32_t v)                  { addInt4(s, IPP_VAL_ENUM, nullptr, v); }

static void addBoolAttr(String& s, const char* name, bool v) {
  char b = v ? 1 : 0;
  addAttrRaw(s, IPP_VAL_BOOLEAN, name, &b, 1);
}
static void addTextAttr(String& s, const char* name, const char* v)    { addStrAttr(s, IPP_VAL_TEXT, name, v); }
static void addNameAttr(String& s, const char* name, const char* v)    { addStrAttr(s, IPP_VAL_NAME, name, v); }
static void addKeywordAttr(String& s, const char* name, const char* v) { addStrAttr(s, IPP_VAL_KEYWORD, name, v); }
static void addUriAttr(String& s, const char* name, const char* v)     { addStrAttr(s, IPP_VAL_URI, name, v); }
static void addMimeAttr(String& s, const char* name, const char* v)    { addStrAttr(s, IPP_VAL_MIMETYPE, name, v); }

// Every response must start with the operation-attributes group, with charset + natural-language (RFC 8011 §4.1.4)
static void beginResponse(String& s, uint16_t status, uint32_t reqId) {
  s += (char)0x01; s += (char)0x01;   // version 1.1
  appendU16(s, status);
  appendU32(s, reqId);
  s += (char)IPP_TAG_OPERATION_ATTRS;
  addStrAttr(s, IPP_VAL_CHARSET, IPP_A_ATTR_CHARSET, "utf-8");
  addStrAttr(s, IPP_VAL_LANG, IPP_A_ATTR_NATURAL_LANGUAGE, "en-us");
}

// ---------------------------------------------------------------
IppServer::IppServer(UsbPrinter& printer, PrintServer& printSvr)
  : _printer(printer), _printSvr(printSvr), _port(IPP_PORT) {}

String IppServer::getPrinterUri() const {
  return "ipp://" + _localIp() + ":" + String(_port) + "/ipp/print";
}

String IppServer::_localIp() const {
  IPAddress ip = WiFi.localIP();
  if (ip == IPAddress(0, 0, 0, 0)) return "127.0.0.1";
  return ip.toString();
}

bool IppServer::begin() {
  _listenFd = socket(AF_INET, SOCK_STREAM, 0);
  if (_listenFd < 0) {
    Serial.println("[IPP] socket creation failed");
    return false;
  }
  int yes = 1;
  setsockopt(_listenFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(_port);
  if (bind(_listenFd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
    Serial.printf("[IPP] failed to bind port %u\n", (unsigned)_port);
    close(_listenFd);
    _listenFd = -1;
    return false;
  }
  if (listen(_listenFd, 4) < 0) {
    Serial.println("[IPP] listen failed");
    close(_listenFd);
    _listenFd = -1;
    return false;
  }
  fcntl(_listenFd, F_SETFL, fcntl(_listenFd, F_GETFL, 0) | O_NONBLOCK);
  Serial.printf("[IPP] IPP/AirPrint service started :%u  %s\n", (unsigned)_port,
                getPrinterUri().c_str());
  return true;
}

void IppServer::task() {
  if (_listenFd < 0) return;
  struct sockaddr_in peer;
  socklen_t plen = sizeof(peer);
  int fd = accept(_listenFd, (struct sockaddr*)&peer, &plen);
  if (fd < 0) return;
  // IPP clients may connect and not send for a long time (the Spooler probes first); set an upper limit
  struct timeval tv = { 10, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  _handleConnection(fd);
  close(fd);
}

// ---------------------------------------------------------------
//  HTTP parsing: only POST + the paths we care about
// ---------------------------------------------------------------
void IppServer::_handleConnection(int fd) {
  // Read request headers (up to \r\n\r\n)
  String raw;
  uint8_t buf[1024];
  unsigned long start = millis();
  size_t headerEnd = 0;
  while (millis() - start < 10000) {
    int n = recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) break;
    // Note: recv does not guarantee NUL termination; must use concat(buf, n) instead of += (const char*)buf,
    // otherwise it reads stack memory beyond buf (out of bounds, and garbage gets parsed as HTTP headers).
    raw.concat(buf, (unsigned int)n);
    // v2.9.7: indexOf returns int; the old version stored it in size_t so ">= 0" was always true,
    // treating the first recv as "headers complete", with -1+4=3 as the body offset.
    int he = raw.indexOf("\r\n\r\n");
    if (he >= 0) { headerEnd = (size_t)he + 4; break; }
    if (raw.length() > 8192) break;   // Request headers should not be this large
  }
  if (headerEnd == 0) return;
  // Only look up fields in the HTTP headers, don't scan into the binary body
  String hdr = raw.substring(0, headerEnd);

  // Extract method, path, Content-Type, Content-Length, multipart boundary
  // Request line format: METHOD SP PATH SP VERSION
  //   "GET /ipp/printer HTTP/1.1"
  //        ^0  ^3   ^4         ^16
  // ⚠️ sp1 is the space **after** method, sp2 is the space **after** path.
  //    method = [0, sp1), path = [sp1+1, sp2).
  //    (It was once written as method=substring(sp1+1, sp2) -- which yields the path,
  //      so method was never GET/POST and clients always got 405.)
  int sp1 = raw.indexOf(' ');
  int sp2 = raw.indexOf(' ', sp1 + 1);
  if (sp1 < 0 || sp2 < 0) return;
  String method = raw.substring(0, sp1);
  String path = raw.substring(sp1 + 1, sp2);
  if (path.startsWith("http://")) path = path.substring(path.indexOf('/', 7));
  else if (path.startsWith("https://")) path = path.substring(path.indexOf('/', 8));

  String contentType, boundary;
  size_t contentLength = 0;
  // Note: Arduino's String::toLowerCase() **modifies in place and returns void**,
  // so raw.toLowerCase().indexOf(...) can't be written. A case-insensitive manual search is used here.
  int lc = _indexOfCI(hdr, "content-length:");
  if (lc >= 0) {
    int e = hdr.indexOf("\r\n", lc);
    contentLength = (size_t)strtoul(hdr.substring(lc + 15, e).c_str(), NULL, 10);
  }
  int ct = _indexOfCI(hdr, "content-type:");
  if (ct >= 0) {
    int e = hdr.indexOf("\r\n", ct);
    contentType = hdr.substring(ct + 13, e);
    contentType.trim();
    int b = contentType.indexOf("boundary=");
    if (b >= 0) {
      boundary = contentType.substring(b + 9);
      boundary.trim();
      if (boundary.startsWith("\"")) boundary = boundary.substring(1);
      int q = boundary.indexOf('"');
      if (q >= 0) boundary = boundary.substring(0, q);
    }
  }

  Serial.printf("[IPP] %s %s  (len=%u, ct=%s)\n", method.c_str(), path.c_str(),
                (unsigned)contentLength, contentType.c_str());

  // ⚠️ In the IPP spec **Get-Printer-Attributes / Get-Jobs / Get-Job-Attributes use HTTP GET**
  //    (no body); only Print-Job / Create-Job / Cancel-Job use POST.
  //    iOS/macOS AirPrint clients use GET to fetch printer attributes -- supporting only POST would
  //    mean phones never discover the printer at all.
  if (method == "GET") {
    uint16_t opId2 = 0;
    if (path.startsWith("/ipp/printer"))       opId2 = IPP_OP_GET_PRINTER_ATTRIBUTES;
    else if (path.startsWith("/ipp/jobs"))    opId2 = IPP_OP_GET_JOBS;
    uint32_t rid = 1;
    if (opId2 == IPP_OP_GET_PRINTER_ATTRIBUTES) {
      String body = _buildPrinterAttributes(rid, "all");
      _sendIppResponse(fd, IPP_STATUS_OK, rid, body);
    } else if (opId2 == IPP_OP_GET_JOBS) {
      String body;
      beginResponse(body, IPP_STATUS_OK, rid);
      if (_jobActive) {
        body += (char)IPP_TAG_JOB_ATTRS;
        addIntAttr(body, IPP_A_JOB_ID, _jobId);
        addEnumAttr(body, IPP_A_JOB_STATE, _jobState);
      }
      body += (char)IPP_TAG_END;
      _sendIppResponse(fd, IPP_STATUS_OK, rid, body);
    } else {
      const char* resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
      send(fd, resp, strlen(resp), 0);
    }
    return;
  }

  if (method != "POST") {
    const char* resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
    send(fd, resp, strlen(resp), 0);
    return;
  }
  if (!path.startsWith("/ipp/")) {
    const char* resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    send(fd, resp, strlen(resp), 0);
    return;
  }

  // When the client sends Expect: 100-continue we must reply 100 first, otherwise it waits forever without sending the body
  if (_indexOfCI(hdr, "expect: 100-continue") >= 0) {
    const char* cont = "HTTP/1.1 100 Continue\r\n\r\n";
    send(fd, cont, strlen(cont), 0);
  }
  // Chunked transfer not implemented: honestly reply 411; the client will resend with Content-Length,
  // rather than forwarding chunk-length lines to the printer as print data
  if (_indexOfCI(hdr, "transfer-encoding: chunked") >= 0) {
    const char* resp = "HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    send(fd, resp, strlen(resp), 0);
    return;
  }
  // The IPP header (8 bytes) is often not in the same TCP segment as the HTTP headers: read enough before parsing
  while (raw.length() < headerEnd + 8 && millis() - start < 10000) {
    int n = recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) break;
    raw.concat(buf, (unsigned int)n);
  }

  // Bytes after the request headers are already in raw (may contain the start of the IPP header)
  String headerBlob = raw.substring(headerEnd);

  // Parse the IPP request header
  uint16_t opId = 0;
  uint32_t reqId = 0;
  if (!_parseIppRequest((const uint8_t*)headerBlob.c_str(),
                        headerBlob.length(), opId, reqId)) {
    String body;
    beginResponse(body, IPP_STATUS_BAD_REQUEST, reqId);
    body += (char)IPP_TAG_END;
    _sendIppResponse(fd, IPP_STATUS_BAD_REQUEST, reqId, body);
    return;
  }
  Serial.printf("[IPP] operation=0x%04X request-id=%u\n", opId, (unsigned)reqId);

  switch (opId) {
    case IPP_OP_GET_PRINTER_ATTRIBUTES: {
      String body = _buildPrinterAttributes(reqId, "all");
      _sendIppResponse(fd, IPP_STATUS_OK, reqId, body);
      return;
    }
    case IPP_OP_GET_JOBS: {
      String body;
      beginResponse(body, IPP_STATUS_OK, reqId);
      if (_jobActive) {
        body += (char)IPP_TAG_JOB_ATTRS;
        addIntAttr(body, IPP_A_JOB_ID, _jobId);
        addEnumAttr(body, IPP_A_JOB_STATE, _jobState);
      }
      body += (char)IPP_TAG_END;
      _sendIppResponse(fd, IPP_STATUS_OK, reqId, body);
      return;
    }
    case IPP_OP_GET_JOB_ATTRIBUTES: {
      String body = _buildJobAttributes(reqId, _jobId);
      _sendIppResponse(fd, IPP_STATUS_OK, reqId, body);
      return;
    }
    case IPP_OP_VALIDATE_JOB: {
      String body;
      beginResponse(body, IPP_STATUS_OK, reqId);
      body += (char)IPP_TAG_END;
      _sendIppResponse(fd, IPP_STATUS_OK, reqId, body);
      return;
    }
    case IPP_OP_CANCEL_JOB: {
      if (_jobActive) {
        _jobState = IPP_JOB_CANCELED;
        _jobsFailed++;
        _jobActive = false;
      }
      String body;
      beginResponse(body, IPP_STATUS_OK, reqId);
      body += (char)IPP_TAG_END;
      _sendIppResponse(fd, IPP_STATUS_OK, reqId, body);
      return;
    }
    case IPP_OP_PRINT_JOB: {
      _handlePrintJob(fd, reqId, contentType.c_str(), boundary.c_str(),
                      contentLength, headerBlob);
      return;
    }
    default: {
      // Create-Job/Send-Document etc. not implemented: reply operation-not-supported,
      // the client falls back to Print-Job (the old version treated Create-Job as Print-Job, taking the empty body as a job)
      String body;
      beginResponse(body, IPP_STATUS_OP_NOT_SUPPORTED, reqId);
      body += (char)IPP_TAG_END;
      _sendIppResponse(fd, IPP_STATUS_OP_NOT_SUPPORTED, reqId, body);
      return;
    }
  }
}

// Walk the IPP request attribute by attribute (RFC 8010 §3.1); returns the file data start offset.
//   >=0: data start (after end-of-attributes-tag)
//   -1 : attribute section not fully received yet
//   -2 : malformed
long IppServer::_findIppDataStart(const uint8_t* p, size_t n) {
  if (n < 8) return -1;
  size_t i = 8;                                  // version(2) op(2) request-id(4)
  while (i < n) {
    uint8_t tag = p[i];
    if (tag == IPP_TAG_END) return (long)(i + 1);
    if (tag < 0x10) { i++; continue; }           // Group tag (0x01/0x02/0x04/0x05...)
    // Attribute: value-tag(1) name-len(2) name value-len(2) value
    if (i + 3 > n) return -1;
    size_t nl = ((size_t)p[i + 1] << 8) | p[i + 2];
    size_t j = i + 3 + nl;
    if (j + 2 > n) return -1;
    size_t vl = ((size_t)p[j] << 8) | p[j + 1];
    j += 2 + vl;
    if (j > n) return -1;
    if (nl > 1024 || vl > 8192) return -2;
    i = j;
  }
  return -1;
}

bool IppServer::_parseIppRequest(const uint8_t* p, size_t n,
                                 uint16_t& opId, uint32_t& reqId) {
  if (n < 8) return false;
  // version(2) + operation-id(2) + request-id(4)
  opId  = (uint16_t)((p[2] << 8) | p[3]);
  reqId = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
          ((uint32_t)p[6] << 8) | (uint32_t)p[7];
  return true;
}

void IppServer::_sendIppResponse(int fd, uint16_t statusCode, uint32_t reqId,
                                 const String& body) {
  char head[160];
  int n = snprintf(head, sizeof(head),
                   "HTTP/1.1 200 OK\r\n"
                   "Content-Type: application/ipp\r\n"
                   "Content-Length: %u\r\n"
                   "Connection: close\r\n\r\n",
                   (unsigned)body.length());
  send(fd, head, n, 0);
  if (body.length()) send(fd, body.c_str(), body.length(), 0);
}

// ---------------------------------------------------------------
//  Get-Printer-Attributes
// ---------------------------------------------------------------
String IppServer::_buildPrinterAttributes(uint32_t reqId, const String& requested) {
  (void)requested;   // Always return all (few attributes; the client picks what it needs)
  String body;
  body.reserve(1536);
  beginResponse(body, IPP_STATUS_OK, reqId);

  body += (char)IPP_TAG_PRINTER_ATTRS;
  // v2.9.7: store in a local variable first. In the old version getPrinterUri().c_str() pointed into a temporary String,
  // freed at the end of the statement, so later use was use-after-free (reported by the compiler's -Wdangling-pointer).
  String uri = getPrinterUri();
  addUriAttr(body, IPP_A_PRINTER_URI_SUPPORTED, uri.c_str());
  addKeywordAttr(body, IPP_A_URI_SECURITY_SUPPORTED, "none");
  addKeywordAttr(body, IPP_A_URI_AUTH_SUPPORTED, "none");
  // Name
  addNameAttr(body, IPP_A_PRINTER_NAME, "ESP32 PrintServer");
  addTextAttr(body, IPP_A_PRINTER_MAKE_MODEL, "ESP32-S3 USB Print Server");
  addTextAttr(body, IPP_A_PRINTER_INFO, "WiFi print server for USB printers");
  // State
  addEnumAttr(body, IPP_A_PRINTER_STATE,
              (_jobActive ? IPP_PRINTER_PROCESSING : IPP_PRINTER_IDLE));
  addKeywordAttr(body, IPP_A_PRINTER_STATE_REASONS, "none");
  addIntAttr(body, IPP_A_PRINTER_UPTIME, (int32_t)(millis() / 1000));
  addBoolAttr(body, IPP_A_PRINTER_ACCEPTING_JOBS, true);
  // Protocol capabilities
  addKeywordAttr(body, IPP_A_IPP_VERSIONS, "1.1");
  addEnumAttr(body, IPP_A_OPS_SUPPORTED, IPP_OP_PRINT_JOB);
  addEnumExtra(body, IPP_OP_VALIDATE_JOB);
  addEnumExtra(body, IPP_OP_GET_JOBS);
  addEnumExtra(body, IPP_OP_CANCEL_JOB);
  addEnumExtra(body, IPP_OP_GET_JOB_ATTRIBUTES);
  addEnumExtra(body, IPP_OP_GET_PRINTER_ATTRIBUTES);
  addStrAttr(body, IPP_VAL_CHARSET, IPP_A_CHARSET_CONFIGURED, "utf-8");
  addStrAttr(body, IPP_VAL_CHARSET, IPP_A_CHARSET_SUPPORTED, "utf-8");
  addStrAttr(body, IPP_VAL_LANG, IPP_A_NATURAL_LANG_CONFIGURED, "en-us");
  addStrAttr(body, IPP_VAL_LANG, IPP_A_GEN_NATURAL_LANG_SUPP, "en-us");
  addKeywordAttr(body, IPP_A_COMPRESSION_SUPPORTED, "none");
  addKeywordAttr(body, IPP_A_PDL_OVERRIDE, "not-attempted");
  // Supported document formats: the ESP32 only forwards transparently, the format is up to the printer,
  // so only octet-stream is declared (declaring pdf/urf would make phones send data the printer doesn't understand)
  addMimeAttr(body, IPP_A_DOC_FORMAT_DEFAULT, "application/octet-stream");
  addMimeAttr(body, IPP_A_DOC_FORMAT_SUPPORTED, "application/octet-stream");
  // Color / media / duplex
  addBoolAttr(body, IPP_A_COLOR_SUPPORTED, false);
  addKeywordAttr(body, IPP_A_MEDIA_DEFAULT, "iso_a4_210x297mm");
  addKeywordAttr(body, IPP_A_MEDIA_SUPPORTED, "iso_a4_210x297mm");
  addExtraValue(body, IPP_VAL_KEYWORD, "na_letter_8.5x11in");
  addKeywordAttr(body, IPP_A_SIDES_SUPPORTED, "one-sided");
  body += (char)IPP_TAG_END;
  return body;
}

String IppServer::_buildJobAttributes(uint32_t reqId, int32_t jobId) {
  String body;
  beginResponse(body, IPP_STATUS_OK, reqId);
  body += (char)IPP_TAG_JOB_ATTRS;
  addIntAttr(body, IPP_A_JOB_ID, jobId);
  addEnumAttr(body, IPP_A_JOB_STATE, _jobActive ? (int32_t)_jobState : (int32_t)IPP_JOB_COMPLETED);
  addKeywordAttr(body, IPP_A_JOB_STATE_REASONS, "none");
  addNameAttr(body, IPP_A_JOB_NAME, _jobName);
  char uri[96];
  snprintf(uri, sizeof(uri), "ipp://%s:%u/jobs/%d", _localIp().c_str(),
           (unsigned)_port, (int)jobId);
  addUriAttr(body, IPP_A_JOB_URI, uri);
  body += (char)IPP_TAG_END;
  return body;
}

// ---------------------------------------------------------------
//  Print-Job: stream file data to the printer
// ---------------------------------------------------------------
bool IppServer::_handlePrintJob(int fd, uint32_t reqId, const char* contentType,
                                const char* boundary, size_t contentLength,
                                const String& headerBlob) {
  if (_jobActive) {
    markStage("ipp-busy", __LINE__);
    String body;
    beginResponse(body, IPP_STATUS_BUSY, reqId);
    body += (char)IPP_TAG_END;
    _sendIppResponse(fd, IPP_STATUS_BUSY, reqId, body);
    return false;
  }

  // Occupy the print channel (mutually exclusive with :9100)
  if (!_printSvr.beginExternalJob("ipp")) {
    markStage("ipp-nochan", __LINE__);
    String body;
    beginResponse(body, IPP_STATUS_BUSY, reqId);
    body += (char)IPP_TAG_END;
    _sendIppResponse(fd, IPP_STATUS_BUSY, reqId, body);
    return false;
  }

  _jobActive   = true;
  ++_jobId;
  _jobState    = IPP_JOB_PROCESSING;
  _jobBytes    = 0;
  _jobStartMs  = millis();
  Serial.printf("[IPP] Job started job-id=%d len=%u\n", (int)_jobId, (unsigned)contentLength);

  markStage("ipp-streaming", __LINE__);
  { char d[48]; snprintf(d,sizeof(d),"cl=%u hb=%u",(unsigned)contentLength,(unsigned)headerBlob.length()); markIppDiag(d); }
  int written = _streamJobData(fd, boundary, contentLength, headerBlob);

  // Finish: tell the printer the job has ended
  markStage("ipp-done", __LINE__);
  _jobState = (written > 0) ? IPP_JOB_COMPLETED : IPP_JOB_ABORTED;
  if (written > 0) _jobsAccepted++; else _jobsFailed++;
  _jobActive = false;
  _printSvr.endExternalJob(written > 0, (size_t)written);
  Serial.printf("[IPP] Job job-id=%d finished, forwarded %d bytes, state=%d\n",
                (int)_jobId, written, (int)_jobState);

  String body;
  uint16_t st = (written > 0) ? IPP_STATUS_OK : IPP_STATUS_SERVER_ERROR;
  beginResponse(body, st, reqId);
  body += (char)IPP_TAG_JOB_ATTRS;
  addIntAttr(body, IPP_A_JOB_ID, _jobId);
  addEnumAttr(body, IPP_A_JOB_STATE, _jobState);
  {
    char juri[96];
    snprintf(juri, sizeof(juri), "ipp://%s:%u/jobs/%d", _localIp().c_str(),
             (unsigned)_port, (int)_jobId);
    addUriAttr(body, IPP_A_JOB_URI, juri);
  }
  body += (char)IPP_TAG_END;
  _sendIppResponse(fd, st, reqId, body);
  return written > 0;
}

// Write data to the printer
size_t IppServer::_writeToPrinter(const uint8_t* buf, size_t len) {
  if (len == 0) return 0;
  int sent = _printer.sendData(buf, len);
  {
    char d[48];
    snprintf(d, sizeof(d), "wr=%d/%u", sent, (unsigned)len);
    markIppDiag(d);
  }
  if (sent <= 0) {
    // Diagnostics: write sendData's return code into stage (-1=device unavailable -2=could not get lock
    // -4=USB transfer failed -5=cooldown protection active 0=submitted but 0 bytes written)
    char st[24];
    snprintf(st, sizeof(st), "wr%d", sent);
    markStage(st, __LINE__);
    return 0;
  }
  return (size_t)sent;
}

// Stream-read the body, forwarding while receiving.
// Two body forms:
//   A) multipart/related -- has a boundary, attributes are the first part, file data in subsequent parts
//   B) directly following the IPP attributes -- located via end-of-attributes-tag
// Both are handled as "skip the attribute section, everything after is file data":
//   A skips the first part using the boundary
//   B scans the attribute section to find end-of-attributes-tag
int IppServer::_streamJobData(int fd, const char* boundary, size_t contentLength,
                             const String& headerBlob) {
  markStage("ipp-stream", __LINE__);
  uint8_t buf[1024];
  size_t total = 0;

  const bool multi = (boundary && *boundary);
  const String endMark = multi ? (String("\r\n--") + boundary) : String();
  // Start marker: multipart uses the start of the second part; non-multipart uses IPP's end tag.
  // ⚠️⚠️ IPP's end-of-attributes-tag is a **single byte 0x03** (RFC 8010 §3.1),
  //    not "the 4-byte big-endian encoding of integer 0x03" (0x03 00 00 00) --
  //    written as 4 bytes it never matches, showing up as "not a single byte of job data forwarded".
  // Start marker (as char* + length, used with the byte-level findBytes):
  //   multipart  → "\r\n--<boundary>" (start of the second part)
  //   non-multipart → single byte 0x03 (IPP's end-of-attributes-tag, RFC 8010 §3.1)
  // ⚠️ The marker must be held in a **named** String variable: `(expr).c_str()` points to a temporary,
  //    destroyed at the end of the statement → dangling pointer.
  // ⚠️ Use an explicit uint8_t array rather than String("\x03", 1):
  //    Arduino String's (const char*, unsigned int) constructor with a literal containing \0
  //    behaves unreliably (in testing indexOf never finds it). A plain byte array is safest.
  static const uint8_t kEofTag[1] = { 0x03 };
  String markStr = multi ? (String("\r\n--") + boundary) : String();
  const char*  startMark    = multi ? markStr.c_str() : (const char*)kEofTag;
  const size_t startMarkLen = multi ? markStr.length() : 1;
  // Lenient multipart start marker: some clients don't strictly use "\r\n--B" between parts,
  // but just "--B". Used as a fallback when the strict one isn't found.
  const String looseMarkStr = multi ? (String("--") + boundary) : String();
  const char*  looseMark    = multi ? looseMarkStr.c_str() : NULL;
  const size_t looseMarkLen = looseMarkStr.length();

  String pending;              // For cross-chunk scanning, length-limited
  bool   inData = false;       // Whether we have entered the file data region
  bool   skipPartHead = multi; // At the start of the data region the second part's MIME headers still need skipping
  size_t bodyGot = 0;          // Body bytes received from the socket so far

  // Data region handling: forward to the printer, look for the closing boundary when multipart. Returns true when job data has ended.
  auto feedData = [&](const uint8_t* p, size_t n) -> bool {
    if (endMark.length()) {
      pending.concat(p, (unsigned int)n);
      int at = findBytes(pending, endMark.c_str(), endMark.length());
      if (at >= 0) {
        size_t usable = (size_t)at;
        while (usable > 0 && (pending[usable-1] == '\r' || pending[usable-1] == '\n')) usable--;
        total += _writeToPrinter((const uint8_t*)pending.c_str(), usable);
        pending = "";
        return true;
      }
      // Full marker not found: keep the tail (the marker may be split), forward everything before it
      size_t keep = endMark.length() + 4;
      if (pending.length() > keep) {
        size_t send = pending.length() - keep;
        total += _writeToPrinter((const uint8_t*)pending.c_str(), send);
        pending = pending.substring(send);
      }
      return false;
    }
    total += _writeToPrinter(p, n);
    return false;
  };

  // Process one chunk of data. Returns true when job data has ended.
  auto feed = [&](const uint8_t* p, size_t n) -> bool {
    if (inData && skipPartHead) {
      // The second multipart part's MIME headers were split into the next chunk: accumulate them before entering the data region
      // (the old version didn't check skipPartHead in the data-region branch, so MIME headers were sent as print data)
      pending.concat(p, (unsigned int)n);
      int he = pending.indexOf("\r\n\r\n");
      if (he < 0) {
        if (pending.length() <= 2048) return false;
        he = -4;                                   // Abnormal: give up skipping, forward as-is
      }
      String rest = pending.substring((size_t)(he + 4));
      pending = "";
      skipPartHead = false;
      if (!rest.length()) return false;
      return feedData((const uint8_t*)rest.c_str(), rest.length());
    }
    if (inData) return feedData(p, n);

    // -- Still looking for the data region start --
    pending.concat(p, (unsigned int)n);
    int at;
    size_t markLen;
    if (!multi) {
      // v2.9.7: walk attributes one by one to end-of-attributes-tag per RFC 8010.
      // The old "find the first 0x03 byte" approach would hit request-id (e.g. 00 00 00 03),
      // length bytes or 0x03 inside attribute values, sending attributes as print data or truncating the job.
      long e = _findIppDataStart((const uint8_t*)pending.c_str(), pending.length());
      if (e == -2) {                       // Malformed attribute section: fall back to the old logic
        at = findBytes(pending, (const char*)kEofTag, 1);
      } else {
        at = (e >= 0) ? (int)(e - 1) : -1; // e is the data start, the tag is at e-1
      }
      markLen = 1;
      if (e == -1) return false;   // Attribute section incomplete: keep accumulating (can't truncate, must parse from the start; fallback at loop end)
    } else {
      at = findBytes(pending, startMark, startMarkLen);
      if (at < 0 && looseMark) at = findBytes(pending, looseMark, looseMarkLen);
      markLen = (at >= 0 && findBytes(pending, startMark, startMarkLen) == at)
                ? startMarkLen : looseMarkLen;
    }
    {
      char d[48];
      snprintf(d, sizeof(d), "m%u@%d/%u", (unsigned)startMarkLen, at, (unsigned)pending.length());
      markIppDiag(d);
    }
    if (at < 0) {
      markStage("ipp-scan", __LINE__);
      // Keep enough tail in case the marker is split (discard the rest: those are IPP attributes, not for the printer)
      size_t keep = startMarkLen + 4;
      if (multi && pending.length() > keep + 64) {
        pending = pending.substring(pending.length() - keep);
      }
      return false;
    }
    pending = pending.substring((size_t)at + markLen);
    inData = true;
    { char d[48]; snprintf(d,sizeof(d),"found@%d",(int)at); markIppDiag(d); }
    // multipart: skip the second part's MIME headers (up to \r\n\r\n)
    if (skipPartHead) {
      int he = pending.indexOf("\r\n\r\n");
      if (he >= 0) {
        pending = pending.substring((size_t)he + 4);
        skipPartHead = false;
      }
      // Otherwise MIME headers are not complete yet: the branch at the top of feed() continues accumulating with the next chunk (no truncation)
    }
    // Forward any data already accumulated immediately
    if (pending.length() && !skipPartHead) {
      { char d[48]; snprintf(d,sizeof(d),"data@%u",(unsigned)pending.length()); markIppDiag(d); }
      total += _writeToPrinter((const uint8_t*)pending.c_str(), pending.length());
      pending = "";
    }
    return false;
  };

  // First process what is already in headerBlob
  if (headerBlob.length()) {
    feed((const uint8_t*)headerBlob.c_str(), headerBlob.length());
    bodyGot = headerBlob.length();
  }

  // Keep reading from the socket.
  // ⚠️ recv is **blocking** (the socket only has a 10-second SO_RCVTIMEO) --
  //    if we still wait on recv after the data is fully received, the client waits until timeout to get the IPP response.
  //    So Content-Length must be counted, stopping once enough is received.
  // v2.9.7: add total-duration / idle limits. The old version waited 10 seconds per recv with no total limit:
  // a client sending 1 byte every 9 seconds could hold the print channel forever (:9100 and IPP both blocked).
  unsigned long t0 = millis(), lastRx = millis();
  for (;;) {
    if (contentLength > 0 && bodyGot >= contentLength) break;
    if (millis() - lastRx > 30000 || millis() - t0 > (unsigned long)JOB_MAX_DURATION_MS) {
      markStage("ipp-timeout", __LINE__);
      break;
    }
    int n = recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) break;                 // Timeout / error / peer closed → done
    lastRx = millis();
    bodyGot += (size_t)n;
    if (feed(buf, (size_t)n)) break;    // End marker reached
    // When non-multipart, the attribute section must be kept whole to be parsed one by one; over 16KB is definitely abnormal
    if (!inData && pending.length() > 16384) break;
  }
  // Fallback: data region start never found → forward whatever remains as well.
  // Better to send a few extra bytes and let the printer error out than to "deliver not a single byte" --
  // the latter shows up as the IPP client getting "job failed" with no idea why.
  // Data region never saw the closing boundary (connection dropped early): send the kept tail too, don't swallow the last few bytes.
  if (pending.length() && (!inData || !skipPartHead)) {
    markStage(inData ? "ipp-tail" : "ipp-fallback", __LINE__);
    { char d[48]; snprintf(d,sizeof(d),"fb%u",(unsigned)pending.length()); markIppDiag(d); }
    total += _writeToPrinter((const uint8_t*)pending.c_str(), pending.length());
    pending = "";
  }
  markStage("ipp-stream-done", __LINE__);
  { char d[48]; snprintf(d,sizeof(d),"tot=%u",(unsigned)total); markIppDiag(d); }
  _jobBytes = total;
  return (int)total;
}
