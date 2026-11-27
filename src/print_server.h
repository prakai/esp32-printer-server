#ifndef PRINT_SERVER_H
#define PRINT_SERVER_H

#include <Arduino.h>
#include <WiFi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "usb_printer.h"
#include "config.h"
#include "job_history.h"

// Note that clientIP / last job description are fixed-length char[] rather than String:
// since v2.5.0 PrintServer runs in its own task, and these fields are read concurrently by the Web thread;
// concurrent String copies would touch a buffer being reallocated and crash the board.
// Concurrent read/write of POD fields at worst gives occasionally inconsistent readings (a slight deviation on the status page), no crash risk.
struct PrintJob {
  bool         active;
  size_t       bytesReceived;
  size_t       bytesSent;
  size_t       bytesReturned;  // bytes the printer returned via Bulk IN and written back to the client
  unsigned long startTime;
  char         clientIP[16];
};

// Operations triggered from the web that must run in the print task (they block and must not stall the Web)
enum OpState {
  OP_IDLE    = 0,   // never requested
  OP_PENDING = 1,   // submitted, waiting for the print task to handle it
  OP_OK      = 2,
  OP_FAIL    = 3
};

class PrintServer {
public:
  PrintServer(UsbPrinter& printer);

  bool begin();
  void task();

  // Print a plain-text test page (any printer can print it)
  bool printTestPage();

  PrintJob  getCurrentJob() const { return _currentJob; }
  // Head/tail bytes of the previous job (hex, for troubleshooting):
  // the head shows the language (%PDF=PCLm, @PJL=PJL family, %!PS=PostScript, ESC @=ESC/P),
  // the tail shows whether the driver finished the job itself.
  String    getJobTailHex() const;
  String    getJobHeadHex() const;
  uint32_t  getTotalJobs() const { return _totalJobs; }
  uint32_t  getTotalBytes() const { return _totalBytes; }
  uint32_t  getFailedJobs() const { return _failedJobs; }
  String    getLastJob() const { return String(_lastJob); }
  unsigned long getLastJobMs() const { return _lastJobMs; }
  uint32_t  getRejectedCount() const { return _rejectedCount; }

  // --- Async operations triggered from the web ---
  // Test page / soft reset use USB control or bulk transfers and can block for tens of seconds if the printer does not respond.
  // They used to be called synchronously in the Web handler; a single test page could freeze the admin page.
  // Now only a flag is set, the actual action is done by the print task, and the web returns immediately.
  // Note: these getters are called on the Web thread while the state is changed on the print thread,
  // so they must be lock-protected (concurrent String copies crash outright), see print_server.cpp.
  void    requestTestPage();
  void    requestPrinterReset();
  OpState testPageState();
  String  testPageMsg();
  OpState resetState();
  String  resetMsg();

  // Call when WiFi reconnects: restart the listener, drop half-dead old connections
  void onNetworkUp();

  // --- IPP / AirPrint path (v2.7.0) ---
  // IPP Print-Job must be "forward while receiving"; it cannot be accumulated in PrintServer's job buffer before sending
  // (one A4 color raster is several MB, and the S3 has only 2MB PSRAM, which cannot hold it).
  // So the IPP side calls UsbPrinter::sendData() directly to forward,
  // and this class handles **channel mutual exclusion**: while held, new :9100 connections are refused,
  // and this task's job timing/accounting yields to the IPP job.
  bool beginExternalJob(const char* clientIP);
  void endExternalJob(bool success, size_t bytes);
  bool externalJobActive() const { return _extJobActive; }

  static const size_t HISTORY_LEN = 20;
  // Copies up to `max` records (newest first) under a lock; returns how many.
  size_t getHistory(JobRecord* out, size_t max);

private:
  struct OpSlot {
    volatile OpState state;
    String           msg;
  };
  OpSlot           _testPageOp;
  OpSlot           _resetOp;
  SemaphoreHandle_t _opLock;   // protects the two slots above across tasks
  void _runPendingOps();

private:
  UsbPrinter& _printer;
  WiFiServer  _server;
  WiFiClient  _client;
  PrintJob    _currentJob;

  uint32_t _totalJobs;
  uint32_t _totalBytes;
  uint32_t _failedJobs;
  uint32_t  _rejectedCount;   // number of connections refused because a job was already running (for troubleshooting)
  // Fixed-length rather than String: see the comment above PrintJob (cross-thread reads) and the note at the top of print_server.cpp
  char      _lastJob[192];
  unsigned long _lastJobMs;
  unsigned long _lastActivityMs;  // time of the last "data received / data successfully delivered", used for idle timeout checks
  unsigned long _lastSentMs;      // time of the last "successfully handed to the printer", used for the print channel watchdog

  uint8_t* _buffer;
  size_t   _bufferSize;
  uint8_t* _rxScratch;      // scratch buffer for discarding (with no job, the printer's free output must be drained periodically)

  // --- Job finish state machine (v2.6.1) ---
  // Old code stuffed "trailing FF + 300ms read-back wait" into task()'s synchronous path:
  // while Epson feeds paper for the FF it NAKs for seconds, during which :9100 neither accepts nor reads data,
  // seen as "after one job, a long wait before the next".
  // Now finishing is split into 4 non-blocking stages; each task() round advances only a small step.
  enum FinishStage {
    FIN_IDLE      = 0,   // no job waiting to be finished
    FIN_PUMP      = 1,   // write the printer's finish reply back to the client
    FIN_TAIL      = 2,   // add FF per model policy
    FIN_SHUT_WR   = 3,   // actively shutdown(SHUT_WR) to send FIN (core of v2.6.3, see .cpp)
    FIN_CLOSE     = 4    // wait until FIN is actually sent, then stop() to release the fd
  };
  FinishStage  _finStage = FIN_IDLE;
  unsigned long _finStartMs = 0;
  bool _finNeedFf = false;
  // Time when FIN was sent and the fd is awaiting release (0 = no connection pending release)
  unsigned long _closeSentMs = 0;
  // IPP job holds the channel (v2.7.0): :9100 accepts no new connections meanwhile
  volatile bool _extJobActive = false;
  volatile bool _netUpReq = false;        // onNetworkUp() only sets the flag; executed in the print task
  portMUX_TYPE  _chanMux = portMUX_INITIALIZER_UNLOCKED;   // atomic check of print channel occupancy
  void _doNetworkUp();

  JobHistory<HISTORY_LEN> _history;
  portMUX_TYPE  _histMux = portMUX_INITIALIZER_UNLOCKED;   // print/IPP tasks write, web loop reads
  void _recordJob(bool ok, size_t bytes, unsigned long ms);

  void _handleClient();
  // Pump data returned by the printer back to TCP (bidirectional support): Windows status polling, PJL queries, out-of-paper/jam alerts all use this path
  size_t _pumpBackToClient();

  // --- Job tail byte tracking ---
  // Drivers usually finish the job themselves by sending UEL (ESC % -12345X) at the end. If the firmware then adds a bare FF,
  // it effectively opens a new page after the job ended but never supplies data -- the printer gets stuck at "Printing".
  // So before adding FF we must check whether the driver already finished the job.
  static const size_t JOB_TAIL_KEEP = 24;
  static const size_t JOB_HEAD_KEEP = 24;
  uint8_t      _jobTail[JOB_TAIL_KEEP];
  size_t       _jobTailLen;
  uint8_t      _jobHead[JOB_HEAD_KEEP];
  size_t       _jobHeadLen;
  void _noteTail(const uint8_t* d, size_t n);
  void _noteHead(const uint8_t* d, size_t n);
  bool _jobSelfTerminated() const;
  void _resetJobBytes() {
    _jobTailLen = 0; memset(_jobTail, 0, sizeof(_jobTail));
    _jobHeadLen = 0; memset(_jobHead, 0, sizeof(_jobHead));
  }
  // Abort the current job: mark failed, reset the printer (clearing state-machine misalignment from the partial job), close the connection
  void _abortJob(const String& reason);
  // Send ESC @ to reset the printer, clearing leftover state of the previous (possibly interrupted) job to avoid misaligned next prints
  void _resetPrinter();
  // Advance the job finish state machine (non-blocking, see _runFinish in .cpp)
  void _startFinish(bool needFf);
  void _runFinish();
  // Graceful connection close (v2.6.3): first shutdown(SHUT_WR) to send FIN, then stop() after FIN_RELEASE_MS
  void _closeClient();
  // Release fds that have sent FIN when due; called at the start of every task() round
  void _releaseClientIfDue();
  // Unified entry point for normal job completion: accounting + decide whether to add FF + send FIN and close
  void _finishJobSuccess();

  // ⚠️ Must use these two; never write if (_client) (a v2.6.3 lesson learned the hard way)
  // WiFiClient's operator bool() returns connected(), and connected() becomes false right after the peer
  // sends FIN (TCP half-close) -- yet the socket still exists, and
  // **that is exactly when we owe the peer a FIN**. Using if (_client) leads to:
  //   · _closeClient() returning early, so FIN is never sent
  //   · _client.stop() never executing, leaking the fd and hanging the connection
  //   -> observed: firmware accounted "Completed" in 0.1 s, client got no FIN for 45~90 s, queue all piled up.
  int  _clientFd() const { return _client.fd(); }
  bool _clientAlive() const { return _client.fd() >= 0; }
};

#endif // PRINT_SERVER_H
