#include "print_server.h"
#include "features.h"
// v2.6.3: graceful TCP close needs shutdown(SHUT_WR). NetworkClient does not expose shutdown(),
// but fd() is public, so call lwIP directly on the underlying socket.
#include <lwip/sockets.h>

static inline size_t szmin(size_t a, size_t b) { return a < b ? a : b; }

static const size_t RX_SCRATCH = 512;

PrintServer::PrintServer(UsbPrinter& printer)
  : _printer(printer),
    _server(RAW_SOCKET_PORT),
    _totalJobs(0), _totalBytes(0), _failedJobs(0), _rejectedCount(0),
    _lastJobMs(0),
    _lastActivityMs(0),
    _lastSentMs(0),
    _buffer(nullptr), _bufferSize(0), _rxScratch(nullptr),
    _jobTailLen(0) {
  memset(&_currentJob, 0, sizeof(_currentJob));
  memset(_jobTail, 0, sizeof(_jobTail));
  _lastJob[0] = 0;
  _testPageOp.state = OP_IDLE;
  _resetOp.state    = OP_IDLE;
  _opLock = xSemaphoreCreateMutex();
}

bool PrintServer::begin() {
  _bufferSize = PRINT_BUFFER_SIZE;
  _buffer = (uint8_t*)ps_malloc(_bufferSize);

  if (_buffer == nullptr) {
    _bufferSize = 8192;
    _buffer = (uint8_t*)malloc(_bufferSize);
    Serial.println("[Print] PSRAM unavailable, using 8KB buffer");
  } else {
    Serial.printf("[Print] PSRAM buffer %u KB\n", (unsigned)(_bufferSize / 1024));
  }
  if (_rxScratch == nullptr) _rxScratch = (uint8_t*)malloc(RX_SCRATCH);

  if (_buffer == nullptr) {
    Serial.println("[Print] Buffer allocation failed");
    return false;
  }

  _server.begin();
  _server.setNoDelay(true);
  Serial.printf("[Print] Raw Socket listening on :%d\n", RAW_SOCKET_PORT);
  return true;
}

// ---------------------------------------------------------------
//  Async operations triggered from the web UI
// ---------------------------------------------------------------
// The getters below are called on the Web thread while writes happen on the print thread, so one lock serializes them:
// concurrent String copies would touch an already-freed buffer and crash the board.

void PrintServer::requestTestPage() {
  if (_opLock && xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) == pdTRUE) {
    if (_testPageOp.state != OP_PENDING) {
      _testPageOp.msg   = "";
      _testPageOp.state = OP_PENDING;
    }
    xSemaphoreGive(_opLock);
  }
}

void PrintServer::requestPrinterReset() {
  if (_opLock && xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) == pdTRUE) {
    if (_resetOp.state != OP_PENDING) {
      _resetOp.msg   = "";
      _resetOp.state = OP_PENDING;
    }
    xSemaphoreGive(_opLock);
  }
}

OpState PrintServer::testPageState() {
  if (!_opLock || xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) != pdTRUE) return OP_PENDING;
  OpState s = (OpState)_testPageOp.state;
  xSemaphoreGive(_opLock);
  return s;
}

String PrintServer::testPageMsg() {
  if (!_opLock || xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) != pdTRUE) return String();
  String m = _testPageOp.msg;
  xSemaphoreGive(_opLock);
  return m;
}

OpState PrintServer::resetState() {
  if (!_opLock || xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) != pdTRUE) return OP_PENDING;
  OpState s = (OpState)_resetOp.state;
  xSemaphoreGive(_opLock);
  return s;
}

String PrintServer::resetMsg() {
  if (!_opLock || xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) != pdTRUE) return String();
  String m = _resetOp.msg;
  xSemaphoreGive(_opLock);
  return m;
}

// ---------------------------------------------------------------
//  IPP job channel mutual exclusion (v2.7.0)
//  IPP Print-Job is "forward while receiving"; the IPP side writes data directly to USB.
//  This ensures only one path writes to the printer at any moment -- two concurrent writers would
//  interleave the printer's data stream into garbage (harder to debug than "print failed").
// ---------------------------------------------------------------
bool PrintServer::beginExternalJob(const char* clientIP) {
  // v2.9.7: check+claim must be atomic (IPP task and print task time-slice on the same core)
  portENTER_CRITICAL(&_chanMux);
  bool busy = _currentJob.active || _extJobActive;
  if (!busy) { _extJobActive = true; _currentJob.active = true; }
  portEXIT_CRITICAL(&_chanMux);
  if (busy) return false;
  _currentJob.bytesReceived = 0;
  _currentJob.bytesSent     = 0;
  _currentJob.bytesReturned = 0;
  _currentJob.startTime     = millis();
  _resetJobBytes();
  strncpy(_currentJob.clientIP, clientIP ? clientIP : "ipp",
          sizeof(_currentJob.clientIP) - 1);
  _currentJob.clientIP[sizeof(_currentJob.clientIP) - 1] = 0;
  _lastActivityMs = millis();
  _lastSentMs     = millis();
  Serial.printf("[Print] IPP job holds the channel, from %s\n", _currentJob.clientIP);
  return true;
}

void PrintServer::_recordJob(bool ok, size_t bytes, unsigned long ms) {
  if (!g_feat.history) return;
  JobRecord r = {};
  r.endUptimeS = millis() / 1000;
  r.bytes      = bytes;
  r.durationMs = ms;
  r.ok         = ok;
  strncpy(r.client, _currentJob.clientIP, sizeof(r.client) - 1);
  strncpy(r.proto, _extJobActive ? "IPP" : "RAW", sizeof(r.proto) - 1);
  portENTER_CRITICAL(&_histMux);
  _history.add(r);
  portEXIT_CRITICAL(&_histMux);
}

size_t PrintServer::getHistory(JobRecord* out, size_t max) {
  portENTER_CRITICAL(&_histMux);
  size_t n = _history.count() < max ? _history.count() : max;
  for (size_t i = 0; i < n; i++) out[i] = _history.at(i);
  portEXIT_CRITICAL(&_histMux);
  return n;
}

void PrintServer::endExternalJob(bool success, size_t bytes) {
  if (!_extJobActive) return;
  unsigned long ms = millis() - _currentJob.startTime;
  _lastJobMs = ms;
  _currentJob.bytesSent = bytes;
  if (success) {
    _totalJobs++;
    _totalBytes += bytes;
    snprintf(_lastJob, sizeof(_lastJob),
             "Completed %.1f KB in %.1f s, from %s (IPP)",
             bytes / 1024.0, ms / 1000.0, _currentJob.clientIP);
  } else {
    _failedJobs++;
    snprintf(_lastJob, sizeof(_lastJob), "Failed: IPP job interrupted (%s)",
             _currentJob.clientIP);
  }
  _recordJob(success, bytes, ms);
  // Order: set active=false first, then release the channel. Reversed, the print task could, in the window between,
  // "complete" this IPP job as a :9100 job (one extra job counted, possibly an extra sheet fed).
  portENTER_CRITICAL(&_chanMux);
  _currentJob.active = false;
  _extJobActive = false;
  portEXIT_CRITICAL(&_chanMux);
  Serial.printf("[Print] IPP job finished: %s\n", _lastJob);
}

// ---------------------------------------------------------------
void PrintServer::_runPendingOps() {
  // Never touch the printer while OTA writes flash: the print task is paused and USB is disconnected,
  // a test page now would only be written to a half-dead device (observed as txErrors accumulating).
  extern volatile bool g_otaBusy;
  if (g_otaBusy) return;
  // Do not grab the print channel while a real job is running; wait for an operation window
  if (_currentJob.active || _clientAlive()) return;

  bool doTest = false, doReset = false;
  if (_opLock && xSemaphoreTake(_opLock, pdMS_TO_TICKS(20)) == pdTRUE) {
    doTest  = (_testPageOp.state == OP_PENDING);
    doReset = (_resetOp.state    == OP_PENDING);
    xSemaphoreGive(_opLock);
  }
  if (!doTest && !doReset) return;

  if (doTest) {
    bool ok = printTestPage();
    String m = _lastJob;
    if (_opLock && xSemaphoreTake(_opLock, pdMS_TO_TICKS(50)) == pdTRUE) {
      _testPageOp.msg   = m;
      _testPageOp.state = ok ? OP_OK : OP_FAIL;
      xSemaphoreGive(_opLock);
    }
    Serial.printf("[Print] Async test page: %s\n", m.c_str());
  }

  if (doReset) {
    bool ok = _printer.softReset();
    String m = ok ? String("Printer soft reset done")
                  : (_printer.getLastError().length() ? _printer.getLastError()
                                                      : String("Reset failed"));
    if (_opLock && xSemaphoreTake(_opLock, pdMS_TO_TICKS(50)) == pdTRUE) {
      _resetOp.msg   = m;
      _resetOp.state = ok ? OP_OK : OP_FAIL;
      xSemaphoreGive(_opLock);
    }
    Serial.printf("[Print] Async reset: %s\n", m.c_str());
  }
}

// After WiFi reconnects: the TCP listener sometimes dies along with the interface, so restart it here,
// and drop any half-dead connection from the previous round, avoiding "ping works but printer unreachable".
// v2.9.7: only set a flag; the print task performs it itself. Old versions directly, in loop() (core1),
// stop()ed _client / restarted _server while the print task (core0) was reading/writing them -> use-after-free.
void PrintServer::onNetworkUp() {
  _netUpReq = true;
}

void PrintServer::_doNetworkUp() {
  if (_clientAlive()) { _client.stop(); _closeSentMs = 0; }   // link is down, sending FIN is pointless
  if (_currentJob.active && !_extJobActive) _abortJob("WiFi reconnected");
  _server.begin();
  _server.setNoDelay(true);
  Serial.println("[Print] Network restored, :9100 listener restarted");
}

void PrintServer::task() {
  if (_netUpReq) { _netUpReq = false; _doNetworkUp(); }

  // Test page / reset requested from the web run when idle (they block, never do them on the Web thread)
  _runPendingOps();

  // v2.6.3: finish off connections that have sent FIN but whose fd is not yet due for release.
  // Order matters: must run before the finish state machine -- it uses _client for the final read-back pumping.
  _releaseClientIfDue();

  // The previous job's finish state machine goes first: it must be able to advance continuously,
  // otherwise the trailing FF (Epson NAKs for seconds while feeding paper) would block the whole task(),
  // and :9100 would neither accept nor read data meanwhile -- i.e. "after one job, a long wait before the next".
  if (_finStage != FIN_IDLE) _runFinish();

  // --- Job timeout self-healing ---
  // A connection that connects but sends no data, or stays idle for long, keeps _currentJob active forever,
  // rejecting all later prints (seen as "printing broken until reboot"). Force-reclaim here, no reboot needed.
  // ⚠️ While an IPP job holds the channel (_extJobActive), skip these checks:
  //    IPP progress is managed by the IPP side, and large jobs may legitimately go long without new data.
  if (_currentJob.active && !_extJobActive) {
    unsigned long now    = millis();
    unsigned long idle   = now - _lastActivityMs;
    unsigned long noTx   = now - _lastSentMs;
    unsigned long durat  = now - _currentJob.startTime;
    if (_currentJob.bytesReceived == 0 && idle > JOB_NODATA_TIMEOUT_MS) {
      Serial.printf("[Print] Idle connection timeout (no data for %lus), forcing disconnect\n", idle / 1000);
      _abortJob("No data received after connect (idle connection timeout)");
    } else if (_currentJob.bytesReceived > 0 &&
               _currentJob.bytesSent == _currentJob.bytesReceived &&
               !_client.available() && idle > JOB_DATA_IDLE_END_MS) {
      // RAW 9100 has no length/EOJ handshake. Windows waits for the server to close after sending; if the server also waits
      // for the client to close, both wait until the system timeout (observed ~60 s) and the whole queue stalls.
      // All received bytes successfully handed to USB and TCP quiet for a short while => the job ended normally.
      //
      // v2.6.3: here we **actively finish the job** (accounting + trailing FF + send FIN), not just stop() the connection.
      // The old code relied on "connected() becomes false after stop()" to trigger the job-end branch below,
      // but on a half-closed connection where the peer already did shutdown(SHUT_WR) that false never comes,
      // so the job stays active and hangs -- observed: firmware accounted in 0.57 s, client got no FIN for 45 s,
      // so Windows considered the job unfinished and all later jobs piled up in the queue.
      Serial.printf("[Print] All data delivered, TCP quiet for %lums, finishing job normally\n", idle);
      _finishJobSuccess();
    } else if (idle > JOB_IDLE_TIMEOUT_MS) {
      Serial.printf("[Print] Job idle timeout (no traffic for %lus), forcing end\n", idle / 1000);
      _abortJob("Job idle timeout");
    } else if (noTx > JOB_TX_STALL_MS) {
      // Channel watchdog: the job is still pending but cannot get into the printer -- the printer is most likely "unresponsive".
      // Must give up and free the connection slot, otherwise a client retrying over and over keeps the device occupied,
      // and prints sent by anyone else never get queued.
      Serial.printf("[Print] Send stalled for %lus (rx %u / tx %u), printer considered lost, abandoning job\n",
                    noTx / 1000, (unsigned)_currentJob.bytesReceived,
                    (unsigned)_currentJob.bytesSent);
      _abortJob("Printer has not accepted data for a long time");
    } else if (durat > JOB_MAX_DURATION_MS) {
      Serial.printf("[Print] Job still running after %lus, forcing cleanup\n", durat / 1000);
      _abortJob("Job timeout (possibly held by a misbehaving client)");
    }
  }

  if (_server.hasClient()) {
    // Accept new connections even while finishing -- the key change of v2.6.1.
    // Finishing is only cleanup for "an already printed job" (trailing FF, read-back reply) and should not block the next job:
    // the Windows queue submits the next job right after the previous completes; if refused now, Windows must retry,
    // and the user perceives "a long wait before printing again".
    // During finishing _currentJob.active is already false, so a new connection can safely take over the channel.
    //
    // v2.6.3: the check must also exclude the "FIN sent, fd awaiting release" state -- shutdown(SHUT_WR)
    // only closes the write direction and connected() keeps returning true; these connections have also "finished their work"
    // and should not block the next job.
    // v2.7.0: also refuse while an IPP job holds the channel -- two paths writing USB at once would interleave the data into garbage.
    if (_clientAlive() && _finStage == FIN_IDLE && _closeSentMs == 0 && !_extJobActive) {
      WiFiClient rejected = _server.accept();
      _rejectedCount++;
      Serial.printf("[Print] Printer busy, rejecting connection from %s (rejected %u total)\n",
                    rejected.remoteIP().toString().c_str(), (unsigned)_rejectedCount);
      rejected.stop();
    } else {
      // A new job arrived before finishing completed: wrap up the previous one's cleanup first (non-blocking), then take over.
      // ⚠️ v2.7.3: **must not take over** while an IPP job holds the channel --
      //    once _client is overwritten by accept, the connection of the running :9100 job is lost;
      //    also _currentJob would be reset (bytesReceived cleared), corrupting the IPP job state.
      if (_extJobActive) {
        // Just refuse this connection, do not grab the channel
        WiFiClient rejected = _server.accept();
        _rejectedCount++;
        Serial.printf("[Print] IPP job in progress, rejecting connection from %s (rejected %u total)\n",
                      rejected.remoteIP().toString().c_str(), (unsigned)_rejectedCount);
        rejected.stop();
        return;
      }
      if (_finStage != FIN_IDLE) {
        if (_finNeedFf) {
          static const uint8_t ff = 0x0C;
          _printer.sendData(&ff, 1, CTRL_WRITE_TIMEOUT_MS);
        }
        // The new job is about to take over _client, so the old fd must be fully released here --
        // otherwise accept() right after stop() reuses the same fd number,
        // mixing the previous job's connection state with the new job, making troubleshooting impossible.
        if (_clientAlive()) _client.stop();
        _closeSentMs = 0;
        _finStage = FIN_IDLE;
        Serial.println("[Print] New job arrived, ending wrap-up early");
      }
      // v2.9.7: claim the channel atomically in a critical section, so the IPP task cannot slip in between "check" and "set"
      bool chanFree, wasActive;
      portENTER_CRITICAL(&_chanMux);
      wasActive = _currentJob.active;
      chanFree = !_extJobActive;
      if (chanFree) _currentJob.active = true;
      portEXIT_CRITICAL(&_chanMux);
      if (!chanFree) {
        WiFiClient rejected = _server.accept();
        _rejectedCount++;
        rejected.stop();
        return;
      }
      _client = _server.accept();
      if (!_client) _currentJob.active = wasActive;
      if (_client) {
        _currentJob.active        = true;
        _currentJob.bytesReceived = 0;
        _currentJob.bytesSent     = 0;
        _currentJob.bytesReturned = 0;
        _currentJob.startTime     = millis();
        _resetJobBytes();   // the previous job's head/tail bytes must not carry over to this one
        strncpy(_currentJob.clientIP, _client.remoteIP().toString().c_str(),
                sizeof(_currentJob.clientIP) - 1);
        _currentJob.clientIP[sizeof(_currentJob.clientIP) - 1] = 0;
        _lastActivityMs = millis();
        _lastSentMs     = millis();
        // Whether to send ESC @ reset is decided by the model quirk DB (HP-like @PJL stream models are forbidden in the DB,
        // because ESC @ at job start leaves them stuck at "Printing document" with no paper output).
        if (_printer.wantsEscReset()) {
          // Clear leftover state of the previous (possibly interrupted) job so half raster data does not misalign this print.
          _resetPrinter();
        }
        Serial.printf("[Print] New job from %s\n", _currentJob.clientIP);
      }
    }
  }

  // Do not read from the client while finishing:
  // _currentJob.active is already false at this point, and _handleClient() would count leftover data on the connection
  // as a "new job" in bytesReceived, triggering _abortJob and interrupting the ongoing finish
  // (seen as the print actually succeeding while the log reports "connection interrupted"). Only pump read-back during finishing.
  // Likewise, a connection that sent FIN and awaits release (_closeSentMs != 0) must not be read either -- it is done.
  if (_finStage != FIN_IDLE || _closeSentMs != 0) {
    _pumpBackToClient();
  } else if (_clientAlive() && _client.connected()) {
    _handleClient();
  } else {
    // No job running: if the printer freely emits status data, do not let it fill the buffer; drain it periodically.
    if (_rxScratch) {
      while (_printer.readData(_rxScratch, RX_SCRATCH) > 0) { /* discard */ }
    }
  }

  // ⚠️ v2.7.3: while an IPP job holds the channel (_extJobActive) this block **must be skipped**.
  //    An IPP job sets _currentJob.active to true (to hold the channel and refuse new :9100 connections),
  //    but its progress is managed by the IPP side and the byte counts in _currentJob stay 0.
  //    If settled here as usual: partial = (0 < 0) = false -> takes the "success" branch
  //    -> both records a phantom successful job and, per model policy, **sends an extra FF to the printer**
  //    -> the printer mysteriously feeds a blank sheet, and the IPP job state gets cleared repeatedly.
  if (!_clientAlive() && _currentJob.active && !_extJobActive) {
    // Sent and received byte counts differ = connection dropped midway (partial job). Mark failed and reset the printer,
    // otherwise leftover state makes the next print resume from the partial image, causing misalignment / ghosting.
    bool partial = (_currentJob.bytesSent < _currentJob.bytesReceived);
    if (partial) {
      unsigned long ms = millis() - _currentJob.startTime;
      _lastJobMs = ms;
      _failedJobs++;
      snprintf(_lastJob, sizeof(_lastJob),
               "Failed: connection interrupted (rx %u / tx %u bytes)",
               (unsigned)_currentJob.bytesReceived, (unsigned)_currentJob.bytesSent);
      Serial.printf("[Print] Job finished: %s\n", _lastJob);
      _recordJob(false, _currentJob.bytesReceived, ms);
      _currentJob.active = false;
      // Likewise: the printer holds partial data; self-heal first then reset, so it does not hang until a manual power cycle.
      _printer.recover();
      _resetPrinter();
    } else {
      _finishJobSuccess();
    }
  }
}

// Unified entry point for normal job completion (v2.6.3).
// Two call sites: ① all data delivered + TCP quiet; ② client disconnected and sent/received byte counts match.
// Duties: accounting -> decide whether to add FF -> add FF -> send FIN to the client and close.
//
// Why FIN must be sent here (instead of only _client.stop() as before v2.6.2):
// the Windows spooler decides "this job is done" precisely by reading the peer's FIN.
// Observed (1390 / 192.168.11.205) consequence of only stop():
//   firmware accounted "Completed 35.9 KB" in 0.57 s, yet the client got no FIN for 45~90 s;
//   the Spooler thought the job was still printing and all later jobs piled up waiting for TCP timeout.
void PrintServer::_finishJobSuccess() {
  unsigned long ms = millis() - _currentJob.startTime;
  _lastJobMs = ms;
  snprintf(_lastJob, sizeof(_lastJob),
           "Completed %.1f KB in %.1f s, from %s",
           _currentJob.bytesReceived / 1024.0, ms / 1000.0, _currentJob.clientIP);
  _totalJobs++;
  _totalBytes += _currentJob.bytesReceived;
  _recordJob(true, _currentJob.bytesReceived, ms);
  _currentJob.active = false;

  // Only decide "whether to add FF". The actual sending + read-back wait + FIN + close
  // are all done step by step by the _runFinish() state machine (since v2.6.1).
  // Reason: the trailing FF is a synchronous USB write, and Epson NAKs for seconds while feeding; old code put it together with
  // the read-back wait in task(), during which :9100 neither accepted nor read data,
  // observed as "after one job, a long wait before the next".
  bool needFf = false;
  if (_currentJob.bytesSent > 0) {
    PrinterTailPolicy tp = _printer.tailPolicy();
    if (tp == TAIL_FF) {
      needFf = true;                                     // explicitly required by the model DB (ESC/P etc.)
    } else if (tp == TAIL_AUTO) {
      needFf = _printer.wantsFormfeed() && !_jobSelfTerminated();
    }
    if (!needFf) {
      Serial.println(tp == TAIL_NONE ? "[Print] Skipping tail resend: printer DB policy TAIL_NONE"
                                     : "[Print] Skipping tail resend: driver already finishes the job itself");
    }
  }

  Serial.printf("[Print] Job finished: %s\n", _lastJob);

  if (_clientAlive()) {
    _startFinish(needFf);          // via state machine: read-back -> FF -> FIN -> release
  } else {
    // Client is already gone: nothing to read back; add FF synchronously and finish.
    // Still let the state machine send FIN -- after shutdown(SHUT_WR) connected() keeps returning
    // true (only the write direction is closed); without advancing the state machine the connection keeps holding the channel,
    // and the next job cannot get in.
    if (needFf) _printer.sendData((const uint8_t*)"\x0C", 1, CTRL_WRITE_TIMEOUT_MS);
    _startFinish(false);
  }
}

// Write data the printer returns via Bulk IN back to TCP. This is how "bidirectional support" is implemented:
// Windows port PJL status queries, macOS out-of-paper/jam queries, receipt printer ACKs all use this reverse channel.
size_t PrintServer::_pumpBackToClient() {
  // Use fd() rather than connected(): after the peer does shutdown(SHUT_WR) connected() becomes false,
  // but its **read direction is still open** -- exactly the case where Windows bidi waits for the finish reply,
  // and dropping the read-back now would tell the PC "the printer is not responding".
  if (!_clientAlive() || _rxScratch == nullptr) return 0;
  size_t total = 0;
  for (int i = 0; i < 8; i++) {          // at most 8 transfers per round, to avoid hogging the task
    int n = _printer.readData(_rxScratch, RX_SCRATCH);
    if (n <= 0) break;
    // Do not force writes when the client is not reading: once the lwIP send buffer is full write() blocks indefinitely,
    // and during network jitter that is enough to freeze the whole print task (then trigger a watchdog reboot).
    // Losing a few status read-back bytes is fine; getting stuck is a disaster.
    size_t space = (size_t)_client.availableForWrite();
    if (space == 0) break;
    if (space < (size_t)n) n = (int)space;
    size_t wrote = _client.write(_rxScratch, (size_t)n);
    if (wrote == 0) break;
    _currentJob.bytesReturned += wrote;
    total += wrote;
    if (wrote < (size_t)n) break;
  }
  return total;
}

void PrintServer::_handleClient() {
  // As soon as the connection arrives, pump back data the printer already returned, even if the client has sent nothing yet
  // (Windows bidi status queries often work like this: it sends a short query and waits to hear the printer's answer).
  _pumpBackToClient();

  if (!_client.available()) return;

  // Printer not attached: abort this job immediately, do not spin reading (otherwise _currentJob stays active,
  // the connection never closes, all later prints get stuck, seen as "not received")
  if (_printer.getState() == PRINTER_DISCONNECTED) {
    size_t dropped = 0;
    while (_client.available()) {
      dropped += _client.read(_buffer, szmin((size_t)_client.available(), _bufferSize));
    }
    if (dropped) {
      Serial.printf("[Print] Printer not connected, dropping %u bytes\n", (unsigned)dropped);
    }
    _abortJob("Printer not connected");
    return;
  }

  while (_client.available()) {
    // _bufferSize may fall back to 8KB if PSRAM allocation fails; must not exceed it (old versions overflowed the heap)
    size_t want = szmin((size_t)_client.available(), szmin((size_t)PRINT_CHUNK, _bufferSize));
    size_t n = _client.read(_buffer, want);
    if (n == 0) break;

    _currentJob.bytesReceived += n;
    _lastActivityMs = millis();
    _noteTail(_buffer, n);
    _noteHead(_buffer, n);

    int sent = _printer.sendData(_buffer, n);
    if (sent > 0) {
      _currentJob.bytesSent += (size_t)sent;
      // One sendData may block up to 30 s (NAK while the printer is busy); on return immediately refresh Activity
      // and pump back data the printer returned during that time to the client.
      _lastActivityMs = millis();
      _lastSentMs     = millis();
      _pumpBackToClient();
    } else {
      // Send failed: abort this job and reset the printer; never keep feeding the remaining stream to the printer,
      // otherwise its state machine misaligns and on retry the new job is swallowed as old pixels -> misalignment / ghosting.
      _abortJob("USB send error - " + _printer.getLastError());
      return;
    }

    yield();   // give the web admin UI a chance to respond
  }
}

// --- Job head/tail byte tracking ------------------------------------------
// Keep only the first/last 24 bytes each: enough to identify the language and finish style, without using memory.
void PrintServer::_noteHead(const uint8_t* d, size_t n) {
  if (n == 0 || _jobHeadLen >= JOB_HEAD_KEEP) return;   // only record the very first segment
  size_t take = szmin(n, JOB_HEAD_KEEP - _jobHeadLen);
  memcpy(_jobHead + _jobHeadLen, d, take);
  _jobHeadLen += take;
}

void PrintServer::_noteTail(const uint8_t* d, size_t n) {
  if (n == 0) return;
  if (n >= JOB_TAIL_KEEP) {
    memcpy(_jobTail, d + (n - JOB_TAIL_KEEP), JOB_TAIL_KEEP);
    _jobTailLen = JOB_TAIL_KEEP;
    return;
  }
  size_t overflow = (n > (JOB_TAIL_KEEP - _jobTailLen))
                      ? (n - (JOB_TAIL_KEEP - _jobTailLen)) : 0;
  if (overflow) {
    memmove(_jobTail, _jobTail + overflow, _jobTailLen - overflow);
    _jobTailLen -= overflow;
  }
  memcpy(_jobTail + _jobTailLen, d, n);
  _jobTailLen += n;
}

// Did the driver finish the job itself at the end?
// Finish styles observed across vendors (03F0:622A with the HP LaserJet MFP M129-M134 PCLm-S driver,
// the tail of a 179.4 KB job was observed as "ef\n181436\n%%EOF\n" -- a PDF-style finish, neither UEL nor FF):
//   - ends with FF(0x0C)            -- PCL/ESC-P family
//   - tail contains UEL ESC%-12345X -- PJL family (PCL5/PCL6)
//   - tail contains "%%EOF"         -- PCLm / PDF family
//   - tail contains "@PJL EOJ"      -- PJL end-of-job command
//   - tail contains "JE" + BC=1     -- Epson ESC/P2 Remote Mode "*JE BC=1 00"
//                                     (flushes the printer buffer; Epson 1390 observed tail =
//                                      "REMOTE1" + "JE BC=1 00" + ESC 00 00 00)
//   - tail contains ESC 00 00 00    -- Epson terminator for exiting Remote Mode
bool PrintServer::_jobSelfTerminated() const {
  if (_jobTailLen == 0) return false;
  if (_jobTail[_jobTailLen - 1] == 0x0C) return true;          // form feed

  struct Sig { const char* s; size_t n; };
  static const Sig sigs[] = {
    {"\x1B" "%-12345X", 9},   // UEL (PJL family)
    {"%%EOF",          5},   // PCLm / PDF
    {"@PJL EOJ",       8},   // PJL end-of-job command
    {"\x04",           1},   // PostScript end-of-job Ctrl-D
    {"\x1B" "\x00\x00\x00", 4},   // Epson exit ESC/P2 Remote Mode
    {"JE",             2},   // Epson "*JE BC=1 00" (flush buffer)
  };
  for (size_t k = 0; k < sizeof(sigs) / sizeof(sigs[0]); k++) {
    const uint8_t* p = (const uint8_t*)sigs[k].s;
    size_t n = sigs[k].n;
    if (n > _jobTailLen) continue;
    for (size_t i = 0; i + n <= _jobTailLen; i++) {
      if (memcmp(_jobTail + i, p, n) == 0) return true;
    }
  }
  return false;
}

static String hexOf(const uint8_t* d, size_t n) {
  String s;
  s.reserve(n * 3 + 1);
  for (size_t i = 0; i < n; i++) {
    char b[4];
    snprintf(b, sizeof(b), "%02X ", d[i]);
    s += b;
  }
  return s;
}
String PrintServer::getJobTailHex() const { return hexOf(_jobTail, _jobTailLen); }
String PrintServer::getJobHeadHex() const { return hexOf(_jobHead, _jobHeadLen); }

void PrintServer::_resetPrinter() {
  // The model DB has the final say. Host-based models such as HP PCLm/GDI get their current language state corrupted by ESC @,
  // and the error path must never bypass Q_NO_ESC_RESET either.
  if (!_printer.wantsEscReset() || _printer.getState() != PRINTER_READY) return;
  static const uint8_t resetSeq[] = {0x1B, '@'};  // ESC @ printer initialize
  // Short timeout: this is a control write, not job data. If the printer is dead, 2 s is enough to tell,
  // and these 2 bytes must never block task() for 30 s (see CTRL_WRITE_TIMEOUT_MS in config.h).
  _printer.sendData(resetSeq, sizeof(resetSeq), CTRL_WRITE_TIMEOUT_MS);
}

void PrintServer::_abortJob(const String& reason) {
  if (_currentJob.active) {
    _failedJobs++;
    snprintf(_lastJob, sizeof(_lastJob), "Failed: %s", reason.c_str());
    _recordJob(false, _currentJob.bytesReceived, millis() - _currentJob.startTime);
  }
  // Job cut off = the printer still holds a partial data stream. Without active cleanup it keeps NAKing bulk OUT,
  // and the next job cannot get in either -- in the past the user had to unplug the power. Self-heal first, then send the reset sequence.
  _printer.recover();
  _resetPrinter();
  // v2.6.3: failures also use a graceful close. The client must read FIN immediately to end this attempt right away
  // instead of hanging on a TCP timeout -- otherwise Windows counts it as "job still running",
  // and the next job in the queue is not submitted for a long time.
  _closeClient();
  _currentJob.active = false;
  // If the finish state machine is still tied to this job, cancel it so it does not keep operating on a closed connection
  _finStage = FIN_IDLE;
}

// ---------------------------------------------------------------
//  Job finish state machine (since v2.6.1, FIN stage added in v2.6.3)
//
//  Why it is needed: old code did three things synchronously in task() --
//    ① a 300ms hard wait for the printer read-back reply, ② trailing FF (Epson NAKs for seconds while feeding), ③ closing the connection.
//  Chained together these could block task() for several seconds, while task() is also responsible for :9100
//  accept and data reading. The result was "after one job, the next takes a long time to get in".
//
//  Stages: FIN_PUMP(pump read-back reply) -> FIN_TAIL(FF per model) -> FIN_SHUT_WR(send FIN) -> FIN_CLOSE(release fd)
//  Each task() round advances only one step; new connections are accepted and data read as usual in between.
//
//  Key change of v2.6.3: always **explicitly send FIN** at the end. The Windows spooler decides
//  "this job has finished printing" precisely by reading the peer's FIN; with only lwip_close the client
//  never gets it (observed: firmware accounted in 0.57 s, client still waiting after 45~90 s),
//  so the Spooler keeps the job "Printing" and all later jobs pile up in the queue.
//
//  Note: while the state machine runs _currentJob.active is already false, so the timeout checks will not
//  hit it by mistake; but the channel is still occupied (_client still connected) and new connections are refused -- intentionally,
//  only one job at a time, so two data streams cannot interleave and confuse the printer's state machine.
// ---------------------------------------------------------------
void PrintServer::_startFinish(bool needFf) {
  _finNeedFf  = needFf;
  _finStartMs = millis();
  _finStage   = FIN_PUMP;
}

void PrintServer::_runFinish() {
  unsigned long elapsed = millis() - _finStartMs;

  switch (_finStage) {
    case FIN_PUMP: {
      // Write the printer's finish reply ("job end" / out-of-paper alerts) back to the client,
      // otherwise Windows "bidirectional support" never gets the last response.
      // Old code hard-waited 300ms; now it is "leave after 300ms of quiet once drained", at most 8 transfers per round.
      // Plus a 2 s hard cap: if the printer keeps emitting data, finishing must not get stuck here.
      size_t moved = _pumpBackToClient();
      if (moved > 0 && elapsed < 2000) _finStartMs = millis();
      else if (elapsed >= 300) {
        _finStartMs = millis();
        _finStage   = FIN_TAIL;
      }
      break;
    }

    case FIN_TAIL: {
      // Whether to add FF is decided by the model DB policy (for TAIL_NONE PCLm/PJL families adding it actually hangs them,
      // see the 03F0:622A comment in printer_db.cpp). Only the decision result is executed here.
      if (_finNeedFf) {
        static const uint8_t ff = 0x0C;
        // Short timeout: FF is a control write; with slow paper feed the printer may NAK for seconds, but we must never
        // block task() for 30 s because of it -- that would stall :9100 (the lesson of v2.6.1).
        _printer.sendData(&ff, 1, CTRL_WRITE_TIMEOUT_MS);
        Serial.println("[Print] Resending form feed (job did not finish itself / printer DB requires it)");
      }
      _finStartMs = millis();
      _finStage   = FIN_SHUT_WR;
      break;
    }

    case FIN_SHUT_WR: {
      // Core (v2.6.3): actively shutdown(SHUT_WR) to send FIN.
      // When the peer reads EOF it knows "this job is over"; the Windows spooler then ends the job and
      // immediately submits the next one in the queue -- no longer hanging on TCP timeout (observed 60~90 s).
      // Previously only _client.stop() (lwip_close) was called and no FIN arrived: lwIP, on a half-closed connection that had already received the peer's
      // FIN, released it directly, or aborted with RST while the send queue still had data,
      // and in both cases the client never read "job end".
      _closeClient();
      _finStartMs = millis();
      _finStage   = FIN_CLOSE;
      break;
    }

    case FIN_CLOSE: {
      // Wait until FIN is actually sent (FIN_RELEASE_MS), also letting the client collect the last read-back.
      // When due, _releaseClientIfDue() at the start of task() stop()s and releases the fd uniformly.
      _pumpBackToClient();
      if (elapsed >= FIN_RELEASE_MS + 150) {
        _releaseClientIfDue();
        _finStage = FIN_IDLE;
        Serial.println("[Print] Wrap-up done, connection released");
      }
      break;
    }

    default:
      _finStage = FIN_IDLE;
      break;
  }
}

// ---------------------------------------------------------------
//  Graceful connection close (v2.6.3)
//
//  Must be done in two steps: first shutdown(SHUT_WR) to send FIN, then stop() after FIN_RELEASE_MS to release the fd.
//  A single stop() does not work -- lwIP aborts directly while the send queue still has unflushed data,
//  sending RST instead of FIN, so the client still never reads "job end".
//
//  If the peer already disconnected first (fd invalid), release directly.
// ---------------------------------------------------------------
void PrintServer::_closeClient() {
  int fd = _clientFd();
  if (fd < 0) { _closeSentMs = 0; return; }
  if (_closeSentMs == 0) {
    lwip_shutdown(fd, SHUT_WR);       // send FIN
    Serial.printf("[Print] FIN sent (fd=%d), releasing in %lums\n", fd,
                  (unsigned long)FIN_RELEASE_MS);
    _closeSentMs = millis();
  }
  // Deferred release: an immediate stop() would make lwIP abort with RST before FIN is flushed
}

void PrintServer::_releaseClientIfDue() {
  if (_closeSentMs == 0) return;
  if (millis() - _closeSentMs < FIN_RELEASE_MS) return;
  if (_clientAlive()) _client.stop();
  _closeSentMs = 0;
}

bool PrintServer::printTestPage() {
  if (_printer.getState() == PRINTER_DISCONNECTED) {
    snprintf(_lastJob, sizeof(_lastJob), "Failed: printer not connected");
    return false;
  }

  // Host-based models (PCLm / PCL3GUI / GDI) only accept page description streams generated by the official driver.
  // A plain-text test page is neither rendered nor ends the job -- the panel stays stuck at "Printing" forever,
  // all later jobs cannot get in, and only a manual power cycle helps. So refuse these devices outright, sending not a single byte.
  if (!_printer.textTestPageSupported()) {
    snprintf(_lastJob, sizeof(_lastJob),
             "Refused: this is a host-based printer and does not accept plain-text test pages (print from a computer to verify the link)");
    return false;
  }

  PrinterInfo pi;
  _printer.getPrinterInfoCopy(pi, 500);

  String body;
#if TESTPAGE_PREPEND_ESC_RESET
  body += "\x1B" "@";   // ESC @ -- ESC/P printer initialize
#endif
  body += "\r\n";
  body += "     ESP32-S3 WiFi Print Server\r\n";
  body += "     ==========================\r\n\r\n";
  body += "  Firmware   : " + String(FW_VERSION) + "\r\n";
  body += "  IP address : " + WiFi.localIP().toString() + "\r\n";
  body += "  Uptime     : " + String(millis() / 1000) + " s\r\n";
  body += "  Printer    : " + pi.mfg + " " + pi.mdl + "\r\n";
  body += "  Cmd lang   : " + (pi.cmd.length() ? pi.cmd : String("(unknown)")) + "\r\n";
  body += "  Port state : " + _printer.getStatusText() + "\r\n";
  body += "  Device ID  : " + (pi.deviceId.length() ? pi.deviceId : String("(none)")) + "\r\n";
  body += "\r\n  If you can read this text, the whole print path works.\r\n";
  body += "\r\n\r\n\r\n";
  body += "\x0C";   // form feed

  int sent = _printer.sendData((const uint8_t*)body.c_str(), body.length());
  if (sent > 0) {
    snprintf(_lastJob, sizeof(_lastJob), "Test page printed (%u bytes)", (unsigned)sent);
    return true;
  }
  _failedJobs++;
  snprintf(_lastJob, sizeof(_lastJob), "Test page send failed - %s", _printer.getLastError().c_str());
  return false;
}
