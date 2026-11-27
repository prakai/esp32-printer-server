#include "crashlog.h"
#include "Arduino.h"

RTC_NOINIT_ATTR CrashLog g_crash;

void markStageQ(const char* s, int line) {
  g_crash.stageSeq++;
  g_crash.stageLine = (uint32_t)line;
  g_crash.uptimeAtStage = (uint32_t)(millis() / 1000);
  // ⚠️ Deliberately **does not write stageStr**: stageStr is the "crash scene", written only by markStage() (explicit markers).
  // The hot path writes its own hotStage, so on a runtime crash stageStr isn't immediately overwritten.
  size_t n = sizeof(g_crash.hotStage) - 1;
  strncpy(g_crash.hotStage, s, n);
  g_crash.hotStage[n] = 0;
}

void markBootStage(const char* s, int line) {
  // Only writes bootStage - deliberately doesn't touch stageStr/stageLine,
  // so the hot path's markStageQ() won't overwrite the boot-stage scene.
  g_crash.bootStageLine = (uint32_t)line;
  size_t n = sizeof(g_crash.bootStage) - 1;
  strncpy(g_crash.bootStage, s, n);
  g_crash.bootStage[n] = 0;
}

void markStage(const char* s, int line) {
  g_crash.stageSeq++;
  g_crash.stageLine = (uint32_t)line;
  g_crash.uptimeAtStage = (uint32_t)(millis() / 1000);
  size_t n = sizeof(g_crash.stageStr) - 1;
  strncpy(g_crash.stageStr, s, n);
  g_crash.stageStr[n] = 0;
  Serial.printf("[STAGE] #%u %s (line %d, t=%us)\n",
                (unsigned)g_crash.stageSeq, s, line,
                (unsigned)g_crash.uptimeAtStage);
}

void markIppDiag(const char* s) {
  size_t n = sizeof(g_crash.ippDiag) - 1;
  strncpy(g_crash.ippDiag, s, n);
  g_crash.ippDiag[n] = 0;
}
