#pragma once
#include <stdint.h>
#include "esp_attr.h"   // RTC_NOINIT_ATTR

// Crash log preserved across brownout/reboot (RTC slow memory, not cleared on reset, only on power loss)
struct CrashLog {
  uint32_t magic;            // Init marker, distinguishes "never initialized" garbage values
  uint32_t bootCount;        // Cumulative boot count
  uint32_t rebootReason;     // esp_reset_reason()
  uint32_t stageSeq;         // Incremented on every markStage, used to tell "which step we reached"
  uint32_t stageLine;        // Source line number of the last step
  uint32_t uptimeAtStage;    // uptime when the marker was set (seconds)
  char     stageStr[48];     // Text marker of the last step (**written only by markStage**)
  // Current stage of the hot path (USB task, every 5ms). **Deliberately does not overwrite stageStr** -
  // otherwise the runtime crash scene would be overwritten immediately and "where did it crash last time" could never be found.
  char     hotStage[48];
  // IPP-only diagnostics (written only by the IPP task, no other path can overwrite it):
  // records "stage:value", e.g. "found:1" "data:2048" "wr-1".
  // stageStr gets overwritten by printer re-enumeration (markStage("ready")), unsuitable for IPP diagnostics.
  char     ippDiag[48];
  // Last stage reached before the "previous boot" hung/crashed (not overwritten in setup, kept for diagnostics)
  uint32_t lastCrashLine;
  char     lastCrashStage[48];
  // Boot-stage-only field (v2.7.0): **written only by markBootStage()**; the hot path's
  // markStageQ() never touches it. Why it exists: if firmware crashes halfway through boot and the bootloader rolls back to
  // the old partition, stageStr has long been overwritten by the hot path's "ev-idle", losing the crash scene;
  // bootStage keeps "which boot step it hung at" intact until next boot, readable via /api/debug.
  char     bootStage[48];
  uint32_t bootStageLine;
};

// RTC_NOINIT_ATTR only on the definition in crashlog.cpp: the macro expands to a section name with __COUNTER__,
// so expanding it once for the declaration and once for the definition gives two different sections (compiler warns and drops one).
extern CrashLog g_crash;

// Call at key init steps to record "which step we are at now"
void markStage(const char* s, int line);

// Same as above but no serial print (for hot paths hit every few ms, avoids UART blocking the main loop)
void markStageQ(const char* s, int line);

// Boot-stage marker: writes only bootStage, **the hot path never touches it**, so it can safely keep
// "which step this boot hung at". At the start of setup, move the previous bootStage to lastCrashStage
// (see usage in ESP32S3_PrintServer_v2.ino), so after a boot crash, even if
// the bootloader rolls back to the old partition, /api/debug can still report the crash point.
void markBootStage(const char* s, int line);

// IPP-only diagnostics (written only by the IPP task, not overwritten by other paths)
void markIppDiag(const char* s);
