#ifndef CONFIG_H
#define CONFIG_H

// ============================================================
//  ESP32-S3 WiFi print server  v2.9.6 (universal edition)
//
//  Supported models: any printer exposing a "standard USB Printer Class" interface
//            Model is auto-detected from the IEEE 1284 Device ID - whatever is plugged in is shown
//            Tested model: EPSON Stylus Photo 1390 (VID 0x04B8 / PID 0x0007)
//  Principle: the ESP32-S3 acts as USB Host and takes over the printer,
//        exposing Raw Socket(:9100) + mDNS + web admin + OTA
//
//  Scope: the page description language is handled by the PC-side driver; the ESP32 only forwards transparently,
//            it needs to understand no page language, so GDI / host-based printers work too.
// ============================================================

#define FW_VERSION "2.9.7"

//  Compatibility notes (v2.4.0):
//   Print data is forwarded transparently end to end; the firmware understands no page description language, so
//   PCL / PostScript / ESC-POS / PJL / GDI data can pass through; actual compatibility must be verified per model.
//   What really decides whether a given printer "works" is its quirks at the USB layer;
//   these quirks are collected in the model quirk database in printer_db.cpp, matched by VID:PID.
//   The JOB_* / ENABLE_* below are only **global defaults used when the model is not in the database**.

// --- WiFi fallback config (normally provisioned via the web page; leave empty here) ---
#define DEFAULT_WIFI_SSID     ""
#define DEFAULT_WIFI_PASSWORD ""

// --- AP used for first-time provisioning ---
// SSID = AP_SSID_PREFIX + last 3 bytes of the Wi-Fi STA MAC, e.g. "PRINTER-A1B2C3"
#define AP_SSID_PREFIX "PRINTER-"
#define AP_PASSWORD   "12345678"   // default; changeable on the System page (8-63 chars)
#define AP_IP         192, 168, 8, 1        // setup hotspot address (also gateway/DNS for its clients)
#define AP_MASK       255, 255, 255, 0
// When the setup AP opens:
//   1) no saved Wi-Fi -> at boot, 2) WIFI_AP_AFTER_FAILS failed attempts in a row, 3) short BOOT press
#define WIFI_AP_AFTER_FAILS       5
#define WIFI_ATTEMPT_MS           15000   // one connection attempt = begin + this long to succeed
#define WIFI_MANUAL_AP_MS         600000  // BOOT-opened AP closes after 10 min without connected clients
#define BOOT_SHORT_MIN_MS         100     // shorter presses are treated as bounce

// --- Print service ---
// Network printer name announced via mDNS; change freely, does not affect detection or printing
#define PRINTER_NAME     "ESP32_PrintServer"
#define USBIP_PORT              3240        // USB/IP service port (Linux usbip attach connects here)
#define RAW_SOCKET_PORT  9100          // JetDirect / AppSocket port
#define WEB_SERVER_PORT  80
#define MDNS_HOSTNAME    "printserver" // legacy default only: a saved "printserver" is treated as unset (default = lowercase AP SSID)

// --- USB Host ---
#define USB_HOST_TASK_PRIORITY    5
#define USB_HOST_TASK_STACK_SIZE  10240
#define USB_XFER_CHUNK            8192        // Max bytes per single USB bulk transfer
#define USB_XFER_TIMEOUT_MS      30000       // Wait limit per bulk transfer chunk (printer NAKs while busy/feeding paper; leave ample margin)
#define PRINT_CHUNK               16384       // How many bytes to take from TCP each time and hand to USB
#define PRINT_BUFFER_SIZE         (256 * 1024)// PSRAM buffer
#define STATUS_POLL_MS            2000        // IEEE1284 port status polling interval

// --- USB fault self-healing ---
// A printer stuck on a half-finished job keeps NAKing bulk OUT; previously only a power cycle helped. Here the firmware
// tries to recover it by itself: clear endpoint HALT -> send printer-class SOFT_RESET on EP0 -> send
// the "UEL + @PJL EOJ + UEL + PCL reset" closing sequence (see comments in usb_printer.cpp).
#define USB_RECOVER_ENABLED       1       // 1 = enable automatic self-healing
// ⚠️ Must stay 1! When a chunk write fails in sendData() it breaks out of the current job immediately,
// so "2 in a row" can never be reached within the same job - with a threshold of 2,
// the first failing job is always sacrificed, and recovery waits until Windows resends the next job.
#define USB_RECOVER_AFTER         1       // Trigger one self-heal after this many consecutive "transfer without callback" events
#define USB_RECOVER_MAX_PER_JOB   2       // Max self-heals per job (avoid waiting repeatedly on a dead machine)
#define USB_RECOVER_MAX_WAIT_MS   1200    // Wait limit for each self-heal step (keep it short, don't block the task again)
#define USB_RECOVER_RETRY         1       // Whether to retry the just-failed chunk in place after self-healing

// Per-chunk wait limit for small control writes (ESC @ reset, form feed FF).
// Such writes are only 1~2 bytes; if the printer won't even take those, it is dead - waiting 30 s
// is pointless. Before v2.6.2 they shared USB_XFER_TIMEOUT_MS(30s) with payload data,
// so the chain "print fails -> _abortJob() -> _resetPrinter() sends ESC @" could block task()
// for 30+ seconds, during which :9100 neither accepts nor reads data - users perceive it as
// "after an interrupted print it takes ages before you can print again".
#define CTRL_WRITE_TIMEOUT_MS     2000

// --- Bidirectional readback (bulk IN -> TCP) ---
// The printer's status replies (PJL/host-based model queries, paper-out/jam alerts, ink levels) come back from the Bulk IN endpoint.
// Writing them back to TCP as-is lets the Windows port truly enable "bidirectional support"
// and read the real status; it is also a prerequisite for later IPP-over-USB passthrough.
// Very low risk: bulk transfers only use idle bandwidth; when the printer sends nothing this transfer just sits NAKed,
// using no CPU. If a machine misbehaves due to verbose readback, mark it Q_NO_BIDIR in printer_db.
#define ENABLE_BIDIR_PASSTHROUGH  1
#define USB_RX_BUFFER_SIZE        (4 * 1024)  // IN endpoint readback ring buffer
// How often to retry after the IN readback stream is interrupted by STALL/CRC.
// Retrying is mandatory: on EJL 1284.4 models (Epson 1390) the printer returns an ACK for every packet received;
// host doesn't read -> printer ACK buffer fills up -> it NAKs bulk OUT -> job hangs.
// Large color jobs on the 1390 failed exactly this way in testing (the readback channel was once permanently disabled).
#define IN_STREAM_RETRY_MS        3000

// --- Fast-fail protection when the printer "doesn't answer" ---
// When the printer refuses data (out of toner, paper jam, firmware hang), a single bulk transfer hangs until
// USB_XFER_TIMEOUT_MS(30s) times out, and that wait blocks the whole loop():
// web page, API and OTA all stop responding. The Windows spooler keeps retrying the failed job,
// so the board gets locked up permanently - exactly the "customer has a problem and can't open the admin page" scenario.
// After reaching the consecutive-timeout limit, enter a cooldown: new jobs fail immediately instead of waiting,
// keeping the web page and API usable; attempts resume automatically when the cooldown ends.
#define USB_STALL_MAX_TIMEOUTS    3       // Consecutive transfers without callback before the printer is deemed lost
#define USB_STALL_COOLDOWN_MS     15000   // Cooldown duration (ms)

// Before each new print job, send ESC @ to reset the printer, clearing the state machine left over from the previous
// (possibly interrupted) job, so half-sent raster data doesn't corrupt the next print and cause misalignment.
// Note: for printers like HP that use a @PJL stream, forcing ESC @ at the job start breaks PJL parsing,
// so the HP accepts the data but gets stuck at "Printing document" without feeding paper. HP users set 0.
// This is **only the global default when the model is not in the database**; for models registered in printer_db.cpp
// the database's Q_WANT_ESC_RESET / Q_NO_ESC_RESET takes precedence (HP is already set to disabled there).
#define JOB_RESET_ON_CONNECT      0
// After each job is forwarded successfully, send an extra form feed (FF=0x0C) before closing the connection.
//
// ⚠️ Since v2.6.5 **off by default** (0 = don't append).
//   Reason: classic print servers on the market (D-Link DPR-2000 etc.) manage to "universally support
//   all printers" precisely by **not adding a single byte**. We used to append FF by default, reasoning
//   "for most printers an extra FF at worst feeds one blank sheet, harmless" - but for models like the Epson 1390
//   that have their own complete closing protocol (JE BC=1 00 + ESC 00 00 00), a bare FF inserted after the driver's
//   closing sequence is exactly "start a new page after the job ended"; users observed this as
//   **color photos coming out as blank paper**.
//   Data from the driver carries its own end markers (%%EOF / UEL / @PJL EOJ / JE BC=1 00 / ESC 00 00 00);
//   the firmware appending one on its own is far more likely to break things than to "rescue" them.
//   Models that really need an FF should be registered explicitly in printer_db.cpp with Q_WANT_FORMFEED or Q_TAIL_FF.
#define JOB_APPEND_FORMFEED       0

// --- Job timeout protection (fixes "printing breaks, must reboot") ---
// Any connection that connects but neither sends data nor disconnects (Windows port bidirectional probing,
// half-open connections left by cancelled print jobs, etc.) keeps _currentJob active forever,
// after which all prints are rejected as "printer busy" with no self-recovery - only a board reboot helps.
// The two timeouts below let the firmware self-heal without rebooting.
#define JOB_NODATA_TIMEOUT_MS     15000   // No data received at all since connecting -> treat as empty connection, disconnect quickly
// RAW 9100 has no job length field. After sending the data Windows waits for the server to close, while old firmware waited
// for Windows to close first; both waited ~60 s and the queue kept showing "Printing". Once all received data has been sent,
// 1.5 s of continuous TCP silence means the job is fully sent, and the server closes the connection itself.
#define JOB_DATA_IDLE_END_MS       1500
// After sending FIN, how long to wait before stop() actually releases the fd.
// lwIP must be given time to queue the FIN and flush it out - calling stop() right away makes
// lwIP abort directly while "unsent data remains" (sending RST instead of FIN),
// and the client never sees the end-of-job signal (v2.6.3 tested: 200ms is enough, don't set 0).
#define FIN_RELEASE_MS             200
#define JOB_IDLE_TIMEOUT_MS       60000   // Final fallback for truly abnormal connections
#define JOB_TX_STALL_MS           120000  // No byte successfully sent during the job for this long -> printer lost, abandon this job.
                                          // Purpose: when the printer NAKs we abort the job, and the client (Windows spooler)
                                          // keeps retrying, each retry holding the only connection slot for several seconds; this gate guarantees
                                          // the channel is always released to later clients, so no "one PC hogs the print server to death".
#define JOB_MAX_DURATION_MS       600000  // Max time a single job may occupy the channel (10 minutes).
                                          // Normal printing is always far below this; anything exceeding it must be an abnormal client and must be reclaimed.
                                          // Must be greater than USB_XFER_TIMEOUT_MS(30000):
                                          // when the printer is busy one bulk transfer may block for nearly 30s,
                                          // a timeout set too small would misjudge normal printing as idle and cut it off.
// IEEE1284 port status query (class request) is purely optional info; raw printing doesn't need it at all.
// Many GDI / host-based printers (e.g. Epson 1390) NAK it for a long time, and in this IDF version
// usb_transfer_t::timeout_ms has no effect and EP0 has no cancel API, leaving a permanently hanging transfer. So off by default; set 1 if needed.
#define ENABLE_PORT_STATUS_POLL   0

// --- Test page ---
// ESC/P family (Epson, most dot-matrix) set 1: sends ESC @ to reset the printer before the test page
// PCL / PostScript / thermal receipt printers change to 0, otherwise garbage may print
// HP users set 0 (avoid ESC @ at the start of the test page too)
#define TESTPAGE_PREPEND_ESC_RESET   0

// --- Status LED: on-board WS2812 (DevKitC-1 v1.0 / N16R8 clones: GPIO48; DevKitC-1 v1.1: GPIO38) ---
#define LED_PIN          48
#define LED_BRIGHTNESS   20      // 0-255 per channel at full colour

// --- Serial log ---
#define HB_INTERVAL_MS   60000   // [HB] status line interval; 0 = off

// --- OTA ---
#define OTA_HOSTNAME  "printserver"
#define OTA_PORT      3232

// --- Watchdog ---
#define WDT_TIMEOUT_SEC   60

// ============================================================
//  Web admin authentication (v2.5.0)
//  In earlier versions anyone opening the admin page could change WiFi, flash firmware, reboot the device - deployed at a customer
//  site that means "anyone can change it". Now all write operations require login.
//  Password stored in NVS as SHA-256(salt + password), never plaintext; salt is randomly generated.
// ============================================================
#define AUTH_ENABLED             1
#define AUTH_DEFAULT_USER        "admin"
#define AUTH_DEFAULT_PASS        "admin"   // Factory default; change is forced after login
#define AUTH_PASS_MIN_LEN        4
#define AUTH_PASS_MAX_LEN        32
#define AUTH_TOKEN_BYTES         16        // Session token length -> 32 hex chars
#define AUTH_SESSION_TIMEOUT_MS  (2 * 3600 * 1000UL)  // Inactivity time before expiry
#define AUTH_MAX_SESSIONS        6         // Max concurrent sessions (enough for web/phone open at once)
#define AUTH_MAX_FAILS           5         // Consecutive failures before lockout starts
#define AUTH_LOCKOUT_BASE_MS     30000     // First lockout 30 seconds
#define AUTH_LOCKOUT_MAX_MS      (30 * 60 * 1000UL)   // Lockout duration cap 30 minutes
#define AUTH_SESSION_COOKIE      "PSID"

// Forgot-password rescue: hold the BOOT key (GPIO0) for 10 seconds to clear the admin password.
// Must be held continuously; random glitches on a floating pin can't trigger it. Boards without a physical button set -1 to disable.
#define AUTH_FACTORY_RESET_PIN   0
#define AUTH_FACTORY_HOLD_MS     10000

// --- NVS key names ---
#define NVS_NAMESPACE     "printsvr"
#define NVS_KEY_SSID      "wifi_ssid"
#define NVS_KEY_PASS      "wifi_pass"
#define NVS_KEY_HOSTNAME  "hostname"
#define NVS_KEY_ADM_USER  "adm_user"
#define NVS_KEY_ADM_SALT  "adm_salt"
#define NVS_KEY_ADM_HASH  "adm_hash"
#define NVS_KEY_AP_PASS   "ap_pass"
#define NVS_KEY_IP_STATIC "ip_static"  // 1 = static IPv4 on the Wi-Fi client link
#define NVS_KEY_IP_ADDR   "ip_addr"
#define NVS_KEY_IP_MASK   "ip_mask"
#define NVS_KEY_IP_GW     "ip_gw"
#define NVS_KEY_IP_DNS1   "ip_dns1"
#define NVS_KEY_IP_DNS2   "ip_dns2"
#define NVS_KEY_ADM_OTA   "adm_ota"   // unsalted SHA-256 of the admin password, for espota (ArduinoOTA)
#define NVS_KEY_ADM_SET   "adm_set"   // 1 = user has changed the password (no longer factory default)

// ============================================================
//  v2.5.0: stability rework
// ============================================================

// --- Print service as a standalone FreeRTOS task ---
// Previously PrintServer::task() ran directly in loop(). When the printer refuses data, one USB bulk
// transfer blocks for 30 seconds, and loop() stalls completely - web page won't open, API unresponsive,
// OTA can't be pushed, while the Windows spooler keeps retrying; the board is effectively locked up forever.
// Now the print service runs in its own task/core, so even if it hangs the admin UI is unaffected.
#define PRINT_TASK_CORE         0      // Separate from loop() (runs on core1), truly parallel
#define PRINT_TASK_PRIORITY     2
#define PRINT_TASK_STACK_SIZE   8192
#define PRINT_TASK_DELAY_MS     1

// --- WiFi anti-jitter (dedicated handling of "network jitter") ---
// 1) Disable modem sleep: the single most important item for a print server.
//    The default power-save mode makes WiFi sleep periodically for tens of ms; TCP latency jitter can reach hundreds of ms,
//    print jobs stutter visibly and drop occasionally; on Windows it shows as "print fails halfway".
#define WIFI_DISABLE_SLEEP        1
// 2) Three-level reconnect: first reconnect(); after repeated failures full re-association; long offline restarts the WiFi driver.
#define WIFI_RETRY_MIN_MS         5000    // First reconnect interval
#define WIFI_RETRY_MAX_MS         60000   // Backoff cap
#define WIFI_REASSOC_AFTER        3       // After this many consecutive failures switch to full re-association
#define WIFI_DRIVER_RESET_AFTER   8       // After this many more failures do a WiFi.mode-level reset
// 3) Long time unable to connect -> auto-start fallback AP so the device never goes fully dark (the only rescue when
//    "forgot the router password / router SSID changed / device moved too far").

// In provisioning AP mode: if a WiFi is saved, try connecting in the background this often (only when no phone is on the hotspot),
// fixing "after a power outage the router boots slower than the board -> board stuck in provisioning AP forever".
#define WIFI_AP_SETUP_RETRY_MS    60000
// Web provisioning: max wait for a single connection attempt
#define WIFI_CONNECT_TIMEOUT_MS   20000
// How long to keep the hotspot after joining the new WiFi (so the phone can see the result / new IP)
#define WIFI_AP_LINGER_MS         120000
// Per-channel dwell (ms) when scanning with the hotspot on. Shorter = fewer hotspot drops; default 300ms x 13 channels ~ 4s kicks the phone off
#define WIFI_SCAN_DWELL_AP_MS     120
#define WIFI_SCAN_DWELL_STA_MS    300
// 4) Link quality sampling
#define WIFI_RSSI_SAMPLE_MS       2000
#define WIFI_RSSI_HISTORY         30      // How many samples to keep (about 1 minute)

// --- Memory self-healing ---
// Long-running heap fragmentation turns occasional allocation failures into permanent faults.
// If the heap stays below the threshold for long and no job is running, auto-reboot (far cheaper than resetting the printer).
#define HEAP_GUARD_ENABLE         1
#define HEAP_GUARD_MIN_KB         24      // Start timing below this value
#define HEAP_GUARD_HOLD_MS        30000   // Only actually reboot after it persists this long

#endif // CONFIG_H
