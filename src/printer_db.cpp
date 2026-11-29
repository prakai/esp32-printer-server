#include "printer_db.h"

// ============================================================
//  Tested model table
//
//  Rule for entries: **only add entries backed by real testing**. Do not tag flags on models without evidence;
//  letting them use the global defaults in config.h is safer than a wrong configuration.
//
//  Fields: VID, PID, fallback model name, behavior quirk bits
// ============================================================
static const PrinterProfile PROFILES[] = {
  // ---- EPSON ------------------------------------------------------------
  // Stylus Photo 1390: NAKs all control requests from the ESP32 USB Host for a long time,
  // and in this IDF version usb_transfer_t::timeout_ms has no effect and EP0 has no cancel API,
  // so once sent it hangs forever. Enumeration/identification must skip all control transfers; the model name comes from this table.
  //
  // v2.6.4 key fix (based on a 192.168.11.205 observed snapshot, user reported "color photos come out as blank paper"):
  //   headHex = "00 00 00 1B 01 40 45 4A 4C 20 31 32 38 34 2E 34 0A ..."
  //     -> \x00\x00\x00 + ESC 01 @EJL 1284.4 LF  -- Epson's "magic command",
  //       which makes the printer **exit** 1284.4 packet mode and return to a normal ESC/P2 data stream.
  //       (Epson official docs: "Exit Packet Mode", sent once at job start; repeating it is harmless.)
  //   tailHex = "52 08 00 00 52 45 4D 4F 54 45 31 ... 4A 45 01 00 00 1B 00 00 00"
  //     -> "REMOTE1"(enter ESC/P2 Remote Mode) + "JE BC=1 00"(flush printer buffer)
  //       + ESC 00 00 00(exit Remote Mode)  -- **the complete finish sequence sent by the driver itself**.
  //
  //   So the firmware must not add a single byte:
  //     · previously Q_WANT_ESC_RESET inserted ESC @ at job start -> landing in the middle of the magic command,
  //       breaking Epson's state machine initialization (especially obvious for large jobs like color photos).
  //     · previously Q_TAIL_FF inserted a bare FF at job end -> the driver had already finished with "JE BC=1 00",
  //       so inserting FF **opens another page after the job ended** -> exactly the observed "paper comes out,
  //       with nothing on it". Also a bare FF in the middle of an ESC/P2 command stream is treated as print data.
  //   -> Changed uniformly to Q_PASSTHROUGH: the firmware only does byte-level transparent forwarding.
  //
  //   Also noting a pitfall hit along the way: v2.6.2 added a force soft reset to self-healing (bypassing Q_NO_CTRL),
  //   and the 1390 never responded, leaking one transfer each time -- observed
  //   leakedXfers=85 exactly equal to recover=85, breaking the USB driver queue,
  //   the device re-enumerating repeatedly (enumCount 1->7), and large color jobs failing massively. Reverted in v2.6.4.
  //
  // v2.9.6 fix (user reproduced: "single page ejects blank + multi-page misaligned garbage"):
  //   on the 1390 _recoverLocked() is **purely destructive** --
  //     clsOk   always false (Q_NO_CTRL blocks the EP0 soft reset)
  //     injectOk always false (Q_PASSTHROUGH blocks the PJL/PCL finish sequence)
  //   all that actually runs is usb_host_endpoint_halt + flush(_epOut),
  //   which drops queued/in-flight data outright, then the function returns false (never recovered once).
  //   Dropping that segment desynchronizes the EJL 1284.4 framing:
  //     · single page -> part of the page raster is cut, the printer cannot assemble the "JE BC=1 00" finish context -> blank sheet ejected
  //     · multi-page -> each interruption leaves a data gap, misalignment grows further on -> shifted lines / garbage
  //   Since it only punches holes in the stream and never helps, disable self-healing outright:
  //   better to let this job fail and be reprinted than to corrupt the data stream. Same root as the v2.5.9 handling for HP.
  //   Also add Q_NO_ZLP: USB_XFER_CHUNK(8192) is always a multiple of the endpoint packet size (64/512),
  //   so per sendData() logic a zero-length packet would be added every 8KB; for pure passthrough models even "transfer boundaries"
  //   should not be created by the firmware -- the driver's own packet stream already describes everything.
  {0x04B8, 0x0007, "Epson Stylus Photo 1390",
   Q_NO_CTRL | Q_PASSTHROUGH | Q_NO_FAIL_RECOVER | Q_NO_ZLP},
  {0x04B8, 0x0005, "Epson Stylus Photo 1390",
   Q_NO_CTRL | Q_PASSTHROUGH | Q_NO_FAIL_RECOVER | Q_NO_ZLP},

  // ---- HP ---------------------------------------------------------------
  // 03F0:622A (with HP LaserJet MFP M129-M134 PCLm-S driver) observed:
  // - ESC @ at job start disrupts @PJL parsing; it accepts all data but prints nothing -> Q_NO_ESC_RESET
  // - ⚠️ **never add FF** at job end (Q_TAIL_NONE). v2.3.2 added Q_WANT_FORMFEED to fix "last page stuck in buffer",
  //   but a PCLm stream carries its own `%%EOF` finish at the tail; the added bare FF effectively
  //   opens a new page after the job ended but never supplies data -- the printer stays at "Printing",
  //   later jobs cannot get in, only a manual power cycle helps. This pitfall was only located in 2.5.6; do not change it back.
  {0x03F0, 0x622A, "HP DeskJet / LaserJet",
   Q_NO_ESC_RESET | Q_TAIL_NONE | Q_NO_FAIL_RECOVER},

  // HP vendor-level behavior. Linux ipp-usb source code explicitly documents: some HP MFPs'
  // IPP-over-USB uses a **non-standard** interface combination 255/9/1 (LaserJet MFP M426fdn,
  // ColorLaserJet MFP M278-M281, etc.). If the firmware only accepts the standard printer class 0x07,
  // these genuine printers get rejected on the spot -- "not a printer".
  // ⚠️ Q_NO_BIDIR: HP started rejecting data family-wide after v2.4.0 introduced "persistent Bulk IN read-back"
  //    (03F0:622A observed: every first send gives `USB transfer failed status=0`, no callback within 30 s).
  //    Symptom: not a single byte of the print job gets into the printer. Suspect these host-based/GDI models have tiny firmware buffers,
  //    and a constantly pending IN request stalls them. Disable read-back family-wide for now to keep "printing works", then screen model by model.
  {0x03F0, PID_ANY, nullptr, Q_NO_ESC_RESET | Q_VENDOR_IFACE | Q_NO_BIDIR},

  // ---- Brother ----------------------------------------------------------
  {0x04F9, PID_ANY, nullptr, 0},

  // ---- Canon ------------------------------------------------------------
  // Most Canon models respond to Device ID and need no special handling; the vendor-level fallback is only used to
  // allow trying the vendor-specific bulk interface when the standard printer class interface is missing.
  // Q_NO_TEXT_TESTPAGE: Canon USB printers are PIXMA/MAXIFY (IJ raster) or LBP (UFR II / CAPT), all host-based;
  // none prints raw ASCII, so the built-in text test page would silently do nothing (seen on G3031).
  {0x04A9, PID_ANY, nullptr, Q_VENDOR_IFACE | Q_NO_TEXT_TESTPAGE},

  // ---- Samsung / Kyocera / Xerox / Lexmark / OKI / Dell / Ricoh ---------
  {0x04E8, PID_ANY, nullptr, 0},
  {0x0482, PID_ANY, nullptr, 0},
  {0x0924, PID_ANY, nullptr, 0},
  {0x043D, PID_ANY, nullptr, 0},
  {0x0390, PID_ANY, nullptr, 0},
  {0x413C, PID_ANY, nullptr, 0},
  {0x05CA, PID_ANY, nullptr, 0},

  // ---- Thermal receipt / label printers -------------------------------------------------
  // Most receipt printers are unidirectional or only return ACK; read-back is of little value and some firmware keeps emitting status packets.
  {0x0A5F, PID_ANY, nullptr, 0},   // Zebra
  {0x1203, PID_ANY, nullptr, 0},   // TSC
  {0x0519, PID_ANY, nullptr, 0},   // Star
  {0x1FC9, PID_ANY, nullptr, 0},   // Gprinter
  {0x1A86, PID_ANY, nullptr, 0},   // QinHeng
};
static const size_t PROFILES_N = sizeof(PROFILES) / sizeof(PROFILES[0]);

// Known printer vendors (manufacturer fallback when Device ID cannot be read, also the credential for "may take over the vendor-specific interface")
struct VidEntry { uint16_t vid; const char* name; };
static const VidEntry VID_TABLE[] = {
  {0x04B8, "EPSON"},   {0x04F9, "Brother"},  {0x03F0, "HP"},
  {0x04A9, "Canon"},   {0x413C, "Dell"},     {0x04E8, "Samsung"},
  {0x043D, "Lexmark"}, {0x0924, "Xerox"},    {0x0482, "Kyocera"},
  {0x05CA, "Ricoh"},   {0x06A3, "Konica Minolta"}, {0x0390, "OKI"},
  {0x04DA, "Panasonic"}, {0x0930, "Toshiba"}, {0x04DD, "Sharp"},
  {0x0A5F, "Zebra"},   {0x1203, "TSC"},      {0x0519, "Star"},
  {0x1A86, "QinHeng"}, {0x1FC9, "Gprinter"}, {0x0483, "STMicro"},
  {0x17EF, "Lenovo"},  {0x04C5, "Fujitsu"},
};
static const size_t VID_TABLE_N = sizeof(VID_TABLE) / sizeof(VID_TABLE[0]);

// ---------------------------------------------------------------------------
bool printerFlags(uint16_t vid, uint16_t pid, uint16_t* flagsOut) {
  uint16_t f = 0;
  bool found = false;
  for (size_t i = 0; i < PROFILES_N; i++) {
    if (PROFILES[i].vid != vid) continue;
    if (PROFILES[i].pid == pid || PROFILES[i].pid == PID_ANY) {
      f |= PROFILES[i].flags;
      found = true;
    }
  }
  if (flagsOut) *flagsOut = found ? f : 0;
  return found;
}

const char* printerProfileName(uint16_t vid, uint16_t pid) {
  for (size_t i = 0; i < PROFILES_N; i++) {
    if (PROFILES[i].vid == vid && PROFILES[i].pid == pid && PROFILES[i].name) {
      return PROFILES[i].name;
    }
  }
  return nullptr;
}

bool printerTestFlag(uint16_t vid, uint16_t pid, uint16_t flag, bool defaultValue) {
  uint16_t f = 0;
  if (!printerFlags(vid, pid, &f)) return defaultValue;
  return (f & flag) != 0;
}

bool printerTriFlag(uint16_t vid, uint16_t pid,
                    uint16_t onFlag, uint16_t offFlag, bool defaultValue) {
  uint16_t f = 0;
  if (!printerFlags(vid, pid, &f)) return defaultValue;
  if (f & onFlag)  return true;
  if (f & offFlag) return false;
  return defaultValue;
}

bool isKnownPrinterVendor(uint16_t vid) {
  for (size_t i = 0; i < VID_TABLE_N; i++)
    if (VID_TABLE[i].vid == vid) return true;
  return false;
}

const char* guessVendorName(uint16_t vid) {
  for (size_t i = 0; i < VID_TABLE_N; i++)
    if (VID_TABLE[i].vid == vid) return VID_TABLE[i].name;
  return nullptr;
}
