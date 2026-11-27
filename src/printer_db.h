#ifndef PRINTER_DB_H
#define PRINTER_DB_H

// ============================================================
//  Model behavior quirk database (core of generic commercial compatibility)
//
//  Why it is needed:
//    The firmware "transparently forwards" print data and does not need to understand any page description language,
//    so PCL / PS / ESC-POS / GDI (host-based) all print naturally. What really decides
//    "whether a printer works, and works well" is never the print language, but some
//    bad habits at the USB layer, for example:
//      · NAKing all control transfers for a long time (Epson 1390) -> cannot send Device ID
//      · getting stuck with no paper output when ESC @ is stuffed at job start (HP @PJL streams)
//      · last page stuck in the buffer, needing a trailing FF to feed paper (most HP DeskJets)
//      · exposing not a standard printer class interface at all, but a vendor-specific one (some HP MFPs)
//
//  These bad habits cannot be inferred from descriptors and can only be accumulated by testing devices one by one -- that is this table,
//  and also the hardest part of this solution to copy: the code can be open source, the real-device tuning database cannot.
//
//  Usage: if not found, fall back to the global defaults in config.h.
//  Q_WANT_* means "enable even if globally off by default", Q_NO_* means "disable even if globally on by default",
//  and if neither is set the global default applies.
// ============================================================

#include <stdint.h>
#include <stddef.h>

// --- Behavior quirk bits ---
#define Q_WANT_ESC_RESET   0x0001u  // send ESC @ at job start (most ESC/P Epson, dot-matrix printers)
#define Q_NO_ESC_RESET     0x0002u  // never send ESC @ (HP and other @PJL stream models)
#define Q_WANT_FORMFEED    0x0004u  // add FF at job end to feed paper
#define Q_NO_FORMFEED      0x0008u  // do not add FF (on some printers FF feeds a blank sheet)
#define Q_NO_CTRL          0x0010u  // does not answer control transfers at all: no Device ID / string descriptors / port status
#define Q_NO_ZLP           0x0020u  // do not add zero-length packets (a very few old printers treat ZLP as an error)
#define Q_VENDOR_IFACE     0x0040u  // allow taking over the vendor-specific (0xFF) bulk interface
#define Q_NO_BIDIR         0x0080u  // do not read back bulk IN (some printers keep emitting meaningless read-back data)
#define Q_IPP_OVER_USB     0x0100u  // known IPP-over-USB device (even if the descriptor is not the standard 7/1/4)
#define Q_NO_FAIL_RECOVER  0x0200u  // do not attempt failure self-healing (a very few models are killed by the finish sequence; disable once confirmed)
#define Q_PASSTHROUGH      0x2000u  // **pure passthrough**: the firmware must not stuff a single byte into the printer
//   For high-precision models with their own complete finish protocol (observed: Epson 1390).
//   When enabled the firmware strictly does "forward exactly the bytes the PC sends", appending nothing:
//     · no ESC @ at job start
//     · no FF, UEL or @PJL EOJ at job end
//     · no ESC @ on the error path either
//     · self-healing only clears endpoint HALT, never injects control sequences
//   Why needed: the Epson 1390 uses EJL 1284.4 / ESC/P2 Remote Mode,
//   and the driver **itself** sends the complete finish sequence (observed tail = "REMOTE1" + "JE BC=1 00" + ESC 00 00 00);
//   if the firmware adds a bare FF, an extra blank sheet is ejected after the job ends,
//   and a bare FF in the middle of the 1284.4 packet stream breaks the frame structure.

// --- Job finish policy (v2.5.7) ---------------------------------------------
// Whether "to append something" after a job depends on the print language; one size does not fit all:
//   Self-describing formats (PCLm/PDF, PostScript, PJL+PCL) -- the driver finishes itself; appending anything
//     starts another job after the job ended, and the printer waits forever for the next page (HP M129-M134 observed:
//     one bare FF leaves it at "Printing" permanently, recoverable only by power cycle).
//   Stream formats (ESC/P, ESC/POS, old GDI raw streams) -- often have no finish marker and need a trailing FF to feed paper.
// Neither set = Q_TAIL_AUTO: decide automatically from the job's tail bytes (safe fallback, recommended).
#define Q_TAIL_NONE        0x0400u  // append **nothing** at job end (PCLm/PDF, PS, PJL family)
#define Q_TAIL_FF          0x0800u  // **unconditionally add FF** at job end (ESC/P, ESC/POS)

// Host-based models (PCLm / PCL3GUI / GDI etc.) do not accept plain text: when the firmware's built-in text test page is sent,
// they accept the bytes but neither render nor end the job, the panel stays stuck at "Printing" and needs a manual power cycle.
// Such devices must have the text test page disabled (not clickable on the web page); verify the link only with real Windows driver jobs.
#define Q_NO_TEXT_TESTPAGE 0x1000u  // disable the firmware's built-in plain-text test page

#define PID_ANY            0xFFFFu  // PID wildcard: this row applies to all products of the vendor

struct PrinterProfile {
  uint16_t    vid;
  uint16_t    pid;
  const char* name;    // fallback model name for exact matches; nullptr for wildcard rows
  uint16_t    flags;
};

// Get the merged quirk bits for a VID:PID (exact entry | vendor wildcard entry).
// Returns true for "info found", false for "this device is not in the data".
bool      printerFlags(uint16_t vid, uint16_t pid, uint16_t* flagsOut);

// Fallback model name for an exact match, or nullptr if none
const char* printerProfileName(uint16_t vid, uint16_t pid);

// Single behavior bit query: returns defaultValue when the device is not found
bool      printerTestFlag(uint16_t vid, uint16_t pid, uint16_t flag, bool defaultValue);

// Tri-state query: Q_WANT_* forces on, Q_NO_* forces off, neither set uses defaultValue
bool      printerTriFlag(uint16_t vid, uint16_t pid,
                         uint16_t onFlag, uint16_t offFlag, bool defaultValue);

// Is this a known printer vendor (decides whether to risk taking over the vendor-specific interface)
bool      isKnownPrinterVendor(uint16_t vid);
const char* guessVendorName(uint16_t vid);

#endif // PRINTER_DB_H
