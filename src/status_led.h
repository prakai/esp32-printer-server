#ifndef STATUS_LED_H
#define STATUS_LED_H
// WS2812 status LED patterns. ledPatOn() is pure (unit-tested on the host);
// the Arduino part drives the LED with the core's rgbLedWrite() (RMT).
#include <stdint.h>

enum LedPat : uint8_t { PAT_OFF, PAT_STEADY, PAT_BEACON5, PAT_DOUBLE3, PAT_LONG1, PAT_FAST };

// Is the LED lit at time `ms` for pattern `p`?
inline bool ledPatOn(LedPat p, uint32_t ms) {
  switch (p) {
    case PAT_STEADY:   return true;
    case PAT_BEACON5: return (ms % 5000) < 80;                        // short blink every 5 s
    case PAT_DOUBLE3: { uint32_t t = ms % 3000; return t < 80 || (t >= 200 && t < 280); } // double blink every 3 s
    case PAT_LONG1:    return (ms % 2000) < 1000;                      // 1 s on / 1 s off
    case PAT_FAST:     return (ms % 200) < 100;                        // 5 Hz flash
    default:           return false;
  }
}

#ifdef ARDUINO
#include <Arduino.h>
#include "config.h"

struct LedColor { uint8_t r, g, b; };
static const LedColor LED_WHITE  = {LED_BRIGHTNESS, LED_BRIGHTNESS, LED_BRIGHTNESS};
static const LedColor LED_RED    = {LED_BRIGHTNESS, 0, 0};
static const LedColor LED_YELLOW = {LED_BRIGHTNESS, LED_BRIGHTNESS * 6 / 10, 0};
static const LedColor LED_BLUE   = {0, 0, LED_BRIGHTNESS};
static const LedColor LED_GREEN  = {0, LED_BRIGHTNESS, 0};

inline int32_t& ledLast() { static int32_t v = -1; return v; }   // packed RGB last written

// Write immediately (used when loop() is about to block, e.g. OTA).
inline void ledSet(LedColor c) { ledLast() = -1; rgbLedWrite(LED_PIN, c.r, c.g, c.b); }

// Call from loop(). printerState: PrinterState value (0 disconnected, 1 init, 2 ready, 3 busy, 4 error).
// bootHold: 0 not pressed, 1 holding BOOT, 2 reset armed (Auth::bootHold()).
inline void ledTick(uint8_t bootHold, bool ota, int printerState, bool netOnline, bool printing) {
  LedColor c = {0, 0, 0};
  LedPat p = PAT_OFF;
  {
    if (bootHold == 2)          { c = LED_RED;    p = PAT_FAST; }
    else if (bootHold == 1)     { c = LED_WHITE;  p = PAT_LONG1; }
    else if (ota)               { c = LED_WHITE;  p = PAT_STEADY; }
    else if (printerState == 4) { c = LED_RED;    p = PAT_STEADY; }
    else if (printerState < 2)  { c = LED_RED;    p = PAT_BEACON5; }
    else if (!netOnline)        { c = LED_YELLOW; p = PAT_DOUBLE3; }
    else if (printing)          { c = LED_BLUE;   p = PAT_LONG1; }
    else                        { c = LED_GREEN;  p = PAT_BEACON5; }
  }
  if (!ledPatOn(p, millis())) c = {0, 0, 0};
  int32_t packed = ((int32_t)c.r << 16) | (c.g << 8) | c.b;
  if (packed == ledLast()) return;
  ledLast() = packed;
  rgbLedWrite(LED_PIN, c.r, c.g, c.b);
}
#endif // ARDUINO

#endif // STATUS_LED_H
