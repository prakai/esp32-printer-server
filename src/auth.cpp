#include "auth.h"
#include "config.h"

#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/sha256.h>

extern volatile bool g_bootShortPress;   // defined in main.cpp

// ---------------------------------------------------------------
static void toHex(const uint8_t* in, size_t len, String& out) {
  static const char* HX = "0123456789abcdef";
  out.reserve(out.length() + len * 2);
  for (size_t i = 0; i < len; i++) {
    out += (char)HX[(in[i] >> 4) & 0x0F];
    out += (char)HX[in[i] & 0x0F];
  }
}

String Auth::_randomHex(size_t bytes) {
  String s;
  for (size_t i = 0; i < bytes; i++) {
    uint8_t v = (uint8_t)(esp_random() & 0xFF);
    toHex(&v, 1, s);
  }
  return s;
}

String Auth::_hashPassword(const String& plain) const {
  // SHA-256(salt + "|" + plaintext). Salting ensures that even if two devices share a password,
  // their NVS hashes differ, preventing attacks like "copy another device's hash over".
  String in = _saltHex;
  in += "|";
  in += plain;

  uint8_t out[32];
  mbedtls_sha256((const unsigned char*)in.c_str(), in.length(), out, 0);

  String h;
  toHex(out, 32, h);
  return h;
}

// Unsalted SHA-256 hex, the form ArduinoOTA::setPasswordHash() expects (espota protocol, not our choice).
void Auth::_setOtaHash(const String& plain) {
  uint8_t out[32];
  mbedtls_sha256((const unsigned char*)plain.c_str(), plain.length(), out, 0);
  String h;
  toHex(out, 32, h);
  if (h == _otaHash) return;
  _otaHash = h;
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  p.putString(NVS_KEY_ADM_OTA, _otaHash);
  p.end();
}

// ---------------------------------------------------------------
void Auth::begin() {
  memset(_sessions, 0, sizeof(_sessions));
  _activeSessions = 0;
  _failCount      = 0;
  _lockUntilMs    = 0;
  _lockDurationMs = AUTH_LOCKOUT_BASE_MS;
  _holdStartMs    = 0;
  _customPass     = false;

  _loadOrCreate();

#if AUTH_FACTORY_RESET_PIN >= 0
  pinMode(AUTH_FACTORY_RESET_PIN, INPUT_PULLUP);
#endif

  Serial.printf("[Auth] Admin account '%s', password %s\n",
                _user.c_str(), _customPass ? "customized" : "still factory default (please change it soon)");
}

void Auth::_loadOrCreate() {
  Preferences p;
  p.begin(NVS_NAMESPACE, true);   // read-only
  _user       = p.getString(NVS_KEY_ADM_USER, AUTH_DEFAULT_USER);
  _saltHex    = p.getString(NVS_KEY_ADM_SALT, "");
  _hashHex    = p.getString(NVS_KEY_ADM_HASH, "");
  _customPass = p.getUInt(NVS_KEY_ADM_SET, 0) != 0;
  _otaHash    = p.getString(NVS_KEY_ADM_OTA, "");
  p.end();

  if (_user.length() == 0) _user = AUTH_DEFAULT_USER;

  if (_saltHex.length() == 0 || _hashHex.length() == 0) {
    _saltHex    = _randomHex(16);
    _hashHex    = _hashPassword(AUTH_DEFAULT_PASS);
    _customPass = false;
    _save();
    Serial.println("[Auth] Admin credentials not found, wrote factory default account/password");
  }
}

void Auth::_save() {
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  p.putString(NVS_KEY_ADM_USER, _user);
  p.putString(NVS_KEY_ADM_SALT, _saltHex);
  p.putString(NVS_KEY_ADM_HASH, _hashHex);
  p.putUInt(NVS_KEY_ADM_SET, _customPass ? 1 : 0);
  p.end();
}

// ---------------------------------------------------------------
bool Auth::isLockedOut() const { return lockoutRemainingMs() > 0; }

unsigned long Auth::lockoutRemainingMs() const {
  if (_lockUntilMs == 0) return 0;
  long rem = (long)(_lockUntilMs - millis());
  return rem > 0 ? (unsigned long)rem : 0;
}

void Auth::_registerFail(String& errOut) {
  _failCount++;
  unsigned long remain = 0;
  if (_failCount >= AUTH_MAX_FAILS) {
    _lockUntilMs = millis() + _lockDurationMs;
    remain = _lockDurationMs;
    // Double the lockout time, up to the cap
    if (_lockDurationMs < AUTH_LOCKOUT_MAX_MS) {
      _lockDurationMs = _lockDurationMs * 2;
      if (_lockDurationMs > AUTH_LOCKOUT_MAX_MS) _lockDurationMs = AUTH_LOCKOUT_MAX_MS;
    }
  }
  Serial.printf("[Auth] Login failed %u time(s)%s\n", (unsigned)_failCount,
                remain ? "(locked out)" : "");
  if (remain) {
    errOut = "Too many failed attempts, try again in " + String(remain / 1000) + " s";
  } else {
    errOut = "Wrong username or password (" + String(AUTH_MAX_FAILS - _failCount) + " attempts left)";
  }
}

String Auth::_issueToken() {
  _expireSessions();

  int slot = -1;
  for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
    if (!_sessions[i].used) { slot = i; break; }
  }

  if (slot < 0) {
    // Slots full: evict the session "idle the longest" instead of rejecting the login.
    //
    // Why this is required: sessions can only be logged out actively by "holding the token"; without a token no slot frees up.
    // Once the cap is reached (multi-device logins / repeated refreshes / forgotten browser tabs), the admin
    // can't log in even with the correct password and has no way out - only waiting for session timeout or a power cycle.
    // For a device sold to users and placed in a wiring closet that is fatal. Better to bump someone else's session
    // than lock the owner out.
    unsigned long now    = millis();
    unsigned long oldest = 0;
    for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
      unsigned long age = now - _sessions[i].lastSeen;
      if (age >= oldest) { oldest = age; slot = i; }
    }
    Serial.printf("[Auth] Session table full, evicting oldest session (idle %lus)\n", oldest / 1000);
    if (_activeSessions) _activeSessions--;
  }

  String t = _randomHex(AUTH_TOKEN_BYTES);
  strncpy(_sessions[slot].token, t.c_str(), sizeof(_sessions[slot].token) - 1);
  _sessions[slot].token[sizeof(_sessions[slot].token) - 1] = 0;
  _sessions[slot].used     = true;
  _sessions[slot].lastSeen = millis();
  _activeSessions++;
  return t;
}

bool Auth::validate(const String& token) {
  if (token.length() == 0) return false;
  for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
    if (!_sessions[i].used) continue;
    if (strcmp(_sessions[i].token, token.c_str()) != 0) continue;
    if (millis() - _sessions[i].lastSeen > AUTH_SESSION_TIMEOUT_MS) {
      _sessions[i].used = false;
      if (_activeSessions) _activeSessions--;
      return false;
    }
    _sessions[i].lastSeen = millis();
    return true;
  }
  return false;
}

void Auth::logout(const String& token) {
  if (token.length() == 0) return;
  for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
    if (_sessions[i].used && strcmp(_sessions[i].token, token.c_str()) == 0) {
      _sessions[i].used = false;
      if (_activeSessions) _activeSessions--;
      return;
    }
  }
}

void Auth::_dropAllSessions() {
  for (int i = 0; i < AUTH_MAX_SESSIONS; i++) _sessions[i].used = false;
  _activeSessions = 0;
}

void Auth::_expireSessions() {
  unsigned long now = millis();
  for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
    if (!_sessions[i].used) continue;
    if (now - _sessions[i].lastSeen > AUTH_SESSION_TIMEOUT_MS) {
      _sessions[i].used = false;
      if (_activeSessions) _activeSessions--;
    }
  }
}

// ---------------------------------------------------------------
bool Auth::login(const String& username, const String& password,
                 String& tokenOut, String& errOut) {
  if (isLockedOut()) {
    errOut = "Too many failed attempts, try again in " + String(lockoutRemainingMs() / 1000 + 1) + " s";
    return false;
  }
  // Lockout period over: grant AUTH_MAX_FAILS attempts again (old version didn't reset the count, so one wrong try after expiry relocked)
  if (_lockUntilMs != 0) { _lockUntilMs = 0; _failCount = 0; }
  if (username != _user) { _registerFail(errOut); return false; }

  String h = _hashPassword(password);
  unsigned diff = h.length() ^ _hashHex.length();
  size_t n = h.length() < _hashHex.length() ? h.length() : _hashHex.length();
  for (size_t i = 0; i < n; i++) diff |= (unsigned)((uint8_t)h[i] ^ (uint8_t)_hashHex[i]);
  if (diff != 0) { _registerFail(errOut); return false; }

  if (_customPass) _setOtaHash(password);   // migrates boards that predate the OTA hash

  // Success: reset failure count
  _failCount      = 0;
  _lockUntilMs    = 0;
  _lockDurationMs = AUTH_LOCKOUT_BASE_MS;

  tokenOut = _issueToken();
  if (tokenOut.length() == 0) {
    errOut = "Too many active sessions, please try again later";
    return false;
  }
  Serial.printf("[Auth] Login OK (%u active session(s))\n", (unsigned)_activeSessions);
  return true;
}

bool Auth::changePassword(const String& oldPass, const String& newPass, String& errOut) {
  if (newPass.length() < AUTH_PASS_MIN_LEN) {
    errOut = "Password must be at least " + String(AUTH_PASS_MIN_LEN) + " characters";
    return false;
  }
  if (newPass.length() > AUTH_PASS_MAX_LEN) {
    errOut = "Password must be at most " + String(AUTH_PASS_MAX_LEN) + " characters";
    return false;
  }
  if (_hashPassword(oldPass) != _hashHex) {
    errOut = "Current password is incorrect";
    return false;
  }
  if (oldPass == newPass) {
    errOut = "New password must differ from the current one";
    return false;
  }

  _saltHex    = _randomHex(16);
  _hashHex    = _hashPassword(newPass);
  _customPass = true;
  _save();
  _setOtaHash(newPass);

  // Kick all sessions after a password change: if an old session leaked, it becomes invalid immediately
  _dropAllSessions();
  _failCount   = 0;
  _lockUntilMs = 0;
  Serial.println("[Auth] Admin password updated, all sessions logged out");
  return true;
}

bool Auth::clearPassword() {
  _saltHex     = _randomHex(16);
  _hashHex     = _hashPassword(AUTH_DEFAULT_PASS);
  _customPass  = false;
  _save();
  _otaHash     = "";
  { Preferences p; p.begin(NVS_NAMESPACE, false); p.remove(NVS_KEY_ADM_OTA); p.end(); }
  _dropAllSessions();
  _failCount      = 0;
  _lockUntilMs    = 0;
  _lockDurationMs = AUTH_LOCKOUT_BASE_MS;
  Serial.printf("[Auth] Factory default password restored (%s / %s)\n", AUTH_DEFAULT_USER, AUTH_DEFAULT_PASS);
  return true;
}

void Auth::task() {
  static unsigned long lastSweep = 0;
  if (millis() - lastSweep > 30000) {
    lastSweep = millis();
    _expireSessions();
  }

#if AUTH_FACTORY_RESET_PIN >= 0
  // Hold the BOOT key to restore the factory password - the only rescue when the password is forgotten.
  // Internal pull-up + "held continuously" required, released resets to zero, random glitches on a floating pin can't trigger it.
  // v2.9.7: waiting for release after trigger is now non-blocking (old version delayed up to 30 s in loop(),
  // stalling WiFi management, web page and OTA).
  static bool waitRelease = false;
  if (digitalRead(AUTH_FACTORY_RESET_PIN) == LOW) {
    if (waitRelease) return;
    if (_holdStartMs == 0) {
      _holdStartMs = millis();
      Serial.printf("[Auth] BOOT pressed, keep holding for %u s to clear the admin password\n",
                    (unsigned)(AUTH_FACTORY_HOLD_MS / 1000));
    } else if (millis() - _holdStartMs >= AUTH_FACTORY_HOLD_MS) {
      Serial.println("[Auth] BOOT long press reached -> clearing admin password");
      clearPassword();
      _holdStartMs = 0;
      waitRelease = true;
    }
  } else {
    // Released before the 10 s reset fired -> short press: main loop opens the setup AP
    if (_holdStartMs && !waitRelease && millis() - _holdStartMs >= BOOT_SHORT_MIN_MS)
      g_bootShortPress = true;
    _holdStartMs = 0;
    waitRelease = false;
  }
#endif
}
