#ifndef AUTH_H
#define AUTH_H

// ============================================================
//  Admin authentication
//
//  - Credentials stored in NVS, the password itself never hits flash: what is stored is SHA-256(salt + plaintext),
//    salt is a 16-byte random number generated on the device.
//  - Successful login issues a random session token, written into an HttpOnly Cookie (browser JS can't read it,
//    XSS can't steal it); the token lives only in memory and is invalidated by reboot.
//  - Repeated wrong passwords trigger exponential-backoff lockout, preventing brute-force guessing.
//  - After logging in with the factory default password a change is forced; going live with the default is not allowed.
// ============================================================

#include <Arduino.h>
#include "config.h"

class Auth {
public:
  void begin();
  // Runs in the main loop: session expiry cleanup, BOOT key factory-reset detection
  void task();

  bool hasCustomPassword() const { return _customPass; }
  String getUser() const { return _user; }

  // Returns a token on successful login; on failure errOut holds a human-readable reason
  bool login(const String& username, const String& password, String& tokenOut, String& errOut);
  void logout(const String& token);
  bool validate(const String& token);          // On hit, also refreshes the last-active time
  bool changePassword(const String& oldPass, const String& newPass, String& errOut);
  bool clearPassword();                        // Restore factory default (triggered by long-pressing BOOT)
  // espota password = admin password: SHA-256 hex of it, "" while factory default or not yet known
  // (boards upgraded from older firmware learn it at the next successful login).
  String otaHash() const { return _customPass ? _otaHash : String(); }

  uint32_t      activeSessions() const { return _activeSessions; }
  uint32_t      failCount() const { return _failCount; }
  bool          isLockedOut() const;
  unsigned long lockoutRemainingMs() const;

private:
  String  _user;
  String  _saltHex;
  String  _hashHex;
  String  _otaHash;
  bool    _customPass;

  struct Session {
    bool     used;
    char     token[AUTH_TOKEN_BYTES * 2 + 1];
    unsigned long lastSeen;
  };
  Session _sessions[AUTH_MAX_SESSIONS];
  uint32_t _activeSessions;

  uint32_t      _failCount;
  unsigned long _lockUntilMs;
  unsigned long _lockDurationMs;

  // BOOT key long-press factory reset
  unsigned long _holdStartMs;

  void   _loadOrCreate();
  void   _save();
  String _hashPassword(const String& plain) const;
  void   _setOtaHash(const String& plain);
  String _issueToken();
  void   _registerFail(String& errOut);
  void   _dropAllSessions();
  void   _expireSessions();
  static String _randomHex(size_t bytes);
};

#endif // AUTH_H
