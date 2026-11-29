#include "wifi_manager.h"
#include <esp_wifi.h>
#include <esp_mac.h>

WiFiManager::WiFiManager()
  : _mode(WSTATE_NONE),
    _wasConnected(false), _downSinceMs(0), _lastRetryMs(0),
    _retryMs(WIFI_RETRY_MIN_MS), _failStreak(0),
    _linkEpoch(0), _disconnectCount(0), _reconnectCount(0), _fallbackAp(false),
    _rssiIdx(0), _rssiCount(0), _rssiSampleMs(0),
    _scanInProgress(false), _scanResultCache("[]"), _scanSeq(0),
    _scanWanted(false), _scanTryMs(0), _scanWantedMs(0), _scanErr(false),
    _connState(CONN_IDLE), _connActive(false), _connQueued(false), _connBackground(false),
    _connStartMs(0), _apOffAtMs(0), _apRetryMs(0) {
  memset(_rssiHist, 0, sizeof(_rssiHist));
}

// Disable WiFi modem sleep - the most easily overlooked item for a print server.
// The default power-save mode makes WiFi sleep periodically for tens of ms; TCP latency jitter can reach hundreds of ms,
// print jobs stutter visibly and drop occasionally; on Windows it shows as "print fails halfway".
void WiFiManager::_applyStationTuning() {
#if WIFI_DISABLE_SLEEP
  WiFi.setSleep(false);
#endif
  // Auto-reconnect is disabled and handled centrally by task(): we want our own backoff cadence and escalation strategy;
  // letting IDF retry on its own would disrupt that cadence in weak-signal environments.
  WiFi.setAutoReconnect(false);
  // Static IP lives on the STA netif, which WiFi.mode() may recreate: re-apply before every connect.
  if (_staticIp && (WiFi.getMode() & WIFI_MODE_STA)) WiFi.config(_ip, _gw, _mask, _dns1, _dns2);
}

void WiFiManager::begin() {
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char ssid[33];
  snprintf(ssid, sizeof(ssid), AP_SSID_PREFIX "%02X%02X%02X", mac[3], mac[4], mac[5]);
  _apSsid = ssid;
  _hostname = _apSsid;          // default mDNS name = SSID in lowercase, e.g. printer-cab92c
  _hostname.toLowerCase();
  Serial.printf("[WiFi] STA MAC: %02X:%02X:%02X:%02X:%02X:%02X  setup AP SSID: %s\n",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ssid);

  bool haveCreds = _loadCredentials();   // also loads the saved server name
  // The core copies this onto the STA netif only inside WiFi.mode() when STA turns on, so set it first (DHCP option 12)
  WiFi.setHostname(_hostname.c_str());
  if (haveCreds) {
    // Non-blocking: attempt 1 starts now, task() counts failures and opens the AP after WIFI_AP_AFTER_FAILS.
    Serial.printf("[WiFi] Connecting to '%s' (attempt 1/%d)...\n", _ssid.c_str(), WIFI_AP_AFTER_FAILS);
    if (_staticIp)
      Serial.printf("[WiFi] Static IP %s mask %s gw %s dns %s\n", _ip.toString().c_str(),
                    _mask.toString().c_str(), _gw.toString().c_str(), _dns1.toString().c_str());
    WiFi.mode(WIFI_STA);
    _applyStationTuning();
    WiFi.begin(_ssid.c_str(), _password.c_str());
    _mode         = WSTATE_STATION;
    _wasConnected = false;
    _downSinceMs  = millis();
    _lastRetryMs  = millis();
    _retryMs      = WIFI_ATTEMPT_MS;
    _failStreak   = 1;   // attempts started in this offline period
    return;
  }

  Serial.println("[WiFi] WiFi not configured, starting AP setup mode");
  _startAP();
}

void WiFiManager::_openSoftAp() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(_apSsid.c_str(), _apPass.c_str());
  WiFi.softAPConfig(IPAddress(AP_IP), IPAddress(AP_IP), IPAddress(AP_MASK));
  _applyStationTuning();
}

void WiFiManager::openApManual() {
  if (_mode != WSTATE_STATION || _fallbackAp || _manualAp) {
    Serial.println("[WiFi] BOOT press: setup AP is already on");
    return;
  }
  _openSoftAp();
  _manualAp  = true;
  _apOffAtMs = millis() + WIFI_MANUAL_AP_MS;
  if (!_apOffAtMs) _apOffAtMs = 1;
  Serial.printf("[WiFi] BOOT press: setup AP '%s' opened at http://%s (closes after %lu min idle)\n",
                _apSsid.c_str(), WiFi.softAPIP().toString().c_str(),
                (unsigned long)(WIFI_MANUAL_AP_MS / 60000));
}

// ---------------------------------------------------------------
//  Connection health
// ---------------------------------------------------------------
void WiFiManager::_onLinkLost() {
  _wasConnected = false;
  _downSinceMs  = millis();
  _failStreak   = 0;
  _retryMs      = WIFI_RETRY_MIN_MS;
  _lastRetryMs  = millis();
  _disconnectCount++;
  Serial.printf("[WiFi] ✗ Connection lost (#%u), reconnecting in %lus\n",
                (unsigned)_disconnectCount, (unsigned long)(WIFI_RETRY_MIN_MS / 1000));
}

void WiFiManager::_onLinkRegained() {
  _wasConnected = true;
  _downSinceMs  = 0;
  _failStreak   = 0;
  _retryMs      = WIFI_RETRY_MIN_MS;
  _linkEpoch++;
  memset(_rssiHist, 0, sizeof(_rssiHist));
  _rssiIdx = 0;
  _rssiCount = 0;
  // The original network is back: fallback hotspot no longer needed (old version left it on and never reset _fallbackAp)
  if (_fallbackAp) {
    _fallbackAp = false;
    if (_apIsUp()) _apOffAtMs = millis() + (_apHasClients() ? WIFI_AP_LINGER_MS : 1);
  }
  Serial.printf("[WiFi] ✓ Reconnected, IP: %s host %s (reconnect #%u, handshake round %u)\n",
                WiFi.localIP().toString().c_str(), WiFi.STA.getHostname(),
                (unsigned)_reconnectCount, (unsigned)_linkEpoch);
}

void WiFiManager::_sampleRssi() {
  unsigned long now = millis();
  if (now - _rssiSampleMs < WIFI_RSSI_SAMPLE_MS) return;
  _rssiSampleMs = now;
  int r = WiFi.RSSI();
  if (r == 0) return;                       // Can't read (disconnected or not associated)
  _rssiHist[_rssiIdx] = r;
  _rssiIdx = (uint8_t)((_rssiIdx + 1) % WIFI_RSSI_HISTORY);
  if (_rssiCount < WIFI_RSSI_HISTORY) _rssiCount++;
}

int WiFiManager::getRssiMin() const {
  if (_rssiCount == 0) return 0;
  int m = 127;
  for (uint8_t i = 0; i < _rssiCount; i++) if (_rssiHist[i] < m) m = _rssiHist[i];
  return m;
}

int WiFiManager::getRssiAvg() const {
  if (_rssiCount == 0) return 0;
  long s = 0;
  for (uint8_t i = 0; i < _rssiCount; i++) s += _rssiHist[i];
  return (int)(s / _rssiCount);
}

unsigned long WiFiManager::getOfflineMs() const {
  if (_downSinceMs == 0) return 0;
  return millis() - _downSinceMs;
}

// When unable to connect for a long time, open a fallback AP - otherwise the device goes fully dark
// and can only be opened up and reflashed. (Router SSID/password changed, device moved away, customer switched Wi-Fi all cause this)
void WiFiManager::_startFallbackAp() {
  _fallbackAp = true;
  _openSoftAp();
  Serial.println();
  Serial.printf("[WiFi] %u connection attempts failed, setup AP enabled\n", (unsigned)_failStreak);
  Serial.printf("[WiFi]   SSID: %s\n", _apSsid.c_str());
  Serial.printf("[WiFi]   Admin page: http://%s\n", WiFi.softAPIP().toString().c_str());
  Serial.println("[WiFi]   Connect to this hotspot to reconfigure; the device keeps trying to rejoin the original network in the background.");
}

// SSIDs must be escaped when building scan-result JSON: an SSID containing " or \ produces invalid JSON,
// the frontend's JSON.parse throws and the catch silently swallows it; the user sees "clicking Scan does nothing".
// (Same rules as WebUI::_jsonEscape.)
static String _escapeJsonStr(const String& s) {
  String o;
  o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if (c == '\n') o += "\\n";
    else if (c == '\r') o += "\\r";
    else if (c == '\t') o += "\\t";
    else if ((uint8_t)c < 0x20) { /* ignore control characters */ }
    else o += c;
  }
  return o;
}

// ---------------------------------------------------------------
void WiFiManager::task() {
  if (_mode == WSTATE_STATION) {
    if (isConnected()) {
      if (!_wasConnected) {
        // Reconnected after a disconnect (either our reconnect succeeded or the AP came back by itself)
        if (_downSinceMs != 0) _onLinkRegained();
        else { _wasConnected = true; }
      }
      _sampleRssi();
    } else {
      if (_wasConnected || _downSinceMs == 0) _onLinkLost();

      unsigned long now  = millis();
      unsigned long down = getOfflineMs();
      // Pause reconnecting while the user is scanning/switching networks on the web page: STA reconnect searches channel by channel,
      // which both interrupts the scan (driver refuses) and kicks off the phone connected to the fallback hotspot.
      bool userBusy = _connActive || _connQueued || _scanInProgress || _scanWanted ||
                      (_fallbackAp && _apHasClients());
      if (!userBusy && now - _lastRetryMs >= _retryMs) {
        _lastRetryMs = now;
        _reconnectCount++;

        // Still offline when the next attempt is due = the previous attempt failed.
        if (_failStreak > 0)
          Serial.printf("[WiFi] Attempt %u failed\n", (unsigned)_failStreak);
        if (!_fallbackAp && _failStreak >= WIFI_AP_AFTER_FAILS) _startFallbackAp();

        if (_failStreak < WIFI_REASSOC_AFTER) {
          // Level 1: let the driver reconnect by itself, fastest, no need to redo credentials
          Serial.printf("[WiFi] Offline %lus -> trying reconnect (#%u)\n",
                        down / 1000, (unsigned)_reconnectCount);
          WiFi.reconnect();
        } else if (_failStreak < WIFI_DRIVER_RESET_AFTER || _fallbackAp) {
          // Level 2: full re-association (redo auth / assoc / DHCP)
          // Skip level 3 while the fallback hotspot is on: WiFi.mode(WIFI_OFF) shuts the hotspot down too,
          // and after reopening the phone has to reconnect as well (issue #1: AP address unpingable when switching WiFi).
          Serial.printf("[WiFi] Offline %lus -> re-associating (#%u)\n",
                        down / 1000, (unsigned)_reconnectCount);
          WiFi.disconnect(false);
          WiFi.begin(_ssid.c_str(), _password.c_str());
        } else {
          // Level 3: reset the whole WiFi driver. Some routers blacklist a client for a while after it
          // keeps failing to reconnect; only restarting the driver escapes that state.
          Serial.printf("[WiFi] Offline %lus -> resetting WiFi driver (#%u)\n",
                        down / 1000, (unsigned)_reconnectCount);
          // Note: WiFi.mode(WIFI_OFF) also stops the softAP. If the fallback AP
          // is on (user is connected to it changing WiFi), it must be reopened right after the reset, otherwise the device
          // goes fully dark and can only be rebooted/reflashed - this is one root cause of "crash after clicking Scan when switching WiFi,
          // AP address unpingable": fallback AP opens after 180s offline,
          // gets killed by this reset at ~375s, and _fallbackAp stays true so it never reopens.
          bool hadFallbackAp = _fallbackAp || _manualAp;
          WiFi.mode(WIFI_OFF);
          delay(200);
          WiFi.mode(WIFI_STA);
          _applyStationTuning();
          WiFi.begin(_ssid.c_str(), _password.c_str());
          if (hadFallbackAp) _openSoftAp();
        }

        _failStreak++;
        // Fixed interval until the AP opens (so 5 failures take ~75 s), then back off.
        if (!_fallbackAp) {
          _retryMs = WIFI_ATTEMPT_MS;
        } else if (_retryMs < WIFI_RETRY_MAX_MS) {
          _retryMs *= 2;
          if (_retryMs > WIFI_RETRY_MAX_MS) _retryMs = WIFI_RETRY_MAX_MS;
        }
      }

    }
  }

  // ---- Provisioning AP mode: periodically retry the saved WiFi in the background ----
  // After a power outage the router boots slower than the board; the old version stayed stuck in provisioning AP forever, needing reprovisioning/reflashing.
  // Only try when no phone is on the hotspot (STA scans channel by channel to find the router, kicking phones off the hotspot).
  if (_mode == WSTATE_AP_SETUP && _ssid.length() && !_connActive && !_connQueued &&
      !_scanInProgress && !_scanWanted && !_apHasClients() &&
      millis() - _apRetryMs >= WIFI_AP_SETUP_RETRY_MS) {
    _apRetryMs = millis();
    _pendSsid = _ssid;
    _pendPass = _password;
    Serial.printf("[WiFi] Setup mode: background-trying saved network '%s'\n", _ssid.c_str());
    _startConnect(true);
  }

  // ---- Web provisioning: wait for the HTTP response to go out first (>=300ms) before touching the radio ----
  if (_connQueued && millis() - _connStartMs >= 300) {
    _connQueued = false;
    _startConnect(false);
  }
  if (_connActive) _pollConnect();

  // ---- Delay turning off the hotspot after joining the new WiFi ----
  if (_apOffAtMs && (long)(millis() - _apOffAtMs) >= 0) {
    _apOffAtMs = 0;
    if (_manualAp && _apHasClients()) {
      _apOffAtMs = millis() + WIFI_MANUAL_AP_MS;      // someone is still using it
      if (!_apOffAtMs) _apOffAtMs = 1;
    } else if (_manualAp && !isConnected()) {
      _manualAp   = false;                            // offline: keep it as the normal fallback AP
      _fallbackAp = true;
    } else if (_mode == WSTATE_STATION && isConnected() && _apIsUp() && !_fallbackAp) {
      _manualAp = false;
      Serial.println("[WiFi] Connected to router, closing setup hotspot");
      WiFi.softAPdisconnect(true);   // Only turn off AP, keep STA
      _applyStationTuning();
    }
  }

  _scanTask();
}

// ---------------------------------------------------------------
//  Scanning (rewritten in v2.9.7)
//  v2.9.6 problem: the frontend polled /api/wifi/scan every second, and each request, right after the previous
//  scan finished, restarted the scan and cleared the cache to [] - the frontend never got results, and the radio kept
//  hopping channels, kicking phones off the hotspot; symptom: "always scanning, AP address unpingable".
//  Now: only start=1 requests a scan; polling only reads results; seq detects new results.
// ---------------------------------------------------------------
void WiFiManager::_scanTask() {
  if (_scanInProgress) {
    int n = WiFi.scanComplete();
    if (n >= 0) {
      String json = "[";
      for (int i = 0; i < n; i++) {
        String ssid = WiFi.SSID(i);
        if (!ssid.length()) continue;              // Hidden networks can't be selected, skip
        if (json.length() > 1) json += ",";
        json += "{\"ssid\":\"" + _escapeJsonStr(ssid) + "\",";
        json += "\"rssi\":" + String(WiFi.RSSI(i)) + ",";
        json += "\"secure\":" + String(WiFi.encryptionType(i) != WIFI_AUTH_OPEN ? "true" : "false") + "}";
      }
      json += "]";
      WiFi.scanDelete();
      _scanResultCache = json;
      _scanInProgress  = false;
      _scanErr         = false;
      _scanSeq++;
      Serial.printf("[WiFi] ✓ Scan complete, found %d network(s)\n", n);
    } else if (n == WIFI_SCAN_FAILED) {
      WiFi.scanDelete();
      _scanInProgress = false;
      _scanErr        = true;
      _scanSeq++;                                  // Let the frontend stop waiting
      Serial.println("[WiFi] ✗ Scan failed");
    }
    return;
  }

  if (!_scanWanted) return;
  if (millis() - _scanWantedMs > 15000) {          // Never managed to start: give up and tell the frontend
    _scanWanted = false;
    _scanErr    = true;
    _scanSeq++;
    Serial.println("[WiFi] ✗ Scan cannot start, giving up");
    return;
  }
  if (_connActive || _connQueued) return;          // Connecting: the driver would refuse the scan
  if (millis() - _scanTryMs < 1000) return;        // Rate-limit retries when start fails
  _scanTryMs = millis();
  if (_startScanAsync()) _scanWanted = false;
}

String WiFiManager::scanNetworks(bool start) {
  if (start && !_scanInProgress && !_scanWanted) {
    _scanWanted   = true;
    _scanWantedMs = millis();
    _scanTryMs    = 0;
  }
  String j = "{\"scanning\":";
  j += (_scanInProgress || _scanWanted) ? "true" : "false";
  j += ",\"seq\":" + String(_scanSeq);
  j += ",\"err\":";
  j += _scanErr ? "true" : "false";
  j += ",\"list\":" + _scanResultCache + "}";
  return j;
}

bool WiFiManager::_startScanAsync() {
  WiFi.scanDelete();
  // Shorten per-channel dwell while the hotspot is on: default 300ms x 13 channels keeps the hotspot off its channel for long,
  // and phones decide the hotspot is lost and disconnect.
  uint32_t dwell = _apIsUp() ? WIFI_SCAN_DWELL_AP_MS : WIFI_SCAN_DWELL_STA_MS;
  // The driver refuses to scan while STA is connecting (ESP_ERR_WIFI_STATE): the return value must be checked.
  if (WiFi.scanNetworks(true, false, false, dwell) != WIFI_SCAN_RUNNING) {
    Serial.println("[WiFi] Scan failed to start (STA may be connecting), will retry");
    return false;
  }
  _scanInProgress = true;
  Serial.println("[WiFi] Background scan started...");
  return true;
}

// ---------------------------------------------------------------
//  Non-blocking provisioning (v2.9.7)
//  The old setCredentials() ran in the HTTP handler: turn off hotspot first -> block 15 s waiting to connect ->
//  only then send the HTTP response. The phone had long disconnected so the page never got a result; a wrong password also
//  overwrote the previously working config. Now: respond immediately, keep the hotspot throughout, write NVS only on success.
// ---------------------------------------------------------------
bool WiFiManager::requestConnect(const String& ssid, const String& password) {
  if (ssid.length() == 0 || ssid.length() > 32) return false;
  if (password.length() > 0 && (password.length() < 8 || password.length() > 63)) return false;
  if (_connActive || _connQueued) return false;
  _pendSsid    = ssid;
  _pendPass    = password;
  _connQueued  = true;
  _connState   = CONN_BUSY;
  _connStartMs = millis();
  _scanWanted  = false;
  return true;
}

void WiFiManager::_startConnect(bool background) {
  _connBackground = background;
  _connActive     = true;
  _connStartMs    = millis();
  if (_scanInProgress) {                 // Scanning and connecting can't run at the same time
    esp_wifi_scan_stop();
    WiFi.scanDelete();
    _scanInProgress = false;
  }
  if (!background) Serial.printf("[WiFi] Trying to connect to '%s' (hotspot stays on)...\n", _pendSsid.c_str());
  // Keep AP_STA if the hotspot is up; never turn the hotspot off here
  WiFi.mode(_apIsUp() ? WIFI_AP_STA : WIFI_STA);
  _applyStationTuning();
  WiFi.disconnect(false);
  WiFi.begin(_pendSsid.c_str(), _pendPass.c_str());
}

void WiFiManager::_pollConnect() {
  unsigned long el = millis() - _connStartMs;
  wl_status_t st = WiFi.status();

  if (st == WL_CONNECTED) {
    _connActive = false;
    bool changed = (_pendSsid != _ssid) || (_pendPass != _password);
    _ssid     = _pendSsid;
    _password = _pendPass;
    _pendPass = "";
    if (changed) _saveCredentials();     // Persist only if actually connected
    _mode         = WSTATE_STATION;
    _wasConnected = true;
    _downSinceMs  = 0;
    _failStreak   = 0;
    _retryMs      = WIFI_RETRY_MIN_MS;
    _fallbackAp   = false;
    _manualAp     = false;
    _linkEpoch++;
    if (!_connBackground) _connState = CONN_OK;
    Serial.printf("[WiFi] ✓ Connected '%s'! IP: %s  host %s\n", _ssid.c_str(), getStaIP().c_str(),
                  WiFi.STA.getHostname());
    if (_apIsUp()) {
      // If someone is on the hotspot (the phone doing provisioning), keep it a while so the page gets the new IP; otherwise turn off now
      _apOffAtMs = millis() + (_apHasClients() ? WIFI_AP_LINGER_MS : 1);
      if (!_apOffAtMs) _apOffAtMs = 1;
    }
    return;
  }

  // Wrong password / network not found give a clear status fairly quickly; otherwise wait until timeout.
  // If a phone joins the hotspot during a background attempt -> give up immediately, don't let STA channel-hop and kick it off.
  bool hardFail = (el > 6000) && (st == WL_CONNECT_FAILED || st == WL_NO_SSID_AVAIL);
  if (_connBackground && _apHasClients()) hardFail = true;
  if (!hardFail && el < WIFI_CONNECT_TIMEOUT_MS) return;

  _connActive = false;
  _pendPass   = "";
  WiFi.disconnect(false);
  if (!_connBackground) {
    _connState = CONN_FAIL;
    Serial.printf("[WiFi] ✗ Connection to '%s' failed (status=%d), keeping previous config\n", _pendSsid.c_str(), (int)st);
  }
  if (_mode == WSTATE_STATION && _ssid.length()) {
    // The previously used network is still there: return to the normal reconnect flow
    _lastRetryMs = 0;
    WiFi.begin(_ssid.c_str(), _password.c_str());
  }
}

void WiFiManager::clearCredentials() {
  _prefs.begin(NVS_NAMESPACE, false);
  _prefs.remove(NVS_KEY_SSID);
  _prefs.remove(NVS_KEY_PASS);
  _prefs.end();
  _ssid = "";
  _password = "";
  Serial.println("[WiFi] Saved WiFi credentials cleared");
}

String WiFiManager::getIP() const {
  if (_mode == WSTATE_STATION) {
    return WiFi.localIP().toString();
  } else if (_mode == WSTATE_AP_SETUP) {
    return WiFi.softAPIP().toString();
  }
  return "0.0.0.0";
}


bool WiFiManager::_loadCredentials() {
  _prefs.begin(NVS_NAMESPACE, true);  // Read-only
  _ssid = _prefs.getString(NVS_KEY_SSID, "");
  _password = _prefs.getString(NVS_KEY_PASS, "");
  String host = _prefs.getString(NVS_KEY_HOSTNAME, "");
  if (host.length() && host != MDNS_HOSTNAME) _hostname = host;  // old default "printserver" = not set
  _apPass   = _prefs.getString(NVS_KEY_AP_PASS, AP_PASSWORD);
  _staticIp = _prefs.getBool(NVS_KEY_IP_STATIC, false);
  if (_staticIp) {
    bool ok = _ip.fromString(_prefs.getString(NVS_KEY_IP_ADDR, "")) &&
              _mask.fromString(_prefs.getString(NVS_KEY_IP_MASK, "")) &&
              _gw.fromString(_prefs.getString(NVS_KEY_IP_GW, ""));
    if (!_dns1.fromString(_prefs.getString(NVS_KEY_IP_DNS1, ""))) _dns1 = _gw;
    if (!_dns2.fromString(_prefs.getString(NVS_KEY_IP_DNS2, ""))) _dns2 = IPAddress();
    if (!ok) _staticIp = false;   // incomplete settings: fall back to DHCP
  }
  _prefs.end();
  if (_apPass.length() < 8 || _apPass.length() > 63) _apPass = AP_PASSWORD;  // softAP rejects others

  return _ssid.length() > 0;
}

void WiFiManager::_saveCredentials() {
  _prefs.begin(NVS_NAMESPACE, false);
  _prefs.putString(NVS_KEY_SSID, _ssid);
  _prefs.putString(NVS_KEY_PASS, _password);
  _prefs.end();
  Serial.println("[WiFi] Credentials saved to NVS");
}

void WiFiManager::_startAP() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(_apSsid.c_str(), _apPass.c_str());
  WiFi.softAPConfig(IPAddress(AP_IP), IPAddress(AP_IP), IPAddress(AP_MASK));
  _mode = WSTATE_AP_SETUP;

  Serial.printf("[WiFi] AP mode started\n");
  Serial.printf("[WiFi] SSID: %s\n", _apSsid.c_str());
  Serial.printf("[WiFi] Setup page: http://%s\n", WiFi.softAPIP().toString().c_str());
}
