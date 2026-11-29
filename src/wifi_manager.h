#ifndef WIFI_MANAGER_H
#define WIFI_MANAGER_H

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "config.h"

enum WifiState {
  WSTATE_NONE,
  WSTATE_AP_SETUP,   // Provisioning AP mode
  WSTATE_STATION     // Connected to home WiFi
};

class WiFiManager {
public:
  WiFiManager();

  // Init: try connecting to the saved WiFi, enter AP mode on failure
  void begin();

  // Main loop handling (auto-reconnect / fallback AP / signal sampling / non-blocking provisioning)
  void task();

  // Clear saved WiFi credentials (factory reset: device re-enters AP provisioning mode)
  void clearCredentials();

  // Get status
  WifiState getMode() const { return _mode; }
  bool isConnected() const { return WiFi.status() == WL_CONNECTED; }
  String getIP() const;
  String getStaIP() const { return WiFi.localIP().toString(); }
  String getSSID() const { return _ssid; }
  String getHostname() const { return _hostname; }
  int getRSSI() const { return WiFi.RSSI(); }

  // --- Network quality / anti-jitter stats (v2.5.0) ---
  uint32_t getLinkEpoch() const { return _linkEpoch; }       // +1 on every reconnect, used to rebuild mDNS / reopen listeners
  uint32_t getDisconnectCount() const { return _disconnectCount; }
  uint32_t getReconnectCount() const { return _reconnectCount; }
  unsigned long getOfflineMs() const;                        // How long offline (returns 0 when online)
  int  getRssiMin() const;                                   // Worst signal in the last minute (0 = not sampled yet)
  int  getRssiAvg() const;                                   // Average signal in the last minute (0 = not sampled yet)
  bool isFallbackAp() const { return _fallbackAp || _manualAp; }  // setup AP open while in station mode
  String getApSsid() const { return _apSsid; }
  // Static IPv4 for the client link (loaded from NVS at boot; set from the web page, applied on reboot)
  bool isStaticIp() const { return _staticIp; }
  IPAddress cfgIp() const { return _ip; }
  IPAddress cfgMask() const { return _mask; }
  IPAddress cfgGw() const { return _gw; }
  IPAddress cfgDns1() const { return _dns1; }
  IPAddress cfgDns2() const { return _dns2; }
  // Short BOOT press: open the setup AP alongside the station link (closes after WIFI_MANUAL_AP_MS idle)
  void openApManual();
  unsigned long getRetryIntervalMs() const { return _retryMs; }

  // Scan: only start=true triggers a new scan; returns {"scanning":bool,"seq":n,"list":[...]}.
  // Poll requests must never implicitly retrigger a scan (v2.9.6 bug: every poll restarted the scan,
  // the radio kept leaving the AP channel, the phone dropped, the frontend stayed "Scanning" forever).
  String scanNetworks(bool start);

  // Web provisioning: non-blocking. Returns immediately, progressed in task(); see getConnectState() for the result.
  // NVS is written only on successful connection; a wrong password won't wipe the previously working config.
  bool requestConnect(const String& ssid, const String& password);
  enum ConnState : uint8_t { CONN_IDLE = 0, CONN_BUSY = 1, CONN_OK = 2, CONN_FAIL = 3 };
  ConnState getConnectState() const { return _connState; }


private:
  WifiState _mode;
  String _ssid;
  String _password;
  String _hostname;
  String _apSsid;                  // PRINTER-XXXXXX (from STA MAC)
  String _apPass;                  // from NVS, default AP_PASSWORD
  bool   _manualAp = false;        // AP opened by BOOT press
  bool   _staticIp = false;        // static IPv4 instead of DHCP on the client link
  IPAddress _ip, _mask, _gw, _dns1, _dns2;
  Preferences _prefs;

  // --- Connection health ---
  bool          _wasConnected;
  unsigned long _downSinceMs;      // When it went down (0 while online)
  unsigned long _lastRetryMs;
  unsigned long _retryMs;          // Current backoff interval
  uint32_t      _failStreak;       // Retries so far since this offline period started
  uint32_t      _linkEpoch;
  uint32_t      _disconnectCount;
  uint32_t      _reconnectCount;
  bool          _fallbackAp;

  // --- Signal quality sampling ---
  int           _rssiHist[WIFI_RSSI_HISTORY];
  uint8_t       _rssiIdx;
  uint8_t       _rssiCount;
  unsigned long _rssiSampleMs;

  // Async scan state
  bool        _scanInProgress;
  String      _scanResultCache;   // JSON array cache of the latest scan
  uint32_t    _scanSeq;           // +1 per completed scan; frontend uses it to detect "new results arrived"
  bool        _scanWanted;        // Web page requested a scan; task() starts it when the radio is idle
  unsigned long _scanTryMs;       // Time of last scan start attempt (rate-limits retries when start fails)
  unsigned long _scanWantedMs;    // When the scan was requested (give up on timeout)
  bool        _scanErr;           // Latest scan failed to start / failed

  // Non-blocking provisioning
  ConnState     _connState;       // Result shown to the web page (background attempts don't change it)
  bool          _connActive;      // A connection attempt is in progress
  bool          _connQueued;      // Web request queued; wait for the HTTP response to go out before touching the radio
  bool          _connBackground;  // This is an automatic attempt at the saved WiFi from provisioning AP (failures not reported)
  unsigned long _connStartMs;
  String        _pendSsid;
  String        _pendPass;
  unsigned long _apOffAtMs;       // Time to turn off the hotspot after connecting (0 = don't)
  unsigned long _apRetryMs;       // Last background attempt time in provisioning AP mode

  bool _apIsUp() const { return (WiFi.getMode() & WIFI_MODE_AP) != 0; }
  bool _apHasClients() { return _apIsUp() && WiFi.softAPgetStationNum() > 0; }
  void _startConnect(bool background);   // Start connecting with _pendSsid/_pendPass
  void _pollConnect();
  void _scanTask();

  bool _loadCredentials();
  void _saveCredentials();
  void _startAP();
  void _openSoftAp();
  void _applyStationTuning();     // Disable modem sleep and other stability settings
  void _onLinkLost();
  void _onLinkRegained();
  void _startFallbackAp();
  void _sampleRssi();
  // Async scan: trigger and cache results for the web handler to read
  bool _startScanAsync();
};

#endif // WIFI_MANAGER_H
