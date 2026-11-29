#ifndef FEATURES_H
#define FEATURES_H
// Feature switches set from the admin page, stored in NVS, applied at boot (change = reboot).
// The admin web page and the fallback/setup AP are intentionally NOT switchable,
// so a bad setting can never lock the user out.
#include <Preferences.h>
#include "config.h"

struct Features {
  bool mdns    = true;   // mDNS / AirPrint advertising
  bool wifiweb = true;   // Wi-Fi scan/connect from the web page (always allowed in setup AP mode)
  bool ota     = true;   // ArduinoOTA (espota) + web upload + update from HTTPS URL
  bool ipp     = true;   // IPP server :631
  bool usbip   = true;   // USB/IP server :3240 (no auth! only for Linux CUPS hosts)
  bool history = true;   // job history on the overview page
  bool led     = true;   // WS2812 status LED
};

extern Features g_feat;

inline void featuresLoad() {
  Preferences p;
  p.begin(NVS_NAMESPACE, true);
  g_feat.mdns    = p.getBool("f_mdns", true);
  g_feat.wifiweb = p.getBool("f_wifiweb", true);
  g_feat.ota     = p.getBool("f_ota", true);
  g_feat.ipp     = p.getBool("f_ipp", true);
  g_feat.usbip   = p.getBool("f_usbip", true);
  g_feat.history = p.getBool("f_hist", true);
  g_feat.led     = p.getBool("f_led", true);
  p.end();
}

inline void featuresSave(const Features& f) {
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  p.putBool("f_mdns", f.mdns);
  p.putBool("f_wifiweb", f.wifiweb);
  p.putBool("f_ota", f.ota);
  p.putBool("f_ipp", f.ipp);
  p.putBool("f_usbip", f.usbip);
  p.putBool("f_hist", f.history);
  p.putBool("f_led", f.led);
  p.end();
}

// Server name lives under the key WiFiManager already reads at boot (NVS_KEY_HOSTNAME).
// Empty string removes it (back to the SSID-based default).
inline void serverNameSave(const String& name) {
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  if (name.length()) p.putString(NVS_KEY_HOSTNAME, name);
  else p.remove(NVS_KEY_HOSTNAME);
  p.end();
}

// Setup-AP password; empty string removes it (back to AP_PASSWORD).
inline void apPassSave(const String& pass) {
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  if (pass.length()) p.putString(NVS_KEY_AP_PASS, pass);
  else p.remove(NVS_KEY_AP_PASS);
  p.end();
}

// Static IPv4 for the client link; staticIp=false removes it (back to DHCP). Applied at boot.
inline void netCfgSave(bool staticIp, const String& ip = "", const String& mask = "",
                       const String& gw = "", const String& dns1 = "", const String& dns2 = "") {
  Preferences p;
  p.begin(NVS_NAMESPACE, false);
  if (staticIp) {
    p.putBool(NVS_KEY_IP_STATIC, true);
    p.putString(NVS_KEY_IP_ADDR, ip);
    p.putString(NVS_KEY_IP_MASK, mask);
    p.putString(NVS_KEY_IP_GW, gw);
    p.putString(NVS_KEY_IP_DNS1, dns1);
    p.putString(NVS_KEY_IP_DNS2, dns2);
  } else {
    for (const char* k : {NVS_KEY_IP_STATIC, NVS_KEY_IP_ADDR, NVS_KEY_IP_MASK, NVS_KEY_IP_GW,
                          NVS_KEY_IP_DNS1, NVS_KEY_IP_DNS2})
      p.remove(k);
  }
  p.end();
}

#endif // FEATURES_H
