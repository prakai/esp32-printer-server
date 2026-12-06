#ifndef WEB_UI_H
#define WEB_UI_H

#include <Arduino.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Update.h>
#include "auth.h"
#include "wifi_manager.h"
#include "usb_printer.h"
#include "print_server.h"
#include "config.h"
#include "crashlog.h"

class WebUI {
public:
  WebUI(WiFiManager& wifi, UsbPrinter& printer, PrintServer& printSvr);

  void begin();
  void task();
  uint8_t bootHold() const { return _auth.bootHold(); }
  void bootReset();   // BOOT long press: admin password, server name, AP password back to defaults

private:
  WebServer     _server;
  DNSServer     _dns;            // captive portal: answers every name with the AP IP while the AP is open
  bool          _dnsOn = false;
  WiFiManager&  _wifi;
  UsbPrinter&   _printer;
  PrintServer&  _printSvr;
  Auth          _auth;

  String _otaError;
  bool   _otaOk = false;   // set when Update.end() succeeded (Update.size() is 0 again by then)

  // --- Auth helpers ---
  String _reqToken();          // Get session token from Cookie / Authorization
  bool   _sameOrigin();        // Simple CSRF check
  bool   _hostOk();            // Host whitelist (prevents DNS rebinding)
  bool   _captiveRedirect();   // AP client asked for a foreign host -> 302 to the AP IP
  // Endpoints with allowDefaultPass=true may be called "before the factory password is changed" (first-time provisioning must be able to join WiFi)
  bool   _requireAuth(bool allowDefaultPass = false);

  // Routes
  void _handleRoot();
  void _handleStatus();
  void _handleAuthState();
  void _handleLogin();
  void _handleLogout();
  void _handleChangePass();
  void _handleFactoryReset();
  void _handleWifiScan();
  void _handleWifiConnect();
  void _handleWifiConnectState();
  void _handleRestart();
  void _handlePrinterReset();
  void _handleTestPage();
  void _handleOta();        // Callback after upload finishes
  void _handleOtaUpload();  // Streams to flash during upload
  void _handleOtaUrl();     // download firmware from an https:// URL
  void _handleSettings();   // server name + feature switches
  void _handleNetwork();    // DHCP / static IPv4 for the client link
  void _handleDebug();      // Read RTC crash log
  void _handleNotFound();

  void _sendPage();
  static String _jsonEscape(const String& s);
};

#endif // WEB_UI_H
