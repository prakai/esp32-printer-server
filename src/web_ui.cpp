#include "web_ui.h"
#include "crashlog.h"
#include "esp_task_wdt.h"
#include "features.h"
#include <HTTPUpdate.h>
#include <NetworkClientSecure.h>

// IDF's default root-CA bundle, already linked into the Arduino libs (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
extern const uint8_t x509_crt_bundle_start[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t x509_crt_bundle_end[]   asm("_binary_x509_crt_bundle_end");

// 任务句柄与 OTA 总开关（定义在 .ino 里）。
//
// ⚠️ v2.6.6：写 flash 期间必须把**所有碰 USB 的东西**都停掉。
// 原因：Update.begin() 会擦除整个 app 分区（1.9MB），Update.write() 逐块写入，
// 这段时间 flash cache 被禁用 —— 此时任何"从 flash 取指令"的代码执行都会 panic
// （Cache disabled but cached memory region accessed）。USB 驱动的代码就在 flash 上。
// 实测症状：固件上传完全部成功 → 设备立刻重启 → 分区写了一半 →
// bootloader 回退到旧分区 → **版本号纹丝不动**，OTA 永远失败。
//
// 三件事缺一不可：
//   ① g_otaBusy = true  → 打印任务暂停业务并**取消 WDT 订阅**（它订阅了 WDT，
//      挂起它就没人喂狗，超过 60 秒照样 WDT panic —— 所以不能挂起它）
//   ② 挂起 usbTaskHandle → 我们的 USB Host 任务不碰 USB 控制器
//   ③ 断开打印机设备 → 让 IDF 内部的 usbHostTask 也无事可做
extern TaskHandle_t usbTaskHandle;
extern volatile bool g_otaBusy;
// 全局 UsbPrinter 对象（定义在 .ino 里）
extern UsbPrinter usbPrinter;
static bool s_usbTaskSuspended = false;

static void otaSuspendPrintTask() {
  // ① 通知打印任务：暂停业务 + 取消 WDT 订阅（不要挂起它！）
  g_otaBusy = true;

  // ② 挂起 USB Host 任务（它没订阅 WDT，挂起是安全的）→ 我们的 USB 任务不碰 USB 控制器。
  //
  // ⚠️ v2.6.8：**不再断开打印机设备**。
  //    v2.6.6/2.6.7 为了让 IDF 内部 usbHostTask 也闲下来，会先断开打印机 ——
  //    副作用是**设备重启后打印机不再自动重新枚举**（实测 1390 升级后
  //    usb.attached=false，得靠人拔插 USB 线）。
  //    实测证明：只要打印机状态正常（不卡在半截作业上），写 flash 期间
  //    挂起我们自己的 USB 任务就够了，OTA 本来就是概率性成功（HP 撞了 4 次才成，
  //    1390 两次都成）—— 不需要靠断开来提高成功率。
  if (usbTaskHandle != NULL && usbTaskHandle != xTaskGetCurrentTaskHandle()) {
    vTaskSuspend(usbTaskHandle);
    s_usbTaskSuspended = true;
  }
}
static void otaResumePrintTask() {
  if (s_usbTaskSuspended && usbTaskHandle != NULL) {
    vTaskResume(usbTaskHandle);
    s_usbTaskSuspended = false;
  }
  g_otaBusy = false;
}

static String hex4(uint16_t v) { char b[8]; snprintf(b, sizeof(b), "%04X", v); return String(b); }
static String hex2(uint8_t v)  { char b[4]; snprintf(b, sizeof(b), "%02X", v); return String(b); }

String WebUI::_jsonEscape(const String& s) {
  String o;
  o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if (c == '\n') o += "\\n";
    else if (c == '\r') o += "\\r";
    else if (c == '\t') o += "\\t";
    else if ((uint8_t)c < 0x20) { /* 忽略控制字符 */ }
    else o += c;
  }
  return o;
}

WebUI::WebUI(WiFiManager& wifi, UsbPrinter& printer, PrintServer& printSvr)
  : _server(WEB_SERVER_PORT), _wifi(wifi), _printer(printer), _printSvr(printSvr),
    _otaRejected(false) {}

// ===============================================================
//  鉴权
// ===============================================================
String WebUI::_reqToken() {
  if (_server.hasHeader("Cookie")) {
    String c = "; " + _server.header("Cookie");
    // 前面带分隔符匹配，避免把 XPSID= 之类的别家 cookie 当成我们的
    int i = c.indexOf("; " AUTH_SESSION_COOKIE "=");
    if (i < 0) i = c.indexOf(";" AUTH_SESSION_COOKIE "=") - 1;
    if (i >= 0) {
      String t = c.substring(i + 2 + strlen(AUTH_SESSION_COOKIE) + 1);
      int e = t.indexOf(';');
      if (e >= 0) t = t.substring(0, e);
      t.trim();
      if (t.length()) return t;
    }
  }
  if (_server.hasHeader("Authorization")) {
    String a = _server.header("Authorization");
    if (a.startsWith("Bearer ")) return a.substring(7);
  }
  // ⚠️ v2.6.7 兜底：WebServer 会把请求里的 cookie 自动解析进 arg() 集合，
  // 这条路**不受 collectHeaders 限制**。在 multipart upload 回调里，
  // hasHeader("Cookie") 偶尔取不到值（实测：带 Cookie 头上传固件会被判成
  // "未登录"），但 arg("PSID") 一直都在 —— 浏览器发起的 OTA 正是靠 Cookie 鉴权，
  // 走不通就等于网页上的固件上传按钮完全不能用。
  if (_server.hasArg(AUTH_SESSION_COOKIE)) {
    String t = _server.arg(AUTH_SESSION_COOKIE);
    t.trim();
    if (t.length()) return t;
  }
  return String();
}

// 简易 CSRF 防护：跨站请求一定带 Origin，这里要求它和 Host 一致。
// v2.9.7：再加 Host 白名单挡 DNS 重绑定——重绑定时 Origin 和 Host 都是
// attacker.com，只比较两者会放行；配合出厂 admin/admin 可整机接管。
bool WebUI::_hostOk() {
  String h = _server.hostHeader();
  if (!h.length()) return true;                      // HTTP/1.0 无 Host：只可能是直连
  int c = h.indexOf(':');
  if (c >= 0) h = h.substring(0, c);
  if (h == WiFi.localIP().toString() || h == WiFi.softAPIP().toString()) return true;
  if (h.equalsIgnoreCase(MDNS_HOSTNAME ".local") || h.equalsIgnoreCase(MDNS_HOSTNAME)) return true;
  String hn = _wifi.getHostname();
  if (hn.length() && (h.equalsIgnoreCase(hn) || h.equalsIgnoreCase(hn + ".local"))) return true;
  return false;
}

bool WebUI::_sameOrigin() {
  if (!_hostOk()) return false;
  if (!_server.hasHeader("Origin")) return true;
  // Host 用专门的接口读，不依赖 collectHeaders 里是否登记了该名字
  String host = _server.hostHeader();
  if (!host.length())                return true;   // 老式请求没有 Host：不放行反而不合理
  String rest = _server.header("Origin");
  int sl = rest.indexOf("//");
  if (sl >= 0) rest = rest.substring(sl + 2);
  int sp = rest.indexOf('/');
  if (sp > 0) rest = rest.substring(0, sp);
  return rest.equalsIgnoreCase(host);
}

bool WebUI::_requireAuth(bool allowDefaultPass) {
#if !AUTH_ENABLED
  (void)allowDefaultPass;
  return true;
#else
  if (!_hostOk() || (_server.method() != HTTP_GET && !_sameOrigin())) {
    _server.send(403, "application/json; charset=utf-8", "{\"error\":\"cross-origin\"}");
    return false;
  }
  String tok = _reqToken();
  if (!_auth.validate(tok)) {
    _server.send(401, "application/json; charset=utf-8", "{\"error\":\"unauthorized\"}");
    return false;
  }
  // 出厂默认密码还挂着：除了"配 WiFi"和"改密码"之外一律拒绝，
  // 逼着用户先把默认口令换掉再上线。
  if (!allowDefaultPass && !_auth.hasCustomPassword()) {
    _server.send(403, "application/json; charset=utf-8",
                 "{\"error\":\"default-password\",\"needChange\":true}");
    return false;
  }
  return true;
#endif
}

// ===============================================================
void WebUI::begin() {
  _auth.begin();

  // 关键：WebServer 默认只收集 Authorization / ETag 两个请求头，
  // 其余一律 _collectHeader 里被 "header skipped" 丢掉。
  // 不在这里登记 Cookie / Origin，hasHeader("Cookie") 永远为假 →
  // 登录成功但之后每个请求都 401。
  static const char* kCollect[] = {"Cookie", "Origin"};
  _server.collectHeaders(kCollect, 2);

  _server.on("/",                     HTTP_GET,  [this]() { _handleRoot(); });
  _server.on("/api/auth/state",       HTTP_GET,  [this]() { _handleAuthState(); });
  _server.on("/api/auth/login",       HTTP_POST, [this]() { _handleLogin(); });
  _server.on("/api/auth/logout",      HTTP_POST, [this]() { _handleLogout(); });
  _server.on("/api/auth/passwd",      HTTP_POST, [this]() { _handleChangePass(); });
  _server.on("/api/status",           HTTP_GET,  [this]() { _handleStatus(); });
  _server.on("/api/wifi/scan",        HTTP_GET,  [this]() { _handleWifiScan(); });
  _server.on("/api/wifi/connect",     HTTP_POST, [this]() { _handleWifiConnect(); });
  _server.on("/api/wifi/connect-state", HTTP_GET, [this]() { _handleWifiConnectState(); });
  _server.on("/api/restart",          HTTP_POST, [this]() { _handleRestart(); });
  _server.on("/api/printer/reset",    HTTP_POST, [this]() { _handlePrinterReset(); });
  _server.on("/api/testpage",         HTTP_POST, [this]() { _handleTestPage(); });
  _server.on("/api/factory-reset",    HTTP_POST, [this]() { _handleFactoryReset(); });
  _server.on("/api/ota",              HTTP_POST,
             [this]() { _handleOta(); },
             [this]() { _handleOtaUpload(); });
  _server.on("/api/ota/url",          HTTP_POST, [this]() { _handleOtaUrl(); });
  _server.on("/api/settings",         HTTP_POST, [this]() { _handleSettings(); });
  _server.on("/api/debug",            HTTP_GET,  [this]() { _handleDebug(); });
  _server.onNotFound([this]() { _handleNotFound(); });

  _server.begin();
  Serial.printf("[Web] Admin UI started on :%d (changes require login)\n", WEB_SERVER_PORT);
}

void WebUI::task() {
  _server.handleClient();
  _auth.task();
}

// 读取 RTC 崩溃日志（reset 不清零，断电才清），用于无串口时定位崩溃点
void WebUI::_handleDebug() {
  if (!_requireAuth()) return;
  String j = "{";
  j += "\"bootCount\":" + String(g_crash.bootCount) + ",";
  j += "\"rebootReason\":" + String(g_crash.rebootReason) + ",";
  j += "\"stageSeq\":" + String(g_crash.stageSeq) + ",";
  // ⚠️ 这些 stage 字符串必须走 _jsonEscape —— 它们来自 RTC（结构体布局变更后
  //    可能残留旧数据），里面可能有控制字符。直接塞进 JSON 会让整个响应
  //    变成**非法 JSON**，所有排障脚本都解析失败（v2.7.3 踩过）。
  j += "\"stage\":\"" + _jsonEscape(String(g_crash.stageStr)) + "\",";
  j += "\"stageLine\":" + String(g_crash.stageLine) + ",";
  j += "\"lastCrashStage\":\"" + _jsonEscape(String(g_crash.lastCrashStage)) + "\",";
  j += "\"lastCrashLine\":" + String(g_crash.lastCrashLine) + ",";
  // bootStage：本次启动走到哪一步（只由 markBootStage 写，热路径不碰）。
  // 固件启动到一半崩溃 + bootloader 回退后，lastCrashStage 就是上一轮的 bootStage，
  // 直接指向崩溃点。
  j += "\"bootStage\":\"" + _jsonEscape(String(g_crash.bootStage)) + "\",";
  j += "\"bootStageLine\":" + String(g_crash.bootStageLine) + ",";
  j += "\"ippDiag\":\"" + _jsonEscape(String(g_crash.ippDiag)) + "\",";
  j += "\"uptimeAtStage\":" + String(g_crash.uptimeAtStage) + ",";
  j += "\"ctrlHung\":" + String(_printer.isCtrlHung() ? "true" : "false") + ",";
  j += "\"leakedXfers\":" + String(_printer.getLeakedXfers()) + ",";
  j += "\"uptime\":" + String(millis() / 1000) + ",";
  j += "\"freeHeap\":" + String(ESP.getFreeHeap()) + ",";
  j += "\"fw\":\"" FW_VERSION "\"";
  j += "}";
  _server.send(200, "application/json; charset=utf-8", j);
}

// ---------------------------------------------------------------
void WebUI::_handleRoot() {
  _sendPage();
}

void WebUI::_handleAuthState() {
  String tok = _reqToken();
  bool ok = _auth.validate(tok);
  String j = "{";
  j += "\"authRequired\":" + String(AUTH_ENABLED ? "true" : "false") + ",";
  j += "\"authenticated\":" + String(ok ? "true" : "false") + ",";
  j += "\"needChange\":" + String(_auth.hasCustomPassword() ? "false" : "true") + ",";
  j += "\"user\":\"" + _jsonEscape(_auth.getUser()) + "\",";
  j += "\"sessions\":" + String(_auth.activeSessions()) + ",";
  j += "\"locked\":" + String(_auth.isLockedOut() ? "true" : "false") + ",";
  j += "\"lockMs\":" + String(_auth.lockoutRemainingMs()) + ",";
  j += "\"failCount\":" + String(_auth.failCount());
  j += "}";
  _server.send(200, "application/json; charset=utf-8", j);
}

// 会话 Cookie：HttpOnly 挡 JS 读取，SameSite=Strict 挡跨站自动带上
static String psCookie(const String& tok, bool drop = false) {
  return String(AUTH_SESSION_COOKIE) + "=" + tok +
         "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
         String(drop ? 0 : AUTH_SESSION_TIMEOUT_MS / 1000);
}

void WebUI::_handleLogin() {
  if (!_sameOrigin()) { _server.send(403, "application/json", "{\"success\":false,\"error\":\"cross-origin\"}"); return; }

  // 已经拿着有效会话的浏览器重复登录（刷新页面、多标签打开）——直接续期，不新占槽位。
  // 否则每次刷新都烧掉一个会话槽，很快就满了。
  String cur = _reqToken();
  if (cur.length() && _auth.validate(cur)) {
    _server.sendHeader("Set-Cookie", psCookie(cur));
    String j2 = "{\"success\":true,\"needChange\":";
    j2 += (_auth.hasCustomPassword() ? "false" : "true");
    j2 += "}";
    _server.send(200, "application/json; charset=utf-8", j2);
    return;
  }

  String tok, err;
  if (_auth.login(_server.arg("user"), _server.arg("pass"), tok, err)) {
    _server.sendHeader("Set-Cookie", psCookie(tok));
    String j = "{\"success\":true,\"needChange\":";
    j += (_auth.hasCustomPassword() ? "false" : "true");
    j += "}";
    _server.send(200, "application/json; charset=utf-8", j);
  } else {
    _server.send(401, "application/json; charset=utf-8",
                 "{\"success\":false,\"error\":\"" + _jsonEscape(err) + "\"}");
  }
}

void WebUI::_handleLogout() {
  if (!_sameOrigin()) { _server.send(403, "application/json", "{\"success\":false,\"error\":\"cross-origin\"}"); return; }
  _auth.logout(_reqToken());
  _server.sendHeader("Set-Cookie", psCookie("", true));
  _server.send(200, "application/json", "{\"success\":true}");
}

void WebUI::_handleChangePass() {
  if (!_sameOrigin()) { _server.send(403, "application/json", "{\"success\":false,\"error\":\"cross-origin\"}"); return; }
  String tok = _reqToken();
  if (!_auth.validate(tok)) {
    _server.send(401, "application/json", "{\"success\":false,\"error\":\"Please log in first\"}");
    return;
  }
  String op = _server.arg("oldpass");
  String np = _server.arg("newpass");
  String err;
  if (_server.arg("newpass2") != np) {
    _server.send(400, "application/json; charset=utf-8", "{\"success\":false,\"error\":\"The two new passwords do not match\"}");
    return;
  }
  if (!_auth.changePassword(op, np, err)) {
    _server.send(400, "application/json; charset=utf-8",
                 "{\"success\":false,\"error\":\"" + _jsonEscape(err) + "\"}");
    return;
  }
  // 改密会踢掉所有会话，这里顺手给当前浏览器签一个新的，用户不用重新登录
  String tok2, err2;
  if (_auth.login(_auth.getUser(), np, tok2, err2)) {
    _server.sendHeader("Set-Cookie", psCookie(tok2));
  }
  _server.send(200, "application/json; charset=utf-8", "{\"success\":true}");
}

void WebUI::_handleFactoryReset() {
  // 恢复出厂允许在"还没改默认密码"时也执行（本身就是兜底手段）
  if (!_requireAuth(true)) return;
  _server.send(200, "application/json", "{\"success\":true}");
  delay(300);
  _wifi.clearCredentials();
  _auth.clearPassword();
  featuresSave(Features());     // all features back on
  serverNameSave(MDNS_HOSTNAME);
  Serial.println("[SYS] Factory reset, restarting");
  ESP.restart();
}

void WebUI::_handleStatus() {
  if (!_requireAuth(true)) return;    // 只读数据，登录即可看
  const UsbInfo&     ui = _printer.getUsbInfo();
  // 拷一份再用：USB 任务可能同时在重写这些 String。拿不到锁就沿用上一次的副本。
  static PrinterInfo pi;
  _printer.getPrinterInfoCopy(pi, 50);
  PrintJob job = _printSvr.getCurrentJob();

  String j = "{";
  j += "\"wifi\":{";
  j += "\"connected\":" + String(_wifi.isConnected() ? "true" : "false") + ",";
  j += "\"ssid\":\"" + _jsonEscape(_wifi.getSSID()) + "\",";
  j += "\"ip\":\"" + _wifi.getIP() + "\",";
  j += "\"rssi\":" + String(_wifi.getRSSI()) + ",";
  // v2.5.0：链路质量（排"网络抖动"用）
  j += "\"rssiMin\":" + String(_wifi.getRssiMin()) + ",";
  j += "\"rssiAvg\":" + String(_wifi.getRssiAvg()) + ",";
  j += "\"offlineMs\":" + String(_wifi.getOfflineMs()) + ",";
  j += "\"disconnects\":" + String(_wifi.getDisconnectCount()) + ",";
  j += "\"reconnects\":" + String(_wifi.getReconnectCount()) + ",";
  j += "\"retryMs\":" + String(_wifi.getRetryIntervalMs()) + ",";
  j += "\"fallbackAp\":" + String(_wifi.isFallbackAp() ? "true" : "false") + ",";
  j += "\"mode\":\"" + String(_wifi.getMode() == WSTATE_STATION ? "station" : "ap") + "\"},";

  j += "\"printer\":{";
  j += "\"state\":" + String((int)_printer.getState()) + ",";
  j += "\"stateText\":\"" + _jsonEscape(_printer.getStateText()) + "\",";
  j += "\"connected\":" + String(_printer.isConnected() ? "true" : "false") + ",";
  j += "\"ready\":" + String(_printer.isReady() ? "true" : "false") + ",";
  j += "\"mfg\":\"" + _jsonEscape(pi.mfg) + "\",";
  j += "\"mdl\":\"" + _jsonEscape(pi.mdl) + "\",";
  j += "\"cmd\":\"" + _jsonEscape(pi.cmd) + "\",";
  j += "\"cls\":\"" + _jsonEscape(pi.cls) + "\",";
  j += "\"des\":\"" + _jsonEscape(pi.des) + "\",";
  j += "\"sern\":\"" + _jsonEscape(pi.sern) + "\",";
  j += "\"deviceId\":\"" + _jsonEscape(pi.deviceId) + "\",";
  j += "\"statusText\":\"" + _jsonEscape(_printer.getStatusText()) + "\",";
  j += "\"portStatus\":" + String(_printer.getPortStatus()) + ",";
  j += "\"portStatusValid\":" + String(_printer.portStatusValid() ? "true" : "false") + ",";
  j += "\"statusAge\":" + String(_printer.portStatusAge()) + ",";
  j += "\"paperOut\":" + String(_printer.isPaperOut() ? "true" : "false") + ",";
  j += "\"offline\":" + String(_printer.portStatusValid() && !_printer.isSelected() ? "true" : "false") + ",";
  j += "\"error\":" + String(_printer.hasError() ? "true" : "false") + ",";
  // 连续无响应时进入快速失败保护（此时网页仍然可用），原因直接告诉用户
  j += "\"stalled\":" + String(_printer.isStalled() ? "true" : "false") + ",";
  j += "\"bidir\":" + String(_printer.isBidirActive() ? "true" : "false") + ",";
  // 回读通道是否处于"暂停、等重试"状态（v2.6.4 起会定时重试）
  j += "\"bidirStalled\":" + String(_printer.isBidirStalled() ? "true" : "false") + ",";
  // 纯透传模式：固件一个字都不往打印机嘴里塞（Epson 1390 等自带收尾协议的机型）
  j += "\"passthrough\":" + String(_printer.passthrough() ? "true" : "false") + ",";
  // 主机型不认纯文本测试页（发过去会把它卡死），网页据此隐藏按钮
  j += "\"stallReason\":\"" + _jsonEscape(_printer.getStallReason()) + "\",";
  j += "\"testPageOk\":" + String(_printer.textTestPageSupported() ? "true" : "false") + "},";

  j += "\"usb\":{";
  j += "\"attached\":" + String(ui.attached ? "true" : "false") + ",";
  j += "\"devAddr\":" + String(ui.devAddr) + ",";
  j += "\"vid\":\"" + hex4(ui.vid) + "\",";
  j += "\"pid\":\"" + hex4(ui.pid) + "\",";
  j += "\"bcdUsb\":\"" + hex4(ui.bcdUsb) + "\",";
  j += "\"iface\":" + String(ui.ifaceNum) + ",";
  j += "\"ifaceClass\":\"" + hex2(ui.ifaceClass) + "\",";
  j += "\"subClass\":\"" + hex2(ui.ifaceSubClass) + "\",";
  j += "\"protocol\":" + String(ui.ifaceProtocol) + ",";
  j += "\"epOut\":\"" + hex2(ui.epOut) + "\",";
  j += "\"epIn\":\"" + hex2(ui.epIn) + "\",";
  j += "\"epOutMps\":" + String(ui.epOutMps) + ",";
  j += "\"epInMps\":" + String(ui.epInMps) + ",";
  // 提示这台机器是标准打印机类还是厂商私有/描述不标准的 IPP 设备
  j += "\"ipp\":" + String(_printer.isIppDevice() ? "true" : "false") + ",";
  j += "\"ippIfaces\":" + String(ui.ippIfaces) + ",";
  j += "\"enumCount\":" + String(ui.enumCount) + ",";
  j += "\"lastError\":" + String(ui.lastError) + "},";
  j += "\"printerError\":\"" + _jsonEscape(_printer.getLastError()) + "\",";

  j += "\"job\":{";
  j += "\"active\":" + String(job.active ? "true" : "false") + ",";
  j += "\"bytesReceived\":" + String(job.bytesReceived) + ",";
  j += "\"bytesSent\":" + String(job.bytesSent) + ",";
  // 打印机经 Bulk IN 回吐、已写回客户端的字节数（>0 说明双向通道通了）
  j += "\"bytesReturned\":" + String(job.bytesReturned) + ",";
  j += "\"client\":\"" + String(job.clientIP) + "\",";
  // 上一份作业最后 24 字节（十六进制）。用来判断驱动有没有自己收尾：
  // UEL "1B 25 2D 31 32 33 34 35 58" / "%%EOF" / "@PJL EOJ" / 以 "0C" 结尾
  // = 已自收尾，固件不该再补 FF。
  j += "\"tailHex\":\"" + _jsonEscape(_printSvr.getJobTailHex()) + "\",";
  // 作业开头 24 字节：%PDF=PCLm、@PJL=PJL 系、%!PS=PostScript、1B 40=ESC/P，一眼看出语言
  j += "\"headHex\":\"" + _jsonEscape(_printSvr.getJobHeadHex()) + "\",";
  j += "\"elapsed\":" + String(job.active ? (millis() - job.startTime) : 0) + "},";

  j += "\"stats\":{";
  j += "\"totalJobs\":" + String(_printSvr.getTotalJobs()) + ",";
  j += "\"totalBytes\":" + String(_printSvr.getTotalBytes()) + ",";
  j += "\"failedJobs\":" + String(_printSvr.getFailedJobs()) + ",";
  j += "\"txErrors\":" + String(_printer.getTxErrors()) + ",";
  j += "\"recover\":" + String(_printer.getRecoverCount()) + ",";
  j += "\"recoverOk\":" + String(_printer.getRecoverOk()) + ",";
  // 累计从 Bulk IN 读回的字节数（打印机侧 -> 板子，含无客户端时被丢弃的）
  j += "\"rxBytes\":" + String(_printer.getRxBytes()) + ",";
  // 因为已有作业在跑而被拒的连接数（Windows 后台重试时会看到它涨）
  j += "\"rejected\":" + String(_printSvr.getRejectedCount()) + ",";
  j += "\"lastJob\":\"" + _jsonEscape(_printSvr.getLastJob()) + "\",";
  j += "\"uptime\":" + String(millis() / 1000) + ",";
  j += "\"freeHeap\":" + String(ESP.getFreeHeap()) + ",";
  j += "\"freePsram\":" + String(ESP.getFreePsram()) + ",";
  j += "\"fw\":\"" + String(FW_VERSION) + "\"},";

  j += "\"name\":\"" + _jsonEscape(_wifi.getHostname()) + "\",";
  j += "\"features\":{";
  j += "\"mdns\":" + String(g_feat.mdns ? "true" : "false") + ",";
  j += "\"wifiweb\":" + String(g_feat.wifiweb ? "true" : "false") + ",";
  j += "\"ota\":" + String(g_feat.ota ? "true" : "false") + ",";
  j += "\"ipp\":" + String(g_feat.ipp ? "true" : "false") + ",";
  j += "\"usbip\":" + String(g_feat.usbip ? "true" : "false") + ",";
  j += "\"history\":" + String(g_feat.history ? "true" : "false") + "},";

  // newest first: [endUptimeS, client, proto, bytes, durationMs, ok]
  j += "\"history\":[";
  if (g_feat.history) {
    static JobRecord hist[PrintServer::HISTORY_LEN];   // static: keep 1 KB off the loop stack
    size_t n = _printSvr.getHistory(hist, PrintServer::HISTORY_LEN);
    for (size_t i = 0; i < n; i++) {
      const JobRecord& r = hist[i];
      if (i) j += ",";
      j += "[" + String(r.endUptimeS) + ",\"" + _jsonEscape(String(r.client)) + "\",\"" +
           String(r.proto) + "\"," + String(r.bytes) + "," + String(r.durationMs) + "," +
           (r.ok ? "true" : "false") + "]";
    }
  }
  j += "],";

  j += "\"ops\":{";
  j += "\"testpage\":" + String((int)_printSvr.testPageState()) + ",";
  j += "\"testpageMsg\":\"" + _jsonEscape(_printSvr.testPageMsg()) + "\",";
  j += "\"usbReset\":" + String((int)_printSvr.resetState()) + ",";
  j += "\"usbResetMsg\":\"" + _jsonEscape(_printSvr.resetMsg()) + "\"}";

  j += "}";
  _server.send(200, "application/json; charset=utf-8", j);
}

void WebUI::_handleWifiScan() {
  // 配网场景（出厂默认密码）也必须能扫描，否则新设备根本配不了网
  if (!_requireAuth(true)) return;
  if (!_wifiWebAllowed()) return;
  bool start = _server.hasArg("start") && _server.arg("start") == "1";
  _server.send(200, "application/json; charset=utf-8", _wifi.scanNetworks(start));
}

void WebUI::_handleWifiConnect() {
  // 配网是最基础的功能，出厂默认密码状态下也允许（否则新设备根本连不上网）
  if (!_requireAuth(true)) return;
  if (!_wifiWebAllowed()) return;
  String ssid = _server.arg("ssid");
  String pass = _server.arg("password");
  if (ssid.length() == 0 || ssid.length() > 32 ||
      (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63))) {
    _server.send(400, "application/json; charset=utf-8",
                 "{\"success\":false,\"error\":\"SSID must be 1-32 bytes; password empty or 8-63 bytes\"}");
    return;
  }
  // 非阻塞：先回响应，task() 里再动射频；热点全程不关，结果走 /api/wifi/connect-state
  if (!_wifi.requestConnect(ssid, pass)) {
    _server.send(409, "application/json; charset=utf-8",
                 "{\"success\":false,\"error\":\"Already connecting, please wait\"}");
    return;
  }
  _server.send(200, "application/json; charset=utf-8", "{\"success\":true,\"pending\":true}");
}

void WebUI::_handleWifiConnectState() {
  if (!_requireAuth(true)) return;
  String j = "{\"state\":" + String((int)_wifi.getConnectState());
  j += ",\"ip\":\"" + _wifi.getStaIP() + "\"";
  j += ",\"ssid\":\"" + _jsonEscape(_wifi.getSSID()) + "\"}";
  _server.send(200, "application/json; charset=utf-8", j);
}

void WebUI::_handleRestart() {
  if (!_requireAuth()) return;
  _server.send(200, "application/json", "{\"success\":true}");
  delay(300);
  ESP.restart();
}

void WebUI::_handlePrinterReset() {
  if (!_requireAuth()) return;
  // 软复位要走控制传输，打印机不应答时能阻塞几十秒 —— 交给打印任务去做，
  // 网页立刻返回，前端轮询 ops.usbReset 看结果。
  _printSvr.requestPrinterReset();
  _server.send(200, "application/json; charset=utf-8", "{\"success\":true,\"pending\":true}");
}

void WebUI::_handleTestPage() {
  if (!_requireAuth()) return;
  _printSvr.requestTestPage();
  _server.send(200, "application/json; charset=utf-8", "{\"success\":true,\"pending\":true}");
}

void WebUI::_handleNotFound() {
  _server.send(404, "text/plain", "Not Found");
}

static void sendFail(WebServer& s, int code, const String& err) {
  s.send(code, "application/json; charset=utf-8", "{\"success\":false,\"error\":\"" + err + "\"}");
}

// Web Wi-Fi setup switch. Never blocks setup/fallback AP mode, or the user could be locked out.
bool WebUI::_wifiWebAllowed() {
  if (g_feat.wifiweb || _wifi.getMode() != WSTATE_STATION || _wifi.isFallbackAp()) return true;
  sendFail(_server, 403, "Wi-Fi setup from the web is disabled in Settings");
  return false;
}

// POST name=<server name>&mdns=1&wifiweb=1&ota=1&ipp=1&usbip=1&history=1 -> save to NVS + reboot
void WebUI::_handleSettings() {
  if (!_requireAuth()) return;
  String name = _server.arg("name");
  name.trim();
  name.toLowerCase();
  if (!validServerName(name.c_str())) {
    sendFail(_server, 400, "Server name: 1-63 chars, a-z 0-9 and '-', not starting or ending with '-'");
    return;
  }
  Features f;
  f.mdns    = _server.arg("mdns") == "1";
  f.wifiweb = _server.arg("wifiweb") == "1";
  f.ota     = _server.arg("ota") == "1";
  f.ipp     = _server.arg("ipp") == "1";
  f.usbip   = _server.arg("usbip") == "1";
  f.history = _server.arg("history") == "1";
  featuresSave(f);
  serverNameSave(name);
  Serial.printf("[Web] Settings saved (name=%s), restarting\n", name.c_str());
  _server.send(200, "application/json", "{\"success\":true}");
  delay(400);
  ESP.restart();
}

// POST url=https://... : device downloads the firmware itself and flashes it.
// Certificate is checked against the built-in root-CA bundle (no setInsecure()).
void WebUI::_handleOtaUrl() {
  if (!_requireAuth()) return;
  if (!g_feat.ota) { sendFail(_server, 403, "OTA is disabled in Settings"); return; }
  String url = _server.arg("url");
  url.trim();
  if (!url.startsWith("https://") || url.length() > 512) {
    sendFail(_server, 400, "URL must start with https://");
    return;
  }
  if (_printSvr.getCurrentJob().active) {
    sendFail(_server, 409, "A print job is running, try again when idle");
    return;
  }

  NetworkClientSecure client;
  client.setCACertBundle(x509_crt_bundle_start, x509_crt_bundle_end - x509_crt_bundle_start);
  httpUpdate.rebootOnUpdate(false);
  httpUpdate.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);   // e.g. GitHub release assets
  httpUpdate.onProgress([](int, int) { esp_task_wdt_reset(); }); // loop() is blocked meanwhile

  Serial.printf("[OTA] Updating from %s\n", url.c_str());
  otaSuspendPrintTask();
  t_httpUpdate_return r = httpUpdate.update(client, url);
  if (r == HTTP_UPDATE_OK) {
    Serial.println("[OTA] Update from URL done, restarting");
    _server.send(200, "application/json", "{\"success\":true}");
    delay(400);
    ESP.restart();
  }
  otaResumePrintTask();
  String err = (r == HTTP_UPDATE_NO_UPDATES) ? String("Server reported no update")
                                             : httpUpdate.getLastErrorString();
  Serial.printf("[OTA] Update from URL failed: %s\n", err.c_str());
  sendFail(_server, 502, _jsonEscape(err));
}

// ---------------------------------------------------------------
//  静态页面（放 flash，不像以前那样每次请求都在堆上拼一个 30KB 的 String）
// ---------------------------------------------------------------
static const char PAGE_HTML[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b1220">
<title>Wi-Fi Print Server</title>
<style>
:root{
  --bg:#0b1220;--card:#141c2e;--card2:#1b2537;--line:#26314a;--tx:#e6ecf7;--tx2:#93a2bd;--tx3:#68788f;
  --ok:#34d399;--okb:#0d3b31;--warn:#fbbf24;--warnb:#412f0a;--err:#f87171;--errb:#48181a;
  --acc:#4f8cff;--acc2:#2f6ae0;
}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  background:var(--bg);color:var(--tx);min-height:100vh;-webkit-font-smoothing:antialiased;line-height:1.5}
.wrap{max-width:1080px;margin:0 auto;padding:10px 14px 48px}
header.top{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 2px 12px}
.brand{display:flex;align-items:center;gap:11px;min-width:0}
.ico{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,var(--acc),#7c3aed);
  display:flex;align-items:center;justify-content:center;font-size:19px;flex:none}
.brand .t{font-size:1.02rem;font-weight:650;letter-spacing:.3px;white-space:nowrap}
.brand .s{font-size:.74rem;color:var(--tx3);margin-top:1px;overflow:hidden;text-overflow:ellipsis}
.chip{font-size:.72rem;color:var(--tx2);background:var(--card2);border:1px solid var(--line);
  padding:4px 10px;border-radius:999px;white-space:nowrap}
nav.tabs{display:flex;gap:4px;overflow-x:auto;padding:6px 0 10px;border-bottom:1px solid var(--line);margin-bottom:14px}
.tab{flex:none;background:transparent;border:none;color:var(--tx3);font-size:.86rem;font-weight:600;
  padding:8px 14px;border-radius:9px;cursor:pointer;transition:.15s;white-space:nowrap;font-family:inherit}
.tab:hover{color:var(--tx2);background:var(--card)}
.tab.active{color:#fff;background:var(--acc)}
.panel{display:none}.panel.on{display:block}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:13px;padding:15px 17px}
.card h2{font-size:.74rem;text-transform:uppercase;letter-spacing:.08em;color:var(--tx3);margin-bottom:11px;font-weight:700}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:7px 0;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:none}
.k{color:var(--tx2);font-size:.83rem;white-space:nowrap}
.v{font-weight:550;font-size:.83rem;text-align:right;word-break:break-all}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.73rem;font-weight:650}
.b-green{background:var(--okb);color:var(--ok)}.b-red{background:var(--errb);color:var(--err)}
.b-yellow{background:var(--warnb);color:var(--warn)}.b-gray{background:var(--card2);color:var(--tx2)}
.b-blue{background:#12335e;color:#93c5fd}
.btn{padding:9px 15px;border:none;border-radius:9px;font-size:.85rem;font-weight:600;cursor:pointer;
  transition:.16s;font-family:inherit;background:var(--card2);color:var(--tx)}
.btn:hover{opacity:.86}
.btn-primary{background:var(--acc);color:#fff}.btn-primary:hover{background:var(--acc2)}
.btn-danger{background:var(--errb);color:var(--err);border:1px solid #7f2b2b}
.btn-ghost{background:transparent;border:1px solid var(--line);color:var(--tx2)}
.btn-sm{padding:7px 12px;font-size:.8rem}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
select,input[type=text],input[type=password],input[type=file]{width:100%;padding:9px 11px;margin-bottom:9px;
  background:#0f1729;border:1px solid var(--line);border-radius:9px;color:var(--tx);font-size:.88rem;font-family:inherit}
select:focus,input:focus{outline:none;border-color:var(--acc)}
input::placeholder{color:#54637a}
.bar{height:6px;background:var(--card2);border-radius:3px;overflow:hidden;margin-top:10px}
.fill{height:100%;background:var(--acc);width:0;transition:width .25s}
.hint{color:var(--tx3);font-size:.77rem;line-height:1.65;margin-top:9px}
.hint b{color:var(--tx2)}
.banner{display:flex;gap:10px;align-items:flex-start;padding:11px 14px;border-radius:11px;
  font-size:.83rem;margin-bottom:13px;line-height:1.6}
.banner.warn{background:var(--warnb);border:1px solid #7a5a12;color:#fde68a}
.banner.err{background:var(--errb);border:1px solid #7f2b2b;color:#fecaca}
.banner.ok{background:var(--okb);border:1px solid #166e56;color:#a7f3d0}
.box-none{display:none}
ol{margin:0;padding-left:19px;color:var(--tx2);font-size:.8rem;line-height:1.85}
ol b{color:var(--tx)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:640px){.two{grid-template-columns:1fr}.brand .t{font-size:.95rem}}
.pulse{animation:pu 1.4s infinite}@keyframes pu{0%,100%{opacity:1}50%{opacity:.42}}
.mask{position:fixed;inset:0;background:rgba(6,10,20,.86);backdrop-filter:blur(4px);
  display:flex;align-items:center;justify-content:center;padding:20px;z-index:50}
.login{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px 22px;width:100%;max-width:372px}
.login h2{font-size:1.05rem;margin-bottom:6px}
#toast{position:fixed;left:50%;transform:translateX(-50%);bottom:22px;z-index:80;display:flex;
  flex-direction:column;gap:8px;align-items:center;pointer-events:none}
.tst{background:#1e2a42;border:1px solid var(--line);color:var(--tx);padding:9px 16px;border-radius:10px;
  font-size:.82rem;box-shadow:0 8px 26px rgba(0,0,0,.45);animation:fade 2.6s forwards}
.tst.ok{border-color:#166e56;color:#a7f3d0}.tst.err{border-color:#7f2b2b;color:#fecaca}
@keyframes fade{0%{opacity:0;transform:translateY(8px)}12%{opacity:1;transform:none}
  82%{opacity:1}100%{opacity:0;transform:translateY(6px)}}
.foot{text-align:center;color:#3c4a63;font-size:.72rem;margin-top:22px}
code{background:#0f1729;padding:1px 5px;border-radius:4px;font-size:.78rem;color:#93c5fd}
table.h{width:100%;border-collapse:collapse;font-size:.78rem}
table.h th{color:var(--tx3);font-weight:600;text-align:left;padding:5px 4px;border-bottom:1px solid var(--line)}
table.h td{padding:5px 4px;border-bottom:1px solid var(--line);color:var(--tx2);white-space:nowrap}
label.sw{display:flex;align-items:center;gap:9px;padding:6px 0;font-size:.84rem;color:var(--tx2);cursor:pointer}
label.sw input{width:16px;height:16px;accent-color:var(--acc)}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="ico">&#x1F5A8;</div>
      <div>
        <div class="t" id="topName">Wi-Fi Print Server</div>
        <div class="s" id="topSub">Loading status…</div>
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center">
      <span class="chip" id="topFw">—</span>
      <button class="btn btn-ghost btn-sm box-none" id="btnLogout" onclick="doLogout()">Log out</button>
    </div>
  </header>

  <div class="banner warn box-none" id="needChange">
    <span>&#9888;</span>
    <div><b>The factory default password is still in use.</b> For security, everything except "Connect Wi-Fi" and
    "Change password" is locked. Go to <b>System → Change admin password</b> first.</div>
  </div>
  <div class="banner err box-none" id="prStall">
    <span>&#9888;</span>
    <div id="prStallTxt"></div>
  </div>

  <nav class="tabs">
    <button class="tab active" id="tab-ov" onclick="tab('ov')">Overview</button>
    <button class="tab" id="tab-pr" onclick="tab('pr')">Printer</button>
    <button class="tab" id="tab-net" onclick="tab('net')">Network</button>
    <button class="tab" id="tab-sys" onclick="tab('sys')">System</button>
    <button class="tab" id="tab-gd" onclick="tab('gd')">Add printer</button>
  </nav>

  <!-- ========== Overview ========== -->
  <div class="panel on" id="pnl-ov">
    <div class="grid">
      <div class="card">
        <h2>Printer</h2>
        <div class="row"><span class="k">State</span><span id="p-state" class="badge b-gray">—</span></div>
        <div class="row"><span class="k">1284 port</span><span id="p-port" class="badge b-gray">—</span></div>
        <div class="row"><span class="k">Model</span><span class="v" id="p-mdl">—</span></div>
        <div class="row"><span class="k">Manufacturer</span><span class="v" id="p-mfg">—</span></div>
        <div class="row"><span class="k">Command set</span><span class="v" id="p-cmd">—</span></div>
      </div>

      <div class="card">
        <h2>Current job</h2>
        <div class="row"><span class="k">Active</span><span id="j-active" class="badge b-gray">Idle</span></div>
        <div class="row"><span class="k">Client</span><span class="v" id="j-client">—</span></div>
        <div class="row"><span class="k">Received</span><span class="v" id="j-recv">—</span></div>
        <div class="row"><span class="k">Sent to USB</span><span class="v" id="j-sent">—</span></div>
        <div class="row"><span class="k">Read back</span><span class="v" id="j-ret">—</span></div>
        <div class="row"><span class="k">Rate / time</span><span class="v" id="j-rate">—</span></div>
        <div class="hint">Raw socket :9100 &middot; one connection at a time (the PC spooler queues the rest)</div>
      </div>

      <div class="card">
        <h2>Statistics</h2>
        <div class="row"><span class="k">Total jobs</span><span class="v" id="s-jobs">0</span></div>
        <div class="row"><span class="k">Total data</span><span class="v" id="s-bytes">0 B</span></div>
        <div class="row"><span class="k">Failed jobs</span><span class="v" id="s-fail">0</span></div>
        <div class="row"><span class="k">USB transfer errors</span><span class="v" id="s-txerr">0</span></div>
        <div class="row"><span class="k">Rejected while busy</span><span class="v" id="s-rej">0</span></div>
        <div class="row"><span class="k">Last job</span><span class="v" id="s-last">—</span></div>
      </div>

      <div class="card">
        <h2>Device</h2>
        <div class="row"><span class="k">Uptime</span><span class="v" id="y-up">—</span></div>
        <div class="row"><span class="k">Free heap</span><span class="v" id="y-heap">—</span></div>
        <div class="row"><span class="k">Free PSRAM</span><span class="v" id="y-psram">—</span></div>
        <div class="row"><span class="k">Firmware</span><span class="v" id="y-fw">—</span></div>
      </div>

      <div class="card" id="hist-card">
        <h2>Job history (last 20, cleared on reboot)</h2>
        <table class="h"><thead><tr><th>Ended</th><th>Client</th><th>Proto</th><th>Size</th><th>Time</th><th>Result</th></tr></thead>
        <tbody id="hist-body"><tr><td colspan="6">No jobs yet</td></tr></tbody></table>
      </div>
    </div>
  </div>

  <!-- ========== Printer ========== -->
  <div class="panel" id="pnl-pr">
    <div class="grid">
      <div class="card">
        <h2>USB link</h2>
        <div class="row"><span class="k">Connection</span><span id="u-conn" class="badge b-gray">—</span></div>
        <div class="row"><span class="k">VID : PID</span><span class="v" id="u-vidpid">—</span></div>
        <div class="row"><span class="k">USB version</span><span class="v" id="u-ver">—</span></div>
        <div class="row"><span class="k">Device address</span><span class="v" id="u-addr">—</span></div>
        <div class="row"><span class="k">Printer interface</span><span class="v" id="u-iface">—</span></div>
        <div class="row"><span class="k">Protocol</span><span class="v" id="u-proto">—</span></div>
        <div class="row"><span class="k">Bulk OUT</span><span class="v" id="u-epout">—</span></div>
        <div class="row"><span class="k">Bulk IN</span><span class="v" id="u-epin">—</span></div>
        <div class="row"><span class="k">IPP-over-USB</span><span id="u-ipp" class="badge b-gray">—</span></div>
        <div class="row"><span class="k">Enumerations</span><span class="v" id="u-enum">—</span></div>
        <div class="hint" id="p-raw">—</div>
      </div>

      <div class="card">
        <h2>Printer details</h2>
        <div class="row"><span class="k">Serial number</span><span class="v" id="p-sn">—</span></div>
        <div class="row"><span class="k">Device class</span><span class="v" id="p-cls">—</span></div>
        <div class="row"><span class="k">Port status</span><span class="v" id="p-status">—</span></div>
        <div class="row"><span class="k">Status age</span><span class="v" id="p-age">—</span></div>
        <div class="hint">Test page and soft reset run in the background: the device handles them when idle.
          An unresponsive printer can take up to 30 s; the web page stays usable meanwhile.</div>
        <div class="btns">
          <button class="btn btn-primary btn-sm" id="btn-testpage" onclick="testPage()">Print test page</button>
          <button class="btn btn-sm" onclick="prnReset()">Soft-reset printer</button>
        </div>
        <div class="hint" id="tp-note" style="display:none">
          This is a host-based printer (it only understands data from the PC driver). The built-in plain-text
          test page would not print and could hang it, so the button is disabled. Print a page from a PC instead.
        </div>
        <div class="hint" id="op-msg"></div>
      </div>
    </div>
  </div>

  <!-- ========== Network ========== -->
  <div class="panel" id="pnl-net">
    <div class="grid">
      <div class="card">
        <h2>Wi-Fi status</h2>
        <div class="row"><span class="k">State</span><span id="w-state" class="badge b-gray">—</span></div>
        <div class="row"><span class="k">Network</span><span class="v" id="w-ssid">—</span></div>
        <div class="row"><span class="k">IP address</span><span class="v" id="w-ip">—</span></div>
        <div class="row"><span class="k">mDNS name</span><span class="v" id="w-mdns">—</span></div>
        <div class="row"><span class="k">Signal (now)</span><span class="v" id="w-rssi">—</span></div>
        <div class="row"><span class="k">Worst, last minute</span><span class="v" id="w-rssimin">—</span></div>
        <div class="row"><span class="k">Average, last minute</span><span class="v" id="w-rssiavg">—</span></div>
        <div class="row"><span class="k">Offline for</span><span class="v" id="w-offline">—</span></div>
        <div class="row"><span class="k">Disconnects / reconnects</span><span class="v" id="w-cnt">—</span></div>
        <div class="row"><span class="k">Retry interval</span><span class="v" id="w-retry">—</span></div>
        <div class="row"><span class="k">Fallback setup AP</span><span id="w-fb" class="badge b-gray">Off</span></div>
        <div class="hint">A signal below <b>-75 dBm</b> for long periods: move closer to the router or add a repeater.
          <b>-60 dBm</b> or better is healthy.</div>
      </div>

      <div class="card" id="wifi-card">
        <h2>Connect to another Wi-Fi</h2>
        <select id="w-sel"><option value="">-- Scan first --</option></select>
        <input type="password" id="w-pass" placeholder="Wi-Fi password" autocomplete="off">
        <div class="btns">
          <button class="btn btn-sm" onclick="scanWifi()">Scan</button>
          <button class="btn btn-primary btn-sm" onclick="connectWifi()">Connect</button>
        </div>
        <div class="hint">2.4 GHz only. The device gets a new IP after connecting.
          If the Wi-Fi password or SSID changes later, the device opens a
          <b>PrintServer-Setup</b> hotspot after 3 minutes offline so you can set it again.</div>
      </div>
      <div class="card box-none" id="wifi-off">
        <h2>Connect to another Wi-Fi</h2>
        <div class="hint" style="margin-top:0">Wi-Fi setup from the web is turned off (System → Server name &amp; features).
          It is always available again in the <b>PrintServer-Setup</b> hotspot.</div>
      </div>
    </div>
  </div>

  <!-- ========== System ========== -->
  <div class="panel" id="pnl-sys">
    <div class="grid">
      <div class="card">
        <h2>Server name &amp; features</h2>
        <input type="text" id="cfg-name" placeholder="printserver" maxlength="63" autocomplete="off">
        <div class="hint" style="margin-top:0;margin-bottom:8px">Used as <code>&lt;name&gt;.local</code> (mDNS), DHCP hostname and printer name.
          a-z, 0-9 and '-' only.</div>
        <label class="sw"><input type="checkbox" id="cfg-mdns"> mDNS / auto-discovery</label>
        <label class="sw"><input type="checkbox" id="cfg-wifiweb"> Wi-Fi setup from this page</label>
        <label class="sw"><input type="checkbox" id="cfg-ota"> Firmware update (OTA)</label>
        <label class="sw"><input type="checkbox" id="cfg-ipp"> IPP server (port 631)</label>
        <label class="sw"><input type="checkbox" id="cfg-usbip"> USB/IP server (port 3240, no password, Linux only)</label>
        <label class="sw"><input type="checkbox" id="cfg-history"> Job history</label>
        <div class="btns"><button class="btn btn-primary btn-sm" onclick="saveSettings()">Save &amp; restart</button></div>
        <div class="hint">The admin page and the setup hotspot can't be turned off, so you can't lock yourself out.</div>
      </div>

      <div class="card">
        <h2>Change admin password</h2>
        <input type="password" id="pw-old" placeholder="Current password" autocomplete="current-password">
        <input type="password" id="pw-new" placeholder="New password (at least 4 characters)" autocomplete="new-password">
        <input type="password" id="pw-new2" placeholder="Repeat new password" autocomplete="new-password">
        <div class="btns"><button class="btn btn-primary btn-sm" onclick="changePwd()">Save new password</button></div>
        <div class="hint">Changing the password logs out all sessions (this browser logs in again automatically).
          <b>Forgot it?</b> Hold the BOOT button on the device for 10 seconds to clear the password.</div>
      </div>

      <div class="card" id="ota-card">
        <h2>Firmware update (OTA)</h2>
        <input type="file" id="fw-file" accept=".bin">
        <input type="password" id="fw-pw" placeholder="OTA password (leave empty if not set in config.h)">
        <div class="btns"><button class="btn btn-primary btn-sm" onclick="doOta()">Upload &amp; update</button></div>
        <div class="bar"><div class="fill" id="fw-bar"></div></div>
        <div class="hint" id="fw-msg">Pick the PlatformIO build <code>.pio/build/usb/firmware.bin</code>; the device restarts after upload.</div>
        <div style="border-top:1px solid var(--line);margin-top:13px;padding-top:12px">
          <input type="text" id="fw-url" placeholder="https://example.com/firmware.bin" autocomplete="off">
          <div class="btns"><button class="btn btn-sm" onclick="otaUrl()">Update from URL</button></div>
          <div class="hint" id="fw-url-msg">HTTPS only; the server certificate is checked. Takes up to a minute.</div>
        </div>
      </div>
      <div class="card box-none" id="ota-off">
        <h2>Firmware update (OTA)</h2>
        <div class="hint" style="margin-top:0">OTA is turned off. Enable it in "Server name &amp; features", or flash over USB.</div>
      </div>

      <div class="card">
        <h2>Maintenance</h2>
        <div class="hint" style="margin-top:0">If printing misbehaves after a long uptime, try a restart first.
          Factory reset clears Wi-Fi, the admin password, the server name and feature switches.</div>
        <div class="btns">
          <button class="btn btn-sm" onclick="restart()">Restart device</button>
          <button class="btn btn-danger btn-sm" onclick="factoryReset()">Factory reset</button>
        </div>
      </div>
    </div>
  </div>

  <!-- ========== Add printer ========== -->
  <div class="panel" id="pnl-gd">
    <div class="card">
      <h2>Add this printer on a computer</h2>
      <div class="two">
        <div>
          <p class="k" style="margin-bottom:8px">Windows 10 / 11</p>
          <ol>
            <li>Install the official driver for <b><span class="pmdl">this printer</span></b></li>
            <li>Settings → Bluetooth &amp; devices → Printers &amp; scanners → <b>Add device</b></li>
            <li>Click "<b>Add manually</b>" → "<b>Add a printer using an IP address or hostname</b>"</li>
            <li>Device type <b>TCP/IP Device</b>, hostname <b><span class="ipv">—</span></b></li>
            <li>If detection fails: "<b>Custom</b>" → protocol <b>Raw</b>, port <b>9100</b></li>
            <li><b>Untick "SNMP Status Enabled"</b></li>
            <li>Choose the installed <b><span class="pmdl">this printer</span></b> driver</li>
          </ol>
        </div>
        <div>
          <p class="k" style="margin-bottom:8px">Linux (CUPS)</p>
          <ol>
            <li>Open <code>http://localhost:631</code> → Administration → <b>Add Printer</b></li>
            <li>Choose <b>AppSocket/HP JetDirect</b></li>
            <li>Connection: <code>socket://<span class="ipv2">—</span>:9100</code></li>
            <li>Pick the driver for <span class="pmdl">this printer</span></li>
            <li>Or from a shell: <code>lpadmin -p office -E -v socket://<span class="ipv2">—</span>:9100 -m everywhere</code>
              (replace <code>-m everywhere</code> with the model's PPD for non-IPP printers)</li>
          </ol>
        </div>
      </div>
      <div class="hint">The driver runs on each computer; the ESP32 only forwards the USB data unchanged, which is why it works
        with any page language (PCL / PostScript / ESC-P / PJL / host-based GDI). Print address <code>socket://<span class="ipv2">—</span>:9100</code></div>
    </div>
  </div>

  <div class="foot">ESP32-S3 Wi-Fi Print Server &middot; based on LoveLH/ESP32-S3-USB-PrintServer (MIT)</div>
</div>

<!-- ========== Login ========== -->
<div class="mask" id="loginMask">
  <div class="login">
    <h2>Admin login</h2>
    <p class="hint" id="lgHint" style="margin-bottom:14px">Viewing and changing settings requires admin login.</p>
    <input id="lgUser" type="text" autocomplete="username" placeholder="User">
    <input id="lgPass" type="password" autocomplete="current-password" placeholder="Password">
    <div class="btns"><button class="btn btn-primary" style="flex:1" onclick="doLogin()">Log in</button></div>
    <div class="hint" id="lgMsg"></div>
    <div class="hint" style="border-top:1px solid var(--line);padding-top:10px;margin-top:12px">
      New devices: user <b>admin</b> / password <b>admin</b>.<br>
      Forgot the password: hold the BOOT button for 10 seconds.
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
function $(i){return document.getElementById(i)}
function kb(b){if(b<1024)return b+' B';if(b<1048576)return (b/1024).toFixed(1)+' KB';return (b/1048576).toFixed(2)+' MB'}
function ups(s){var d=Math.floor(s/86400),h=Math.floor((s%86400)/3600),m=Math.floor((s%3600)/60),x=s%60;
  return (d?d+'d ':'')+h+'h '+m+'m '+x+'s'}
function usbVer(h){while(h.length<4)h='0'+h;return parseInt(h.substr(0,2),16)+'.'+h.substr(2)}
function setB(id,cls,txt){var e=$(id);if(!e)return;e.className='badge '+cls;e.textContent=txt}
function show(id,on){var e=$(id);if(e)e.style.display=on?'':'none'}
function toast(m,t){
  var d=document.createElement('div');d.className='tst '+(t||'');d.textContent=m;
  $('toast').appendChild(d);setTimeout(function(){if(d.parentNode)d.parentNode.removeChild(d)},2700);
}
function tab(t){
  var ids=['ov','pr','net','sys','gd'];
  for(var i=0;i<ids.length;i++){
    $('pnl-'+ids[i]).className='panel'+(ids[i]===t?' on':'');
    $('tab-'+ids[i]).className='tab'+(ids[i]===t?' active':'');
  }
}
var AUTH={authRequired:true,authenticated:false,needChange:false};

function post(url,body){
  return fetch(url,{method:'POST',credentials:'same-origin',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body})
    .then(function(r){return r.json().catch(function(){return {success:r.ok}}) })
    .then(function(d){
      if(d&&d.error==='unauthorized'){needLogin();return {fail:true}}
      if(d&&d.error==='default-password'){toast('Change the factory default password first','err');return {fail:true}}
      return d||{};
    });
}

function needLogin(){
  AUTH.authenticated=false;
  $('loginMask').style.display='flex';
  $('lgMsg').textContent='';
  $('btnLogout').style.display='none';
}
function hideLogin(){ $('loginMask').style.display='none'; $('btnLogout').style.display=''; }

function doLogin(){
  var u=$('lgUser').value,p=$('lgPass').value;
  $('lgMsg').textContent='Logging in…';
  post('/api/auth/login','user='+encodeURIComponent(u)+'&pass='+encodeURIComponent(p))
  .then(function(d){
    if(d.success){
      $('lgPass').value='';$('lgMsg').textContent='';
      hideLogin();AUTH.authenticated=true;AUTH.needChange=d.needChange;
      toast('Logged in','ok');cfgLoaded=false;refresh();
    } else {
      $('lgMsg').textContent=d.error||'Login failed';
    }
  });
}
function doLogout(){
  post('/api/auth/logout','').then(function(){
    needLogin();AUTH.authenticated=false;toast('Logged out','ok');
  });
}
function changePwd(){
  var o=$('pw-old').value,n=$('pw-new').value,n2=$('pw-new2').value;
  if(!o||!n){ toast('Please fill in all fields','err'); return; }
  post('/api/auth/passwd','oldpass='+encodeURIComponent(o)+'&newpass='+encodeURIComponent(n)+'&newpass2='+encodeURIComponent(n2))
  .then(function(d){
    if(d.success){ toast('Password updated','ok'); $('pw-old').value='';$('pw-new').value='';$('pw-new2').value='';
      AUTH.needChange=false;refresh(); }
    else toast(d.error||'Change failed','err');
  });
}

function pollAuth(){
  return fetch('/api/auth/state',{credentials:'same-origin'})
    .then(function(r){return r.json()})
    .then(function(a){
      AUTH=a;
      if(!a.authRequired||a.authenticated){hideLogin();}else{needLogin();}
      show('needChange', a.authenticated && a.needChange);
    }).catch(function(){});
}

// Settings form is filled once per page load, so a refresh doesn't overwrite what the user is typing.
var cfgLoaded=false;
function fillSettings(d){
  if(cfgLoaded||!d.features) return;
  cfgLoaded=true;
  $('cfg-name').value=d.name||'';
  ['mdns','wifiweb','ota','ipp','usbip','history'].forEach(function(k){$('cfg-'+k).checked=!!d.features[k]});
}
function saveSettings(){
  var n=$('cfg-name').value.trim().toLowerCase();
  if(!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(n)){toast("Name: a-z, 0-9, '-' (not at start/end), max 63",'err');return}
  if(!confirm('Save settings and restart the device?')) return;
  var b='name='+encodeURIComponent(n);
  ['mdns','wifiweb','ota','ipp','usbip','history'].forEach(function(k){b+='&'+k+'='+($('cfg-'+k).checked?1:0)});
  post('/api/settings',b).then(function(d){
    if(d.success){toast('Saved, restarting…','ok');setTimeout(function(){location.reload()},12000)}
    else if(!d.fail) toast(d.error||'Save failed','err');
  });
}
function hist(d){
  var on=d.features&&d.features.history;
  show('hist-card',on);
  if(!on) return;
  var h=d.history||[],up=d.stats.uptime,rows='';
  for(var i=0;i<h.length;i++){var r=h[i],ago=up-r[0];
    rows+='<tr><td>'+(ago<60?ago+'s':ago<3600?Math.floor(ago/60)+'m':Math.floor(ago/3600)+'h')+' ago</td><td>'+esc(r[1])+'</td><td>'+esc(r[2])+
      '</td><td>'+kb(r[3])+'</td><td>'+(r[4]/1000).toFixed(1)+' s</td><td>'+
      (r[5]?'<span class="badge b-green">OK</span>':'<span class="badge b-red">Failed</span>')+'</td></tr>'}
  $('hist-body').innerHTML=rows||'<tr><td colspan="6">No jobs yet</td></tr>';
}

var lastOps={t:-1,r:-1};
function refresh(){
  if(document.hidden) return Promise.resolve();
  return fetch('/api/status',{credentials:'same-origin'})
   .then(function(r){
     if(r.status===401){needLogin();throw new Error('401')}
     return r.json();
   })
   .then(function(d){
     var ip = d.wifi.connected ? d.wifi.ip : '192.168.4.1';
     var name = d.name || 'printserver';
     $('topName').textContent = name;
     document.title = name + ' · Print Server';
     $('topSub').textContent = (d.printer.mdl||'Printer') + '  ·  ' + ip;
     $('topFw').textContent = 'v' + d.stats.fw;
     $('y-up').textContent = ups(d.stats.uptime);
     $('y-heap').textContent = (d.stats.freeHeap/1024).toFixed(0)+' KB';
     $('y-psram').textContent = (d.stats.freePsram/1024).toFixed(0)+' KB';
     $('y-fw').textContent = d.stats.fw;

     fillSettings(d);
     hist(d);
     if(d.features){
       show('ota-card',d.features.ota); show('ota-off',!d.features.ota);
       var wOk=d.features.wifiweb||d.wifi.mode==='ap'||d.wifi.fallbackAp;
       show('wifi-card',wOk); show('wifi-off',!wOk);
       $('w-mdns').textContent=d.features.mdns?(name+'.local'):'off';
     }

     // Printer
     var ps=d.printer.state;
     if(ps===3) setB('p-state','b-green pulse','Printing');
     else if(ps===2) setB('p-state','b-green','Ready');
     else if(ps===1) setB('p-state','b-yellow','Initializing');
     else setB('p-state','b-red','Not connected');

     if(!d.printer.portStatusValid){ setB('p-port','b-gray','Not readable'); }
     else if(d.printer.paperOut){ setB('p-port','b-red','Out of paper'); }
     else if(d.printer.error){ setB('p-port','b-red','Printer error'); }
     else if(d.printer.offline){ setB('p-port','b-yellow','Offline'); }
     else { setB('p-port','b-green','OK'); }

     var mdlName = d.printer.mdl || 'this printer';
     var pm=document.querySelectorAll('.pmdl');
     for(var i=0;i<pm.length;i++) pm[i].textContent=mdlName;
     $('p-mdl').textContent=d.printer.mdl||'—';
     $('p-mfg').textContent=d.printer.mfg||'—';
     $('p-cmd').textContent=d.printer.cmd||'—';
     $('p-sn').textContent=d.printer.sern||'—';
     $('p-cls').textContent=d.printer.cls||'—';
     $('p-status').textContent=d.printer.statusText||'—';
     var tpOk=(d.printer.testPageOk!==false);
     $('btn-testpage').style.display=tpOk?'':'none';
     $('tp-note').style.display=tpOk?'none':'';
     $('p-age').textContent=d.printer.portStatusValid?(d.printer.statusAge/1000).toFixed(1)+' s ago':'—';
     $('p-raw').textContent=d.printer.deviceId?('Device ID: '+d.printer.deviceId):'(this model provides no Device ID)';

     var st=d.printer.stalled;
     show('prStall',st);
     if(st)$('prStallTxt').innerHTML='<b>The printer stopped responding; protection mode is on.</b> New jobs fail immediately '+
       'meanwhile, but this page stays usable. Reason: '+esc(d.printer.stallReason)+'. Check for paper out, paper jam or an error on the printer.';

     // USB
     setB('u-conn', d.usb.attached?'b-green':'b-red', d.usb.attached?'Connected':'Not connected');
     $('u-vidpid').textContent=d.usb.attached?(d.usb.vid+':'+d.usb.pid):'—';
     $('u-ver').textContent=d.usb.attached?usbVer(d.usb.bcdUsb):'—';
     $('u-addr').textContent=d.usb.attached?d.usb.devAddr:'—';
     $('u-iface').textContent=d.usb.attached?('#'+d.usb.iface+'  ('+d.usb.ifaceClass+'/'+d.usb.subClass+')'):'—';
     $('u-proto').textContent=d.usb.attached
       ?(d.usb.protocol===2?'Bidirectional (1284)':d.usb.protocol===1?'Unidirectional':d.usb.protocol===3?'IEEE 1284.4':'Other '+d.usb.protocol):'—';
     $('u-epout').textContent=d.usb.attached?('0x'+d.usb.epOut+'  '+d.usb.epOutMps+' bytes/packet'):'—';
     $('u-epin').textContent=d.usb.attached?('0x'+d.usb.epIn+'  '+d.usb.epInMps+' bytes/packet'):'—';
     if(d.usb.attached){ if(d.usb.ipp) setB('u-ipp','b-blue','Yes ('+d.usb.ippIfaces+' interfaces)');
       else setB('u-ipp','b-gray','No'); } else setB('u-ipp','b-gray','—');
     $('u-enum').textContent=d.usb.enumCount;

     // Job
     if(d.job.active){
       setB('j-active','b-green pulse','Printing');
       var rate=d.job.elapsed>500?(d.job.bytesReceived/1024/(d.job.elapsed/1000)).toFixed(1)+' KB/s':'—';
       $('j-rate').textContent=rate+' / '+(d.job.elapsed/1000).toFixed(1)+' s';
     }else{
       setB('j-active','b-gray','Idle');
       $('j-rate').textContent='—';
     }
     $('j-client').textContent=d.job.client||'—';
     $('j-recv').textContent=kb(d.job.bytesReceived);
     $('j-sent').textContent=kb(d.job.bytesSent);
     $('j-ret').textContent=kb(d.job.bytesReturned);

     // Stats
     $('s-jobs').textContent=d.stats.totalJobs;
     $('s-bytes').textContent=kb(d.stats.totalBytes);
     $('s-fail').textContent=d.stats.failedJobs;
     $('s-txerr').textContent=d.stats.txErrors;
     $('s-rej').textContent=d.stats.rejected;
     $('s-last').textContent=d.stats.lastJob||'—';

     // Wi-Fi
     if(d.wifi.connected) setB('w-state','b-green','Connected');
     else setB('w-state', d.wifi.mode==='ap'?'b-yellow':'b-red', d.wifi.mode==='ap'?'Setup mode':'Disconnected');
     $('w-ssid').textContent=d.wifi.ssid||'—';
     $('w-ip').textContent=d.wifi.ip;
     $('w-rssi').textContent=d.wifi.connected?(d.wifi.rssi+' dBm'):'—';
     $('w-rssimin').textContent=d.wifi.rssiMin?(d.wifi.rssiMin+' dBm'):'—';
     $('w-rssiavg').textContent=d.wifi.rssiAvg?(d.wifi.rssiAvg+' dBm'):'—';
     $('w-offline').textContent=d.wifi.offlineMs>0?ups(Math.floor(d.wifi.offlineMs/1000)):'Online';
     $('w-cnt').textContent=d.wifi.disconnects+' / '+d.wifi.reconnects;
     $('w-retry').textContent=(d.wifi.retryMs/1000)+' s';
     if(d.wifi.fallbackAp) setB('w-fb','b-yellow','On'); else setB('w-fb','b-gray','Off');

     var ips=document.getElementsByClassName('ipv');
     for(var k=0;k<ips.length;k++) ips[k].textContent=ip;
     var ips2=document.getElementsByClassName('ipv2');
     for(var k2=0;k2<ips2.length;k2++) ips2[k2].textContent=ip;

     // Background operation results
     if(d.ops){
       if(lastOps.t!==d.ops.testpage){
         lastOps.t=d.ops.testpage;
         if(d.ops.testpage===2) toast('Test page: '+d.ops.testpageMsg,'ok');
         else if(d.ops.testpage===3) toast('Test page failed: '+d.ops.testpageMsg,'err');
       }
       if(lastOps.r!==d.ops.usbReset){
         lastOps.r=d.ops.usbReset;
         if(d.ops.usbReset===2) toast(d.ops.usbResetMsg,'ok');
         else if(d.ops.usbReset===3) toast('Reset failed: '+d.ops.usbResetMsg,'err');
       }
     }
   }).catch(function(e){});
}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}

function scanWifi(){
  var sel=$('w-sel');sel.innerHTML='<option value="">Scanning…</option>';
  var t0=Date.now(),seq0=-1,first=true;
  // Only the first request has start=1 (starts a scan); later ones just read results.
  // A changed seq means new results. The hotspot may drop briefly while scanning, so keep waiting on errors.
  function done(d){
    sel.innerHTML='<option value="">-- Choose a network --</option>';
    var n=(d&&d.list)||[];
    n.sort(function(a,b){return b.rssi-a.rssi});
    n.forEach(function(x){
      var o=document.createElement('option');
      o.value=x.ssid;o.textContent=x.ssid+'  ('+x.rssi+' dBm)'+(x.secure?'  secured':'');
      sel.appendChild(o);
    });
    if(!n.length) toast(d&&d.err?'Scan failed, please try again':'No networks found','err');
  }
  (function poll(){
    fetch('/api/wifi/scan'+(first?'?start=1':''),{credentials:'same-origin'}).then(function(r){
      if(r.status===401){needLogin();throw new Error('401')} return r.json()})
    .then(function(d){
      if(d.success===false){toast(d.error,'err');done(null);return}
      if(first){first=false;seq0=d.seq;}
      if(d.seq!==seq0 && !d.scanning){done(d);return}
      if(Date.now()-t0<20000){setTimeout(poll,1000);return}
      done(d);
    }).catch(function(e){
      if(e&&e.message==='401') return;
      if(Date.now()-t0<20000){setTimeout(poll,1500)} else done(null);
    });
  })();
}
function connectWifi(){
  var s=$('w-sel').value,p=$('w-pass').value;
  if(!s){toast('Scan and choose a network first','err');return}
  if(p.length&&(p.length<8||p.length>63)){toast('Wi-Fi password must be 8-63 characters (empty for open networks)','err');return}
  toast('Connecting to '+s+'; the hotspot stays on, please wait…','ok');
  post('/api/wifi/connect','ssid='+encodeURIComponent(s)+'&password='+encodeURIComponent(p))
  .then(function(d){
    if(!d.success){toast(d.error||'Connect request failed','err');return}
    var t0=Date.now();
    (function poll(){
      fetch('/api/wifi/connect-state',{credentials:'same-origin'}).then(function(r){return r.json()})
      .then(function(c){
        if(c.state===2){
          toast('Connected, new IP: '+c.ip+'. Switch your phone/PC back to '+c.ssid+' and open http://'+c.ip,'ok');
          var w=$('w-ip'); if(w) w.textContent=c.ip;
          return;
        }
        if(c.state===3){toast('Connection failed: wrong password or weak signal. Old settings kept','err');return}
        if(Date.now()-t0<40000) setTimeout(poll,1500); else toast('Connection timed out, please retry','err');
      }).catch(function(){ if(Date.now()-t0<40000) setTimeout(poll,2000);
        else toast('Lost contact with the device: if it moved to the new Wi-Fi, join that network and open http://'+($('cfg-name').value||'printserver')+'.local','err'); });
    })();
  }).catch(function(){toast('Request failed; are you still on the device hotspot?','err')});
}
function restart(){ if(confirm('Restart the device?')){post('/api/restart','').then(function(){
  toast('Restarting…','ok');setTimeout(function(){location.reload()},11000)});} }
function factoryReset(){
  if(!confirm('Factory reset clears Wi-Fi, the admin password, the server name and feature switches. Continue?')) return;
  if(!confirm('Really reset to factory settings?')) return;
  post('/api/factory-reset','').then(function(){
    toast('Clearing and restarting…','ok');setTimeout(function(){location.reload()},11000)});
}
function testPage(){post('/api/testpage','').then(function(d){
  toast(d.pending?'Queued, runs when the device is idle':'Queued','ok')})}
function prnReset(){post('/api/printer/reset','').then(function(d){
  toast(d.pending?'Queued, runs when the device is idle':'Queued','ok')})}

function doOta(){
  var fi=$('fw-file');
  if(!fi.files||!fi.files[0]){msg('Choose a .bin firmware file first','#f87171');return}
  var pw=$('fw-pw').value;
  var fd=new FormData();
  // OTA password goes in the multipart form, not the URL (keeps it out of history/logs).
  // It must come before the firmware field: the server parses multipart in stream order
  // and checks auth before writing the file.
  if(pw)fd.append('pw',pw);
  fd.append('firmware',fi.files[0],fi.files[0].name);
  var x=new XMLHttpRequest();x.open('POST','/api/ota',true);x.withCredentials=true;
  x.upload.onprogress=function(e){if(e.lengthComputable){
    var p=Math.round(e.loaded*100/e.total);$('fw-bar').style.width=p+'%';msg('Uploading '+p+'%','#93a2bd')}};
  x.onload=function(){
    var ok=false,em='';
    try{var j=JSON.parse(x.responseText);ok=j.success;em=j.error||''}catch(e){em=x.responseText}
    if(ok){msg('Upload done, the device is restarting; this page reloads in about 15 s','#34d399');
      setTimeout(function(){location.reload()},15000)}
    else{msg('Update failed: '+em,'#f87171');$('fw-bar').style.width='0%'}
  };
  x.onerror=function(){msg('Network error','#f87171')};
  x.send(fd);
  msg('Starting upload…','#93a2bd');
}
function msg(t,c){var e=$('fw-msg');e.textContent=t;e.style.color=c}
function otaUrl(){
  var u=$('fw-url').value.trim(),m=$('fw-url-msg');
  if(u.indexOf('https://')!==0){m.textContent='URL must start with https://';m.style.color='#f87171';return}
  if(!confirm('Download and install firmware from this URL?')) return;
  m.textContent='Downloading and flashing, do not power off…';m.style.color='#93a2bd';
  post('/api/ota/url','url='+encodeURIComponent(u)).then(function(d){
    if(d.success){m.textContent='Update done, restarting; this page reloads in about 15 s';m.style.color='#34d399';
      setTimeout(function(){location.reload()},15000)}
    else if(!d.fail){m.textContent='Update failed: '+(d.error||'unknown error');m.style.color='#f87171'}
  }).catch(function(){m.textContent='Lost connection during update; check the version after a minute';m.style.color='#fbbf24'});
}

$('lgPass').addEventListener('keydown',function(e){if(e.key==='Enter')doLogin()});
pollAuth().then(function(){refresh()});
setInterval(function(){pollAuth()},20000);
setInterval(function(){refresh()},2000);
document.addEventListener('visibilitychange',function(){if(!document.hidden)refresh()});
</script>
</body>
</html>
)rawliteral";

void WebUI::_sendPage() {
  _server.send_P(200, PSTR("text/html; charset=utf-8"), PAGE_HTML);
}

// ---------------------------------------------------------------
// 网页 OTA：multipart 上传，边收边写 flash，不占用大内存
void WebUI::_handleOtaUpload() {
  HTTPUpload& up = _server.upload();

  if (up.status == UPLOAD_FILE_START) {
    _otaError = "";
    _otaRejected = false;

    // 1) 必须已登录，且不是出厂默认密码（默认密码刷机 = 形同虚设）
    if (!_reqToken().length() || !_auth.validate(_reqToken()) || !_auth.hasCustomPassword()) {
      _otaRejected = true;
      _otaError = "Not logged in, or the factory default password is still in use";
      Serial.println("[OTA] Rejected: not authorized");
      return;
    }
    if (!g_feat.ota) {
      _otaRejected = true;
      _otaError = "OTA is disabled in Settings";
      return;
    }

    // 2) config.h 里另外配的 OTA 密码（可选）。表单里 pw 字段排在 firmware 之前，
    // WebServer::arg() 会查 _postArgs，FILE_START 时已能读到。
    if (strlen(OTA_PASSWORD) > 0) {
      if (_server.arg("pw") != String(OTA_PASSWORD)) {
        _otaRejected = true;
        _otaError = "Wrong OTA password";
        Serial.println("[OTA] Rejected: wrong password");
        return;
      }
    }

    Serial.printf("[OTA] Writing: %s\n", up.filename.c_str());

    // 写 flash 前先把打印任务挂起，避免 USB 主机在 flash 操作期间活动导致崩溃
    otaSuspendPrintTask();

    if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) {
      _otaError = "Update.begin failed (partition table without OTA?)";
      Update.printError(Serial);
      otaResumePrintTask();
    }
    return;
  }

  if (_otaRejected || _otaError.length()) return;

  if (up.status == UPLOAD_FILE_WRITE) {
    // 整个上传过程都挡住了 loop()，这里必须喂狗，否则 WDT 会在中途把板子 reset
    esp_task_wdt_reset();
    if (Update.write(up.buf, up.currentSize) != up.currentSize) {
      _otaError = "Flash write failed";
      Update.printError(Serial);
      otaResumePrintTask();
    }
    return;
  }

  if (up.status == UPLOAD_FILE_END) {
    if (!Update.end(true)) {
      _otaError = "Firmware verify/finish failed";
      Update.printError(Serial);
      otaResumePrintTask();
    } else {
      Serial.println("[OTA] Write complete");
      // 成功路径目前紧接着会在 _handleOta() 里 ESP.restart()，理论上不恢复也不影响，
      // 这里仍然补上以保持状态对称：万一以后成功路径不再立即重启，不会漏恢复打印任务。
      otaResumePrintTask();
    }
    return;
  }

  if (up.status == UPLOAD_FILE_ABORTED) {
    Update.abort();
    _otaError = "Upload interrupted";
    otaResumePrintTask();
  }
}

void WebUI::_handleOta() {
  // v2.9.7：鉴权只在上传回调的 FILE_START 里做；不带文件的 POST 根本不会进回调，
  // 旧版会直接回 success 并重启 → 局域网内任何人都能无限重启设备。
  if (!_otaRejected && !_otaError.length() && !Update.isFinished()) {
    _otaError = "No firmware file received";
  }
  if (_otaRejected || _otaError.length()) {
    otaResumePrintTask();
    Update.abort();
    String j = "{\"success\":false,\"error\":\"" + _jsonEscape(_otaError) + "\"}";
    _server.send(_otaRejected ? 403 : 500, "application/json; charset=utf-8", j);
    _otaError = "";
    _otaRejected = false;
    return;
  }
  _server.send(200, "application/json", "{\"success\":true}");
  delay(400);
  ESP.restart();
}
