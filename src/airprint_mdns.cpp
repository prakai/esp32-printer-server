#include "airprint_mdns.h"
// Native ESP-IDF mDNS API -- Arduino's MDns wrapper does not expose subtypes,
// yet driverless AirPrint discovery requires "_ipp._tcp" to carry the "_universal" subtype.
#include <mdns.h>

bool AirPrintMdns::advertise(const char* hostName, uint16_t ippPort,
                             const char* printerName, const char* model,
                             const char* adminUri, uint16_t adminPort) {
  // ---- 1) _ipp._tcp service (IPP-over-HTTP) ----
  char rp[64];
  snprintf(rp, sizeof(rp), "/ipp/print");
  char ty[96];
  snprintf(ty, sizeof(ty), "%s", model ? model : "USB-Printer");

  mdns_txt_item_t ippTxt[] = {
    { .key = "rp",  .value = rp },
    { .key = "ty",  .value = ty },
    { .key = "pri", .value = "50" },
    { .key = "usb-MDL", .value = model ? model : "USB-Printer" },
    { .key = "usb-EF",  .value = "URF" },       // Declare URF support
    { .key = "usb-pdl", .value = "application/pdf" },
    { .key = "product",  .value = (const char*)"ESP32-S3 Print Server" },
    { .key = "admin-uri", .value = adminUri ? adminUri : "" },
  };
  esp_err_t err = mdns_service_add(hostName, "_ipp", "_tcp", ippPort,
                                   ippTxt, sizeof(ippTxt) / sizeof(ippTxt[0]));
  const bool ippOk = (err == ESP_OK);
  if (!ippOk) {
    Serial.printf("[mDNS] _ipp._tcp registration failed: %s\n", esp_err_to_name(err));
  } else {
    Serial.printf("[mDNS] _ipp._tcp registered :%u  rp=%s\n", (unsigned)ippPort, rp);
  }

  // ---- 2) _universal subtype (the key to driverless AirPrint discovery) ----
  // iOS/macOS, on seeing _ipp._tcp, first checks this subtype: without it the device is treated as a plain IPP printer,
  // and the client still needs a driver. The penguin project (AirPrint on ESP32) hit the same pitfall:
  // Arduino's MDns wrapper does not expose subtypes, so the native IDF API must be called.
  err = mdns_service_subtype_add_for_host(hostName, "_ipp", "_tcp", NULL,
                                         "_universal");
  if (err != ESP_OK) {
    Serial.printf("[mDNS] _universal subtype registration failed: %s\n", esp_err_to_name(err));
  } else {
    Serial.println("[mDNS] _universal subtype registered (AirPrint driverless discovery)");
  }

  // _pdl-datastream._tcp (Raw 9100) is registered by setupMDNS() in the .ino.
  // Must not be registered here again: adding a same-named service twice fails, and the port must not be IPP's 631.
  return ippOk;
}
