#ifndef AIRPRINT_MDNS_H
#define AIRPRINT_MDNS_H

// ============================================================
//  mDNS advertisement for AirPrint / IPP (v2.7.0)
//
//  Why we must write it ourselves: driverless AirPrint discovery has two hard requirements,
//  and Arduino's MDns wrapper **can provide neither**:
//
//   1) The service type must be "_ipp._tcp" (IPP) or "_pdl-datastream._tcp" (legacy AirPrint)
//   2) **The "_universal" subtype must also be attached** -- iOS/macOS, on seeing _ipp._tcp,
//      first checks for _universal; only if present is it treated as a "driverless AirPrint printer",
//      otherwise it falls back to a plain IPP printer (which still needs a driver).
//      Arduino's addService()/addServiceTxt() support no subtypes.
//
//  So here we call the native ESP-IDF mdns API directly (mdns_service_subtype_add_for_host).
//
//  Key fields in the TXT record (read by AirPrint clients):
//    rp  -- resource path; clients build the IPP endpoint from it (here /ipp/print)
//    ty  -- printer type (e.g. "EPSON-Photo-1390")
//    usb-MDL / usb-EF / usb-pdl -- model and protocol description
//    pri -- priority
//    admin-uri -- admin page address
// ============================================================

#include <Arduino.h>

class AirPrintMdns {
public:
  // Call after MDns.begin(). hostName should be plain ASCII (no .local)
  // ippPort: IPP service port (631); printerName: name shown to the user
  static bool advertise(const char* hostName, uint16_t ippPort,
                        const char* printerName, const char* model,
                        const char* adminUri, uint16_t adminPort);
};

#endif // AIRPRINT_MDNS_H
