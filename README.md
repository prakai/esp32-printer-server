# ESP32-S3 Wi-Fi Print Server (PlatformIO / pioarduino)

Turns a USB printer into a network printer: an ESP32-S3 (N16R8) is the USB host, PCs print over Wi-Fi.
Port of [LoveLH/ESP32-S3-USB-PrintServer](https://github.com/LoveLH/ESP32-S3-USB-PrintServer) (MIT, v2.9.7) –
original Chinese docs with deep troubleshooting notes: [README.zh-CN.md](README.zh-CN.md).

## Changes vs upstream
- PlatformIO + pioarduino (Arduino core **3.3.9**; upstream pins 3.3.10 and reports 3.3.11 breaks USB enumeration)
- English web UI and logs
- **Server name** (System tab): used for `<name>.local`, DHCP hostname, mDNS/AirPrint name, OTA hostname
- **Feature switches** (System tab, saved in NVS, applied on reboot): mDNS, Wi-Fi setup from web, OTA, IPP :631,
  USB/IP :3240, job history. The admin page and setup hotspot can't be disabled (no lock-out).
- **Job history**: last 20 jobs on the Overview tab (RAM only)
- **OTA**: upload `.bin` from the page, or **update from an `https://` URL** (certificate checked against the built-in CA bundle)

## Build / flash (VSCode + PlatformIO)
| Task | Command |
|---|---|
| Build | `pio run -e usb` |
| Flash over USB-UART port | `pio run -e usb -t upload` |
| Serial monitor | `pio device monitor` |
| Flash over Wi-Fi (espota) | `pio run -e ota -t upload` (edit `upload_port` if you renamed the server) |
| Unit tests on the board | `pio test -e usb` |
| Unit tests on the PC | `pio test -e native` (needs MinGW gcc/g++ on PATH) |

Board: ESP32-S3 N16R8. Flash/log through the **UART** USB port; the printer goes on the **native USB (OTG)** port
(the build sets `ARDUINO_USB_MODE=0`, `ARDUINO_USB_CDC_ON_BOOT=0` as upstream requires). The OTG port must supply
5 V to the printer's USB (a printer usually self-powers, but check your board's VBUS jumper/diode).

## First use
1. Join hotspot **PrintServer-Setup** (password `12345678`), open `http://192.168.4.1`, log in `admin`/`admin`.
2. Network → scan → connect to your Wi-Fi. Then System → change the admin password.
3. Windows: add a TCP/IP printer → `<name>.local` or the IP → Raw, port 9100, untick SNMP → install the printer's driver.
   Linux: `lpadmin -p office -E -v socket://<ip>:9100 -m <driver>`.
