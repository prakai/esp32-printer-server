# USB Network Printer Server – ESP32-S3 (PlatformIO / pioarduino)

By **Prakai Nadee** · CPE, RMUTI, Thailand

Turns a USB printer into a network printer: an ESP32-S3 (N16R8) is the USB host, PCs print over Wi-Fi.
Port of [LoveLH/ESP32-S3-USB-PrintServer](https://github.com/LoveLH/ESP32-S3-USB-PrintServer) (MIT, v2.9.7) –
original Chinese docs with deep troubleshooting notes: [README.zh-CN.md](README.zh-CN.md).

## Changes vs upstream
- PlatformIO + pioarduino (Arduino core **3.3.9**; upstream pins 3.3.10 and reports 3.3.11 breaks USB enumeration)
- English web UI and logs
- **Server name** (System tab): used for `<name>.local`, DHCP hostname, mDNS/AirPrint name, OTA hostname.
  Default = the hotspot SSID in lowercase, e.g. `printer-cab92c.local`
- **Feature switches** (System tab, saved in NVS, applied on reboot): mDNS, IPP :631, USB/IP :3240.
  Always on: admin page, setup hotspot, Wi-Fi setup from the page, OTA, job history, status LED.
- **Job history**: last 3 jobs on the Overview tab (RAM only)
- **Help tab**: addresses for both the Wi-Fi network (client IP) and the setup hotspot (AP IP), plus Windows/Linux steps
- **Static IP** (Network tab): DHCP or a fixed IPv4/mask/gateway/DNS for the Wi-Fi client link, applied on restart.
  Locked out by a wrong address? Short-press BOOT, join the hotspot, open `http://192.168.8.1` and switch back to DHCP.
- **OTA**: upload `.bin` from the page, or update from an `http://` / `https://` URL (HTTPS certificate checked against the
  built-in CA bundle; HTTP is unverified, use it only on a trusted LAN), or espota (`pio run -e n16r8-ota -t upload` / `-e fh4r2-ota`).
  **No password on any OTA path**: anyone on the same network can replace the firmware, so use it only on a trusted LAN.

## Setup hotspot (PRINTER-XXXXXX)
Address **192.168.8.1/24** (DHCP for phones/PCs). If your router's LAN is also 192.168.8.x (common on GL.iNet and
Huawei 4G/5G routers), change `AP_IP` in `src/config.h`, or the two subnets collide.
Opens: (1) at boot when no Wi-Fi is saved, (2) after **5 failed connection attempts** (15 s each, ~75 s) – the device
keeps retrying and closes it when the router is back, (3) on a **short press of BOOT** – closes after 10 min with no
client.

**BOOT reset**: hold BOOT (LED blinks white) until it flashes red (10 s), then release. The admin password
(back to `admin`), server name and AP password go back to defaults; Wi-Fi, static IP and feature switches are kept.
The board restarts with the setup hotspot open. Let go before the red flash and nothing is reset.

## Status LED (WS2812 on GPIO48)
Top row wins. Always on.

| State | Color | Timing |
|---|---|---|
| BOOT held, reset armed (release to reset) | red | fast flash |
| BOOT held (< 10 s) | white | 1 s on / 1 s off |
| OTA update | white | steady |
| Printer error | red | steady |
| Printer not plugged in | red | short blink every 5 s |
| Network offline (no Wi-Fi client link) | yellow | double blink every 3 s |
| Printing | blue | 1 s on / 1 s off |
| Ready | green | short blink every 5 s |

## Build / flash (VSCode + PlatformIO)
| Task | Command |
|---|---|
| Build | `pio run -e n16r8` (also saves `firmware/usb-network-printer-server-n16r8-<ver>-<YYYYMMDD>.bin` + `.factory.bin`) |
| Flash over USB-UART port | `pio run -e n16r8 -t upload` |
| Serial monitor | `pio device monitor` |
| Flash over Wi-Fi (espota) | `pio run -e n16r8-ota -t upload` (`upload_port` is per board: `printer-xxxxxx.local` or your server name) |
| Unit tests on the board | `pio test -e n16r8` |
| Unit tests on the PC | `pio test -e native` (needs MinGW gcc/g++ on PATH) |

Board: ESP32-S3 N16R8. Flash/log through the **UART** USB port (CH343 chip, shows as "USB-Enhanced-SERIAL CH343 (COMx)";
set `upload_port`/`monitor_port` in `[env:n16r8]` to your COM number). The **native USB (OTG)** connector shows no COM port
while the firmware runs (it is the printer's USB host); it only appears as 303A:1001 in download mode. The printer goes on the **native USB (OTG)** port
(the build sets `ARDUINO_USB_MODE=0`, `ARDUINO_USB_CDC_ON_BOOT=0` as upstream requires). The OTG port must supply
5 V to the printer's USB (a printer usually self-powers, but check your board's VBUS jumper/diode).

### ESP32-S3 SuperMini (ESP32-S3FH4R2: 4 MB flash, 2 MB PSRAM, one USB-C port)
Same commands with `-e fh4r2` / `-e fh4r2-ota` (quad PSRAM, `min_spiffs.csv`; images are saved as
`firmware/usb-network-printer-server-fh4r2-...`, never put an `n16r8` image on this board or the reverse). The single port is the
native USB, so it is both the flash port and the printer port:
- While the firmware runs it is the printer's USB host and no COM port appears. To flash over USB, hold BOOT while
  plugging in (download mode, shows as 303A:1001); after the first flash use web OTA.
- Serial log is on UART0 (GPIO43 TX / GPIO44 RX): needs a 3.3 V USB-UART adapter.
- Printer: USB-C → USB-A OTG adapter. The printer needs 5 V on VBUS: power the board from its 5V pin and check that
  5 V reaches the port's VBUS. LED is the on-board WS2812 on GPIO48.
- The small **blue LED** (not the RGB one) belongs to the battery charger (B+/B- pads underneath): it blinks constantly
  with no battery connected. Normal, not the firmware.
- A Li-ion cell on B+/B- can run the ESP32 but does not put 5 V on the USB port's VBUS (not measured on this board:
  check with a meter), so the printer still needs 5 V from the 5V pin or a powered OTG adapter.

## First use
1. Join hotspot **PRINTER-XXXXXX** (XXXXXX = last 3 bytes of the board's Wi-Fi MAC, also printed on the serial log;
   password `12345678`, changeable on the System page), open `http://192.168.8.1`, log in `admin`/`admin`.
2. Network → scan → connect to your Wi-Fi. Then System → change the admin password.
3. The **Help** tab shows the exact addresses. Windows: add a TCP/IP printer → `<name>.local` or the IP → Raw, port 9100, untick SNMP → install the printer's driver.
   Linux: `lpadmin -p office -E -v socket://<ip>:9100 -m <driver>`.
4. **Canon PIXMA** (tested: G3031): driver **Canon G3010 series**, Standard TCP/IP port → Raw 9100, SNMP off, and in
   the printer's Ports tab **untick "Enable bidirectional support"** (with it on, the driver waits for a status reply and
   sends nothing). The web "Print test page" is refused for Canon: these printers only accept data from the driver.
5. **HP LaserJet Professional M1132 MFP** (tested): same TCP/IP setup as step 3; "Enable bidirectional support"
   can stay **on**. Only the Canon driver above needs it off.
