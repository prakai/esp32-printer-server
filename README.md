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
- **Feature switches** (System tab, saved in NVS, applied on reboot): mDNS, IPP :631, USB/IP :3240, job history.
  Always on: admin page, setup hotspot, Wi-Fi setup from the page, OTA, status LED.
- **Job history**: last 5 jobs on the Overview tab (RAM only)
- **Help tab**: addresses for both the Wi-Fi network (client IP) and the setup hotspot (AP IP), plus Windows/Linux steps
- **Static IP** (Network tab): DHCP or a fixed IPv4/mask/gateway/DNS for the Wi-Fi client link, applied on restart.
  Locked out by a wrong address? Short-press BOOT, join the hotspot, open `http://192.168.8.1` and switch back to DHCP.
- **OTA**: upload `.bin` from the page, or update from an `http://` / `https://` URL (HTTPS certificate checked against the
  built-in CA bundle; HTTP is unverified, use it only on a trusted LAN). Needs a changed admin password.
  espota (`pio run -e ota -t upload`) uses the **admin password**: set `$env:PRINTER_ADMIN_PASS` first. It stays locked
  until the admin password is changed and, on boards upgraded from older firmware, until you log in once.

## Setup hotspot (PRINTER-XXXXXX)
Address **192.168.8.1/24** (DHCP for phones/PCs). If your router's LAN is also 192.168.8.x (common on GL.iNet and
Huawei 4G/5G routers), change `AP_IP` in `src/config.h`, or the two subnets collide.
Opens: (1) at boot when no Wi-Fi is saved, (2) after **5 failed connection attempts** (15 s each, ~75 s) – the device
keeps retrying and closes it when the router is back, (3) on a **short press of BOOT** – closes after 10 min with no
client. Holding BOOT for 10 s still clears the admin password instead.

## Status LED (WS2812 on GPIO48)
Top row wins. Always on.

| State | Color | Timing |
|---|---|---|
| OTA update | white | steady |
| Printer error | red | steady |
| Printer not plugged in | red | short blink every 5 s |
| Network offline (no Wi-Fi client link) | yellow | double blink every 3 s |
| Printing | blue | 1 s on / 1 s off |
| Ready | green | short blink every 5 s |

## Build / flash (VSCode + PlatformIO)
| Task | Command |
|---|---|
| Build | `pio run -e usb` (also saves `firmware/usb-network-printer-server-<ver>-<YYYYMMDD>.bin` + `.factory.bin`) |
| Flash over USB-UART port | `pio run -e usb -t upload` |
| Serial monitor | `pio device monitor` |
| Flash over Wi-Fi (espota) | `pio run -e ota -t upload` (`upload_port` is per board: `printer-xxxxxx.local` or your server name) |
| Unit tests on the board | `pio test -e usb` |
| Unit tests on the PC | `pio test -e native` (needs MinGW gcc/g++ on PATH) |

Board: ESP32-S3 N16R8. Flash/log through the **UART** USB port (CH343 chip, shows as "USB-Enhanced-SERIAL CH343 (COMx)";
set `upload_port`/`monitor_port` in `[env:usb]` to your COM number). The **native USB (OTG)** connector shows no COM port
while the firmware runs (it is the printer's USB host); it only appears as 303A:1001 in download mode. The printer goes on the **native USB (OTG)** port
(the build sets `ARDUINO_USB_MODE=0`, `ARDUINO_USB_CDC_ON_BOOT=0` as upstream requires). The OTG port must supply
5 V to the printer's USB (a printer usually self-powers, but check your board's VBUS jumper/diode).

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
