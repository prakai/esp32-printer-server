# PlatformIO post-build script: copy the built firmware to
#   firmware/usb-network-printer-server-<board>-<FW_VERSION>-<YYYYMMDD>.bin          (app, for OTA / web upload)
#   firmware/usb-network-printer-server-<board>-<FW_VERSION>-<YYYYMMDD>.factory.bin  (full image, flash at 0x0)
import os
import re
import shutil
from datetime import datetime

Import("env")  # noqa: F821  (provided by PlatformIO/SCons)

PREFIX = "usb-network-printer-server"


def _version(project_dir):
    with open(os.path.join(project_dir, "src", "config.h"), encoding="utf-8") as f:
        m = re.search(r'#define\s+FW_VERSION\s+"([^"]+)"', f.read())
    return m.group(1) if m else "unknown"


def save_firmware(source, target, env):
    build_dir = env.subst("$BUILD_DIR")
    project_dir = env.subst("$PROJECT_DIR")
    out_dir = os.path.join(project_dir, "firmware")
    os.makedirs(out_dir, exist_ok=True)
    # board in the name (custom_fw_board in platformio.ini): a 16MB image on a 4MB board, or the reverse, won't boot
    base = "%s-%s-%s-%s" % (PREFIX, env.GetProjectOption("custom_fw_board"), _version(project_dir),
                            datetime.now().strftime("%Y%m%d"))
    for src_name, suffix in (("firmware.bin", ".bin"), ("firmware.factory.bin", ".factory.bin")):
        src = os.path.join(build_dir, src_name)
        if not os.path.isfile(src):
            print("[save_firmware] WARNING: %s not found, skipped" % src_name)
            continue
        shutil.copyfile(src, os.path.join(out_dir, base + suffix))
        print("[save_firmware] Saved firmware/%s%s" % (base, suffix))


if env.get("PIOFRAMEWORK"):  # skip env:native (no firmware image)
    env.AddPostAction("buildprog", save_firmware)   # pio run
    env.AddPostAction("upload", save_firmware)      # pio run -t upload doesn't run buildprog's post actions
