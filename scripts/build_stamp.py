# PlatformIO pre-build script: write $BUILD_DIR/stamp/build_stamp.h with the build time ("YYYYMMDD HH:MM").
# Only src/build_info.cpp includes it, so just that one file recompiles on each build.
import os
from datetime import datetime

Import("env")  # noqa: F821  (provided by PlatformIO/SCons)

stamp_dir = os.path.join(env.subst("$BUILD_DIR"), "stamp")  # noqa: F821
os.makedirs(stamp_dir, exist_ok=True)
with open(os.path.join(stamp_dir, "build_stamp.h"), "w", encoding="utf-8") as f:
    f.write('#define BUILD_STAMP "%s"\n' % datetime.now().strftime("%Y%m%d %H:%M"))
env.Append(CPPPATH=[stamp_dir])  # noqa: F821
