#include "build_info.h"
#include "build_stamp.h"   // generated before every build by scripts/build_stamp.py

const char* buildStamp() { return BUILD_STAMP; }
