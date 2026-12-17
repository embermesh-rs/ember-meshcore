#pragma once
// Host stand-in for <zephyr/devicetree.h>. ZephCore 1.19.1 ZephyrBoard.h asks
// DT_HAS_COMPAT_STATUS_OKAY(zephcore_user_io) to decide whether the board has user I/O lines
// (getGpio/setGpio overrides). The host model has no devicetree, so no compatible node is present.
#ifndef DT_HAS_COMPAT_STATUS_OKAY
#define DT_HAS_COMPAT_STATUS_OKAY(compat) 0
#endif
