#pragma once
// Host stand-in for <zephyr/devicetree.h>: no devicetree, so no compatible node is present
// (ZephCore 1.19.1 ZephyrBoard.h tests DT_HAS_COMPAT_STATUS_OKAY(zephcore_user_io)).
#ifndef DT_HAS_COMPAT_STATUS_OKAY
#define DT_HAS_COMPAT_STATUS_OKAY(compat) 0
#endif
