/* Host stub: reaching sys_reboot (ZephCore Utils::cryptoPanicReboot) aborts the oracle. */
#pragma once
#include <stdlib.h>
#define SYS_REBOOT_COLD 1
static inline void sys_reboot(int) { abort(); }
