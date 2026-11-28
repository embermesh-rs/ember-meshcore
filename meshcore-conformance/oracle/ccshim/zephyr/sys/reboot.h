/* Host stand-in for the companion oracle only (searched before oracle/zshim): CMD_REBOOT and
 * CMD_FACTORY_RESET call sys_reboot after their reply; the harness records it instead of aborting. */
#pragma once
#define SYS_REBOOT_COLD 1
#ifdef __cplusplus
extern "C" {
#endif
void mcx_comp_sys_reboot(int type);
#ifdef __cplusplus
}
#endif
#define sys_reboot(t) mcx_comp_sys_reboot(t)
