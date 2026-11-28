// P5c: ZephCore PowerPolicy::handleCommand (text extracted verbatim from app/PowerPolicy.cpp by
// tests/p3_cli.rs into `pp_extract.inc`) and zephcore_shutdown_reason_str (adapters/board/zephyr_poweroff.c,
// `sd_extract.inc`). Host-only test program; not part of the oracle library.
//   stdin line "P <mv> <command as hex>"  -> "<handled> <mv_after> <set_after> <reply hex>"
//   stdin line "S <code>"             -> string for that shutdown code
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <string>
#define HAS_AUTO_SHUTDOWN 1
#define ZC_SHUTDOWN_NONE 0x00
#define ZC_SHUTDOWN_LOW_VOLTAGE 0x4C
#define ZC_SHUTDOWN_USER 0x55
#include "sd_extract.inc"
struct NodePrefs { uint16_t auto_shutdown_mv; uint8_t auto_shutdown_set; };
struct Hooks { void (*prefs_dirty)(void); };
static int dirty;
static void mark_dirty() { dirty++; }
struct PowerPolicy {
	NodePrefs &_prefs;
	Hooks _hooks;
	uint8_t _shutdown_low = 7;
	PowerPolicy(NodePrefs &p, Hooks h) : _prefs(p), _hooks(h) {}
	bool handleCommand(const char *line, char *reply, size_t cap);
};
#include "pp_extract.inc"
int main() {
	char line[1024];
	while (fgets(line, sizeof line, stdin)) {
		size_t n = strlen(line);
		if (n && line[n - 1] == '\n') line[--n] = 0;
		if (line[0] == 'S') { printf("%s\n", zephcore_shutdown_reason_str((uint8_t)atoi(line + 2))); continue; }
		// "P <mv> " then the command verbatim (the command may itself start or end with spaces)
		char *sp = strchr(line + 2, ' ');
		*sp = 0;
		NodePrefs p{(uint16_t)atoi(line + 2), 0};
		PowerPolicy pp(p, Hooks{mark_dirty});
		char reply[256]; memset(reply, 0, sizeof reply);
		dirty = 0;
		char cmd[1024]; size_t cn = strlen(sp + 1) / 2;
		for (size_t i = 0; i < cn; i++) { unsigned v; sscanf(sp + 1 + 2 * i, "%2x", &v); cmd[i] = (char)v; }
		cmd[cn] = 0;
		bool h = pp.handleCommand(cmd, reply, sizeof reply);
		printf("%d %u %u %d %s\n", h, p.auto_shutdown_mv, p.auto_shutdown_set, dirty, h ? reply : "-");
	}
}
