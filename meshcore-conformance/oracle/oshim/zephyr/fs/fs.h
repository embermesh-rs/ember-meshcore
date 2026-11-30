// Host model of the five Zephyr file calls ZephCore app/observer_creds.cpp uses, over the in-memory file table
// of observer_harness.cpp (observer oracle only). Names and result conventions follow Zephyr's fs.h: calls
// return 0 / a byte count on success and a negative value on failure; fs_open without FS_O_CREATE on a missing
// file fails; fs_read returns the bytes available (short at EOF); fs_write appends at the cursor.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define FS_O_READ 0x01
#define FS_O_WRITE 0x02
#define FS_O_CREATE 0x10
#define FS_O_TRUNC 0x20
#ifdef __cplusplus
extern "C" {
#endif
struct fs_file_t {
  void *file;
  int pos;
  int flags;
};
struct fs_dirent {
  int type;
  char name[64];
  size_t size;
};
void fs_file_t_init(struct fs_file_t *f);
int fs_open(struct fs_file_t *f, const char *path, int flags);
ssize_t fs_read(struct fs_file_t *f, void *dst, size_t n);
ssize_t fs_write(struct fs_file_t *f, const void *src, size_t n);
int fs_sync(struct fs_file_t *f);
int fs_close(struct fs_file_t *f);
int fs_stat(const char *path, struct fs_dirent *e);
int fs_unlink(const char *path);
int fs_rename(const char *from, const char *to);
#ifdef __cplusplus
}
#endif
