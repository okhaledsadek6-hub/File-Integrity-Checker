/* platform.h - the only place where Windows and POSIX differ.
 * Everything else in the project is plain portable C. */
#ifndef PLATFORM_H
#define PLATFORM_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

enum { PD_OTHER = 0, PD_FILE = 1, PD_DIR = 2 };

typedef struct pd pd;

/* Directory iteration. pd_open returns NULL with errno set on failure.
 * pd_next returns 1 for an entry (name, kind, mtime filled in; "." and ".."
 * are skipped), 0 at the end, or -1 if this one entry could not be examined
 * (name is still filled in, errno set; the caller may keep iterating).
 * Symlinks / junctions / devices / FIFOs are reported as PD_OTHER. */
pd  *pd_open(const char *dir);
int  pd_next(pd *d, char *name, size_t namesz, int *kind, int64_t *mtime);
void pd_close(pd *d);

int   plat_is_dir(const char *path);     /* 1 yes, 0 no, -1 error (errno set) */
int   plat_exists(const char *path);     /* 1 yes, 0 no                       */
/* Absolute path with '/' separators. The last component need not exist.
 * Returns malloc'd string or NULL. */
char *plat_abs_path(const char *path);
int   plat_path_prefix_eq(const char *s, const char *prefix, size_t n); /* case-insens. on Windows */

/* Open a regular file for reading (never follows a final symlink on POSIX).
 * Returns a descriptor or -1 (errno set; EINVAL if not a regular file). */
int       plat_open_regular(const char *path);
long long plat_read(int fd, void *buf, size_t n);   /* bytes, 0 at EOF, -1 error */
void      plat_close(int fd);

int  plat_replace_file(const char *tmp, const char *dst);  /* atomic-ish rename over dst */
int  plat_fsync_file(FILE *f);
FILE *plat_fopen(const char *path, const char *mode); /* UTF-8 path on Windows */
long plat_getpid(void);

#endif
