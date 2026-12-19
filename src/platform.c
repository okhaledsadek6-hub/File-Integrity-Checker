/* platform.c - POSIX and Windows implementations of platform.h */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700      /* realpath() */
#endif
#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include "platform.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* ======================================================================== */
#ifdef _WIN32
/* ======================================================================== */

#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#include <windows.h>

struct pd {
    HANDLE hfind;
    WIN32_FIND_DATAW fd;
    int have;               /* fd holds an unread entry */
};

static void map_winerr(DWORD e)
{
    switch (e) {
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION: errno = EACCES; break;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:      errno = ENOENT; break;
    case ERROR_DIRECTORY:         errno = ENOTDIR; break;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:       errno = ENOMEM; break;
    default:                      errno = EIO;
    }
}

static wchar_t *utf8_to_wide(const char *s)
{
    int n;
    wchar_t *w;
    if (!s) { errno = EINVAL; return NULL; }
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) {
        /* fallback for legacy ANSI-encoded paths */
        n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
        if (n <= 0) { errno = EINVAL; return NULL; }
        w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
        if (!w) { errno = ENOMEM; return NULL; }
        if (MultiByteToWideChar(CP_ACP, 0, s, -1, w, n) <= 0) { free(w); errno = EINVAL; return NULL; }
        return w;
    }
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) { errno = ENOMEM; return NULL; }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0) {
        free(w); errno = EINVAL; return NULL;
    }
    return w;
}

static char *wide_to_utf8(const wchar_t *w)
{
    int n;
    char *s;
    if (!w) { errno = EINVAL; return NULL; }
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) { errno = EINVAL; return NULL; }
    s = (char *)malloc((size_t)n);
    if (!s) { errno = ENOMEM; return NULL; }
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL) <= 0) {
        free(s); errno = EINVAL; return NULL;
    }
    return s;
}

pd *pd_open(const char *dir)
{
    size_t n = strlen(dir);
    char *pattern = malloc(n + 3);
    wchar_t *wpattern;
    pd *d;
    if (!pattern) { errno = ENOMEM; return NULL; }
    memcpy(pattern, dir, n);
    if (n > 0 && dir[n - 1] != '/' && dir[n - 1] != '\\') pattern[n++] = '/';
    pattern[n++] = '*';
    pattern[n] = '\0';
    wpattern = utf8_to_wide(pattern);
    free(pattern);
    if (!wpattern) return NULL;
    d = calloc(1, sizeof *d);
    if (!d) { free(wpattern); errno = ENOMEM; return NULL; }
    d->hfind = FindFirstFileW(wpattern, &d->fd);
    free(wpattern);
    if (d->hfind == INVALID_HANDLE_VALUE) {
        map_winerr(GetLastError());
        free(d);
        return NULL;
    }
    d->have = 1;
    return d;
}

int pd_next(pd *d, char *name, size_t namesz, int *kind, int64_t *mtime)
{
    for (;;) {
        ULARGE_INTEGER t;
        char *utf8;
        if (!d->have) {
            if (!FindNextFileW(d->hfind, &d->fd)) {
                DWORD e = GetLastError();
                if (e == ERROR_NO_MORE_FILES) return 0;
                map_winerr(e);
                return -1;
            }
        }
        d->have = 0;
        if (wcscmp(d->fd.cFileName, L".") == 0 || wcscmp(d->fd.cFileName, L"..") == 0) continue;
        utf8 = wide_to_utf8(d->fd.cFileName);
        if (!utf8) {
            strncpy(name, "?", namesz - 1);
            name[namesz - 1] = '\0';
            errno = EINVAL;
            return -1;
        }
        strncpy(name, utf8, namesz - 1);
        name[namesz - 1] = '\0';
        free(utf8);
        if (d->fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) *kind = PD_OTHER;
        else if (d->fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) *kind = PD_DIR;
        else if (d->fd.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) *kind = PD_OTHER;
        else *kind = PD_FILE;
        t.LowPart = d->fd.ftLastWriteTime.dwLowDateTime;
        t.HighPart = d->fd.ftLastWriteTime.dwHighDateTime;
        *mtime = (int64_t)(t.QuadPart / 10000000ULL) - 11644473600LL;  /* FILETIME -> Unix */
        return 1;
    }
}

void pd_close(pd *d)
{
    if (!d) return;
    FindClose(d->hfind);
    free(d);
}

int plat_is_dir(const char *path)
{
    wchar_t *w;
    DWORD a;
    w = utf8_to_wide(path);
    if (!w) return -1;
    a = GetFileAttributesW(w);
    free(w);
    if (a == INVALID_FILE_ATTRIBUTES) { map_winerr(GetLastError()); return -1; }
    return (a & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
}

int plat_exists(const char *path)
{
    wchar_t *w;
    DWORD a;
    w = utf8_to_wide(path);
    if (!w) return 0;
    a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES;
}

char *plat_abs_path(const char *path)
{
    wchar_t *wpath, *wfull;
    DWORD need;
    char *out, *p;
    wpath = utf8_to_wide(path);
    if (!wpath) return NULL;
    need = GetFullPathNameW(wpath, 0, NULL, NULL);
    if (need == 0) { free(wpath); map_winerr(GetLastError()); return NULL; }
    wfull = (wchar_t *)malloc((size_t)need * sizeof(wchar_t));
    if (!wfull) { free(wpath); errno = ENOMEM; return NULL; }
    if (GetFullPathNameW(wpath, need, wfull, NULL) == 0) {
        map_winerr(GetLastError()); free(wpath); free(wfull); return NULL;
    }
    free(wpath);
    out = wide_to_utf8(wfull);
    free(wfull);
    if (!out) return NULL;
    for (p = out; *p; p++) if (*p == '\\') *p = '/';
    return out;
}

int plat_path_prefix_eq(const char *s, const char *prefix, size_t n)
{
    return _strnicmp(s, prefix, n) == 0;          /* Windows paths are case-insensitive */
}

int plat_open_regular(const char *path)
{
    struct _stat64 st;
    wchar_t *w;
    int fd;
    w = utf8_to_wide(path);
    if (!w) return -1;
    fd = _wopen(w, _O_RDONLY | _O_BINARY);
    free(w);
    if (fd < 0) return -1;
    if (_fstat64(fd, &st) != 0) { int e = errno; _close(fd); errno = e; return -1; }
    if ((st.st_mode & _S_IFMT) != _S_IFREG) { _close(fd); errno = EINVAL; return -1; }
    return fd;
}

long long plat_read(int fd, void *buf, size_t n)
{
    if (n > 1u << 30) n = 1u << 30;
    return _read(fd, buf, (unsigned)n);
}

void plat_close(int fd) { _close(fd); }

int plat_replace_file(const char *tmp, const char *dst)
{
    wchar_t *wtmp = utf8_to_wide(tmp);
    wchar_t *wdst = utf8_to_wide(dst);
    BOOL ok;
    if (!wtmp || !wdst) { free(wtmp); free(wdst); return -1; }
    ok = MoveFileExW(wtmp, wdst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) map_winerr(GetLastError());
    free(wtmp);
    free(wdst);
    return ok ? 0 : -1;
}

FILE *plat_fopen(const char *path, const char *mode)
{
    wchar_t *wp = utf8_to_wide(path);
    wchar_t *wm = utf8_to_wide(mode);
    FILE *f = NULL;
    if (!wp || !wm) { free(wp); free(wm); return NULL; }
    f = _wfopen(wp, wm);
    free(wp);
    free(wm);
    return f;
}

int plat_fsync_file(FILE *f) { return _commit(_fileno(f)); }
long plat_getpid(void) { return (long)_getpid(); }
/* ======================================================================== */
#else  /* POSIX */
/* ======================================================================== */

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct pd {
    DIR  *dir;
    char *path;
};

pd *pd_open(const char *dir)
{
    pd *d = calloc(1, sizeof *d);
    if (!d) { errno = ENOMEM; return NULL; }
    d->dir = opendir(dir);
    if (!d->dir) { int e = errno; free(d); errno = e; return NULL; }
    d->path = malloc(strlen(dir) + 1);
    if (!d->path) { closedir(d->dir); free(d); errno = ENOMEM; return NULL; }
    strcpy(d->path, dir);
    return d;
}

int pd_next(pd *d, char *name, size_t namesz, int *kind, int64_t *mtime)
{
    struct dirent *e;
    char *full;
    struct stat st;
    size_t lp, ln;

    for (;;) {
        e = readdir(d->dir);
        if (!e) return 0;
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) break;
    }
    strncpy(name, e->d_name, namesz - 1);
    name[namesz - 1] = '\0';

    lp = strlen(d->path);
    ln = strlen(name);
    full = malloc(lp + ln + 2);
    if (!full) { errno = ENOMEM; return -1; }
    memcpy(full, d->path, lp);
    if (lp > 0 && d->path[lp - 1] != '/') full[lp++] = '/';
    memcpy(full + lp, name, ln + 1);
    if (lstat(full, &st) != 0) { int er = errno; free(full); errno = er; return -1; }
    free(full);

    if (S_ISDIR(st.st_mode)) *kind = PD_DIR;
    else if (S_ISREG(st.st_mode)) *kind = PD_FILE;
    else *kind = PD_OTHER;
    *mtime = (int64_t)st.st_mtime;
    return 1;
}

void pd_close(pd *d)
{
    if (!d) return;
    closedir(d->dir);
    free(d->path);
    free(d);
}

int plat_is_dir(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int plat_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

char *plat_abs_path(const char *path)
{
    char buf[PATH_MAX], parent[PATH_MAX], *copy, *slash, *out;
    size_t n;

    if (realpath(path, buf)) {
        out = malloc(strlen(buf) + 1);
        if (out) strcpy(out, buf);
        return out;
    }
    /* final component may not exist yet: resolve the parent directory */
    copy = malloc(strlen(path) + 1);
    if (!copy) return NULL;
    strcpy(copy, path);
    slash = strrchr(copy, '/');
    if (slash) {
        if (slash == copy) strcpy(parent, "/");
        else { *slash = '\0'; if (!realpath(copy, parent)) { free(copy); return NULL; } }
    } else if (!realpath(".", parent)) { free(copy); return NULL; }
    n = strlen(parent) + strlen(slash ? slash + 1 : copy) + 2;
    out = malloc(n);
    if (out) snprintf(out, n, "%s%s%s", parent, strcmp(parent, "/") ? "/" : "",
                      slash ? slash + 1 : copy);
    free(copy);
    return out;
}

int plat_path_prefix_eq(const char *s, const char *prefix, size_t n)
{
    return strncmp(s, prefix, n) == 0;
}

/* O_NOFOLLOW + O_NONBLOCK + fstat re-check: a file swapped for a symlink or
 * FIFO after we examined it can neither mislead nor hang the scan. */
int plat_open_regular(const char *path)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    return fd;
}

long long plat_read(int fd, void *buf, size_t n)
{
    for (;;) {
        ssize_t r = read(fd, buf, n);
        if (r < 0 && errno == EINTR) continue;
        return (long long)r;
    }
}

void plat_close(int fd) { close(fd); }

int plat_replace_file(const char *tmp, const char *dst) { return rename(tmp, dst); }

FILE *plat_fopen(const char *path, const char *mode) { return fopen(path, mode); }
int plat_fsync_file(FILE *f) { return fsync(fileno(f)); }
long plat_getpid(void) { return (long)getpid(); }

#endif
