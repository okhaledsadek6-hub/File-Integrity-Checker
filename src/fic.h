/* fic.h - File Integrity Checker core library.
 *
 * Used by both the command-line tool (fic) and the GUI server (fic-gui),
 * so the GUI exercises exactly the same code as the CLI.
 */
#ifndef FIC_H
#define FIC_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* printf-style format checking where the compiler supports it */
#if defined(__GNUC__)
#define FIC_PRINTF(a, b) __attribute__((format(printf, a, b)))
#else
#define FIC_PRINTF(a, b)
#endif

#define FIC_HEX_LEN 64
#define FIC_MAX_DEPTH 256

/* Exit codes shared by the CLI. */
#define FIC_EXIT_OK 0       /* success / no differences      */
#define FIC_EXIT_DIFF 1     /* verify found differences      */
#define FIC_EXIT_ERROR 2    /* usage error or operation failed */

/* ---- growable string buffer ------------------------------------------- */
typedef struct { char *p; size_t len, cap; } sbuf;
void sb_init(sbuf *s);
void sb_free(sbuf *s);
int  sb_append(sbuf *s, const char *data, size_t n);          /* 0 ok, -1 OOM */
int  sb_printf(sbuf *s, const char *fmt, ...) FIC_PRINTF(2, 3);

/* ---- data model --------------------------------------------------------- */
typedef struct {
    char    *path;                 /* relative path, '/' separated */
    char     hex[FIC_HEX_LEN + 1]; /* SHA-256 of contents          */
    uint64_t size;                 /* bytes                        */
    int64_t  mtime;                /* seconds since epoch (informational) */
} fic_entry;

typedef struct { fic_entry *v; size_t n, cap; } fic_list;

typedef struct { char *path; char *msg; } fic_issue;       /* a non-fatal problem */
typedef struct { fic_issue *v; size_t n, cap; } fic_issues;

typedef struct {
    char     *path;
    char      old_hex[FIC_HEX_LEN + 1], new_hex[FIC_HEX_LEN + 1];
    uint64_t  old_size, new_size;
} fic_change;
typedef struct { fic_change *v; size_t n, cap; } fic_changes;

typedef struct {
    fic_list    added;       /* on disk, not in manifest   */
    fic_list    removed;     /* in manifest, gone from disk */
    fic_changes modified;    /* present in both, content differs */
    fic_issues  problems;    /* unreadable files/dirs etc. */
    size_t      unchanged;
    size_t      skipped;     /* non-regular files (symlinks, devices, ...) ignored */
} fic_report;

typedef struct {
    size_t     files;
    uint64_t   bytes;
    size_t     skipped;
    fic_issues problems;
} fic_init_result;

/* Optional progress callback: called after each file is hashed. */
typedef void (*fic_progress_fn)(const char *path, size_t files_done, void *user);

/* ---- operations ----------------------------------------------------------
 * All return 0 on success and -1 on failure, writing a human-readable
 * message into err (size errlen).  Per-file problems that do not stop the
 * run are collected in the result's `problems` list instead.
 */
int fic_init(const char *root, const char *manifest, int force,
             fic_progress_fn cb, void *user,
             fic_init_result *res, char *err, size_t errlen);

int fic_verify(const char *root, const char *manifest,
               fic_progress_fn cb, void *user,
               fic_report *rep, char *err, size_t errlen);

/* Hash a single file into hex (64 chars + NUL). Returns 0 or -1 (errno set). */
int fic_hash_file(const char *path, char hex[FIC_HEX_LEN + 1], uint64_t *size_out);

/* ---- reporting ------------------------------------------------------------ */
int  fic_report_is_clean(const fic_report *r);   /* nothing added/removed/modified/problem */
void fic_report_print(FILE *out, const fic_report *r);
int  fic_report_json(sbuf *out, const fic_report *r);
int  fic_init_json(sbuf *out, const fic_init_result *r, const char *manifest);
int  json_escape(sbuf *out, const char *s);      /* appends a quoted JSON string */

void fic_report_free(fic_report *r);
void fic_init_result_free(fic_init_result *r);

#endif
