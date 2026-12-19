/* fic.c - File Integrity Checker core library.
 *
 * Manifest file format (text, UTF-8/bytes, '\n' line endings):
 *
 *   # fic-manifest v1
 *   <sha256-hex>\t<size>\t<mtime>\t<escaped relative path>
 *   ...
 *   #sum\t<sha256-hex of every byte above this line>
 *
 * Paths are escaped so that any legal filename round-trips: backslash,
 * newline, tab and carriage return become \\ \n \t \r.  The trailing #sum
 * line lets us detect a manifest that was truncated or edited by hand.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#else
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include "fic.h"
#include "platform.h"
#include "sha256.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define MANIFEST_MAGIC "# fic-manifest v1"
#define SUM_PREFIX "#sum\t"

/* ======================================================================== */
/* small utilities                                                           */
/* ======================================================================== */

static void set_err(char *err, size_t n, const char *fmt, ...) FIC_PRINTF(3, 4);
static void set_err(char *err, size_t n, const char *fmt, ...)
{
    va_list ap;
    if (!err || n == 0) return;
    va_start(ap, fmt);
    vsnprintf(err, n, fmt, ap);
    va_end(ap);
}

/* Grow an array of element size esz to hold one more item. Returns the new
 * pointer (and updates *cap) or NULL on OOM, leaving the old block valid. */
static void *xgrow(void *v, size_t *cap, size_t esz)
{
    size_t nc = *cap ? *cap * 2 : 64;
    void *nv = realloc(v, nc * esz);
    if (!nv) return NULL;
    *cap = nc;
    return nv;
}

void sb_init(sbuf *s) { s->p = NULL; s->len = s->cap = 0; }
void sb_free(sbuf *s) { free(s->p); sb_init(s); }

int sb_append(sbuf *s, const char *data, size_t n)
{
    if (s->len + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        char *np;
        while (nc < s->len + n + 1) nc *= 2;
        np = realloc(s->p, nc);
        if (!np) return -1;
        s->p = np;
        s->cap = nc;
    }
    if (n) memcpy(s->p + s->len, data, n);
    s->len += n;
    s->p[s->len] = '\0';
    return 0;
}

int sb_printf(sbuf *s, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;
    char *tmp;
    int rc;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) { va_end(ap2); return -1; }
    tmp = malloc((size_t)n + 1);
    if (!tmp) { va_end(ap2); return -1; }
    vsnprintf(tmp, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    rc = sb_append(s, tmp, (size_t)n);
    free(tmp);
    return rc;
}

static char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

/* "a" + "b" -> "a/b" (no doubled slash if a already ends with '/') */
static char *join_path(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    int slash = (la > 0 && a[la - 1] != '/');
    char *p = malloc(la + lb + 2);
    if (!p) return NULL;
    memcpy(p, a, la);
    if (slash) p[la++] = '/';
    memcpy(p + la, b, lb + 1);
    return p;
}

static int add_issue(fic_issues *l, const char *path, const char *msg)
{
    fic_issue *it;
    if (l->n == l->cap) {
        void *nv = xgrow(l->v, &l->cap, sizeof *l->v);
        if (!nv) return -1;
        l->v = nv;
    }
    it = &l->v[l->n];
    it->path = xstrdup(path);
    it->msg = xstrdup(msg);
    if (!it->path || !it->msg) { free(it->path); free(it->msg); return -1; }
    l->n++;
    return 0;
}

static void free_list(fic_list *l)
{
    size_t i;
    for (i = 0; i < l->n; i++) free(l->v[i].path);
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

static void free_issues(fic_issues *l)
{
    size_t i;
    for (i = 0; i < l->n; i++) { free(l->v[i].path); free(l->v[i].msg); }
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

static void free_changes(fic_changes *l)
{
    size_t i;
    for (i = 0; i < l->n; i++) free(l->v[i].path);
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

void fic_report_free(fic_report *r)
{
    free_list(&r->added);
    free_list(&r->removed);
    free_changes(&r->modified);
    free_issues(&r->problems);
    r->unchanged = r->skipped = 0;
}

void fic_init_result_free(fic_init_result *r)
{
    free_issues(&r->problems);
    r->files = r->skipped = 0;
    r->bytes = 0;
}

static int cmp_entry(const void *a, const void *b)
{
    return strcmp(((const fic_entry *)a)->path, ((const fic_entry *)b)->path);
}

/* ======================================================================== */
/* hashing a file                                                            */
/* ======================================================================== */

/* The descriptor is opened through the platform layer, which refuses
 * non-regular files (and, on POSIX, symlinks and FIFOs). */
int fic_hash_file(const char *path, char hex[FIC_HEX_LEN + 1], uint64_t *size_out)
{
    uint8_t buf[65536];
    uint8_t digest[32];
    sha256_ctx c;
    uint64_t total = 0;
    int fd, saved;

    fd = plat_open_regular(path);
    if (fd < 0) return -1;
    sha256_init(&c);
    for (;;) {
        long long n = plat_read(fd, buf, sizeof buf);
        if (n < 0) {
            saved = errno;
            plat_close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        sha256_update(&c, buf, (size_t)n);
        total += (uint64_t)n;
    }
    plat_close(fd);
    sha256_final(&c, digest);
    sha256_to_hex(digest, hex);
    if (size_out) *size_out = total;
    return 0;
}

/* ======================================================================== */
/* directory scan                                                            */
/* ======================================================================== */

typedef struct {
    fic_list       *out;
    fic_issues     *probs;
    size_t          skipped;
    uint64_t        bytes;
    const char     *excl_rel;   /* relative path to leave out (the manifest), or NULL */
    fic_progress_fn cb;
    void           *user;
} scan_ctx;

/* Returns 0, or -1 only on out-of-memory. Per-file problems go in ctx->probs. */
static int walk(scan_ctx *c, const char *abs, const char *rel, int depth)
{
    pd *d;
    char name[1024];
    int kind, r, rc = 0;
    int64_t mtime;

    if (depth > FIC_MAX_DEPTH)
        return add_issue(c->probs, rel[0] ? rel : ".", "directory nesting too deep, skipped");

    d = pd_open(abs);
    if (!d)
        return add_issue(c->probs, rel[0] ? rel : ".", strerror(errno));

    while ((r = pd_next(d, name, sizeof name, &kind, &mtime)) != 0) {
        char *cabs = join_path(abs, name);
        char *crel = rel[0] ? join_path(rel, name) : xstrdup(name);
        if (!cabs || !crel) { free(cabs); free(crel); rc = -1; break; }

        if (r < 0) {
            if (add_issue(c->probs, crel, strerror(errno)) != 0) rc = -1;
        } else if (kind == PD_DIR) {
            if (walk(c, cabs, crel, depth + 1) != 0) rc = -1;
        } else if (kind == PD_FILE) {
            if (c->excl_rel && plat_path_prefix_eq(crel, c->excl_rel, strlen(c->excl_rel) + 1)) {
                /* the manifest itself: never hash it */
            } else {
                fic_list *o = c->out;
                fic_entry *en;
                if (o->n == o->cap) {
                    void *nv = xgrow(o->v, &o->cap, sizeof *o->v);
                    if (!nv) { free(cabs); free(crel); rc = -1; break; }
                    o->v = nv;
                }
                en = &o->v[o->n];
                if (fic_hash_file(cabs, en->hex, &en->size) != 0) {
                    if (add_issue(c->probs, crel, strerror(errno)) != 0) rc = -1;
                } else {
                    en->path = crel;
                    en->mtime = mtime;
                    crel = NULL;               /* ownership moved to the list */
                    o->n++;
                    c->bytes += en->size;
                    if (c->cb) c->cb(o->v[o->n - 1].path, o->n, c->user);
                }
            }
        } else {
            c->skipped++;                      /* symlink, socket, device, FIFO */
        }
        free(cabs);
        free(crel);
        if (rc != 0) break;
    }
    pd_close(d);
    return rc;
}

/* If the manifest lives inside root, compute its path relative to root so the
 * scan can skip it. Works whether or not the manifest exists yet. */
static char *manifest_rel_in_root(const char *root, const char *manifest)
{
    char *rroot = plat_abs_path(root), *rman = plat_abs_path(manifest), *res = NULL;
    size_t lr;

    if (rroot && rman) {
        lr = strlen(rroot);
        while (lr > 1 && rroot[lr - 1] == '/') lr--;          /* ignore trailing '/' */
        if (lr == 1 && rroot[0] == '/') {
            if (rman[0] == '/' && rman[1]) res = xstrdup(rman + 1);
        } else if (plat_path_prefix_eq(rman, rroot, lr) && rman[lr] == '/' && rman[lr + 1]) {
            res = xstrdup(rman + lr + 1);
        }
    }
    free(rroot);
    free(rman);
    return res;
}

static int check_root(const char *root, char *err, size_t errlen)
{
    int isdir;
    pd *d;
    if (!root || !*root) { set_err(err, errlen, "no directory given"); return -1; }
    isdir = plat_is_dir(root);
    if (isdir < 0) {
        set_err(err, errlen, "cannot access '%s': %s", root, strerror(errno));
        return -1;
    }
    if (!isdir) {
        set_err(err, errlen, "'%s' is not a directory", root);
        return -1;
    }
    d = pd_open(root);
    if (!d) {
        set_err(err, errlen, "cannot read directory '%s': %s", root, strerror(errno));
        return -1;
    }
    pd_close(d);
    return 0;
}

/* Scan root into `out` (sorted). 0 / -1 (OOM). */
static int scan_tree(const char *root, const char *manifest, fic_progress_fn cb,
                     void *user, fic_list *out, fic_issues *probs, size_t *skipped,
                     uint64_t *bytes)
{
    scan_ctx c;
    char *excl = manifest ? manifest_rel_in_root(root, manifest) : NULL;
    int rc;

    memset(&c, 0, sizeof c);
    c.out = out; c.probs = probs; c.excl_rel = excl; c.cb = cb; c.user = user;
    rc = walk(&c, root, "", 0);
    free(excl);
    if (rc == 0 && out->n > 1) qsort(out->v, out->n, sizeof *out->v, cmp_entry);
    if (skipped) *skipped = c.skipped;
    if (bytes) *bytes = c.bytes;
    return rc;
}

/* ======================================================================== */
/* manifest writing                                                          */
/* ======================================================================== */

static int escape_path(sbuf *s, const char *p)
{
    for (; *p; p++) {
        switch (*p) {
        case '\\': if (sb_append(s, "\\\\", 2)) return -1; break;
        case '\n': if (sb_append(s, "\\n", 2)) return -1; break;
        case '\t': if (sb_append(s, "\\t", 2)) return -1; break;
        case '\r': if (sb_append(s, "\\r", 2)) return -1; break;
        default:   if (sb_append(s, p, 1)) return -1;
        }
    }
    return 0;
}

static int write_manifest(const char *path, const fic_list *l, char *err, size_t errlen)
{
    sbuf s;
    char sum[65], *tmp = NULL;
    size_t i, tlen;
    FILE *f = NULL;
    int rc = -1;

    sb_init(&s);
    if (sb_printf(&s, "%s\n", MANIFEST_MAGIC)) goto oom;
    for (i = 0; i < l->n; i++) {
        const fic_entry *e = &l->v[i];
        if (sb_printf(&s, "%s\t%llu\t%lld\t", e->hex, (unsigned long long)e->size,
                      (long long)e->mtime) ||
            escape_path(&s, e->path) || sb_append(&s, "\n", 1))
            goto oom;
    }
    sha256_buf_hex(s.p, s.len, sum);
    if (sb_printf(&s, SUM_PREFIX "%s\n", sum)) goto oom;

    /* write to a temp file in the same directory, then rename: a crash or
     * full disk never leaves a half-written manifest behind */
    tlen = strlen(path) + 32;
    tmp = malloc(tlen);
    if (!tmp) goto oom;
    snprintf(tmp, tlen, "%s.tmp.%ld", path, plat_getpid());
    f = plat_fopen(tmp, "wb");
    if (!f) { set_err(err, errlen, "cannot create '%s': %s", tmp, strerror(errno)); goto done; }
    if (fwrite(s.p, 1, s.len, f) != s.len || fflush(f) != 0 || plat_fsync_file(f) != 0) {
        set_err(err, errlen, "cannot write manifest: %s", strerror(errno));
        fclose(f); f = NULL; remove(tmp);
        goto done;
    }
    if (fclose(f) != 0) {
        f = NULL;
        set_err(err, errlen, "cannot write manifest: %s", strerror(errno));
        remove(tmp);
        goto done;
    }
    f = NULL;
    if (plat_replace_file(tmp, path) != 0) {
        set_err(err, errlen, "cannot save manifest '%s': %s", path, strerror(errno));
        remove(tmp);
        goto done;
    }
    rc = 0;
    goto done;
oom:
    set_err(err, errlen, "out of memory");
done:
    if (f) fclose(f);
    free(tmp);
    sb_free(&s);
    return rc;
}

/* ======================================================================== */
/* manifest loading                                                          */
/* ======================================================================== */

static int is_hex64(const char *p)
{
    int i;
    for (i = 0; i < FIC_HEX_LEN; i++)
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'))) return 0;
    return 1;
}

/* Decode escapes. Returns malloc'd string or NULL (bad escape or OOM). */
static char *unescape_path(const char *s, int *bad)
{
    char *out = malloc(strlen(s) + 1), *o = out;
    *bad = 0;
    if (!out) return NULL;
    for (; *s; s++) {
        if (*s != '\\') { *o++ = *s; continue; }
        s++;
        switch (*s) {
        case '\\': *o++ = '\\'; break;
        case 'n':  *o++ = '\n'; break;
        case 't':  *o++ = '\t'; break;
        case 'r':  *o++ = '\r'; break;
        default:   *bad = 1; free(out); return NULL;
        }
    }
    *o = '\0';
    return out;
}

/* A manifest may be hostile: refuse absolute paths and any ".." component. */
static int valid_relpath(const char *p)
{
    const char *seg = p;
    if (!*p || *p == '/' || strlen(p) >= PATH_MAX) return 0;
    for (;;) {
        const char *end = strchr(seg, '/');
        size_t n = end ? (size_t)(end - seg) : strlen(seg);
        if (n == 0) return 0;                              /* "//" or trailing "/" */
        if (n == 1 && seg[0] == '.') return 0;
        if (n == 2 && seg[0] == '.' && seg[1] == '.') return 0;
        if (!end) break;
        seg = end + 1;
    }
    return 1;
}

static int load_manifest(const char *path, fic_list *out, char *err, size_t errlen)
{
    FILE *f;
    sbuf s;
    char chunk[65536], sum[65];
    size_t n, body_len, lineno = 1;
    char *line, *end, *last_nl;
    int rc = -1;

    sb_init(&s);
    f = plat_fopen(path, "rb");
    if (!f) {
        set_err(err, errlen, "cannot open manifest '%s': %s", path, strerror(errno));
        return -1;
    }
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0)
        if (sb_append(&s, chunk, n)) { set_err(err, errlen, "out of memory"); fclose(f); goto done; }
    if (ferror(f)) {
        set_err(err, errlen, "error reading manifest '%s': %s", path, strerror(errno));
        fclose(f);
        goto done;
    }
    fclose(f);

    if (s.len == 0) { set_err(err, errlen, "manifest '%s' is empty", path); goto done; }
    if (memchr(s.p, '\0', s.len)) { set_err(err, errlen, "manifest contains NUL bytes"); goto done; }

    /* locate and check the trailing #sum line */
    if (s.p[s.len - 1] != '\n') {
        set_err(err, errlen, "manifest is truncated (no final newline)");
        goto done;
    }
    /* find the newline that ends the second-to-last line (portable memrchr) */
    last_nl = NULL;
    for (n = s.len - 1; n > 0; n--)
        if (s.p[n - 1] == '\n') { last_nl = s.p + n - 1; break; }
    body_len = last_nl ? (size_t)(last_nl - s.p) + 1 : 0;
    line = s.p + body_len;
    if (strncmp(line, SUM_PREFIX, strlen(SUM_PREFIX)) != 0 ||
        strlen(line) != strlen(SUM_PREFIX) + FIC_HEX_LEN + 1 ||
        !is_hex64(line + strlen(SUM_PREFIX))) {
        set_err(err, errlen, "manifest has no valid checksum line (truncated or not a fic manifest)");
        goto done;
    }
    sha256_buf_hex(s.p, body_len, sum);
    if (memcmp(sum, line + strlen(SUM_PREFIX), FIC_HEX_LEN) != 0) {
        set_err(err, errlen, "manifest checksum mismatch: the manifest was modified or corrupted");
        goto done;
    }

    /* parse body lines */
    s.p[body_len] = '\0';
    line = s.p;
    end = strchr(line, '\n');
    if (!end || (size_t)(end - line) != strlen(MANIFEST_MAGIC) ||
        strncmp(line, MANIFEST_MAGIC, strlen(MANIFEST_MAGIC)) != 0) {
        set_err(err, errlen, "not a fic manifest (bad header)");
        goto done;
    }
    line = end + 1;
    while (*line) {
        fic_entry *en;
        char *p, *e2;
        int bad;
        unsigned long long size;
        long long mtime;

        lineno++;
        end = strchr(line, '\n');
        if (!end) end = line + strlen(line);
        *end = '\0';

        if (line[0] == '#') goto next;                    /* comment */
        if (strlen(line) < FIC_HEX_LEN + 6 || !is_hex64(line) || line[FIC_HEX_LEN] != '\t') {
            set_err(err, errlen, "manifest line %zu: malformed hash field", lineno);
            goto done;
        }
        p = line + FIC_HEX_LEN + 1;
        errno = 0;
        size = strtoull(p, &e2, 10);
        if (e2 == p || *e2 != '\t' || errno || *p == '-') {
            set_err(err, errlen, "manifest line %zu: malformed size field", lineno);
            goto done;
        }
        p = e2 + 1;
        mtime = strtoll(p, &e2, 10);
        if (e2 == p || *e2 != '\t' || errno) {
            set_err(err, errlen, "manifest line %zu: malformed mtime field", lineno);
            goto done;
        }
        p = e2 + 1;

        if (out->n == out->cap) {
            void *nv = xgrow(out->v, &out->cap, sizeof *out->v);
            if (!nv) { set_err(err, errlen, "out of memory"); goto done; }
            out->v = nv;
        }
        en = &out->v[out->n];
        en->path = unescape_path(p, &bad);
        if (!en->path) {
            if (bad) set_err(err, errlen, "manifest line %zu: bad escape sequence in path", lineno);
            else set_err(err, errlen, "out of memory");
            goto done;
        }
        if (!valid_relpath(en->path)) {
            set_err(err, errlen, "manifest line %zu: unsafe or invalid path (absolute, '..', or empty)", lineno);
            free(en->path);
            goto done;
        }
        memcpy(en->hex, line, FIC_HEX_LEN);
        en->hex[FIC_HEX_LEN] = '\0';
        en->size = size;
        en->mtime = mtime;
        out->n++;
    next:
        line = end + 1;
    }

    if (out->n > 1) {
        size_t i;
        qsort(out->v, out->n, sizeof *out->v, cmp_entry);
        for (i = 1; i < out->n; i++)
            if (!strcmp(out->v[i - 1].path, out->v[i].path)) {
                set_err(err, errlen, "manifest lists '%s' more than once", out->v[i].path);
                goto done;
            }
    }
    rc = 0;
done:
    sb_free(&s);
    if (rc != 0) free_list(out);
    return rc;
}

/* ======================================================================== */
/* public operations                                                         */
/* ======================================================================== */

int fic_init(const char *root, const char *manifest, int force,
             fic_progress_fn cb, void *user,
             fic_init_result *res, char *err, size_t errlen)
{
    fic_list list = {0};
    int rc = -1;

    memset(res, 0, sizeof *res);
    if (!manifest || !*manifest) { set_err(err, errlen, "no manifest path given"); return -1; }
    if (check_root(root, err, errlen) != 0) return -1;
    if (!force && plat_exists(manifest)) {
        set_err(err, errlen, "manifest '%s' already exists (use --force to overwrite)", manifest);
        return -1;
    }
    if (scan_tree(root, manifest, cb, user, &list, &res->problems, &res->skipped,
                  &res->bytes) != 0) {
        set_err(err, errlen, "out of memory while scanning");
        goto done;
    }
    if (write_manifest(manifest, &list, err, errlen) != 0) goto done;
    res->files = list.n;
    rc = 0;
done:
    free_list(&list);
    if (rc != 0) fic_init_result_free(res);
    return rc;
}

/* A manifest entry whose file/dir we failed to read is "unverifiable", not "removed". */
static int is_unverifiable(const fic_issues *probs, const char *path)
{
    size_t i;
    for (i = 0; i < probs->n; i++) {
        const char *pp = probs->v[i].path;
        size_t l = strlen(pp);
        if (!strcmp(pp, path)) return 1;
        if (!strncmp(path, pp, l) && path[l] == '/') return 1;
    }
    return 0;
}

int fic_verify(const char *root, const char *manifest,
               fic_progress_fn cb, void *user,
               fic_report *rep, char *err, size_t errlen)
{
    fic_list base = {0}, cur = {0};
    size_t i = 0, j = 0;
    int rc = -1;

    memset(rep, 0, sizeof *rep);
    if (!manifest || !*manifest) { set_err(err, errlen, "no manifest path given"); return -1; }
    if (check_root(root, err, errlen) != 0) return -1;
    if (load_manifest(manifest, &base, err, errlen) != 0) return -1;
    if (scan_tree(root, manifest, cb, user, &cur, &rep->problems, &rep->skipped, NULL) != 0) {
        set_err(err, errlen, "out of memory while scanning");
        goto done;
    }

    /* merge two sorted lists */
    while (i < base.n || j < cur.n) {
        int c;
        if (i >= base.n) c = 1;
        else if (j >= cur.n) c = -1;
        else c = strcmp(base.v[i].path, cur.v[j].path);

        if (c == 0) {
            if (strcmp(base.v[i].hex, cur.v[j].hex) == 0) {
                rep->unchanged++;
            } else {
                fic_changes *m = &rep->modified;
                fic_change *ch;
                if (m->n == m->cap) {
                    void *nv = xgrow(m->v, &m->cap, sizeof *m->v);
                    if (!nv) { set_err(err, errlen, "out of memory"); goto done; }
                    m->v = nv;
                }
                ch = &m->v[m->n];
                ch->path = xstrdup(cur.v[j].path);
                if (!ch->path) { set_err(err, errlen, "out of memory"); goto done; }
                memcpy(ch->old_hex, base.v[i].hex, sizeof ch->old_hex);
                memcpy(ch->new_hex, cur.v[j].hex, sizeof ch->new_hex);
                ch->old_size = base.v[i].size;
                ch->new_size = cur.v[j].size;
                m->n++;
            }
            i++; j++;
        } else if (c < 0) {                         /* in manifest only */
            if (!is_unverifiable(&rep->problems, base.v[i].path)) {
                fic_list *l = &rep->removed;
                if (l->n == l->cap) {
                    void *nv = xgrow(l->v, &l->cap, sizeof *l->v);
                    if (!nv) { set_err(err, errlen, "out of memory"); goto done; }
                    l->v = nv;
                }
                l->v[l->n] = base.v[i];             /* steal the path pointer */
                base.v[i].path = NULL;
                l->n++;
            }
            i++;
        } else {                                    /* on disk only */
            fic_list *l = &rep->added;
            if (l->n == l->cap) {
                void *nv = xgrow(l->v, &l->cap, sizeof *l->v);
                if (!nv) { set_err(err, errlen, "out of memory"); goto done; }
                l->v = nv;
            }
            l->v[l->n] = cur.v[j];
            cur.v[j].path = NULL;
            l->n++;
            j++;
        }
    }
    rc = 0;
done:
    free_list(&base);
    free_list(&cur);
    if (rc != 0) fic_report_free(rep);
    return rc;
}

/* ======================================================================== */
/* reporting                                                                 */
/* ======================================================================== */

int fic_report_is_clean(const fic_report *r)
{
    return r->added.n == 0 && r->removed.n == 0 && r->modified.n == 0 &&
           r->problems.n == 0;
}

/* Print a path, escaping control characters so a hostile filename cannot
 * inject terminal escape sequences. */
static void print_path(FILE *out, const char *p)
{
    for (; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x20 || ch == 0x7f) fprintf(out, "\\x%02x", ch);
        else if (ch == '\\') fputs("\\\\", out);
        else fputc(ch, out);
    }
}

void fic_report_print(FILE *out, const fic_report *r)
{
    size_t i;
    for (i = 0; i < r->modified.n; i++) {
        const fic_change *c = &r->modified.v[i];
        fputs("MODIFIED  ", out); print_path(out, c->path);
        fprintf(out, "\n            old: %.16s...  (%llu bytes)\n            new: %.16s...  (%llu bytes)\n",
                c->old_hex, (unsigned long long)c->old_size,
                c->new_hex, (unsigned long long)c->new_size);
    }
    for (i = 0; i < r->added.n; i++) {
        fputs("ADDED     ", out); print_path(out, r->added.v[i].path); fputc('\n', out);
    }
    for (i = 0; i < r->removed.n; i++) {
        fputs("REMOVED   ", out); print_path(out, r->removed.v[i].path); fputc('\n', out);
    }
    for (i = 0; i < r->problems.n; i++) {
        fputs("UNREADABLE ", out); print_path(out, r->problems.v[i].path);
        fprintf(out, ": %s\n", r->problems.v[i].msg);
    }
    fprintf(out, "\nSummary: %zu unchanged, %zu modified, %zu added, %zu removed, %zu unreadable",
            r->unchanged, r->modified.n, r->added.n, r->removed.n, r->problems.n);
    if (r->skipped) fprintf(out, " (%zu non-regular files ignored)", r->skipped);
    fputc('\n', out);
    fputs(fic_report_is_clean(r) ? "Result: OK - no differences found\n"
                                 : "Result: DIFFERENCES FOUND\n", out);
}

int json_escape(sbuf *out, const char *s)
{
    if (sb_append(out, "\"", 1)) return -1;
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        int rc;
        switch (ch) {
        case '"':  rc = sb_append(out, "\\\"", 2); break;
        case '\\': rc = sb_append(out, "\\\\", 2); break;
        case '\n': rc = sb_append(out, "\\n", 2); break;
        case '\r': rc = sb_append(out, "\\r", 2); break;
        case '\t': rc = sb_append(out, "\\t", 2); break;
        default:
            if (ch < 0x20) rc = sb_printf(out, "\\u%04x", ch);
            else rc = sb_append(out, (const char *)&ch, 1);
        }
        if (rc) return -1;
    }
    return sb_append(out, "\"", 1);
}

static int json_issues(sbuf *o, const fic_issues *l)
{
    size_t i;
    if (sb_append(o, "[", 1)) return -1;
    for (i = 0; i < l->n; i++) {
        if ((i && sb_append(o, ",", 1)) || sb_append(o, "{\"path\":", 8) ||
            json_escape(o, l->v[i].path) || sb_append(o, ",\"message\":", 11) ||
            json_escape(o, l->v[i].msg) || sb_append(o, "}", 1))
            return -1;
    }
    return sb_append(o, "]", 1);
}

int fic_report_json(sbuf *o, const fic_report *r)
{
    size_t i;
    if (sb_printf(o, "{\"ok\":true,\"clean\":%s,\"unchanged\":%zu,\"skipped\":%zu,\"modified\":[",
                  fic_report_is_clean(r) ? "true" : "false", r->unchanged, r->skipped))
        return -1;
    for (i = 0; i < r->modified.n; i++) {
        const fic_change *c = &r->modified.v[i];
        if ((i && sb_append(o, ",", 1)) || sb_append(o, "{\"path\":", 8) ||
            json_escape(o, c->path) ||
            sb_printf(o, ",\"old_sha256\":\"%s\",\"new_sha256\":\"%s\",\"old_size\":%llu,\"new_size\":%llu}",
                      c->old_hex, c->new_hex, (unsigned long long)c->old_size,
                      (unsigned long long)c->new_size))
            return -1;
    }
    if (sb_append(o, "],\"added\":[", 11)) return -1;
    for (i = 0; i < r->added.n; i++) {
        if ((i && sb_append(o, ",", 1)) || sb_append(o, "{\"path\":", 8) ||
            json_escape(o, r->added.v[i].path) ||
            sb_printf(o, ",\"sha256\":\"%s\",\"size\":%llu}", r->added.v[i].hex,
                      (unsigned long long)r->added.v[i].size))
            return -1;
    }
    if (sb_append(o, "],\"removed\":[", 13)) return -1;
    for (i = 0; i < r->removed.n; i++) {
        if ((i && sb_append(o, ",", 1)) || sb_append(o, "{\"path\":", 8) ||
            json_escape(o, r->removed.v[i].path) ||
            sb_printf(o, ",\"sha256\":\"%s\",\"size\":%llu}", r->removed.v[i].hex,
                      (unsigned long long)r->removed.v[i].size))
            return -1;
    }
    if (sb_append(o, "],\"problems\":", 13) || json_issues(o, &r->problems) ||
        sb_append(o, "}", 1))
        return -1;
    return 0;
}

int fic_init_json(sbuf *o, const fic_init_result *r, const char *manifest)
{
    if (sb_printf(o, "{\"ok\":true,\"files\":%zu,\"bytes\":%llu,\"skipped\":%zu,\"manifest\":",
                  r->files, (unsigned long long)r->bytes, r->skipped) ||
        json_escape(o, manifest) || sb_append(o, ",\"problems\":", 12) ||
        json_issues(o, &r->problems) || sb_append(o, "}", 1))
        return -1;
    return 0;
}
