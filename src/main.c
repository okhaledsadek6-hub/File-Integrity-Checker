/* main.c - command-line front end for the File Integrity Checker.
 *
 *   fic init   <dir> [-m manifest] [--force]
 *   fic verify <dir> [-m manifest] [--json]
 *   fic hash   <file>...
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#else
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include "fic.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_MANIFEST "fic.manifest"

static void usage(FILE *o)
{
    fputs(
"File Integrity Checker\n"
"\n"
"Usage:\n"
"  fic init   <directory> [options]   hash every file and write a manifest\n"
"  fic verify <directory> [options]   compare the directory against a manifest\n"
"  fic hash   <file>...               print SHA-256 of files (like sha256sum)\n"
"\n"
"Options:\n"
"  -m, --manifest FILE   manifest path (default: " DEFAULT_MANIFEST ")\n"
"  -f, --force           init: overwrite an existing manifest\n"
"  -j, --json            verify/init: machine-readable JSON output\n"
"  -p, --progress        show progress on stderr\n"
"  -q, --quiet           verify: print nothing, only set the exit status\n"
"  -h, --help            show this help\n"
"\n"
"Exit status: 0 = OK / no differences, 1 = differences found,\n"
"             2 = usage error or the operation failed.\n", o);
}

static void progress(const char *path, size_t n, void *user)
{
    (void)path; (void)user;
    if (n % 25 == 0) fprintf(stderr, "\r  %zu files hashed...", n);
}

static void progress_done(void) { fputs("\r\033[K", stderr); }

static int cmd_hash(int argc, char **argv)
{
    int i, rc = FIC_EXIT_OK;
    if (argc < 1) { fputs("fic: hash needs at least one file\n", stderr); return FIC_EXIT_ERROR; }
    for (i = 0; i < argc; i++) {
        char hex[FIC_HEX_LEN + 1];
        if (fic_hash_file(argv[i], hex, NULL) != 0) {
            fprintf(stderr, "fic: %s: %s\n", argv[i], strerror(errno));
            rc = FIC_EXIT_ERROR;
        } else {
            printf("%s  %s\n", hex, argv[i]);
        }
    }
    return rc;
}

int main(int argc, char **argv)
{
    const char *manifest = DEFAULT_MANIFEST;
    int force = 0, json = 0, prog = 0, quiet = 0, i, npos = 0, endopts = 0;
    char err[512];
    const char *cmd;
    char **pos;

    /* Portable option parsing (no getopt): options may appear anywhere,
     * "--" ends them. Positionals are collected in pos[]. */
    pos = malloc(sizeof *pos * (size_t)(argc + 1));
    if (!pos) { fputs("fic: out of memory\n", stderr); return FIC_EXIT_ERROR; }
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (endopts || a[0] != '-' || a[1] == '\0') { pos[npos++] = argv[i]; continue; }
        if (!strcmp(a, "--")) endopts = 1;
        else if (!strcmp(a, "-m") || !strcmp(a, "--manifest")) {
            if (++i >= argc) { fprintf(stderr, "fic: option %s needs a value\n", a); free(pos); return FIC_EXIT_ERROR; }
            manifest = argv[i];
        }
        else if (!strncmp(a, "--manifest=", 11)) manifest = a + 11;
        else if (!strcmp(a, "-f") || !strcmp(a, "--force")) force = 1;
        else if (!strcmp(a, "-j") || !strcmp(a, "--json")) json = 1;
        else if (!strcmp(a, "-p") || !strcmp(a, "--progress")) prog = 1;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) quiet = 1;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(stdout); free(pos); return FIC_EXIT_OK; }
        else { fprintf(stderr, "fic: unknown option '%s'\n\n", a); usage(stderr); free(pos); return FIC_EXIT_ERROR; }
    }
    if (npos == 0) { usage(stderr); free(pos); return FIC_EXIT_ERROR; }
    cmd = pos[0];
    for (i = 1; i < npos; i++) argv[i] = pos[i];   /* operands now in argv[1..npos) */
    argc = npos;
    free(pos);
    if (!strcmp(cmd, "hash"))
        return cmd_hash(argc - 1, argv + 1);

    if (!strcmp(cmd, "init") || !strcmp(cmd, "verify")) {
        const char *dir;
        if (argc - 1 != 1) {
            fprintf(stderr, "fic: %s needs exactly one directory\n", cmd);
            return FIC_EXIT_ERROR;
        }
        dir = argv[1];

        if (!strcmp(cmd, "init")) {
            fic_init_result res;
            if (fic_init(dir, manifest, force, prog ? progress : NULL, NULL, &res, err,
                         sizeof err) != 0) {
                if (prog) progress_done();
                fprintf(stderr, "fic: %s\n", err);
                return FIC_EXIT_ERROR;
            }
            if (prog) progress_done();
            if (json) {
                sbuf o; sb_init(&o);
                if (fic_init_json(&o, &res, manifest) == 0) puts(o.p);
                sb_free(&o);
            } else {
                size_t k;
                for (k = 0; k < res.problems.n; k++)
                    fprintf(stderr, "fic: warning: %s: %s\n", res.problems.v[k].path,
                            res.problems.v[k].msg);
                printf("Manifest written to %s: %zu files (%llu bytes)", manifest, res.files,
                       (unsigned long long)res.bytes);
                if (res.skipped) printf(", %zu non-regular files ignored", res.skipped);
                putchar('\n');
            }
            /* unreadable files mean the manifest is incomplete */
            { int bad = res.problems.n > 0;
              fic_init_result_free(&res);
              return bad ? FIC_EXIT_ERROR : FIC_EXIT_OK; }
        } else {
            fic_report rep;
            int clean;
            if (fic_verify(dir, manifest, prog ? progress : NULL, NULL, &rep, err,
                           sizeof err) != 0) {
                if (prog) progress_done();
                fprintf(stderr, "fic: %s\n", err);
                return FIC_EXIT_ERROR;
            }
            if (prog) progress_done();
            clean = fic_report_is_clean(&rep);
            if (json) {
                sbuf o; sb_init(&o);
                if (fic_report_json(&o, &rep) == 0) puts(o.p);
                sb_free(&o);
            } else if (!quiet) {
                fic_report_print(stdout, &rep);
            }
            fic_report_free(&rep);
            return clean ? FIC_EXIT_OK : FIC_EXIT_DIFF;
        }
    }

    fprintf(stderr, "fic: unknown command '%s'\n\n", cmd);
    usage(stderr);
    return FIC_EXIT_ERROR;
}
