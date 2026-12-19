/* gui_server.c - GUI front end for the File Integrity Checker.
 *
 * A tiny single-threaded HTTP server (POSIX sockets) bound to 127.0.0.1 that
 * serves one embedded HTML page and two JSON endpoints which call the very
 * same library functions as the CLI:
 *
 *   GET  /            the GUI page
 *   GET  /api/progress current operation progress (JSON)
 *   POST /api/browse   open a native folder picker and return the chosen path
 *   POST /api/init    dir=...&manifest=...[&force=1]
 *   POST /api/verify  dir=...&manifest=...
 *
 * Hardening (the server can read any file the user can):
 *   - listens on loopback only
 *   - Host header must be 127.0.0.1/localhost (blocks DNS rebinding)
 *   - POSTs need a custom "X-FIC: 1" header; browsers will not send that
 *     cross-origin without a CORS preflight, which we never approve (blocks CSRF)
 *   - request size and read time are bounded
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#else
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include "fic.h"
#include "index_html.h"
#include "platform.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- socket portability: POSIX sockets vs Winsock -------------------------- */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define SOCK_BAD INVALID_SOCKET
#define sock_close closesocket
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
#define MSG_NOSIGNAL 0
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int sock_t;
#define SOCK_BAD (-1)
#define sock_close close
#endif

#define REQ_MAX 70000
#define BODY_MAX 65536

static volatile sig_atomic_t g_stop = 0;
static int g_port = 8080;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* ---- tiny mutex ----------------------------------------------------------- */
#ifdef _WIN32
static CRITICAL_SECTION g_mu;
static void mu_init(void) { InitializeCriticalSection(&g_mu); }
static void mu_lock(void) { EnterCriticalSection(&g_mu); }
static void mu_unlock(void) { LeaveCriticalSection(&g_mu); }
#else
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static void mu_init(void) { }
static void mu_lock(void) { pthread_mutex_lock(&g_mu); }
static void mu_unlock(void) { pthread_mutex_unlock(&g_mu); }
#endif

/* ---- progress state ------------------------------------------------------- */
static struct {
    int active;
    int done;
    int ok;
    size_t files;
    char phase[32];
    char last_path[PATH_MAX];
    char message[512];
} g_prog;

static void prog_begin(const char *phase)
{
    mu_lock();
    g_prog.active = 1;
    g_prog.done = 0;
    g_prog.ok = 0;
    g_prog.files = 0;
    g_prog.last_path[0] = '\0';
    g_prog.message[0] = '\0';
    strncpy(g_prog.phase, phase, sizeof g_prog.phase - 1);
    g_prog.phase[sizeof g_prog.phase - 1] = '\0';
    mu_unlock();
}

static void prog_cb(const char *path, size_t files_done, void *user)
{
    (void)user;
    mu_lock();
    g_prog.files = files_done;
    if (path) {
        strncpy(g_prog.last_path, path, sizeof g_prog.last_path - 1);
        g_prog.last_path[sizeof g_prog.last_path - 1] = '\0';
    }
    mu_unlock();
}

static void prog_end(int ok, const char *message)
{
    mu_lock();
    g_prog.active = 0;
    g_prog.done = 1;
    g_prog.ok = ok ? 1 : 0;
    if (message) {
        strncpy(g_prog.message, message, sizeof g_prog.message - 1);
        g_prog.message[sizeof g_prog.message - 1] = '\0';
    } else {
        g_prog.message[0] = '\0';
    }
    mu_unlock();
}

/* ---- low-level I/O ------------------------------------------------------- */

static int send_all(sock_t fd, const char *p, size_t n)
{
    while (n > 0) {
        long long w = (long long)send(fd, p, (int)n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

static void respond(sock_t fd, int code, const char *reason, const char *ctype,
                    const char *body, size_t len)
{
    char head[512];
    int n = snprintf(head, sizeof head,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; connect-src 'self'\r\n"
        "Connection: close\r\n\r\n",
        code, reason, ctype, len);
    if (send_all(fd, head, (size_t)n) == 0 && len) send_all(fd, body, len);
}

static void respond_error(sock_t fd, int code, const char *reason, const char *msg)
{
    sbuf o;
    sb_init(&o);
    if (sb_append(&o, "{\"ok\":false,\"error\":", 20) == 0 && json_escape(&o, msg) == 0 &&
        sb_append(&o, "}", 1) == 0)
        respond(fd, code, reason, "application/json", o.p, o.len);
    else
        respond(fd, 500, "Internal Server Error", "text/plain", "out of memory", 13);
    sb_free(&o);
}

/* ---- request parsing ------------------------------------------------------ */

/* Find header `name` in the header block; copy value (trimmed) into out. */
static int header_get(const char *hdrs, const char *name, char *out, size_t outsz)
{
    size_t nl = strlen(name);
    const char *p = hdrs;
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        if (linelen > nl && p[nl] == ':' && strncasecmp(p, name, nl) == 0) {
            const char *v = p + nl + 1;
            size_t vl = linelen - nl - 1;
            while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
            while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
            if (vl >= outsz) vl = outsz - 1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            return 1;
        }
        if (!eol) break;
        p = eol + 2;
    }
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Extract and URL-decode form field `key`. Returns 1 if found. */
static int form_get(const char *body, const char *key, char *out, size_t outsz)
{
    size_t kl = strlen(key);
    const char *p = body;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t flen = amp ? (size_t)(amp - p) : strlen(p);
        if (flen > kl && p[kl] == '=' && strncmp(p, key, kl) == 0) {
            const char *v = p + kl + 1, *end = p + flen;
            size_t o = 0;
            while (v < end && o + 1 < outsz) {
                if (*v == '+') { out[o++] = ' '; v++; }
                else if (*v == '%' && v + 2 < end && hexval(v[1]) >= 0 &&
                         hexval(v[2]) >= 0) {
                    out[o++] = (char)(hexval(v[1]) * 16 + hexval(v[2]));
                    v += 3;
                } else out[o++] = *v++;
            }
            out[o] = '\0';
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

/* Read a full HTTP request into buf. Returns 0 ok, else an HTTP status code. */
static int read_request(sock_t fd, char *buf, size_t cap, char **hdrs_end, size_t *body_len)
{
    size_t have = 0;
    char *sep = NULL;
    char cl[32];
    size_t want = 0;

    while (!(sep = strstr(buf, "\r\n\r\n"))) {
        long long n;
        if (have + 1 >= cap) return 431;
        n = (long long)recv(fd, buf + have, (int)(cap - 1 - have), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 400;
        have += (size_t)n;
        buf[have] = '\0';
    }
    *sep = '\0';                                   /* headers end here */
    *hdrs_end = sep + 4;
    if (header_get(buf, "Content-Length", cl, sizeof cl)) {
        char *e;
        unsigned long v = strtoul(cl, &e, 10);
        if (*e || v > BODY_MAX) return 413;
        want = v;
    }
    if ((size_t)(*hdrs_end - buf) + want + 1 > cap) return 413;
    have -= (size_t)(*hdrs_end - buf);             /* body bytes already received */
    while (have < want) {
        long long n = (long long)recv(fd, *hdrs_end + have, (int)(want - have), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 400;
        have += (size_t)n;
    }
    (*hdrs_end)[want] = '\0';
    *body_len = want;
    return 0;
}

/* ---- API handlers ----------------------------------------------------------- */

static void handle_progress(sock_t fd)
{
    sbuf o;
    int active, done, ok;
    size_t files;
    char phase[32], last[PATH_MAX], msg[512];
    sb_init(&o);
    mu_lock();
    active = g_prog.active; done = g_prog.done; ok = g_prog.ok; files = g_prog.files;
    strncpy(phase, g_prog.phase, sizeof phase - 1); phase[sizeof phase - 1] = '\0';
    strncpy(last, g_prog.last_path, sizeof last - 1); last[sizeof last - 1] = '\0';
    strncpy(msg, g_prog.message, sizeof msg - 1); msg[sizeof msg - 1] = '\0';
    mu_unlock();
    if (sb_printf(&o, "{\"ok\":true,\"active\":%s,\"done\":%s,\"success\":%s,\"files\":%zu,\"phase\":",
                  active ? "true" : "false", done ? "true" : "false", ok ? "true" : "false", files) == 0 &&
        json_escape(&o, phase) == 0 && sb_append(&o, ",\"last_path\":", 13) == 0 && json_escape(&o, last) == 0 &&
        sb_append(&o, ",\"message\":", 11) == 0 && json_escape(&o, msg) == 0 && sb_append(&o, "}", 1) == 0) {
        respond(fd, 200, "OK", "application/json", o.p, o.len);
    } else {
        respond_error(fd, 500, "Internal Server Error", "out of memory");
    }
    sb_free(&o);
}

static int run_capture(const char *cmd, char *out, size_t outsz)
{
    FILE *p;
    size_t n = 0;
    int ch;
    if (!outsz) return -1;
    out[0] = '\0';
#ifdef _WIN32
    p = _popen(cmd, "r");
#else
    p = popen(cmd, "r");
#endif
    if (!p) return -1;
    while ((ch = fgetc(p)) != EOF) {
        if (ch == '\r' || ch == '\n') continue;
        if (n + 1 < outsz) out[n++] = (char)ch;
    }
    out[n] = '\0';
#ifdef _WIN32
    return _pclose(p);
#else
    return pclose(p);
#endif
}

static void handle_browse(sock_t fd)
{
    char path[PATH_MAX];
    sbuf o;
    int rc = -1;
    path[0] = '\0';
#ifdef _WIN32
    {
        const char *cmd = "powershell -NoProfile -STA -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description='Select folder to check'; $d.ShowNewFolderButton=$true; if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){ [Console]::Out.Write($d.SelectedPath) }\"";
        rc = run_capture(cmd, path, sizeof path);
    }
#else
    rc = run_capture("zenity --file-selection --directory --title='Select folder to check' 2>/dev/null", path, sizeof path);
    if (rc != 0 || path[0] == '\0') {
        char p2[PATH_MAX]; p2[0] = '\0';
        int rc2 = run_capture("kdialog --getexistingdirectory \"$HOME\" 2>/dev/null", p2, sizeof p2);
        if (rc2 == 0 && p2[0]) { strncpy(path, p2, sizeof path - 1); path[sizeof path - 1] = '\0'; rc = 0; }
    }
#endif
    sb_init(&o);
    if (path[0] != '\0') {
        if (sb_append(&o, "{\"ok\":true,\"path\":", 19) == 0 && json_escape(&o, path) == 0 && sb_append(&o, "}", 1) == 0)
            respond(fd, 200, "OK", "application/json", o.p, o.len);
        else
            respond_error(fd, 500, "Internal Server Error", "out of memory");
    } else {
        /* Cancelled or unavailable picker: not a hard error for the UI. */
        if (rc != 0) {
            const char *msg = "Folder picker is not available on this system. Enter the path manually.";
            if (sb_append(&o, "{\"ok\":false,\"error\":", 20) == 0 && json_escape(&o, msg) == 0 && sb_append(&o, "}", 1) == 0)
                respond(fd, 200, "OK", "application/json", o.p, o.len);
            else
                respond_error(fd, 500, "Internal Server Error", "out of memory");
        } else {
            respond(fd, 200, "OK", "application/json", "{\"ok\":true,\"path\":\"\"}", 22);
        }
    }
    sb_free(&o);
}

static void handle_api(sock_t fd, int is_init, const char *body)
{
    char dir[PATH_MAX], manifest[PATH_MAX], force[8] = "", err[512];
    sbuf out;

    if (!form_get(body, "dir", dir, sizeof dir) || !dir[0]) {
        respond_error(fd, 400, "Bad Request", "Please enter the directory to check.");
        return;
    }
    if (!form_get(body, "manifest", manifest, sizeof manifest) || !manifest[0]) {
        respond_error(fd, 400, "Bad Request", "Please enter the manifest file path.");
        return;
    }
    form_get(body, "force", force, sizeof force);

    sb_init(&out);
    if (is_init) {
        fic_init_result r;
        prog_begin("init");
        if (fic_init(dir, manifest, force[0] == '1', prog_cb, NULL, &r, err, sizeof err) != 0) {
            prog_end(0, err);
            respond_error(fd, 400, "Bad Request", err);
        } else {
            prog_end(1, "Manifest created");
            if (fic_init_json(&out, &r, manifest) == 0)
                respond(fd, 200, "OK", "application/json", out.p, out.len);
            else
                respond_error(fd, 500, "Internal Server Error", "out of memory");
            fic_init_result_free(&r);
        }
    } else {
        fic_report r;
        prog_begin("verify");
        if (fic_verify(dir, manifest, prog_cb, NULL, &r, err, sizeof err) != 0) {
            prog_end(0, err);
            respond_error(fd, 400, "Bad Request", err);
        } else {
            prog_end(fic_report_is_clean(&r), fic_report_is_clean(&r) ? "No differences found" : "Differences found");
            if (fic_report_json(&out, &r) == 0)
                respond(fd, 200, "OK", "application/json", out.p, out.len);
            else
                respond_error(fd, 500, "Internal Server Error", "out of memory");
            fic_report_free(&r);
        }
    }
    sb_free(&out);
}

static void handle_client(sock_t fd)
{
    char *buf = (char *)malloc(REQ_MAX);
    char *body = NULL, method[8], path[256], host[128], xfic[8];
    char want1[64], want2[64];
    size_t blen = 0;
    int rc;

    if (!buf) { respond_error(fd, 500, "Internal Server Error", "out of memory"); return; }
    buf[0] = '\0';
    rc = read_request(fd, buf, REQ_MAX, &body, &blen);
    if (rc) {
        respond_error(fd, rc, rc == 413 ? "Payload Too Large" : "Bad Request",
                      "Malformed or oversized request.");
        free(buf);
        return;
    }
    if (sscanf(buf, "%7s %255s", method, path) != 2) {
        respond_error(fd, 400, "Bad Request", "Malformed request line.");
        free(buf);
        return;
    }

    snprintf(want1, sizeof want1, "127.0.0.1:%d", g_port);
    snprintf(want2, sizeof want2, "localhost:%d", g_port);
    if (!header_get(buf, "Host", host, sizeof host) ||
        (strcasecmp(host, want1) != 0 && strcasecmp(host, want2) != 0)) {
        respond_error(fd, 403, "Forbidden", "Bad Host header.");
        free(buf);
        return;
    }

    if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
        respond(fd, 200, "OK", "text/html; charset=utf-8", (const char *)index_html,
                index_html_len);
    } else if (!strcmp(method, "GET") && !strcmp(path, "/api/progress")) {
        if (!header_get(buf, "X-FIC", xfic, sizeof xfic) || strcmp(xfic, "1") != 0) {
            respond_error(fd, 403, "Forbidden", "Missing X-FIC header.");
            free(buf);
            return;
        }
        handle_progress(fd);
    } else if (!strcmp(method, "POST") && !strcmp(path, "/api/browse")) {
        if (!header_get(buf, "X-FIC", xfic, sizeof xfic) || strcmp(xfic, "1") != 0) {
            respond_error(fd, 403, "Forbidden", "Missing X-FIC header.");
            free(buf);
            return;
        }
        handle_browse(fd);
    } else if (!strcmp(method, "POST") &&
               (!strcmp(path, "/api/init") || !strcmp(path, "/api/verify"))) {
        if (!header_get(buf, "X-FIC", xfic, sizeof xfic) || strcmp(xfic, "1") != 0) {
            respond_error(fd, 403, "Forbidden", "Missing X-FIC header.");
            free(buf);
            return;
        }
        handle_api(fd, !strcmp(path, "/api/init"), body);
    } else if (!strcmp(path, "/") || !strcmp(path, "/index.html") || !strncmp(path, "/api/", 5)) {
        respond_error(fd, 405, "Method Not Allowed", "Method not allowed.");
    } else {
        respond_error(fd, 404, "Not Found", "Not found.");
    }
    free(buf);
}

#ifdef _WIN32
static DWORD WINAPI client_thread(LPVOID arg)
{
    sock_t c = (sock_t)(uintptr_t)arg;
    handle_client(c);
    sock_close(c);
    return 0;
}
#else
static void *client_thread(void *arg)
{
    sock_t c = (sock_t)(intptr_t)arg;
    handle_client(c);
    sock_close(c);
    return NULL;
}
#endif

int main(int argc, char **argv)
{
    struct sockaddr_in addr;
    sock_t srv;
    int i;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            char *e;
            long p = strtol(argv[++i], &e, 10);
            if (*e || p < 1 || p > 65535) {
                fprintf(stderr, "fic-gui: invalid port '%s'\n", argv[i]);
                return 2;
            }
            g_port = (int)p;
        } else {
            fprintf(stderr, "Usage: fic-gui [--port N]\n");
            return !strcmp(argv[i], "--help") ? 0 : 2;
        }
    }

    mu_init();
    prog_end(0, "Ready");

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            fprintf(stderr, "fic-gui: WSAStartup failed\n");
            return 2;
        }
    }
    /* Ctrl-C simply ends the process on Windows */
#else
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_signal;       /* no SA_RESTART: accept() must return on Ctrl-C */
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);
    }
#endif

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == SOCK_BAD) { fprintf(stderr, "fic-gui: cannot create socket\n"); return 2; }
#ifndef _WIN32
    {
        int yes = 1;   /* (on Windows SO_REUSEADDR would allow port hijacking, so it is skipped) */
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes);
    }
#endif
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)g_port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) != 0) {
        fprintf(stderr, "fic-gui: cannot bind 127.0.0.1:%d (port in use? try --port N)\n", g_port);
        return 2;
    }
    if (listen(srv, 8) != 0) { fprintf(stderr, "fic-gui: listen failed\n"); return 2; }

    printf("File Integrity Checker GUI running at http://127.0.0.1:%d/  (Ctrl-C to stop)\n",
           g_port);
    fflush(stdout);

    while (!g_stop) {
        sock_t c = accept(srv, NULL, NULL);
        if (c == SOCK_BAD) {
            if (g_stop || errno == EINTR) continue;
            fprintf(stderr, "fic-gui: accept failed\n");
            break;
        }
#ifdef _WIN32
        {
            DWORD ms = 10000;   /* Winsock takes milliseconds */
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof ms);
        }
        {
            HANDLE th = CreateThread(NULL, 0, client_thread, (LPVOID)(uintptr_t)c, 0, NULL);
            if (th) CloseHandle(th);
            else { handle_client(c); sock_close(c); }
        }
#else
        {
            struct timeval tv = {10, 0};
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        }
        {
            pthread_t th;
            if (pthread_create(&th, NULL, client_thread, (void *)(intptr_t)c) == 0) pthread_detach(th);
            else { handle_client(c); sock_close(c); }
        }
#endif
    }
    sock_close(srv);
#ifdef _WIN32
    WSACleanup();
#endif
    puts("\nfic-gui: stopped.");
    return 0;
}
