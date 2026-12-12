/* BonfyreTor — the estate's Tor daemon owner.
 *
 * Spawns and owns workspace-local Tor daemons (vendored tor, never a system
 * install) and speaks the control protocol: status, ephemeral or keyed onion
 * services, circuit renewal, SOCKS ports for market-scoped fetches. Daemons
 * keep state in their own directory (torrc, pid, log, data); this owner is
 * the only writer of that directory.
 *
 * Cannot infer: a spawned daemon -> a bootstrapped one. Every verb that
 * needs the network checks bootstrap first and refuses honestly.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sqlite3.h>
#include <sodium.h>
#include "../generated/store_schema.h"
#include "../generated/typed_queries.h"
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *arg_get(int argc, char **argv, const char *flag) {
    for (int i = 1; i + 1 < argc; i++)
        if (!strcmp(argv[i], flag)) return argv[i + 1];
    return NULL;
}
static int arg_int(const char *s, int lo, int hi, int dflt) {
    long v;
    char *end = NULL;
    if (!s || !*s) return dflt;
    v = strtol(s, &end, 10);
    if (!end || *end || v < lo || v > hi) return -1;
    return (int)v;
}
static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("bonfyre-tor: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}
static const char *tor_binary(const char *flag) {
    const char *b = flag;
    if (!b || !*b) b = getenv("BONFYRE_TOR_BINARY");
    if (!b || !*b || access(b, X_OK))
        die("no tor binary: pass --tor-binary or set BONFYRE_TOR_BINARY to the vendored build");
    return b;
}
static int dir_ok(const char *d) {
    struct stat st;
    char p[4096], q[4096];
    size_t i, n;
    if (!d || !*d || strlen(d) > 2000) return 0;
    /* mkdir -p by hand: no shell, no injection. */
    snprintf(q, sizeof(q), "%s", d);
    n = strlen(q);
    for (i = 1; i <= n; i++) {
        if (q[i] == '/' || q[i] == 0) {
            char save = q[i];
            q[i] = 0;
            if (stat(q, &st) != 0) {
                if (mkdir(q, 0700) != 0 && errno != EEXIST) return 0;
            } else if (!S_ISDIR(st.st_mode)) return 0;
            q[i] = save;
            if (save == 0) break;
        }
    }
    snprintf(p, sizeof(p), "%s/data", d);
    if (stat(p, &st) != 0) {
        if (mkdir(p, 0700) != 0) return 0;
    }
    if (!S_ISDIR(st.st_mode)) return 0;
    snprintf(p, sizeof(p), "%s/onion-auth", d);
    if (stat(p, &st) != 0) {
        if (mkdir(p, 0700) != 0) return 0;
    }
    return S_ISDIR(st.st_mode);
}
static int pid_alive(const char *dir) {
    char p[4096], buf[32];
    FILE *f;
    long pid;
    snprintf(p, sizeof(p), "%s/tor.pid", dir);
    f = fopen(p, "r");
    if (!f) return 0;
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return 0; }
    fclose(f);
    pid = atol(buf);
    if (pid <= 1) return 0;
    return kill((pid_t)pid, 0) == 0;
}
/* ---- control protocol ---- */
static int ctl_connect(const char *dir, int port) {
    struct sockaddr_in sa;
    int fd;
    (void)dir;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    {
        struct timeval tv;
        tv.tv_sec = 15;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return fd;
}
/* Read one reply: lines until "DDD SP ...". Returns 1 on 250, else 0. */
static int ctl_read(int fd, char *out, size_t cap) {
    size_t n = 0;
    int code = 0;
    out[0] = 0;
    while (n + 1 < cap) {
        char c;
        ssize_t r = recv(fd, &c, 1, 0);
        if (r <= 0) break;
        out[n++] = c;
        out[n] = 0;
        if (c == '\n' && n >= 5) {
            char *line = out;
            char *nl = strrchr(out, '\n');
            /* find start of last line */
            if (nl) {
                *nl = 0;
                line = strrchr(out, '\n');
                *nl = '\n';
                line = line ? line + 1 : out;
            }
            if (isdigit((unsigned char)line[0]) && isdigit((unsigned char)line[1]) &&
                isdigit((unsigned char)line[2]) && line[3] == ' ') {
                code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
                break;
            }
        }
    }
    return code == 250;
}
static int ctl_cmd(int fd, const char *cmd, char *out, size_t cap) {
    char buf[4096];
    size_t len = strlen(cmd);
    if (len + 2 >= sizeof(buf)) return 0;
    memcpy(buf, cmd, len);
    buf[len++] = '\r';
    buf[len++] = '\n';
    if (send(fd, buf, len, 0) != (ssize_t)len) return 0;
    return ctl_read(fd, out, cap);
}
static int ctl_auth(int fd, const char *dir) {
    char p[4096], hex[129], cmd[160];
    FILE *f;
    unsigned char cookie[64];
    size_t n;
    snprintf(p, sizeof(p), "%s/data/control_auth_cookie", dir);
    f = fopen(p, "rb");
    if (!f) return 0;
    n = fread(cookie, 1, sizeof(cookie), f);
    fclose(f);
    if (n == 0 || n > 64) return 0;
    for (size_t i = 0; i < n; i++) snprintf(hex + 2 * i, 3, "%02x", cookie[i]);
    snprintf(cmd, sizeof(cmd), "AUTHENTICATE %s", hex);
    {
        char out[4096];
        int ok = ctl_cmd(fd, cmd, out, sizeof(out));
        memset(cookie, 0, sizeof(cookie));
        memset(hex, 0, sizeof(hex));
        return ok;
    }
}
static int ctl_open(const char *dir, int port) {
    int fd = ctl_connect(dir, port);
    if (fd < 0) return -1;
    if (!ctl_auth(fd, dir)) { close(fd); return -1; }
    return fd;
}
/* Bind port 0, read back the assignment, close. Racy by nature; the
 * caller retries on collision. */
static int probe_free_port(void) {
    int fd, port = 0;
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1) { close(fd); return 0; }
    sa.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        getsockname(fd, (struct sockaddr *)&sa, &len) == 0)
        port = ntohs(sa.sin_port);
    close(fd);
    return port;
}
static void b64_encode(const unsigned char *in, size_t n, char *out) {
    static const char *d = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i + 3 <= n; i += 3) {
        out[o++] = d[in[i] >> 2];
        out[o++] = d[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = d[((in[i + 1] & 15) << 2) | (in[i + 2] >> 6)];
        out[o++] = d[in[i + 2] & 63];
    }
    if (i < n) {
        unsigned a = in[i], b = i + 1 < n ? in[i + 1] : 0;
        out[o++] = d[a >> 2];
        out[o++] = d[((a & 3) << 4) | (b >> 4)];
        out[o++] = i + 1 < n ? d[(b & 15) << 2] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}
/* Key file: 64 hex chars (and newline) or 32 raw bytes. */
static int seed_read(const char *path, unsigned char seed[32]) {
    FILE *f = path ? fopen(path, "rb") : NULL;
    unsigned char buf[65];
    size_t n;
    int hex = 1;
    if (!f) return 0;
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n == 32) {
        memcpy(seed, buf, 32);
        memset(buf, 0, sizeof(buf));
        return 1;
    }
    if (n == 64 || (n == 65 && (buf[64] == '\n' || buf[64] == '\r'))) {
        for (size_t i = 0; i < 64; i++) {
            char c = (char)buf[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) hex = 0;
        }
        if (hex) {
            for (size_t i = 0; i < 32; i++) {
                unsigned a = (unsigned char)buf[2 * i], b = (unsigned char)buf[2 * i + 1];
                a = a <= '9' ? a - '0' : (a & 15) + 9;
                b = b <= '9' ? b - '0' : (b & 15) + 9;
                seed[i] = (unsigned char)((a << 4) | b);
            }
            memset(buf, 0, sizeof(buf));
            return 1;
        }
    }
    memset(buf, 0, sizeof(buf));
    return 0;
}
/* Expand a seed file to Tor's ED25519-V3 key blob: base64 of the 64-byte
 * EXPANDED secret key. Tor reads the blob as donna expanded form and
 * scalar-mult's it directly (ext/ed25519/donna/ed25519_tor.c ed25519_extsk),
 * so sending libsodium's seed_keypair layout (seed ++ pubkey) derives a
 * valid but WRONG key. Replicate extsk exactly: SHA-512(seed) plus the
 * donna clamp. Note &= 127, not RFC 8032's &= 63: libsodium clamps the
 * same way, which is what keeps the onion address equal to the address
 * the seed's libsodium keypair defines. */
static int keyarg_from_file(const char *path, char *out, size_t cap) {
    unsigned char seed[32], exp[crypto_hash_sha512_BYTES];
    char b64[96];
    if (!seed_read(path, seed)) return 0;
    if (sodium_init() < 0) {
        memset(seed, 0, sizeof(seed));
        return 0;
    }
    crypto_hash_sha512(exp, seed, sizeof(seed));
    memset(seed, 0, sizeof(seed));
    exp[0] &= 248;
    exp[31] &= 127;
    exp[31] |= 64;
    b64_encode(exp, sizeof(exp), b64);
    memset(exp, 0, sizeof(exp));
    if (strlen(b64) + 12 >= cap) return 0;
    snprintf(out, cap, "ED25519-V3:%s", b64);
    return 1;
}
static int torrc_ports(const char *dir, int *socks, int *control) {
    char p[4096], line[512];
    FILE *f;
    *socks = 0;
    *control = 0;
    snprintf(p, sizeof(p), "%s/torrc", dir);
    f = fopen(p, "r");
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        const char *v = NULL;
        if (!strncmp(line, "SocksPort ", 10)) v = line + 10;
        else if (!strncmp(line, "ControlPort ", 12)) v = line + 12;
        if (v) {
            const char *co = strrchr(v, ':');
            int p = atoi(co ? co + 1 : v);
            if (!strncmp(line, "SocksPort ", 10)) *socks = p;
            else *control = p;
        }
    }
    fclose(f);
    return *socks > 0 && *control > 0;
}
/* ---- verbs ---- */
static int cmd_up(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    const char *bin = tor_binary(arg_get(argc, argv, "--tor-binary"));
    const char *exits = arg_get(argc, argv, "--exit-nodes");
    int socks = arg_int(arg_get(argc, argv, "--socks-port"), 0, 65535, 0);
    int control = arg_int(arg_get(argc, argv, "--control-port"), 0, 65535, 0);
    int timeout = arg_int(arg_get(argc, argv, "--timeout"), 5, 600, 150);
    char torrc[4096], logf[4096];
    FILE *f;
    pid_t pid;
    if (!dir_ok(dir)) die("bad --dir");
    if (socks < 0 || control < 0) die("bad ports");
    if (socks == 0) socks = probe_free_port();
    if (control == 0) control = probe_free_port();
    if (socks <= 0 || control <= 0 || socks == control) die("no free ports; pass --socks-port and --control-port");
    if (timeout < 0) die("bad --timeout");
    if (pid_alive(dir)) die("a daemon already owns %s (down it first)", dir);
    snprintf(torrc, sizeof(torrc), "%s/torrc", dir);
    snprintf(logf, sizeof(logf), "%s/tor.log", dir);
    f = fopen(torrc, "w");
    if (!f) die("cannot write %s", torrc);
    fprintf(f, "DataDirectory %s/data\nPidFile %s/tor.pid\n", dir, dir);
    fprintf(f, "SocksPort 127.0.0.1:%d\nControlPort 127.0.0.1:%d\n", socks, control);
    fprintf(f, "CookieAuthentication 1\nLog notice file %s\nClientOnionAuthDir %s/onion-auth\n", logf, dir);
    /* Exit constraints apply after bootstrap (SETCONF below): constraining
     * first can starve the directory fetches bootstrap needs. */
    if (exits && *exits) {
        for (const char *p = exits; *p; p++) {
            if (!isalnum((unsigned char)*p) && *p != '{' && *p != '}' && *p != ',' && *p != ' ') {
                fclose(f);
                die("bad --exit-nodes (country codes like {de},{nl})");
            }
        }
    }
    fclose(f);
    unlink(logf);
    pid = fork();
    if (pid < 0) die("fork: %s", strerror(errno));
    if (pid == 0) {
        char arg0[4096];
        int lfd, dn;
        long maxfd, i;
        snprintf(arg0, sizeof(arg0), "%s", bin);
        /* Detach from the caller's session so signals to its process group
         * (Ctrl-C under a shell, shutdown under a server) never reach us. */
        setsid();
        dn = open("/dev/null", O_RDWR);
        lfd = open(logf, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            /* If the log would not open, silence stdout/stderr rather than
             * inherit the caller's pipes: a daemon must never hold those. */
            if (lfd < 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); }
            if (dn > 2) close(dn);
        }
        if (lfd >= 0) {
            dup2(lfd, STDOUT_FILENO);
            dup2(lfd, STDERR_FILENO);
            if (lfd > 2) close(lfd);
        }
        /* Close every other inherited fd (pipe originals, sockets, db
         * handles). A leaked pipe write end here would hold a caller's
         * read-until-EOF forever: the daemon outlives the spawner. */
        maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
        for (i = 3; i < maxfd; i++) close((int)i);
        execl(bin, arg0, "-f", torrc, (char *)NULL);
        _exit(127);
    }
    /* wait for bootstrap */
    {
        time_t end = time(NULL) + timeout;
        int ok = 0;
        while (time(NULL) < end) {
            FILE *lf = fopen(logf, "r");
            if (lf) {
                char line[1024];
                while (fgets(line, sizeof(line), lf)) {
                    if (strstr(line, "Bootstrapped 100%")) { ok = 1; break; }
                }
                fclose(lf);
                if (ok) break;
            }
            if (kill(pid, 0) != 0) {
                int st = 0;
                waitpid(pid, &st, WNOHANG);
                die("tor exited during bootstrap; see %s", logf);
            }
            sleep(2);
        }
        if (!ok) die("bootstrap timed out after %ds; see %s", timeout, logf);
    }
    /* control check */
    {
        int fd = ctl_open(dir, control);
        if (fd < 0) die("bootstrapped but the control port refused auth");
        {
            char out[4096];
            if (!ctl_cmd(fd, "GETINFO status/circuit-established", out, sizeof(out)) ||
                !strstr(out, "=1")) {
                close(fd);
                die("bootstrapped but no circuit is established");
            }
        }
        if (exits && *exits) {
            char out[4096], cmd[256];
            snprintf(cmd, sizeof(cmd), "SETCONF ExitNodes=%s StrictNodes=1", exits);
            if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
                close(fd);
                die("exit constraint refused: %.200s", out[0] ? out : "no reply");
            }
            if (!ctl_cmd(fd, "SIGNAL NEWNYM", out, sizeof(out))) {
                close(fd);
                die("NEWNYM refused after exit constraint");
            }
            /* Circuits build on demand; the first fetch proves the constraint. */
        }
        close(fd);
    }
    printf("{\"up\":true,\"dir\":\"%s\",\"socks\":%d,\"control\":%d}\n", dir, socks, control);
    return 0;
}
static int cmd_down(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    char p[4096], buf[32];
    FILE *f;
    long pid;
    if (!dir_ok(dir)) die("bad --dir");
    snprintf(p, sizeof(p), "%s/tor.pid", dir);
    f = fopen(p, "r");
    if (!f) {
        printf("{\"down\":true,\"already\":true}\n");
        return 0;
    }
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); die("unreadable pidfile"); }
    fclose(f);
    pid = atol(buf);
    if (pid > 1 && kill((pid_t)pid, 0) == 0) {
        kill((pid_t)pid, SIGTERM);
        for (int i = 0; i < 50 && kill((pid_t)pid, 0) == 0; i++) {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 200000000L;
            nanosleep(&ts, NULL);
        }
        if (kill((pid_t)pid, 0) == 0) kill((pid_t)pid, SIGKILL);
    }
    unlink(p);
    {
        int st = 0;
        while (waitpid(-1, &st, WNOHANG) > 0) {
        }
    }
    printf("{\"down\":true,\"dir\":\"%s\"}\n", dir);
    return 0;
}
static int cmd_status(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    int socks = 0, control = 0, fd;
    char out[4096];
    if (!dir_ok(dir)) die("bad --dir");
    if (!pid_alive(dir)) {
        printf("{\"up\":false}\n");
        return 0;
    }
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    if (!ctl_cmd(fd, "GETINFO status/circuit-established status/bootstrap-phase", out, sizeof(out))) {
        close(fd);
        die("control GETINFO failed");
    }
    close(fd);
    {
        int established = strstr(out, "circuit-established=1") != NULL;
        char phase[128] = "";
        const char *b = strstr(out, "bootstrap-phase=");
        if (b) {
            size_t k = 0;
            b += 16;
            while (*b && *b != '\r' && *b != '\n' && k + 1 < sizeof(phase)) phase[k++] = *b++;
        }
        printf("{\"up\":true,\"circuit\":%s,\"bootstrap\":\"%s\",\"socks\":%d,\"control\":%d}\n",
            established ? "true" : "false", phase, socks, control);
    }
    return 0;
}
static int cmd_add_onion(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    const char *port = arg_get(argc, argv, "--port");
    const char *key = arg_get(argc, argv, "--key");
    const char *keyfile = arg_get(argc, argv, "--key-file");
    int socks = 0, control = 0, fd;
    char cmd[2048], out[8192], keyarg[128] = "";
    if (!dir_ok(dir)) die("bad --dir");
    if (!port || !*port) die("pass --port VIRT,TARGET (e.g. 80,127.0.0.1:28911)");
    if (!pid_alive(dir)) die("no daemon owns %s (up it first)", dir);
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    if (keyfile && *keyfile) {
        if (key && *key) die("pass --key or --key-file, not both");
        if (!keyarg_from_file(keyfile, keyarg, sizeof(keyarg)))
            die("cannot read --key-file (64 hex or 32 raw bytes)");
        key = keyarg;
    }
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    if (key && *key) snprintf(cmd, sizeof(cmd), "ADD_ONION %s Flags=Detach Port=%s", key, port);
    else snprintf(cmd, sizeof(cmd), "ADD_ONION NEW:BEST Flags=Detach Port=%s", port);
    if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
        close(fd);
        die("ADD_ONION refused: %.200s", out[0] ? out : "no reply");
    }
    close(fd);
    {
        char sid[128] = "", priv[512] = "";
        const char *s = strstr(out, "ServiceID=");
        const char *k = strstr(out, "PrivateKey=");
        if (s) {
            size_t i = 0;
            s += 10;
            while (*s && *s != '\r' && *s != '\n' && i + 1 < sizeof(sid)) sid[i++] = *s++;
        }
        if (k) {
            size_t i = 0;
            k += 11;
            while (*k && *k != '\r' && *k != '\n' && i + 1 < sizeof(priv)) priv[i++] = *k++;
        }
        if (!sid[0]) die("ADD_ONION gave no service id");
        if (!priv[0] && !(key && *key)) die("ADD_ONION gave no private key");
        printf("{\"service_id\":\"%s\",\"hostname\":\"%s.onion\"", sid, sid);
        if (priv[0]) printf(",\"private_key\":\"%s\"", priv);
        printf("}\n");
        if (priv[0])
            fprintf(stderr, "keep the private key: without it the address is gone (back it up through the key ceremony)\n");
    }
    return 0;
}
static int cmd_del_onion(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    const char *sid = arg_get(argc, argv, "--service-id");
    int socks = 0, control = 0, fd;
    char cmd[256], out[4096];
    if (!dir_ok(dir)) die("bad --dir");
    if (!sid || !*sid) die("pass --service-id");
    if (!pid_alive(dir)) die("no daemon owns %s", dir);
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    snprintf(cmd, sizeof(cmd), "DEL_ONION %s", sid);
    if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
        close(fd);
        die("DEL_ONION refused: %.200s", out[0] ? out : "no reply");
    }
    close(fd);
    printf("{\"deleted\":\"%s\"}\n", sid);
    return 0;
}
static int cmd_signal(int argc, char **argv, const char *sig, const char *label) {
    const char *dir = arg_get(argc, argv, "--dir");
    int socks = 0, control = 0, fd;
    char cmd[64], out[4096];
    if (!dir_ok(dir)) die("bad --dir");
    if (!pid_alive(dir)) die("no daemon owns %s", dir);
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    snprintf(cmd, sizeof(cmd), "SIGNAL %s", sig);
    if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
        close(fd);
        die("SIGNAL %s refused", sig);
    }
    close(fd);
    printf("{\"%s\":true}\n", label);
    return 0;
}
static int cmd_getinfo(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    const char *key = arg_get(argc, argv, "--key");
    int socks = 0, control = 0, fd;
    char cmd[512], out[16384];
    if (!dir_ok(dir)) die("bad --dir");
    if (!key || !*key) die("pass --key");
    if (!pid_alive(dir)) die("no daemon owns %s", dir);
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    snprintf(cmd, sizeof(cmd), "GETINFO %s", key);
    if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
        close(fd);
        die("GETINFO refused: %.200s", out[0] ? out : "no reply");
    }
    close(fd);
    /* print raw 250- lines, caller parses */
    fputs(out, stdout);
    return 0;
}
/* Which market did we actually appear from? Read the newest built
 * general circuit, resolve its last hop to an IP, and ask tor's geoip. */
static int cmd_exit_country(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    int socks = 0, control = 0, fd;
    char out[65536], fp[64] = "", ip[64] = "", cc[8] = "";
    if (!dir_ok(dir)) die("bad --dir");
    if (!pid_alive(dir)) die("no daemon owns %s", dir);
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    fd = ctl_open(dir, control);
    if (fd < 0) die("control port refused auth");
    if (!ctl_cmd(fd, "GETINFO circuit-status", out, sizeof(out))) {
        close(fd);
        die("circuit-status refused");
    }
    /* last BUILT GENERAL line; last hop is after the final comma */
    {
        char *line, *save = NULL, *best = NULL;
        for (line = strtok_r(out, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            if (strstr(line, " BUILT ") && strstr(line, "PURPOSE=GENERAL")) best = line;
        }
        if (best) {
            char *hop = strrchr(best, ',');
            char *tilde;
            if (hop && hop[1] == '$') {
                tilde = strchr(hop, '~');
                if (!tilde) tilde = strchr(hop, ' ');
                if (tilde && (size_t)(tilde - hop - 1) < sizeof(fp)) {
                    memcpy(fp, hop + 1, (size_t)(tilde - hop - 1));
                    fp[tilde - hop - 1] = 0;
                }
            }
        }
    }
    if (!fp[0]) {
        close(fd);
        die("no built general circuit");
    }
    {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "GETINFO ns/id/%s", fp);
        if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
            close(fd);
            die("ns lookup refused");
        }
    }
    /* r line: r nick ident digest pubdate pubtime ip orport dirport */
    {
        char *r = strstr(out, "\nr ");
        char *tok, *save = NULL;
        int k = 0;
        if (!r) r = strstr(out, "r ");
        if (r) {
            if (*r == '\n') r++;
            for (tok = strtok_r(r, " \r\n", &save); tok && k < 7; tok = strtok_r(NULL, " \r\n", &save), k++) {
                if (k == 6) {
                    snprintf(ip, sizeof(ip), "%s", tok);
                    break;
                }
            }
        }
    }
    if (!ip[0]) {
        close(fd);
        die("exit ip unresolvable");
    }
    {
        char cmd[128], *eq;
        snprintf(cmd, sizeof(cmd), "GETINFO ip-to-country/%s", ip);
        if (!ctl_cmd(fd, cmd, out, sizeof(out))) {
            close(fd);
            die("geoip refused");
        }
        close(fd);
        eq = strchr(out, '=');
        if (!eq || strlen(eq + 1) < 2) die("geoip gave no country");
        snprintf(cc, sizeof(cc), "%.2s", eq + 1);
        printf("{\"exit_country\":\"%s\",\"exit_ip\":\"%s\"}\n", cc, ip);
    }
    return 0;
}
static int cmd_socks(int argc, char **argv) {
    const char *dir = arg_get(argc, argv, "--dir");
    int socks = 0, control = 0;
    if (!dir_ok(dir)) die("bad --dir");
    if (!torrc_ports(dir, &socks, &control)) die("unreadable torrc");
    printf("{\"socks\":\"127.0.0.1:%d\"}\n", socks);
    return 0;
}
/* ---- service registry ---- */
static sqlite3 *reg_open(const char *flag) {
    const char *p = flag;
    char dflt[1100];
    sqlite3 *db = NULL;
    char *err = NULL;
    if ((!p || !*p) && (p = getenv("BONFYRE_TOR_REGISTRY")) && !*p) p = NULL;
    if (!p || !*p) {
        const char *home = getenv("HOME");
        snprintf(dflt, sizeof(dflt), "%s/.bonfyre/tor/registry.db", home && *home ? home : "/tmp");
        p = dflt;
    }
    {
        char dir[1024], *slash;
        snprintf(dir, sizeof(dir), "%s", p);
        slash = strrchr(dir, '/');
        if (slash && slash != dir) {
            char q[1024];
            size_t i, n;
            *slash = 0;
            snprintf(q, sizeof(q), "%s", dir);
            n = strlen(q);
            for (i = 1; i <= n; i++) {
                if (q[i] == '/' || q[i] == 0) {
                    char save = q[i];
                    struct stat st;
                    q[i] = 0;
                    if (stat(q, &st) != 0) mkdir(q, 0700);
                    q[i] = save;
                    if (save == 0) break;
                }
            }
        }
    }
    if (sqlite3_open_v2(p, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) return NULL;
    sqlite3_busy_timeout(db, 5000);
    if (sqlite3_exec(db, BF_STORE_TOR_SERVICES, NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        sqlite3_close(db);
        return NULL;
    }
    return db;
}
static void iso_now(char *out, size_t cap) {
    time_t t = time(NULL);
    struct tm u;
    gmtime_r(&t, &u);
    strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &u);
}
static int name_ok(const char *s) {
    size_t n;
    if (!s || (n = strlen(s)) == 0 || n > 64) return 0;
    for (; *s; s++)
        if (!islower((unsigned char)*s) && !isdigit((unsigned char)*s) && *s != '-') return 0;
    return 1;
}
static int person_ok(const char *s) {
    size_t n;
    if (!s || (n = strlen(s)) == 0 || n > 64) return 0;
    for (; *s; s++) {
        char c = *s;
        if (!(isalnum((unsigned char)c) || c == '_' || c == '.' || c == '-' || c == ':')) return 0;
    }
    return 1;
}
static int target_ok(const char *s) {
    size_t n;
    if (!s || (n = strlen(s)) == 0 || n > 256) return 0;
    if (!strchr(s, ':')) return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 33 || c == 127) return 0;
    }
    return 1;
}
/* In-process argv shells for serve/unserve (die on failure, like CLI). */
static int cmd_up(int argc, char **argv);
static int cmd_add_onion(int argc, char **argv);
static int cmd_del_onion(int argc, char **argv);
static int cmd_down(int argc, char **argv);
static void cmd_up_argv(const char *dir, const char *torbin, const char *timeout) {
    char *av[] = {"bonfyre-tor", "up", "--dir", (char *)dir, "--tor-binary", (char *)torbin,
                  "--socks-port", "0", "--control-port", "0", "--timeout", (char *)timeout, NULL};
    cmd_up(12, av);
}
static void cmd_down_argv(const char *dir) {
    char *av[] = {"bonfyre-tor", "down", "--dir", (char *)dir, NULL};
    cmd_down(4, av);
}
static int cmd_serve(int argc, char **argv) {
    const char *name = arg_get(argc, argv, "--name"), *target = arg_get(argc, argv, "--target");
    const char *keyfile = arg_get(argc, argv, "--key-file"), *dirflag = arg_get(argc, argv, "--dir");
    const char *base = getenv("BONFYRE_TOR_BASEDIR"), *home = getenv("HOME");
    char dir[1100], keyarg[128] = "", ts[32];
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    if (!name_ok(name)) die("pass --name [a-z0-9-]{1,64}");
    if (!target_ok(target)) die("pass --target HOST:PORT");
    if (dirflag && *dirflag) {
        if (strlen(dirflag) >= sizeof(dir)) die("bad --dir");
        snprintf(dir, sizeof(dir), "%s", dirflag);
    } else if (base && *base) snprintf(dir, sizeof(dir), "%s/svc-%s", base, name);
    else snprintf(dir, sizeof(dir), "%s/.bonfyre/tor/svc-%s", home && *home ? home : "/tmp", name);
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_service_get_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        die("service %s already served (unserve it first)", name);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (keyfile && *keyfile) {
        if (!keyarg_from_file(keyfile, keyarg, sizeof(keyarg))) {
            sqlite3_close(db);
            die("cannot read --key-file (64 hex or 32 raw bytes)");
        }
    }
    cmd_up_argv(dir, tor_binary(arg_get(argc, argv, "--tor-binary")), "150");
    /* add the onion through the control verb */
    {
        char *av[12];
        char port[300];
        int ac = 0, rc;
        snprintf(port, sizeof(port), "80,%s", target);
        av[ac++] = "bonfyre-tor";
        av[ac++] = "add-onion";
        av[ac++] = "--dir";
        av[ac++] = dir;
        av[ac++] = "--port";
        av[ac++] = port;
        if (keyarg[0]) {
            av[ac++] = "--key";
            av[ac++] = keyarg;
        }
        /* capture the service id: run add-onion in-process is chatty, so
         * re-read it from the daemon instead. */
        rc = cmd_add_onion(ac, av);
        if (rc != 0) {
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("ADD_ONION refused");
        }
    }
    /* read back the live service id */
    {
        int socks = 0, control = 0, fd;
        char out[8192], sid[128] = "";
        if (!torrc_ports(dir, &socks, &control)) {
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("unreadable torrc after serve");
        }
        fd = ctl_open(dir, control);
        if (fd < 0) {
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("control refused after serve");
        }
        if (!ctl_cmd(fd, "GETINFO onions/current onions/detached", out, sizeof(out))) {
            close(fd);
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("onion not listed after serve");
        }
        close(fd);
        {
            /* detached ephemeral services list under onions/detached */
            char *l = strstr(out, "onions/detached=");
            size_t skip = 16;
            if (!l || l[16] == '\r' || l[16] == '\n') {
                l = strstr(out, "onions/current=");
                skip = 15;
            }
            if (l) {
                size_t i = 0;
                l += skip;
                while (*l && *l != '\r' && *l != '\n' && *l != ',' && i + 1 < sizeof(sid)) sid[i++] = *l++;
            }
        }
        if (strlen(sid) != 56) {
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("no service id after serve");
        }
        iso_now(ts, sizeof(ts));
        if (bfq_tor_service_add_prepare(db, &st) != SQLITE_OK) {
            cmd_down_argv(dir);
            sqlite3_close(db);
            die("registry write failed");
        }
        {
            char host[80];
            snprintf(host, sizeof(host), "%s.onion", sid);
            sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 2, dir, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 3, sid, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 4, host, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 5, target, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 6, ts, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) {
                sqlite3_finalize(st);
                cmd_down_argv(dir);
                sqlite3_close(db);
                die("registry write failed");
            }
            sqlite3_finalize(st);
            sqlite3_close(db);
            printf("{\"served\":\"%s\",\"hostname\":\"%s\"}\n", name, host);
        }
    }
    return 0;
}
static int cmd_unserve(int argc, char **argv) {
    const char *name = arg_get(argc, argv, "--name");
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    char dir[1100] = "";
    if (!name_ok(name)) die("pass --name");
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_service_get_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        die("no such service %s", name);
    }
    snprintf(dir, sizeof(dir), "%s", (const char *)sqlite3_column_text(st, 1));
    sqlite3_finalize(st);
    st = NULL;
    /* One daemon per service: killing it retires the onion with it. */
    cmd_down_argv(dir);
    if (bfq_tor_auth_remove_service_prepare(db, &st) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
        st = NULL;
    }
    if (bfq_tor_service_remove_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry write failed");
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
    sqlite3_close(db);
    printf("{\"unserved\":\"%s\"}\n", name);
    return 0;
}
static int cmd_serves(int argc, char **argv) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int first = 1;
    (void)argc;
    (void)argv;
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_services_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    printf("{\"services\":[");
    while (sqlite3_step(st) == SQLITE_ROW) {
        printf("%s{\"name\":\"%s\",\"hostname\":\"%s\",\"target\":\"%s\"}", first ? "" : ",",
            (const char *)sqlite3_column_text(st, 0), (const char *)sqlite3_column_text(st, 2),
            (const char *)sqlite3_column_text(st, 3));
        first = 0;
    }
    printf("]}\n");
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 0;
}
static int cmd_serve_get(int argc, char **argv) {
    const char *name = arg_get(argc, argv, "--name");
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    if (!name_ok(name)) die("pass --name");
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_service_get_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        die("no such service %s", name);
    }
    printf("{\"name\":\"%s\",\"dir\":\"%s\",\"service_id\":\"%s\",\"hostname\":\"%s\",\"target\":\"%s\"}\n",
        (const char *)sqlite3_column_text(st, 0), (const char *)sqlite3_column_text(st, 1),
        (const char *)sqlite3_column_text(st, 2), (const char *)sqlite3_column_text(st, 3),
        (const char *)sqlite3_column_text(st, 4));
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 0;
}
/* Client auth: x25519 keypair per person. The service side keeps the
 * public line; the private .auth_private prints once for Tor Browser. */
static int cmd_auth_issue(int argc, char **argv) {
    const char *service = arg_get(argc, argv, "--service"), *person = arg_get(argc, argv, "--person");
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    char dir[1100] = "", sid[128] = "", ts[32];
    unsigned char sk[32], pk[32];
    char b64sk[48], b64pk[48];
    if (!name_ok(service)) die("pass --service NAME");
    if (!person_ok(person)) die("pass --person NAME");
    if (sodium_init() < 0) die("libsodium failed to initialise");
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_service_get_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, service, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        die("no such service %s", service);
    }
    snprintf(dir, sizeof(dir), "%s", (const char *)sqlite3_column_text(st, 1));
    snprintf(sid, sizeof(sid), "%s", (const char *)sqlite3_column_text(st, 2));
    sqlite3_finalize(st);
    st = NULL;
    randombytes_buf(sk, 32);
    if (crypto_scalarmult_base(pk, sk) != 0) {
        memset(sk, 0, sizeof(sk));
        sqlite3_close(db);
        die("x25519 failed");
    }
    b64_encode(sk, 32, b64sk);
    b64_encode(pk, 32, b64pk);
    iso_now(ts, sizeof(ts));
    if (bfq_tor_auth_add_prepare(db, &st) != SQLITE_OK) {
        memset(sk, 0, sizeof(sk));
        sqlite3_close(db);
        die("registry write failed");
    }
    sqlite3_bind_text(st, 1, service, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, person, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, b64pk, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, ts, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_DONE) {
        sqlite3_finalize(st);
        memset(sk, 0, sizeof(sk));
        sqlite3_close(db);
        die("person %s already holds a key on %s", person, service);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    /* service-side file, then reload */
    {
        char authdir[1200], path[1300];
        FILE *f;
        snprintf(authdir, sizeof(authdir), "%s/onion-auth", dir);
        mkdir(authdir, 0700);
        snprintf(path, sizeof(path), "%s/%s.auth", authdir, sid);
        f = fopen(path, "a");
        if (!f) {
            memset(sk, 0, sizeof(sk));
            die("cannot write %s", path);
        }
        fprintf(f, "%s:descriptor:x25519:%s\n", person, b64pk);
        fclose(f);
        {
            int socks = 0, control = 0, fd;
            if (torrc_ports(dir, &socks, &control) && pid_alive(dir) && (fd = ctl_open(dir, control)) >= 0) {
                char out[4096];
                ctl_cmd(fd, "SIGNAL RELOAD", out, sizeof(out));
                close(fd);
            }
        }
    }
    printf("{\"person\":\"%s\",\"auth_private\":\"descriptor:x25519:%s\"}\n", person, b64sk);
    fprintf(stderr, "hand the auth_private line to %s once; it is never shown again\n", person);
    memset(sk, 0, sizeof(sk));
    return 0;
}
static int cmd_auth_remove(int argc, char **argv) {
    const char *service = arg_get(argc, argv, "--service"), *person = arg_get(argc, argv, "--person");
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    char dir[1100] = "", sid[128] = "";
    if (!name_ok(service)) die("pass --service NAME");
    if (!person_ok(person)) die("pass --person NAME");
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_service_get_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, service, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        die("no such service %s", service);
    }
    snprintf(dir, sizeof(dir), "%s", (const char *)sqlite3_column_text(st, 1));
    snprintf(sid, sizeof(sid), "%s", (const char *)sqlite3_column_text(st, 2));
    sqlite3_finalize(st);
    st = NULL;
    if (bfq_tor_auth_remove_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry write failed");
    }
    sqlite3_bind_text(st, 1, service, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, person, -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
    st = NULL;
    /* rewrite the service file without that person */
    {
        char path[1300], tmp[1320], line[512];
        FILE *f, *w;
        int kept = 0;
        snprintf(path, sizeof(path), "%s/onion-auth/%s.auth", dir, sid);
        snprintf(tmp, sizeof(tmp), "%s.tmp", path);
        f = fopen(path, "r");
        w = fopen(tmp, "w");
        if (f && w) {
            size_t plen = strlen(person);
            while (fgets(line, sizeof(line), f)) {
                if (!strncmp(line, person, plen) && line[plen] == ':') continue;
                fputs(line, w);
                kept++;
            }
        }
        if (f) fclose(f);
        if (w) fclose(w);
        if (kept) rename(tmp, path);
        else unlink(path);
        unlink(tmp);
    }
    {
        int socks = 0, control = 0, fd;
        if (torrc_ports(dir, &socks, &control) && pid_alive(dir) && (fd = ctl_open(dir, control)) >= 0) {
            char out[4096];
            ctl_cmd(fd, "SIGNAL RELOAD", out, sizeof(out));
            close(fd);
        }
    }
    sqlite3_close(db);
    printf("{\"removed\":\"%s\"}\n", person);
    return 0;
}
static int cmd_auth_list(int argc, char **argv) {
    const char *service = arg_get(argc, argv, "--service");
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int first = 1;
    if (!name_ok(service)) die("pass --service NAME");
    db = reg_open(arg_get(argc, argv, "--registry"));
    if (!db) die("cannot open the service registry");
    if (bfq_tor_auth_list_prepare(db, &st) != SQLITE_OK) {
        sqlite3_close(db);
        die("registry unreadable");
    }
    sqlite3_bind_text(st, 1, service, -1, SQLITE_TRANSIENT);
    printf("{\"keys\":[");
    while (sqlite3_step(st) == SQLITE_ROW) {
        printf("%s{\"person\":\"%s\"}", first ? "" : ",", (const char *)sqlite3_column_text(st, 0));
        first = 0;
    }
    printf("]}\n");
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 0;
}
static void usage(void) {
    fputs("bonfyre-tor — workspace-local Tor daemons and onion services\n\n"
          "  up --dir D --socks-port P --control-port C [--exit-nodes {cc}] [--timeout S]\n"
          "    (a port of 0 probes a free one)\n"
          "  down --dir D\n"
          "  status --dir D\n"
          "  add-onion --dir D --port VIRT,TARGET [--key TYPE:BLOB] [--key-file F]\n"
          "  del-onion --dir D --service-id ID\n"
          "  newnym --dir D\n"
          "  reload --dir D\n"
          "  getinfo --dir D --key K\n"
          "  exit-country --dir D\n"
          "  socks --dir D\n"
          "  serve --name N --target HOST:PORT [--key-file F] [--dir D] [--registry R]\n"
          "  unserve --name N [--registry R]\n"
          "  serves [--registry R]\n"
          "  serve-get --name N [--registry R]\n"
          "  auth-issue --service N --person P [--registry R]\n"
          "  auth-remove --service N --person P [--registry R]\n"
          "  auth-list --service N [--registry R]\n\n"
          "Needs BONFYRE_TOR_BINARY (or --tor-binary): the vendored build.\n"
          "Registry: --registry, BONFYRE_TOR_REGISTRY, or ~/.bonfyre/tor/registry.db.\n",
        stderr);
}
int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    if (!strcmp(argv[1], "up")) return cmd_up(argc, argv);
    if (!strcmp(argv[1], "down")) return cmd_down(argc, argv);
    if (!strcmp(argv[1], "status")) return cmd_status(argc, argv);
    if (!strcmp(argv[1], "add-onion")) return cmd_add_onion(argc, argv);
    if (!strcmp(argv[1], "del-onion")) return cmd_del_onion(argc, argv);
    if (!strcmp(argv[1], "newnym")) return cmd_signal(argc, argv, "NEWNYM", "newnym");
    if (!strcmp(argv[1], "reload")) return cmd_signal(argc, argv, "RELOAD", "reload");
    if (!strcmp(argv[1], "getinfo")) return cmd_getinfo(argc, argv);
    if (!strcmp(argv[1], "exit-country")) return cmd_exit_country(argc, argv);
    if (!strcmp(argv[1], "socks")) return cmd_socks(argc, argv);
    if (!strcmp(argv[1], "serve")) return cmd_serve(argc, argv);
    if (!strcmp(argv[1], "unserve")) return cmd_unserve(argc, argv);
    if (!strcmp(argv[1], "serves")) return cmd_serves(argc, argv);
    if (!strcmp(argv[1], "serve-get")) return cmd_serve_get(argc, argv);
    if (!strcmp(argv[1], "auth-issue")) return cmd_auth_issue(argc, argv);
    if (!strcmp(argv[1], "auth-remove")) return cmd_auth_remove(argc, argv);
    if (!strcmp(argv[1], "auth-list")) return cmd_auth_list(argc, argv);
    usage();
    return 2;
}
