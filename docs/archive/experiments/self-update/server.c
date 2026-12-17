/*
 * muzzle-server — test bench: a binary server that updates itself
 * automatically (self-update), without user intervention.
 *
 * Logic:
 *  - version is embedded into the binary at build time (-DSERVER_VERSION=N, see make_release.sh);
 *  - once per second, checks repo/manifest.json:
 *      * manifest version <= own version — do nothing;
 *      * manifest version > own version and not previously failed (failed_key):
 *          1. copies the binary specified in the manifest to "<self>.new"
 *             next to itself (same filesystem => atomic rename);
 *          2. computes sha256 and compares with the manifest (fail closed:
 *             mismatch => log "hash mismatch ... (not updating)" and skip);
 *          3. if everything is ok:
 *               rename(self -> self.old)   // backup image for rollback
 *               rename(self.new -> self)    // atomic replacement of the executable
 *               execl(self)                 // new image with the same PID
 *  - out/muzzle-server.old is present — a copy of the previous image.
 *
 * Path note: own path is obtained via /proc/self/exe
 * (precedent in repo: experiments/obfuscation-bench/lib.ts, exe_dir(),
 * lines 353 and 527). Returning an absolute path is important — after rename
 * the old path is still valid, but the new image is needed at that exact path.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef SERVER_VERSION
#define SERVER_VERSION "0"
#endif

static char own_path[PATH_MAX];
static char stage_path[PATH_MAX];

static void slog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

/* Parse repo/manifest.json:
 *   { "version": "N", "file": "server-vN", "sha256": "<hex>" }
 * Accepts both numeric and string variants of "version". */
static int parse_manifest(const char *path, int *version, char *file, size_t file_sz,
                          char *sha, size_t sha_sz)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    if (n == 0)
        return -1;
    buf[n] = '\0';

    *version = -1;
    file[0] = '\0';
    sha[0] = '\0';

    char *p = strstr(buf, "\"version\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p++;
            while (*p == ' ' || *p == '\t')
                p++;
            if (*p == '"')
                p++;
            *version = atoi(p);
        }
    }

    p = strstr(buf, "\"file\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p++;
            while (*p == ' ' || *p == '\t')
                p++;
            if (*p == '"')
                p++;
            const char *e = p;
            while (*e && *e != '"')
                e++;
            snprintf(file, file_sz, "%.*s", (int)(e - p), p);
        }
    }

    p = strstr(buf, "\"sha256\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p++;
            while (*p == ' ' || *p == '\t')
                p++;
            if (*p == '"')
                p++;
            const char *e = p;
            while (*e && *e != '"')
                e++;
            snprintf(sha, sha_sz, "%.*s", (int)(e - p), p);
        }
    }

    return (*version > 0 && file[0] && sha[0]) ? 0 : -1;
}

static int sha256_of_file(const char *path, char hex[65])
{
    char cmd[PATH_MAX + 64];
    snprintf(cmd, sizeof cmd, "sha256sum '%s' 2>/dev/null", path);
    FILE *pipe = popen(cmd, "r");
    if (!pipe)
        return -1;
    if (fscanf(pipe, "%64s", hex) != 1) {
        pclose(pipe);
        hex[0] = '\0';
        return -1;
    }
    pclose(pipe);
    hex[64] = '\0';
    return 0;
}

static int copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    if (!in)
        return -1;
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return -1;
    }
    char buf[65536];
    size_t r;
    int rc = 0;
    while ((r = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, r, out) != r) {
            rc = -1;
            break;
        }
    }
    if (ferror(in))
        rc = -1;
    fclose(in);
    if (fclose(out) != 0)
        rc = -1;
    chmod(dst, 0755);
    return rc;
}

int main(void)
{
    ssize_t n = readlink("/proc/self/exe", own_path, sizeof own_path - 1);
    if (n < 0) {
        slog("[muzzle-server] cannot resolve /proc/self/exe: %s", strerror(errno));
        return 1;
    }
    own_path[n] = '\0';

    /* Staging file next to self: same filesystem, atomic rename. */
    {
        char dir[PATH_MAX];
        snprintf(dir, sizeof dir, "%s", own_path);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            snprintf(stage_path, sizeof stage_path, "%s/muzzle-server.new", dir);
        }
        else
            snprintf(stage_path, sizeof stage_path, "muzzle-server.new");
    }

    int version = atoi(SERVER_VERSION);
    slog("[muzzle-server] v%d up, pid=%d, path=%s", version, (int)getpid(), own_path);

    char failed_key[128] = "";

    for (int tick = 1; tick <= 60; tick++) {
        sleep(1);

        char manifest_path[PATH_MAX];
        snprintf(manifest_path, sizeof manifest_path, "repo/manifest.json");
        int manifest_version = -1;
        char file[256] = "";
        char sha[65] = "";

        if (parse_manifest(manifest_path, &manifest_version, file, sizeof file, sha,
                           sizeof sha) != 0)
            continue; /* no release manifest — do nothing */

        if (manifest_version <= version)
            continue;

        char key[160];
        snprintf(key, sizeof key, "%d:%s", manifest_version, sha);
        if (strcmp(key, failed_key) == 0)
            continue; /* this exact target was already tried and failed */

        char src[PATH_MAX];
        snprintf(src, sizeof src, "repo/%s", file);

        slog("[muzzle-server] update available: v%d (from %s)", manifest_version, src);

        if (copy_file(src, stage_path) != 0) {
            slog("[muzzle-server] stage failed: %s", strerror(errno));
            continue;
        }

        char got[65] = "";
        if (sha256_of_file(stage_path, got) != 0) {
            slog("[muzzle-server] cannot verify v%d: sha256 tool error (not updating)",
                 manifest_version);
            snprintf(failed_key, sizeof failed_key, "%s", key);
            unlink(stage_path);
            continue;
        }
        if (strcmp(got, sha) != 0) {
            slog("[muzzle-server] hash mismatch for v%d: manifest=%.12s... got=%.12s... "
                 "(not updating)", manifest_version, sha, got);
            snprintf(failed_key, sizeof failed_key, "%s", key);
            unlink(stage_path);
            continue;
        }

        slog("[muzzle-server] v%d verified (sha256 match)", manifest_version);

        char old_path[PATH_MAX];
        snprintf(old_path, sizeof old_path, "%s.old", own_path);
        if (rename(own_path, old_path) != 0) {
            slog("[muzzle-server] rename aside failed: %s", strerror(errno));
            unlink(stage_path);
            continue;
        }
        if (rename(stage_path, own_path) != 0) {
            slog("[muzzle-server] rename into place failed: %s (rollback)",
                 strerror(errno));
            rename(old_path, own_path);
            unlink(stage_path);
            continue;
        }

        slog("[muzzle-server] swapped: %s -> %s; exec %s", own_path, old_path, own_path);
        fflush(stdout);
        execl(own_path, own_path, (char *)NULL);

        slog("[muzzle-server] exec failed: %s", strerror(errno));
        return 1;
    }

    slog("[muzzle-server] v%d done", version);
    return 0;
}
