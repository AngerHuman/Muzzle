#define _GNU_SOURCE
/*
 * muzzle-execd-shim — the fd-exec half of the sudo gate (TOCTOU closure).
 *
 * The executor opens the grant-pinned binary ONCE with
 * open(execPath, O_PATH | O_NOFOLLOW | O_CLOEXEC), hashes it through that
 * same descriptor (/proc/self/fd/N — a magic link that pins the dentry, so
 * the hash reads the very inode that was checked), and passes the descriptor
 * to this shim as fd 3 (Bun.spawn stdio[3]; dup2 clears CLOEXEC in the
 * child). The shim then execs fd 3 — never a path — so a file or symlink
 * swapped between the hash and the exec cannot change what runs.
 *
 * Why execve("/proc/self/fd/3") and not execveat(3, "", ..., AT_EMPTY_PATH)
 * (the original spike recipe): on kernel 7.0.0-48 execveat(AT_EMPTY_PATH)
 * leaves AT_EXECFN="/dev/fd/3", and the hardened multicall coreutils build
 * shipped on the target hosts (uutils, under /usr/lib/cargo/bin/coreutils)
 * refuses to run ("Security violation: Requested utility `3` does not match
 * executable name"). execve of the /proc/self/fd/3 magic link executes the
 * SAME pinned inode — the magic link jumps straight to the descriptor's
 * dentry, it never re-resolves the original path (verified: after
 * rename+replace, the fd still execs/reads the original inode) — and leaves
 * AT_EXECFN="/proc/self/fd/3", which those binaries accept. Both forms were
 * measured on the target host class; see docs/design/spike-fexecve-result.md.
 *
 * argv[1..] is the payload argv verbatim (argv[0] = the exec path, exactly
 * what a direct Bun.spawn([execPath, ...argv]) would have delivered), the
 * environment passes through untouched, and close_range(2) drops every
 * descriptor except stdin/stdout/stderr and the payload fd before the exec,
 * so nothing of the executor leaks into the payload.
 *
 * Descriptor inheritance: the payload should not inherit the pinned fd, but
 * a shebang payload CANNOT have it closed — the kernel hands the exec path
 * string ("/proc/self/fd/3") to the interpreter, which re-opens the script
 * through that magic link, and with fd 3 closed every script payload dies
 * (measured on kernel 7.0.0-48: dash "cannot open /proc/self/fd/3", exit 2).
 * The shim therefore sniffs the pinned inode through its magic link (the
 * link pins the dentry, so the sniff reads the very inode the exec will
 * run — no TOCTOU) and marks fd 3 close-on-exec ONLY for a positively
 * identified ELF payload. Linux resolves the magic link (opens the exec
 * target) BEFORE it closes CLOEXEC descriptors during the exec, so an ELF
 * payload still execs the pinned inode while starting with fd 3 closed
 * (verified: the payload's fcntl(3, F_GETFD) answers EBADF). Scripts and
 * anything unrecognized keep the O_PATH descriptor — the pre-existing
 * behavior — because the interpreter cannot run without it; that descriptor
 * is read-less (O_PATH) and any re-open through /proc/self/fd/3 is
 * permission-checked against the payload's own credentials.
 *
 * Build: static musl (build.sh), no runtime dependencies. Exit 127 with a
 * stderr marker means the exec itself failed; the executor treats that as a
 * failed exec (fail-closed — it never falls back to a path exec, which would
 * reopen the TOCTOU window this shim exists to close).
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <fcntl.h>

extern char **environ;

#ifndef MUZZLE_SHIM_VERSION
#define MUZZLE_SHIM_VERSION "0.0.0-dev"
#endif

#ifndef SYS_close_range
#error "SYS_close_range is required (Linux 5.9+ headers)"
#endif

#define PAYLOAD_FD 3

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("%s\n", MUZZLE_SHIM_VERSION);
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr, "muzzle-execd-shim: no payload argv\n");
        return 127;
    }

    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", PAYLOAD_FD);

    /* Keep only stdin/stdout/stderr and the payload descriptor. */
    syscall(SYS_close_range, PAYLOAD_FD + 1, ~0u, 0);

    /* Mark the pinned descriptor close-on-exec for ELF payloads only (see
     * the header comment: shebang payloads need fd 3 open for the
     * interpreter to re-open the script through the magic link). The sniff
     * reads through the same magic link the exec will use, so it cannot
     * diverge from what runs. */
    int cloexec = 0;
    int probe = open(path, O_RDONLY | O_CLOEXEC);
    if (probe >= 0) {
        unsigned char magic[4];
        ssize_t n = read(probe, magic, sizeof magic);
        close(probe);
        cloexec = (n == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
                   magic[2] == 'L' && magic[3] == 'F');
    }
    if (cloexec && fcntl(PAYLOAD_FD, F_SETFD, FD_CLOEXEC) != 0) {
        fprintf(stderr, "muzzle-execd-shim: cannot mark fd %d close-on-exec: %s\n",
                PAYLOAD_FD, strerror(errno));
        return 127;
    }

    execve(path, &argv[1], environ);

    fprintf(stderr, "muzzle-execd-shim: exec of %s failed: %s\n", path, strerror(errno));
    return 127;
}
