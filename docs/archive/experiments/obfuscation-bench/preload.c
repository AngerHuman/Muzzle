/*
 * LD_PRELOAD interceptor for the obfuscation bench.
 *
 * Logs both arguments of strcmp/strncmp/memcmp into a binary file. The bench
 * then searches that file for the known secret. This is a realistic "attach to
 * the comparison" attack: it does not require disassembly, only the ability to
 * run the binary with a preloaded library.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int log_fd = -1;

__attribute__((constructor)) static void open_log(void) {
  const char *path = getenv("MUZZLE_LOG");
  if (!path) path = "/tmp/muzzle-preload.bin";
  log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
}

static void log_pair(const char tag[4], const void *a, size_t na, const void *b, size_t nb) {
  if (log_fd < 0) return;
  write(log_fd, tag, 4);
  write(log_fd, &na, sizeof(na));
  write(log_fd, a, na);
  write(log_fd, &nb, sizeof(nb));
  write(log_fd, b, nb);
}

int strcmp(const char *a, const char *b) {
  static int (*real)(const char *, const char *) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "strcmp");
  size_t na = strnlen(a, 256);
  size_t nb = strnlen(b, 256);
  log_pair("SCMP", a, na, b, nb);
  return real(a, b);
}

int strncmp(const char *a, const char *b, size_t n) {
  static int (*real)(const char *, const char *, size_t) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "strncmp");
  size_t m = n > 256 ? 256 : n;
  log_pair("NCMP", a, m, b, m);
  return real(a, b, n);
}

int memcmp(const void *a, const void *b, size_t n) {
  static int (*real)(const void *, const void *, size_t) = NULL;
  if (!real) real = dlsym(RTLD_NEXT, "memcmp");
  size_t m = n > 256 ? 256 : n;
  log_pair("MCMP", a, m, b, m);
  return real(a, b, n);
}
