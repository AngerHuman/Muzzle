#!/usr/bin/env python3
"""
Memory scanner for the obfuscation bench.

Python is deliberately the parent of the challenge: on Linux with Yama
ptrace_scope=1 a process may read the memory of its own child, but not of an
unrelated sibling. The challenge is built with ENABLE_PAUSE, so it decodes the
secret and then sleeps, giving the scanner a deterministic window.

Usage: memscan.py <binary> <secret-text> <pause-ms>
Exit:  0 found, 1 not found, 2 error
"""

import os
import subprocess
import sys
import time

binary, secret_text, pause_ms = sys.argv[1], sys.argv[2], int(sys.argv[3])
# The challenge stores the secret as 32 ASCII hex characters, so search for the
# text, not for the 16 decoded bytes.
needle = secret_text.encode("ascii")
# Some compilers keep the secret as qwords instead of a contiguous string.
# A real attacker can scan for 8-byte chunks too, so do that as a fallback.
chunks = [needle[i : i + 8] for i in range(0, len(needle), 8)]
chunk_hits = [False] * len(chunks)

env = dict(os.environ)
env["MUZZLE_PAUSE_MS"] = str(pause_ms)

proc = subprocess.Popen(
    [binary],
    stdin=subprocess.PIPE,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    env=env,
)

try:
    proc.stdin.write(b"0" * 32 + b"\n")
    proc.stdin.flush()
    time.sleep(0.6)

    found = False
    with open(f"/proc/{proc.pid}/maps", "r", encoding="ascii") as maps:
        for line in maps:
            parts = line.split()
            if len(parts) < 2 or "r" not in parts[1]:
                continue
            start_s, end_s = parts[0].split("-")
            start, end = int(start_s, 16), int(end_s, 16)
            size = end - start
            if size <= 0 or size > 64 * 1024 * 1024:
                continue
            try:
                with open(f"/proc/{proc.pid}/mem", "rb", 0) as mem:
                    mem.seek(start)
                    chunk = mem.read(size)
            except (OSError, ValueError):
                continue
            if needle in chunk:
                found = True
                break
            for i, part in enumerate(chunks):
                if not chunk_hits[i] and part in chunk:
                    chunk_hits[i] = True
    if not found and all(chunk_hits):
        found = True
        print("FOUND_CHUNKS", file=sys.stderr)
except PermissionError:
    # PR_SET_DUMPABLE=0 / Yama can deny /proc/<pid>/maps or /proc/<pid>/mem.
    # That is a defense, not a scanner error.
    print("DENIED")
    sys.exit(3)
except Exception as exc:  # noqa: BLE001 - demo scanner
    print(f"ERROR {exc}")
    sys.exit(2)
finally:
    proc.kill()
    proc.wait()

print("FOUND" if found else "NOT_FOUND")
sys.exit(0 if found else 1)
