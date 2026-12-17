#!/usr/bin/env bash
# Test bench scenario for experiments/self-update:
#   [1] build releases v1..v4
#   [2] publish manifest v2, start muffler-server v1        -> expect transition to v2
#   [3] publish manifest v3                                 -> expect transition to v3
#   [4] negative test: manifest v4 with wrong sha256        -> update REJECTED (fail closed)
#   [5] fix manifest v4 (correct hash)                      -> expect transition to v4
#   [6] checks + evidence (hashes, PID, log, files)
set -euo pipefail
cd "$(dirname "$0")"

rm -rf out
mkdir -p out

sha_of() { sha256sum "$1" | cut -d' ' -f1; }

manifest() { # $1=version $2=file $3=sha
  printf '{\n  "version": "%s",\n  "file": "%s",\n  "sha256": "%s"\n}\n' "$1" "$2" "$3" > repo/manifest.json
}

pid_of() { grep -o "pid=[0-9]*" out/server.log | tail -1 | cut -d= -f2; }

wait_for() { # $1=grep pattern in out/server.log $2=timeout seconds
  local pat="$1" timeout_s="$2" i
  for ((i = 0; i < timeout_s * 2; i++)); do
    if grep -q "$pat" out/server.log 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "TIMEOUT waiting for '$pat' — log so far:"
  cat out/server.log
  exit 1
}

echo "== [1] build releases v1..v4 (make_release.sh) =="
./make_release.sh
echo

echo "== [2] publish manifest v2, start muffler-server v1 =="
manifest 2 server-v2 "$(sha_of repo/server-v2)"
cat repo/manifest.json
cp repo/server-v1 out/muzzle-server
./out/muzzle-server > out/server.log 2>&1 &
srv_pid=$!
echo "started out/muzzle-server, pid=$srv_pid"

wait_for "v2 up" 15
pidA=$(pid_of)
[ "$pidA" = "$srv_pid" ] || { echo "FAIL: launched pid $srv_pid != logged pid $pidA"; exit 1; }
echo "phase A ok: v1 -> v2, pid=$pidA (unchanged across exec)"
echo

echo "== [3] publish manifest v3, wait for transition v2 -> v3 =="
manifest 3 server-v3 "$(sha_of repo/server-v3)"
wait_for "v3 up" 15
pidB=$(pid_of)
[ "$pidB" = "$pidA" ] || { echo "FAIL: pid changed across exec (v2->v3): $pidA != $pidB"; exit 1; }
echo "phase B ok: v2 -> v3, pid=$pidB (unchanged)"
echo

echo "== [4] negative test: publish v4 with wrong sha256 — update must be rejected =="
BAD=$(printf '%064d' 0)
manifest 4 server-v4 "$BAD"
wait_for "hash mismatch for v4" 15
sleep 2 # give the server a couple of ticks: it must keep running on v3
grep -q "v3 up" out/server.log || { echo "FAIL: no v3 line in log"; exit 1; }
if grep -q "v4 up" out/server.log; then echo "FAIL: updated despite bad hash"; exit 1; fi
echo "phase C ok: hash mismatch rejected, server still on v3 (fail closed)"
echo

echo "== [5] fix manifest v4 (correct hash) — transition v3 -> v4 =="
manifest 4 server-v4 "$(sha_of repo/server-v4)"
wait_for "v4 up" 15
pidC=$(pid_of)
[ "$pidC" = "$pidB" ] || { echo "FAIL: pid changed across exec (v3->v4): $pidB != $pidC"; exit 1; }
echo "phase D ok: v3 -> v4, pid=$pidC (unchanged)"
echo

echo "== [6] checks and evidence =="
live=$(sha_of out/muzzle-server)
want_v4=$(sha_of repo/server-v4)
[ "$live" = "$want_v4" ] || { echo "FAIL: live binary != repo/server-v4"; exit 1; }
backup=$(sha_of out/muzzle-server.old 2>/dev/null || true)
want_v3=$(sha_of repo/server-v3)
[ "$backup" = "$want_v3" ] || echo "note: out/muzzle-server.old=$backup (expected v3=$want_v3)"
echo "live  out/muzzle-server        : $live"
echo "want  repo/server-v4            : $want_v4"
echo "backup out/muzzle-server.old    : $backup"
echo "want  repo/server-v3            : $want_v3"
echo
echo "== [7] server log out/server.log =="
cat out/server.log
echo
echo "== [8] file listing out/ =="
ls -l out/
echo
echo "== RESULT: PASS — self-update works, PID preserved, fail-closed on bad hash =="

kill "$srv_pid" 2>/dev/null || true
wait "$srv_pid" 2>/dev/null || true
