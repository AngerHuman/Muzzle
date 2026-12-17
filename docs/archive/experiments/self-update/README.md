# experiments/self-update — test bench: unattended binary server self-update

Researching: **"how a binary MSP server can update itself automatically, without user intervention"**.
Full analysis is in [`STUDY.md`](STUDY.md).

## Structure

- `server.c` — binary server `muzzle-server` (C, gcc):
  - version is embedded into the binary at build time (`-DSERVER_VERSION=N`);
  - own path via `readlink("/proc/self/exe")`;
  - checks `repo/manifest.json` once per second;
  - when manifest version > own version: copies the new binary to `<self>.new`
    (staged nearby, same filesystem), verifies `sha256sum` against the
    manifest (mismatch — "not updating", fail closed), then
    `rename(self -> self.old)` + `rename(self.new -> self)` + `execl(self)`
    — new image with the same PID; `self.old` is the rollback image.
- `make_release.sh` — builds `repo/server-v1..v4` and prints hashes.
- `run.sh` — test bench scenario:
  1. Build v1..v4.
  2. Publish manifest v2, start v1.
  3. Publish manifest v3 → wait for transition v2→v3.
  4. Negative test: manifest v4 with wrong hash → update rejected (fail closed).
  5. Fix manifest v4 → wait for transition v3→v4.
  6. Checks + evidence.
  7. Log (`out/server.log`).
  8. Files (`ls -l out/`).

## Running

```bash
cd experiments/self-update
./run.sh
```

Requires: bash, gcc, sha256sum, on Linux.

## Result (2026-11-24, real run)

```
== [1] build releases v1..v4 (make_release.sh) ==
built:
6e1ef57ad74cf86154db7439736144caba97d918f40e6ac4bf81cd70e6b555ed  repo/server-v1
dca5a21c61a87dd3cd2e038fe43a157fb4138c23b6e0707129f9ae3c72f9da0b  repo/server-v2
bfdb98ab27ed2a97238873e3ca8c6c05736f1368ef753f1fbb70f7676dc07ef7  repo/server-v3
d0e17b94dbfbb2f8cab80c65b9fa25685a9ecb9a568fb71ef64827ce955241ea  repo/server-v4

== [2] publish manifest v2, start muffler-server v1 ==
started out/muzzle-server, pid=637939
phase A ok: v1 -> v2, pid=637939 (unchanged across exec)

== [3] publish manifest v3, wait for transition v2 -> v3 ==
phase B ok: v2 -> v3, pid=637939 (unchanged)

== [4] negative test: publish v4 with wrong sha256 — update must be rejected ==
phase C ok: hash mismatch rejected, server still on v3 (fail closed)

== [5] fix manifest v4 (correct hash) — transition v3 -> v4 ==
phase D ok: v3 -> v4, pid=637939 (unchanged)

== [6] checks and evidence ==
live  out/muzzle-server        : d0e17b94dbfbb2f8cab80c65b9fa25685a9ecb9a568fb71ef64827ce955241ea
want  repo/server-v4            : d0e17b94dbfbb2f8cab80c65b9fa25685a9ecb9a568fb71ef64827ce955241ea
backup out/muzzle-server.old    : bfdb98ab27ed2a97238873e3ca8c6c05736f1368ef753f1fbb70f7676dc07ef7
want  repo/server-v3            : bfdb98ab27ed2a97238873e3ca8c6c05736f1368ef753f1fbb70f7676dc07ef7

== [7] server log out/server.log ==
[muzzle-server] v1 up, pid=637939, path=.../out/muzzle-server
[muzzle-server] update available: v2 (from repo/server-v2)
[muzzle-server] v2 verified (sha256 match)
[muzzle-server] swapped: .../out/muzzle-server -> .../out/muzzle-server.old; exec .../out/muzzle-server
[muzzle-server] v2 up, pid=637939, path=.../out/muzzle-server
[muzzle-server] update available: v3 (from repo/server-v3)
[muzzle-server] v3 verified (sha256 match)
[muzzle-server] swapped: .../out/muzzle-server -> .../out/muzzle-server.old; exec .../out/muzzle-server
[muzzle-server] v3 up, pid=637939, path=.../out/muzzle-server
[muzzle-server] update available: v4 (from repo/server-v4)
[muzzle-server] hash mismatch for v4: manifest=000000000000... got=d0e17b94dbfb... (not updating)
[muzzle-server] update available: v4 (from repo/server-v4)
[muzzle-server] v4 verified (sha256 match)
[muzzle-server] swapped: .../out/muzzle-server -> .../out/muzzle-server.old; exec .../out/muzzle-server
[muzzle-server] v4 up, pid=637939, path=.../out/muzzle-server

== RESULT: PASS — self-update works, PID preserved, fail-closed on bad hash ==
```

Key evidence:

- `sha256(out/muzzle-server) == sha256(repo/server-v4)` — new image in place;
- `sha256(out/muzzle-server.old) == sha256(repo/server-v3)` — rollback image ready;
- PID `637939` — unchanged across the entire v1→v4 transition (`exec` replaces the image in-process, without
  a supervisor restart);
- Wrong hash in manifest — update rejected (fail closed).
