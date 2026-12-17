import { dlopen, FFIType, ptr } from "bun:ffi";
import type { Socket } from "node:net";

/**
 * Linux `SO_PEERCRED` over `bun:ffi`.
 *
 * The whole trust model of `muzzle-execd` rests on the kernel telling it who
 * is on the other end of the Unix socket: `allowedUids`, grant `callerUid`
 * binding and per-UID concurrency all key off this. There is no portable Bun
 * API for peer credentials, so we call `getsockopt(SOL_SOCKET, SO_PEERCRED)`
 * on the accepted fd. There is deliberately **no fallback**: when the probe
 * cannot run, `readPeerCred` returns `null` and the server refuses to start
 * (never degrade to "the socket file permissions are enough").
 */

/** The kernel's view of the connecting process (`struct ucred`). */
export interface PeerCred {
  pid: number;
  uid: number;
  gid: number;
}

const SOL_SOCKET = 1;
/** `SO_PEERCRED` on Linux; constant across glibc/musl. */
const SO_PEERCRED = 17;
const UCRED_BYTES = 12;

type Getsockopt = (
  fd: number,
  level: number,
  option: number,
  value: unknown,
  length: unknown,
) => number;

let getsockopt: Getsockopt | null | undefined;

/**
 * Resolves libc lazily so importing this module on macOS (where the executor
 * exits before serving anyway) cannot throw at module load. `undefined` = not
 * tried yet, `null` = unavailable.
 */
function resolveGetsockopt(): Getsockopt | null {
  if (getsockopt !== undefined) return getsockopt;
  if (process.platform !== "linux") {
    getsockopt = null;
    return null;
  }
  try {
    const lib = dlopen("libc.so.6", {
      getsockopt: {
        args: [FFIType.i32, FFIType.i32, FFIType.i32, FFIType.ptr, FFIType.ptr],
        returns: FFIType.i32,
      },
    });
    getsockopt = lib.symbols.getsockopt as unknown as Getsockopt;
  } catch {
    getsockopt = null;
  }
  return getsockopt;
}

/** True when this platform can answer peer credentials at all. */
export function peerCredSupported(): boolean {
  return resolveGetsockopt() !== null;
}

/**
 * Reads the credentials of the process on the other end of `fd`. Returns
 * `null` for a bad fd, a non-socket, or a platform without `SO_PEERCRED` —
 * callers must fail closed on `null`.
 *
 * Documented exception to the AGENTS.md validator rule: the peer credential is
 * a kernel-provided binary struct read via `getsockopt(SO_PEERCRED)` FFI, not a
 * structured input a DTO could validate — the FFI read itself is the source.
 */
export function readPeerCred(fd: number): PeerCred | null {
  const call = resolveGetsockopt();
  if (call === null || !Number.isInteger(fd) || fd < 0) return null;

  const buffer = new Uint8Array(UCRED_BYTES);
  const length = new Int32Array([UCRED_BYTES]);
  const rc = call(fd, SOL_SOCKET, SO_PEERCRED, ptr(buffer), ptr(length));
  if (rc !== 0) return null;
  // The kernel fills three native ints: pid, uid, gid. Linux is little-endian
  // on every target this executor ships for, but read with `true` anyway so a
  // future big-endian port fails loudly here rather than silently misreading.
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const pid = view.getInt32(0, true);
  const uid = view.getInt32(4, true);
  const gid = view.getInt32(8, true);
  if (pid < 0 || uid < 0 || gid < 0) return null;
  return { pid, uid, gid };
}

/**
 * Reads the credentials of a node:net socket's accepted fd. Bun exposes the fd
 * only on the internal handle, so the lookup lives here — the one module that
 * owns the FFI detail — and fails closed (`null`) when the shape changes.
 */
export function readSocketPeerCred(socket: Socket): PeerCred | null {
  const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
  return typeof fd === "number" ? readPeerCred(fd) : null;
}
