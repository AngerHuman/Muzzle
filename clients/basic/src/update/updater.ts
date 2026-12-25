/**
 * The self-updater (`docs/design/self-update.md`).
 *
 * What it does, in the order it does it: poll the Hub over the live mTLS
 * session for this exclave's manifest, refuse anything it cannot prove is newer
 * (or an operator's explicit rollback), pull the artifact in chunks, stage it
 * through `install.ts`, and — once no tool call is running — hand the verified
 * path to the activation step. It never touches stdin/stdout and never blocks a
 * `tools/call`: a download runs between MCP messages, and activation waits for
 * an idle moment.
 *
 * Failures are a state, not an exception: every failure ends in `failed` with a
 * one-line reason, keeps the running binary, and is retried no sooner than
 * `retryFailedMs` for that same version. The one transient exception is the
 * Hub's ops rate limit: a `rate_limited` chunk fetch waits out `retryAfterMs`
 * and retries the same offset (no bytes written, offset unmoved), and a
 * rate-limited `update.check` is deferred to the next poll without marking the
 * version failed.
 */

import {
  type ExclaveUpdateState,
  isUpdateAcceptable,
  MAX_UPDATE_CHUNK_BYTES,
  SELF_CHECK_TIMEOUT_MS,
  UPDATE_POLL_MAX_MS,
  UPDATE_POLL_MIN_MS,
  type UpdateChunk,
  type UpdateManifest,
  type UpdateStatus,
} from "@muzzle/protocol/update";
import { ApiRateLimitedError, ApiUnsupportedMethodError, type UpdateTransport } from "../api";
import {
  nodeUpdateFs,
  runSelfCheck,
  type SelfCheckResult,
  sha256OfFile,
  stageUpdate,
  type UpdateFs,
  UpdateStageError,
} from "./install";
import type { RuntimePaths } from "./paths";
import { decodeBase64 } from "./validate";

/** How long a failed version is left alone before the updater tries it again. */
const RETRY_FAILED_MS = 30 * 60 * 1000;

/** Longest error line the posture carries (the Hub caps it again on its side). */
const MAX_ERROR_LENGTH = 512;

/** First check after start: let the handshake and the first MCP traffic settle. */
const INITIAL_DELAY_MS = 30_000;

export interface SelfUpdaterDeps {
  /** The version this binary was built with (`config.version`). */
  version: string;
  paths: RuntimePaths;
  transport: UpdateTransport;
  /** True once the exclave session is ready (a check needs the tunnel). */
  isReady: () => boolean;
  fs?: UpdateFs;
  log?: (message: string) => void;
  /** Clock, jitter source and self-check runner: all injectable for tests. */
  now?: () => number;
  random?: () => number;
  selfCheck?: (path: string) => Promise<SelfCheckResult>;
  /** Poll interval for the next tick (defaults to 5–15 min with jitter). */
  nextDelayMs?: () => number;
  retryFailedMs?: number;
  initialDelayMs?: number;
  /**
   * The wait between a `rate_limited` answer and the retry of the same op
   * (defaults to a real timer). Injectable so tests can record the delay
   * instead of waiting it out.
   */
  sleep?: (ms: number) => Promise<void>;
}

export interface StagedUpdate {
  path: string;
  version: string;
  sha256: string;
}

export interface SelfUpdater {
  start(): void;
  stop(): void;
  /** The posture block this process attests (`Attest.posture`). */
  posture(): ExclaveUpdateState;
  /** One check-and-stage pass; failures land in `posture()`, never throw. */
  checkNow(): Promise<void>;
  /** The staged release, or `null` when nothing is waiting for an idle moment. */
  staged(): StagedUpdate | null;
  /** Called once activation was attempted, so a failed exec can be reported. */
  activationFailed(reason: string): void;
  /** sha256 of the running binary, once computed. */
  binarySha256(): string | undefined;
}

export function createSelfUpdater(deps: SelfUpdaterDeps): SelfUpdater {
  const fs = deps.fs ?? nodeUpdateFs;
  const log = deps.log ?? (() => {});
  const now = deps.now ?? (() => Date.now());
  const random = deps.random ?? (() => Math.random());
  const retryFailedMs = deps.retryFailedMs ?? RETRY_FAILED_MS;
  const selfCheck = deps.selfCheck ?? ((path: string) => runSelfCheck(path, SELF_CHECK_TIMEOUT_MS));
  const nextDelayMs =
    deps.nextDelayMs ??
    (() => Math.round(UPDATE_POLL_MIN_MS + random() * (UPDATE_POLL_MAX_MS - UPDATE_POLL_MIN_MS)));
  const sleep =
    deps.sleep ??
    ((ms: number) =>
      new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, ms);
        // Never keep the process alive just to wait out a rate window.
        timer.unref?.();
      }));

  let status: UpdateStatus = "idle";
  let staged: StagedUpdate | null = null;
  let error: string | undefined;
  let binarySha256: string | undefined;
  let lastFailure: { version: string; at: number } | undefined;
  let running = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let unsupportedLogged = false;

  function fail(code: string, message: string, version?: string): void {
    status = "failed";
    error = `${code}: ${message}`.slice(0, MAX_ERROR_LENGTH);
    if (version !== undefined) lastFailure = { version, at: now() };
    log(`update failed — ${error}`);
  }

  async function checkNow(): Promise<void> {
    if (staged !== null) return;
    if (!deps.isReady()) return;

    let manifest: UpdateManifest | null;
    try {
      manifest = await deps.transport.checkUpdate();
    } catch (cause) {
      // A rate-limited check is transient: the shared ops window was full.
      // Leave the posture alone — no failed mark, no retryFailed backoff — so
      // the next poll simply tries again.
      if (cause instanceof ApiRateLimitedError) {
        log(`update — check rate limited, trying again on the next poll`);
        return;
      }
      // A Hub that does not advertise `update.check` is not broken — it simply
      // predates self-update. Say so once and keep polling quietly. Classified
      // by the typed error, never by message text.
      if (cause instanceof ApiUnsupportedMethodError) {
        if (!unsupportedLogged) {
          unsupportedLogged = true;
          log("update — this Hub does not offer self-update; nothing to do");
        }
        return;
      }
      const message = cause instanceof Error ? cause.message : String(cause);
      fail("update.check", message);
      return;
    }

    if (manifest === null) {
      // Nothing to install (no artifact, or a row that predates release
      // metadata). Not a failure: the operator has not built one yet.
      if (status !== "failed") status = "idle";
      return;
    }

    if (lastFailure?.version === manifest.version) {
      if (now() - lastFailure.at < retryFailedMs) return;
    }

    const verdict = isUpdateAcceptable(manifest, deps.version);
    if (verdict === "current") {
      if (status !== "staged") status = "idle";
      return;
    }
    if (verdict === "downgrade") {
      fail(
        "refused_downgrade",
        `the Hub offers v${manifest.version}, older than the running v${deps.version}; ` +
          "an operator rollback must allow it explicitly",
        manifest.version,
      );
      return;
    }
    if (verdict === "unorderable") {
      fail(
        "unorderable_version",
        `cannot order v${manifest.version} against the running v${deps.version}`,
        manifest.version,
      );
      return;
    }

    status = "downloading";
    error = undefined;
    log(`update — downloading v${manifest.version} (${manifest.sizeBytes} bytes)`);

    try {
      const result = await stageUpdate({
        fs,
        manifest,
        paths: deps.paths,
        tempSuffix: String(process.pid),
        selfCheck,
        log,
        download: async (write) => {
          let offset = 0;
          for (;;) {
            // The transport validates the wire shape (offset, digest bounds,
            // eof position); the updater only has to place the bytes.
            let chunk: UpdateChunk;
            for (;;) {
              try {
                chunk = await deps.transport.fetchUpdateChunk(offset, MAX_UPDATE_CHUNK_BYTES);
                break;
              } catch (cause) {
                if (!(cause instanceof ApiRateLimitedError)) throw cause;
                // The method's rate window filled up: wait it out and retry
                // the same offset. No bytes were written and the offset did
                // not move, so the exact tiling the stage requires is intact.
                log(`update — fetch rate limited, retrying in ${cause.retryAfterMs} ms`);
                await sleep(cause.retryAfterMs);
              }
            }
            const bytes = decodeBase64(chunk.dataBase64);
            if (bytes === null) throw new Error("update.fetch returned undecodable data");
            if (bytes.byteLength === 0) throw new Error("update.fetch returned an empty chunk");
            write(offset, bytes);
            offset += bytes.byteLength;
            if (chunk.eof) break;
          }
        },
      });

      staged = { path: result.installedPath, version: result.version, sha256: result.sha256 };
      status = "staged";
      error = undefined;
      lastFailure = undefined;
      log(`update — v${result.version} staged, waiting for an idle moment`);
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      const code = cause instanceof UpdateStageError ? cause.code : "update_failed";
      fail(code, message, manifest.version);
    }
  }

  function schedule(delayMs: number): void {
    if (!running) return;
    timer = setTimeout(() => {
      timer = undefined;
      void checkNow().finally(() => {
        if (running) schedule(nextDelayMs());
      });
    }, delayMs);
    // Never keep the process alive just to poll.
    timer.unref?.();
  }

  return {
    start() {
      if (running) return;
      running = true;
      // The running binary's digest is a posture fact: compute it once, off the
      // critical path, so the first ATTEST may already carry it (or the next).
      void sha256OfFile(fs, process.execPath).then((hash) => {
        if (hash !== null) binarySha256 = hash;
      });
      schedule(deps.initialDelayMs ?? INITIAL_DELAY_MS);
    },
    stop() {
      running = false;
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
    },
    posture(): ExclaveUpdateState {
      const state: ExclaveUpdateState = {};
      if (staged !== null) state.stagedVersion = staged.version;
      if (status !== "idle") state.updateStatus = status;
      if (error !== undefined) state.updateError = error;
      if (binarySha256 !== undefined) state.binarySha256 = binarySha256;
      return state;
    },
    checkNow,
    staged() {
      // A staged release is only handed out once: activation is attempted once.
      return staged === null ? null : { ...staged };
    },
    activationFailed(reason: string) {
      staged = null;
      fail("activate_failed", reason);
    },
    binarySha256() {
      return binarySha256;
    },
  };
}
