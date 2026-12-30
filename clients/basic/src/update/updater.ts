/**
 * The self-updater (`docs/design/self-update.md`).
 *
 * What it does, in the order it does it: poll the Hub over the live mTLS
 * session for this exclave's manifest, refuse anything it cannot prove is newer
 * (or an operator's explicit rollback), pull the artifact in chunks, stage it
 * through `install.ts` onto the STAGED path (pinned by an atomic marker — the
 * live binary and `.prev` are not touched until activation), and — once no tool
 * call is running — hand the verified path to the activation step, which
 * verifies the pin again and swaps the staged file into the live path. It never
 * touches stdin/stdout and never blocks a `tools/call`: a download runs between
 * MCP messages, and activation waits for an idle moment.
 *
 * A staged update survives a restart: on the first pass (and at `start()`) the
 * updater recovers a staged file left on disk, verifies its marker and sha256
 * pin, and adopts it — anything that cannot be verified is removed, never
 * activated (0.10.5 T2).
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
  readStagedMarker,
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

/** Wall-clock cap on one artifact download (0.10.5 T2). */
const DOWNLOAD_DEADLINE_MS = 30 * 60 * 1000;

/** Consecutive rate-limited answers of one chunk before the update fails (0.10.5 T2). */
const MAX_RATE_LIMIT_RETRIES = 8;

/**
 * Fetch-ops cap for one download, as a multiple of the ideal chunk count plus
 * slack (0.10.5 T2). A Hub that never ends the artifact — or dribbles it out
 * in tiny chunks — fails the update instead of spinning forever.
 */
const MAX_FETCH_OPS_FACTOR = 4;
const MAX_FETCH_OPS_SLACK = 16;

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
  /**
   * Called once activation was attempted, so a failed exec can be reported.
   * Loses nothing on disk: the staged file, its marker and `.prev` stay.
   */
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
  /** Single-flight lock: a poll and a manual check never overlap (0.10.5 T2). */
  let checking = false;
  /** True once the on-disk staged update has been recovered (or ruled out). */
  let recovered = false;

  function fail(code: string, message: string, version?: string): void {
    status = "failed";
    error = `${code}: ${message}`.slice(0, MAX_ERROR_LENGTH);
    if (version !== undefined) lastFailure = { version, at: now() };
    log(`update failed — ${error}`);
  }

  /** Runs `fn` under the single-flight lock; a concurrent caller is skipped. */
  async function locked(fn: () => Promise<void>): Promise<void> {
    if (checking) return;
    checking = true;
    try {
      await fn();
    } finally {
      checking = false;
    }
  }

  /**
   * Recovers a staged update left on disk by a previous run (0.10.5 T2): the
   * process may have died between staging and activation. Everything is
   * verified before it is adopted, and anything that cannot be verified fails
   * closed — it is removed, never activated:
   *
   * - no marker (or a broken one): nothing is adopted; a broken marker is
   *   removed together with the staged file it cannot vouch for;
   * - marker without a staged file: the swap already completed and the process
   *   died before removing the marker — the marker is stale, remove it;
   * - the staged file must still hash to the marker's sha256 (the pin);
   * - the marker's version must still be an installable update for the binary
   *   actually running (a manual upgrade or an operator rollback may have
   *   overtaken it while this process was down).
   */
  async function recoverStaged(): Promise<void> {
    recovered = true;
    try {
      const marker = readStagedMarker(fs, deps.paths.stagedMarker);
      if (marker === null) {
        if (fs.exists(deps.paths.stagedMarker)) {
          log("update — removing a broken staged marker and the file it cannot vouch for");
          fs.remove(deps.paths.stagedMarker);
          if (fs.exists(deps.paths.staged)) fs.remove(deps.paths.staged);
        }
        return;
      }
      if (!fs.exists(deps.paths.staged)) {
        fs.remove(deps.paths.stagedMarker);
        return;
      }
      const hash = await sha256OfFile(fs, deps.paths.staged);
      if (hash === null || hash !== marker.sha256) {
        log("update — the staged file failed its sha256 pin; removing it and its marker");
        fs.remove(deps.paths.stagedMarker);
        fs.remove(deps.paths.staged);
        return;
      }
      // `sizeBytes` is unused by the verdict and the marker does not carry it;
      // `allowDowngrade` is deliberately false: a recovered staged update never
      // inherits downgrade consent (a refused one is re-downloaded on the next
      // poll, whose manifest carries the Hub's current consent).
      const verdict = isUpdateAcceptable(
        { version: marker.version, sha256: marker.sha256, sizeBytes: 1, allowDowngrade: false },
        deps.version,
      );
      if (verdict !== "install") {
        log(
          `update — the recovered staged v${marker.version} is no longer an acceptable update ` +
            `(${verdict}); removing it and its marker`,
        );
        fs.remove(deps.paths.stagedMarker);
        fs.remove(deps.paths.staged);
        return;
      }
      staged = { path: deps.paths.staged, version: marker.version, sha256: marker.sha256 };
      status = "staged";
      error = undefined;
      log(`update — recovered staged v${marker.version} from disk, waiting for an idle moment`);
    } catch (cause) {
      // Recovery must never take the updater down: fail closed (adopt nothing).
      log(
        `update — staged recovery failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      );
    }
  }

  async function checkNow(): Promise<void> {
    await locked(checkNowInner);
  }

  async function checkNowInner(): Promise<void> {
    if (!recovered) await recoverStaged();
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
          let received = 0;
          let fetchOps = 0;
          let rateLimitRetries = 0;
          // Deadline and fetch cap (0.10.5 T2): a Hub that never ends the
          // artifact, rate-limits forever, or dribbles it out in tiny chunks
          // fails the update instead of spinning without bound.
          const maxFetchOps =
            Math.ceil(manifest.sizeBytes / MAX_UPDATE_CHUNK_BYTES) * MAX_FETCH_OPS_FACTOR +
            MAX_FETCH_OPS_SLACK;
          const deadline = now() + DOWNLOAD_DEADLINE_MS;
          for (;;) {
            // The transport validates the wire shape (offset, digest bounds,
            // eof position); the updater only has to place the bytes.
            let chunk: UpdateChunk;
            for (;;) {
              fetchOps += 1;
              if (fetchOps > maxFetchOps) {
                throw new Error(`update.fetch exceeded the fetch cap (${maxFetchOps} ops)`);
              }
              if (now() > deadline) {
                throw new Error("update download exceeded its deadline");
              }
              try {
                chunk = await deps.transport.fetchUpdateChunk(offset, MAX_UPDATE_CHUNK_BYTES);
                rateLimitRetries = 0;
                break;
              } catch (cause) {
                if (!(cause instanceof ApiRateLimitedError)) throw cause;
                // The method's rate window filled up: wait it out and retry
                // the same offset. No bytes were written and the offset did
                // not move, so the exact tiling the stage requires is intact.
                rateLimitRetries += 1;
                if (rateLimitRetries > MAX_RATE_LIMIT_RETRIES) {
                  throw new Error(
                    `update.fetch was rate limited ${rateLimitRetries} times in a row`,
                  );
                }
                log(`update — fetch rate limited, retrying in ${cause.retryAfterMs} ms`);
                await sleep(cause.retryAfterMs);
              }
            }
            // Per-chunk size pin: every chunk must declare the manifest's
            // total size — a Hub that changed the artifact mid-download fails
            // closed instead of tiling two artifacts into one file.
            if (chunk.sizeBytes !== manifest.sizeBytes) {
              throw new Error(
                `update.fetch changed the artifact size mid-download ` +
                  `(${chunk.sizeBytes} != ${manifest.sizeBytes})`,
              );
            }
            const bytes = decodeBase64(chunk.dataBase64);
            if (bytes === null) throw new Error("update.fetch returned undecodable data");
            if (bytes.byteLength === 0) throw new Error("update.fetch returned an empty chunk");
            // Actual bytes accounting: never write past the manifest's size,
            // and never accept an eof that ends short of it.
            if (received + bytes.byteLength > manifest.sizeBytes) {
              throw new Error("update.fetch returned more bytes than the manifest announces");
            }
            write(offset, bytes);
            offset += bytes.byteLength;
            received += bytes.byteLength;
            if (chunk.eof) {
              if (received !== manifest.sizeBytes) {
                throw new Error(
                  `update.fetch ended at ${received} bytes, manifest says ${manifest.sizeBytes}`,
                );
              }
              break;
            }
          }
        },
      });

      staged = { path: result.stagedPath, version: result.version, sha256: result.sha256 };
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
      // Recover a staged update left on disk by a previous run right away, so
      // its activation does not wait for the first poll (0.10.5 T2).
      void locked(async () => {
        if (!recovered) await recoverStaged();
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
      // 0.10.5 T2: a failed activation loses nothing on disk — the staged
      // file, its pin marker and `.prev` all stay in place (startup recovery
      // can re-adopt the staged update, and a re-stage never touches `.prev`).
      // Only the in-memory reference is dropped, with the version's backoff,
      // so a broken staged update is not retried in a tight loop.
      const version = staged?.version;
      staged = null;
      fail("activate_failed", reason, version);
    },
    binarySha256() {
      return binarySha256;
    },
  };
}
