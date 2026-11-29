/**
 * Dialect-free subprocess transport for CLI-backed secret providers.
 *
 * Owns spawn without a shell, hard byte caps on stdout/stderr, a real wall-clock
 * deadline (`Promise.race` + `kill` + pipe cancel + `reap`), and diagnostic
 * sanitization (redaction BEFORE length capping so credentials cannot leak
 * across the truncation boundary).
 */

export interface ProcessRunOptions {
  argv: string[];
  env: Record<string, string>;
  timeoutMs: number;
  outputCapBytes: number;
  /** Secret values to scrub from any diagnostic output before truncation. */
  redactValues?: readonly (string | null | undefined)[];
}

export type ProcessRunResult =
  | { kind: "exit"; code: number; stdout: string; stderr: string }
  | { kind: "timeout"; detail: string }
  | { kind: "size"; detail: string }
  | { kind: "spawn_error"; detail: string };

const DEADLINE = Symbol("deadline");
const REAP_GRACE_MS = 250;
const MAX_DIAGNOSTIC_CHARS = 300;
/** Long high-entropy token-like runs (e.g. base64 session keys) in stderr. */
const TOKEN_LIKE_RE = /[A-Za-z0-9+/=_-]{40,}/gu;

interface CappedStream {
  read: Promise<{ text: string; oversize: boolean }>;
  oversize: Promise<void>;
  cancel: () => Promise<void>;
}

function startCappedRead(
  stream: ReadableStream<Uint8Array> | null,
  capBytes: number,
): CappedStream {
  if (!stream) {
    return {
      read: Promise.resolve({ text: "", oversize: false }),
      oversize: new Promise<void>(() => {}),
      cancel: async () => {},
    };
  }

  let resolveOversize!: () => void;
  const oversize = new Promise<void>((resolve) => {
    resolveOversize = resolve;
  });

  const reader = stream.getReader();
  const cancel = async (): Promise<void> => {
    try {
      await reader.cancel();
    } catch {
      // Already closed or errored.
    }
  };

  const read = (async (): Promise<{ text: string; oversize: boolean }> => {
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        size += value.byteLength;
        if (size > capBytes) {
          resolveOversize();
          await cancel();
          return { text: "", oversize: true };
        }
        chunks.push(value);
      }
      return { text: Buffer.concat(chunks).toString("utf8"), oversize: false };
    } catch {
      return { text: "", oversize: false };
    }
  })();

  return { read, oversize, cancel };
}

function killProcess(child: { kill(signal?: number | string): void }): void {
  try {
    child.kill("SIGKILL");
  } catch {
    // Already exited.
  }
}

async function reapProcess(child: { exited: Promise<number> }): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      child.exited.catch(() => -1),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, REAP_GRACE_MS);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Scrubs control characters, exact secret values, and long token-like runs
 * BEFORE capping length, so a secret straddling the cap boundary can never leak.
 */
export function sanitizeDiagnostic(
  text: string,
  redactValues: readonly (string | null | undefined)[] = [],
): string {
  let out = text.replace(/[\r\n\t]+/gu, " ").trim();
  for (const secret of redactValues) {
    if (secret && secret.length > 3) {
      out = out.split(secret).join("[redacted]");
    }
  }
  out = out.replace(TOKEN_LIKE_RE, "[redacted]");
  return out.length <= MAX_DIAGNOSTIC_CHARS ? out : out.slice(0, MAX_DIAGNOSTIC_CHARS);
}

export async function runProcess(options: ProcessRunOptions): Promise<ProcessRunResult> {
  let child: ReturnType<typeof Bun.spawn>;
  try {
    child = Bun.spawn(options.argv, {
      env: options.env,
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    return {
      kind: "spawn_error",
      detail: sanitizeDiagnostic(msg, options.redactValues),
    };
  }

  const stdout = startCappedRead(
    child.stdout as ReadableStream<Uint8Array> | null,
    options.outputCapBytes,
  );
  const stderr = startCappedRead(
    child.stderr as ReadableStream<Uint8Array> | null,
    options.outputCapBytes,
  );

  // Whichever stream exceeds the cap first kills the child and closes both pipes.
  void Promise.race([stdout.oversize, stderr.oversize]).then(() => {
    killProcess(child);
    void stdout.cancel();
    void stderr.cancel();
  });

  const work = (async (): Promise<
    { kind: "size" } | { kind: "exit"; code: number; stdout: string; stderr: string }
  > => {
    const [out, err] = await Promise.all([stdout.read, stderr.read]);
    if (out.oversize || err.oversize) {
      killProcess(child);
      await reapProcess(child);
      return { kind: "size" };
    }
    const code = await child.exited;
    return { kind: "exit", code, stdout: out.text, stderr: err.text };
  })();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<typeof DEADLINE>((resolve) => {
    timer = setTimeout(() => resolve(DEADLINE), options.timeoutMs);
  });

  let outcome: Awaited<typeof work> | typeof DEADLINE;
  try {
    outcome = await Promise.race([work, deadline]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }

  if (outcome === DEADLINE) {
    killProcess(child);
    await Promise.all([stdout.cancel(), stderr.cancel()]);
    await reapProcess(child);
    return {
      kind: "timeout",
      detail: `no answer within ${options.timeoutMs}ms`,
    };
  }

  if (outcome.kind === "size") {
    return {
      kind: "size",
      detail: `output exceeded the ${options.outputCapBytes}-byte cap`,
    };
  }

  return outcome;
}
