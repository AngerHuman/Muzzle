import { MAX_INJECT_ENV_FIELDS } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsArrayOf,
  IsNotEmpty,
  IsObject,
  IsOptional,
  IsString,
  JsonSchema,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { type Api, isWaitingHumanResult } from "../api";
import { Tool } from ".";
import {
  claimOperationOnce,
  INLINE_APPROVAL_WAIT_MS,
  type InlineWaitOptions,
  type OperationContinuation,
  OperationContinuationError,
  operationConsumedResult,
  operationTerminalResult,
  readSecretInjectClaim,
  waitInlineForOperation,
} from "./operations";

interface InjectInput {
  key: string;
  /** env var name -> secret field, e.g. `{ USER: "username", PASS: "password" }`. */
  env: Record<string, string>;
  command: string;
  args?: string[];
  cwd?: string;
}

const KEY_REQUIRED_MESSAGE = "key is required";
const COMMAND_REQUIRED_MESSAGE = "command is required";
const ENV_MESSAGE = "env is required: an object mapping env var names to secret fields";
const ARGS_MESSAGE = "args must be an array of strings";
const CWD_MESSAGE = "cwd must be a string";

/**
 * The `inject_secret` tool input (AGENTS.md: tool input validation goes through
 * @muzzle/validator). Field order is the historical check order (key, command,
 * env); presence only — the Hub owns the env-name policy, the field names and
 * the map limit, and nothing is spawned until it answers. Exported for the
 * catalog parity tests (catalog.test.ts). The advertised inputSchema is
 * DERIVED from this DTO (CR16-12: Dto.toJsonSchema); the `@JsonSchema`
 * metadata carries the agent-facing descriptions and the one intentionally
 * open map (env).
 */
@JsonSchema({
  fields: {
    key: { description: "Key of the secret to inject" },
    env: {
      additionalProperties: { type: "string" },
      description:
        'Map of environment variable name to secret field, e.g. {USER: "username", PASS: "password"}. ' +
        `All entries are revealed from the same secret in one atomic call; at most ${MAX_INJECT_ENV_FIELDS} entries.`,
    },
    command: { description: "Executable or command name to run" },
    args: { description: "Arguments to pass to the command" },
    cwd: { description: "Optional working directory" },
  },
  note: "Strict DTO, with one open map: env accepts arbitrary string values (the Hub owns the env-name policy, the field names and the MAX_INJECT_ENV_FIELDS map limit; nothing is spawned until it answers). 0.10.0 PR 2: an approval-gated secret answers waiting_human with an operationId — the tool stores the NON-SECRET continuation context (command/args/cwd/env field mapping) in the module-level PendingContinuationMap and waits briefly inline; a missing map entry at claim time fails closed with continuation_lost WITHOUT claiming (spawn params are never reconstructed from Hub details_json).",
})
export class InjectInputDto extends Validator implements InjectInput {
  @IsNotEmpty(KEY_REQUIRED_MESSAGE)
  @IsString(KEY_REQUIRED_MESSAGE)
  key: string;

  @IsNotEmpty(COMMAND_REQUIRED_MESSAGE)
  @IsString(COMMAND_REQUIRED_MESSAGE)
  command: string;

  @IsObject(ENV_MESSAGE)
  env: Record<string, string>;

  @IsArrayOf("string", ARGS_MESSAGE)
  @IsOptional()
  args?: string[];

  @IsString(CWD_MESSAGE)
  @IsOptional()
  cwd?: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

/** Per-stream cap on child output returned to the agent. */
const MAX_OUTPUT_BYTES = 1024 * 1024;
const TRUNCATION_MARKER = `\n…[output truncated at ${MAX_OUTPUT_BYTES} bytes]`;
/**
 * T21: the grace between SIGTERM and SIGKILL when an aborted spawn refuses
 * to die. The timer is unref'd — it must never keep the process alive.
 */
const ABORT_KILL_GRACE_MS = 2_000;

// --- the pending-continuation map (0.10.0 PR 2) -----------------------------------

/**
 * The NON-SECRET continuation context of one approval-gated `secret.inject`
 * operation: the local spawn params the Hub can never know. Keyed by
 * operationId, in-memory only, and deliberately value-free — the env map
 * names secret FIELDS, never values. A missing entry at claim time fails
 * closed with `continuation_lost` WITHOUT claiming; the spawn params are
 * never reconstructed from the Hub's details_json.
 */
export interface InjectContinuationContext {
  command: string;
  args: string[];
  cwd?: string;
  /** env var name -> secret field (names only, never values). */
  env: Record<string, string>;
}

/** Bounded cap so abandoned operations cannot grow the map without limit. */
const MAX_PENDING_CONTINUATIONS = 100;

/**
 * The module-level PendingContinuationMap (0.10.0 PR 2). Exported as the test
 * seam (clear it between tests); production code goes through the helpers
 * below and the tool's continuation hooks.
 */
export const pendingInjectContinuations = new Map<string, InjectContinuationContext>();

/** Remembers one operation's continuation context (FIFO eviction at the cap). */
function rememberInjectContinuation(operationId: string, context: InjectContinuationContext): void {
  // The evicted operation fails closed with continuation_lost at claim time
  // rather than burning the one-shot claim on reconstructed params.
  if (pendingInjectContinuations.size >= MAX_PENDING_CONTINUATIONS) {
    const oldest = pendingInjectContinuations.keys().next().value;
    if (oldest !== undefined) pendingInjectContinuations.delete(oldest);
  }
  pendingInjectContinuations.set(operationId, context);
}

/** Drops one operation's continuation context (claimed or abandoned). */
function forgetInjectContinuation(operationId: string): void {
  pendingInjectContinuations.delete(operationId);
}

const CONTINUATION_LOST_MESSAGE =
  "The local continuation context for this operation is gone (client restart or eviction); " +
  "the operation was NOT claimed. Call inject_secret again to create a fresh request.";

interface CappedOutput {
  text: string;
  truncated: boolean;
}

/**
 * Runs a local command with several fields of one secret injected into its
 * environment and redacts the sensitive ones from output.
 *
 * `env` maps each environment variable to a secret field (a login's `username`
 * and `password`, a card's `number`, a text secret's `value`); the Hub reveals
 * them in one atomic op, so a missing, denied or empty field means no child is
 * spawned at all.
 *
 * The server has already gated `inject=1`, `allowed_bins`, the env names and
 * the map size; this tool only spawns. The child environment is a whitelist
 * (PATH, HOME, the mapped vars) — the gateway's own environment is never spread
 * in — so gateway credentials cannot be exfiltrated by a command like
 * `sh -c 'echo $TOKEN'`. Redaction covers only the Hub-reported sensitive
 * fields (password, totp, card number, code): a username or a card brand the
 * agent is meant to use stays readable.
 */
export class InjectSecretTool extends Tool {
  name = "inject_secret";
  override readonly annotations = {
    title: "Run command with secret env",
    readOnlyHint: false,
    destructiveHint: false,
    // 0.10.0 PR 2: an approval-gated secret makes the tool wait for a human
    // decision and consume a one-shot operation at claim time — repeated
    // calls are NOT idempotent (each creates its own operation).
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Execute a command with fields of ONE secret injected into environment variables, redacting the sensitive fields from stdout/stderr. " +
    "Args are passed to the process directly — no shell, so $VAR does not expand; " +
    'use the binary\'s own env expansion instead, e.g. curl --variable %MY_TOKEN --expand-header "X-Api-Key: {{MY_TOKEN}}" (env names must be identifiers; loader, shell, interpreter and proxy names such as LD_*, PATH or NODE_OPTIONS are refused). ' +
    "If the secret requires human approval, the tool waits briefly for a decision; when none " +
    "arrives it returns a structured waiting_human result with the operationId — poll " +
    "wait_for_operation with it to run the command once approved.";
  // The advertised schema is DERIVED from the DTO above (CR16-12:
  // Dto.toJsonSchema); the DTO remains the validation boundary. The env map
  // stays an open string map by design (see the @JsonSchema note on
  // InjectInputDto).
  inputSchema = InjectInputDto.toJsonSchema();

  /** The inline approval-wait budget (default ~5 s; test seam overrides it). */
  private readonly inlineWaitMs: number;

  constructor(api: Api, options: InlineWaitOptions = {}) {
    super(api);
    this.inlineWaitMs = options.inlineWaitMs ?? INLINE_APPROVAL_WAIT_MS;
  }

  /**
   * The `secret.inject` continuation registered in the
   * OperationContinuationRegistry (0.10.0 PR 2): the wait_for_operation ready
   * path claims the operation and this adapter spawns the command locally
   * with the revealed values. `beforeClaim` fails closed with
   * `continuation_lost` WHEN the PendingContinuationMap entry is missing —
   * the one-shot operation is NOT claimed and the spawn params are never
   * reconstructed from the Hub's details_json.
   */
  readonly continuation: OperationContinuation = {
    kind: "secret.inject",
    beforeClaim: async (ctx) => {
      // T21: an aborted call fails closed BEFORE the claim — the one-shot
      // operation is not burned and no op frame is sent.
      if (ctx.signal?.aborted === true) {
        throw new OperationContinuationError(
          "inject_aborted",
          "muzzle: inject_secret aborted before the claim",
        );
      }
      if (!pendingInjectContinuations.has(ctx.operationId)) {
        throw new OperationContinuationError("continuation_lost", CONTINUATION_LOST_MESSAGE);
      }
    },
    afterClaim: async (ctx) => {
      const claim = readSecretInjectClaim(ctx.claim);
      const context = pendingInjectContinuations.get(ctx.operationId);
      if (context === undefined) {
        // beforeClaim guaranteed presence; a race here still fails closed
        // rather than spawning with reconstructed params.
        throw new OperationContinuationError("continuation_lost", CONTINUATION_LOST_MESSAGE);
      }
      forgetInjectContinuation(ctx.operationId);
      return await this.spawnWithValues(context, claim.values, claim.sensitiveFields, ctx.signal);
    },
  };

  async execute(input: unknown, signal?: AbortSignal) {
    const validated = InjectInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { key, env, command, args = [], cwd } = validated.value;
    // Presence only: the Hub owns the env-name policy, the field names and the
    // map limit, and nothing is spawned until it answers.

    const result = await this.api.getForInject(key, env, command, args, signal);
    if (isWaitingHumanResult(result)) {
      // Approval-gated secret (0.10.0 PR 2): remember the NON-SECRET
      // continuation context keyed by operationId, then a short abortable
      // inline wait over operations.wait slices.
      rememberInjectContinuation(result.operationId, {
        command,
        args,
        ...(cwd !== undefined ? { cwd } : {}),
        env,
      });
      const waited = await waitInlineForOperation(this.api, result.operationId, {
        totalMs: this.inlineWaitMs,
        signal,
      });
      if (waited.outcome === "still_waiting") {
        // The map entry stays: a later wait_for_operation claims through the
        // registered continuation above.
        return {
          status: "waiting_human",
          operationId: result.operationId,
          expiresAt: result.expiresAt,
          summary: result.summary,
        };
      }
      if (waited.outcome === "consumed" || waited.outcome === "terminal") {
        // The operation will never be claimed by this client: drop the context.
        forgetInjectContinuation(result.operationId);
        return waited.outcome === "consumed"
          ? operationConsumedResult(waited.snapshot)
          : operationTerminalResult(waited.snapshot);
      }
      // Ready inside the window: claim and spawn seamlessly.
      return await this.claimAndSpawn(result.operationId, signal);
    }
    // Sync fast-path unchanged.
    return await this.spawnWithValues(
      { command, args, ...(cwd !== undefined ? { cwd } : {}), env },
      result.values,
      result.sensitiveFields,
      signal,
    );
  }

  /**
   * The claim half of the approval-gated inject flow (0.10.0 PR 2). The
   * PendingContinuationMap entry MUST exist: a missing entry fails closed
   * with `continuation_lost` WITHOUT calling operations.claim (the one-shot
   * operation is not burned).
   */
  private async claimAndSpawn(operationId: string, signal?: AbortSignal): Promise<unknown> {
    // T21: an aborted call fails closed BEFORE the claim — no op frame is
    // sent and the one-shot operation is not burned.
    if (signal?.aborted === true) {
      throw new Error("muzzle: inject_secret aborted before the claim");
    }
    const context = pendingInjectContinuations.get(operationId);
    if (context === undefined) {
      return {
        status: "error",
        code: "continuation_lost",
        operationId,
        message: CONTINUATION_LOST_MESSAGE,
      };
    }
    const claimed = await claimOperationOnce(this.api, operationId, signal);
    if (claimed.outcome === "error") {
      // The claim failed (review S4): after a ready snapshot the state
      // machine only moves ready -> consumed/terminal, so this operation will
      // never be claimed through this path — drop the context so no dead
      // entry lingers in the PendingContinuationMap. (A transport failure
      // propagates from claimOperationOnce instead and keeps the entry: the
      // consume may not have applied and a retry can still claim.)
      forgetInjectContinuation(operationId);
      return claimed.result;
    }
    const claim = readSecretInjectClaim(claimed.claim);
    forgetInjectContinuation(operationId);
    return await this.spawnWithValues(context, claim.values, claim.sensitiveFields, signal);
  }

  /**
   * Spawns the command with the revealed values injected into its environment
   * and redacts the sensitive ones from the output. `context` carries only
   * non-secret spawn params (command/args/cwd and the env field mapping).
   *
   * T21 cancellation: a pre-aborted signal never spawns (no child process at
   * all); an abort during the run SIGTERMs the child's whole process group,
   * escalates to SIGKILL after a short unref'd grace period, and the call
   * settles only after the child has exited.
   */
  private async spawnWithValues(
    context: InjectContinuationContext,
    values: Record<string, string>,
    sensitiveFields: string[],
    signal?: AbortSignal,
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    // T21: fail closed before any spawn side effect.
    if (signal?.aborted === true) {
      throw new Error("muzzle: inject_secret aborted before spawn");
    }
    const { command, args, cwd, env } = context;
    const childEnv: Record<string, string> = {};
    if (process.env.PATH !== undefined) childEnv.PATH = process.env.PATH;
    if (process.env.HOME !== undefined) childEnv.HOME = process.env.HOME;
    for (const [name, field] of Object.entries(env)) {
      const value = values[field];
      // The Api layer already validated presence; this is a belt-and-braces
      // guard so a custom Api cannot hand `Bun.spawn` an undefined env value.
      if (typeof value !== "string") {
        throw new Error("muzzle: secrets.inject returned a malformed result");
      }
      childEnv[name] = value;
    }

    // Redact the Hub-marked sensitive fields only; everything else the agent
    // asked for is there to be read.
    const sensitive = new Set(sensitiveFields);
    const secretValues = Object.entries(values)
      .filter(([field]) => sensitive.has(field))
      .map(([, value]) => value);

    // T21: the child runs in its OWN process group (detached → setsid), so an
    // abort can signal the WHOLE group — a command that spawned grandchildren
    // cannot leak them past the cancellation.
    const proc = Bun.spawn([command, ...args], {
      cwd,
      env: childEnv,
      stdout: "pipe",
      stderr: "pipe",
      detached: true,
    });

    // T21: on abort, SIGTERM the whole process group first, then SIGKILL
    // after the grace period. The negative pid targets the child's process
    // group; the direct-child kill is the fallback when the group is already
    // gone (or the platform has no group kill).
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    const signalGroup = (sig: "SIGTERM" | "SIGKILL"): void => {
      try {
        process.kill(-proc.pid, sig);
      } catch {
        try {
          proc.kill(sig);
        } catch {
          // The child already exited; nothing left to signal.
        }
      }
    };
    const onAbort = (): void => {
      signalGroup("SIGTERM");
      killTimer = setTimeout(() => signalGroup("SIGKILL"), ABORT_KILL_GRACE_MS);
      killTimer.unref?.();
    };
    if (signal !== undefined) {
      signal.addEventListener("abort", onAbort, { once: true });
      // Close the window between the pre-check and the listener.
      if (signal.aborted) onAbort();
    }

    try {
      // Read a little past the cap so a secret straddling the 1 MiB boundary
      // is still fully present when redaction runs (redact-then-truncate).
      const readLimit =
        MAX_OUTPUT_BYTES +
        secretValues.reduce((sum, value) => sum + Buffer.byteLength(value, "utf8"), 0);
      const [stdout, stderr, exitCode] = await Promise.all([
        readCapped(proc.stdout, readLimit),
        readCapped(proc.stderr, readLimit),
        proc.exited,
      ]);
      // T21: an aborted run settles ONLY after the child exited (the reads
      // above drain the pipes to EOF) and answers the abort, never the output.
      // Truthy read, never `=== true`: the pre-spawn check above already
      // narrowed the readonly `aborted` flag for the rest of the call.
      if (signal?.aborted) {
        throw new Error("muzzle: inject_secret aborted");
      }
      return {
        exitCode,
        stdout: this.finalizeOutput(stdout, secretValues),
        stderr: this.finalizeOutput(stderr, secretValues),
      };
    } finally {
      signal?.removeEventListener("abort", onAbort);
      if (killTimer !== undefined) clearTimeout(killTimer);
    }
  }

  private finalizeOutput(output: CappedOutput, secrets: readonly string[]): string {
    const redacted = this.redactSecrets(output.text, secrets);
    // Redaction can shorten the text (the secret becomes "[REDACTED]"), so the
    // cap is checked on the redacted text, never on the raw bytes: a secret
    // straddling the boundary is redacted first, then the result is truncated.
    if (Buffer.byteLength(redacted, "utf8") <= MAX_OUTPUT_BYTES) return redacted;
    return `${truncateUtf8(redacted, MAX_OUTPUT_BYTES)}${TRUNCATION_MARKER}`;
  }
}

async function readCapped(
  stream: ReadableStream<Uint8Array> | undefined,
  byteLimit: number,
): Promise<CappedOutput> {
  if (!stream) return { text: "", truncated: false };

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  let truncated = false;

  // Past the cap the remainder is drained and discarded rather than cancelled:
  // a cancelled pipe sends SIGPIPE to the child and turns its exit code into
  // noise. Memory stays bounded either way.
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    if (truncated) continue;

    if (bytes + value.length > byteLimit) {
      const keep = byteLimit - bytes;
      if (keep > 0) chunks.push(value.subarray(0, keep));
      bytes = byteLimit;
      truncated = true;
      continue;
    }

    chunks.push(value);
    bytes += value.length;
  }

  const text = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString("utf8");
  return { text, truncated };
}

function truncateUtf8(text: string, maxBytes: number): string {
  const buffer = Buffer.from(text, "utf8");
  if (buffer.length <= maxBytes) return text;
  return buffer.subarray(0, maxBytes).toString("utf8");
}
