import { MAX_INJECT_ENV_FIELDS } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsArrayOf,
  IsNotEmpty,
  IsObject,
  IsOptional,
  IsString,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { Tool } from ".";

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
 * the map limit, and nothing is spawned until it answers.
 */
class InjectInputDto extends Validator implements InjectInput {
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
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Execute a command with fields of ONE secret injected into environment variables, redacting the sensitive fields from stdout/stderr. " +
    "Args are passed to the process directly — no shell, so $VAR does not expand; " +
    'use the binary\'s own env expansion instead, e.g. curl --variable %MY_TOKEN --expand-header "X-Api-Key: {{MY_TOKEN}}" (env names must be identifiers; loader, shell, interpreter and proxy names such as LD_*, PATH or NODE_OPTIONS are refused)';
  inputSchema = {
    type: "object",
    properties: {
      key: {
        type: "string",
        description: "Key of the secret to inject",
      },
      env: {
        type: "object",
        additionalProperties: { type: "string" },
        description:
          'Map of environment variable name to secret field, e.g. {USER: "username", PASS: "password"}. ' +
          `All entries are revealed from the same secret in one atomic call; at most ${MAX_INJECT_ENV_FIELDS} entries.`,
      },
      command: {
        type: "string",
        description: "Executable or command name to run",
      },
      args: {
        type: "array",
        items: { type: "string" },
        description: "Arguments to pass to the command",
      },
      cwd: {
        type: "string",
        description: "Optional working directory",
      },
    },
    required: ["key", "env", "command"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = InjectInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { key, env, command, args = [], cwd } = validated.value;
    // Presence only: the Hub owns the env-name policy, the field names and the
    // map limit, and nothing is spawned until it answers.

    const result = await this.api.getForInject(key, env, command, args);

    const childEnv: Record<string, string> = {};
    if (process.env.PATH !== undefined) childEnv.PATH = process.env.PATH;
    if (process.env.HOME !== undefined) childEnv.HOME = process.env.HOME;
    for (const [name, field] of Object.entries(env)) {
      const value = result.values[field];
      // The Api layer already validated presence; this is a belt-and-braces
      // guard so a custom Api cannot hand `Bun.spawn` an undefined env value.
      if (typeof value !== "string") {
        throw new Error("muzzle: secrets.inject returned a malformed result");
      }
      childEnv[name] = value;
    }

    // Redact the Hub-marked sensitive fields only; everything else the agent
    // asked for is there to be read.
    const sensitive = new Set(result.sensitiveFields);
    const secretValues = Object.entries(result.values)
      .filter(([field]) => sensitive.has(field))
      .map(([, value]) => value);

    const proc = Bun.spawn([command, ...args], {
      cwd,
      env: childEnv,
      stdout: "pipe",
      stderr: "pipe",
    });

    // Read a little past the cap so a secret straddling the 1 MiB boundary is
    // still fully present when redaction runs (redact-then-truncate).
    const readLimit =
      MAX_OUTPUT_BYTES +
      secretValues.reduce((sum, value) => sum + Buffer.byteLength(value, "utf8"), 0);
    const [stdout, stderr, exitCode] = await Promise.all([
      readCapped(proc.stdout, readLimit),
      readCapped(proc.stderr, readLimit),
      proc.exited,
    ]);

    return {
      exitCode,
      stdout: this.finalizeOutput(stdout, secretValues),
      stderr: this.finalizeOutput(stderr, secretValues),
    };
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
