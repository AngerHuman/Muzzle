import { assertValidField, assertValidInjectEnvMap, assertValidInjectEnvVar } from "../api";
import { Tool } from ".";

interface InjectInput {
  key: string;
  /** Legacy single-field form: one env var, one optional field. */
  envVar?: string;
  /** Multi-field form: env var -> secret field, up to 16 entries, one atomic reveal. */
  env?: Record<string, string>;
  command: string;
  args?: string[];
  cwd?: string;
  field?: string;
}

/** Per-stream cap on child output returned to the agent. */
const MAX_OUTPUT_BYTES = 1024 * 1024;
const TRUNCATION_MARKER = `\n…[output truncated at ${MAX_OUTPUT_BYTES} bytes]`;

interface CappedOutput {
  text: string;
  truncated: boolean;
}

/**
 * Runs a local command with secret fields injected into its environment and
 * redacts the sensitive ones from output.
 *
 * Two mutually exclusive input forms: `envVar` (+ optional `field`) reveals
 * one field of the secret into one variable; `env: {VAR: field, …}` reveals
 * several fields of ONE typed secret (login, card, custom) into several
 * variables in a single atomic Hub op — if any field is missing or denied,
 * nothing is revealed and no child is spawned.
 *
 * The server has already gated `inject=1` and `allowed_bins`; this tool only
 * spawns. The child environment is a whitelist (PATH, HOME, the mapped vars) —
 * the gateway's own environment is never spread in — so gateway credentials
 * cannot be exfiltrated by a command like `sh -c 'echo $TOKEN'`. Redaction
 * covers only the Hub-reported sensitive fields (e.g. password, number, code);
 * non-sensitive fields like username or card brand stay readable.
 */
export class InjectSecretTool extends Tool {
  name = "inject_secret";
  description =
    "Execute a command with secret fields injected into environment variables; redacts the sensitive fields from stdout/stderr. " +
    'Two forms: `envVar` (plus optional `field`) injects one field into one variable, or `env` maps several variables to fields of one typed secret (e.g. {USER: "username", PASS: "password"}) in one atomic call — up to 16 entries. ' +
    "Args are passed to the process directly — no shell, so $VAR does not expand; " +
    'use the binary\'s own env expansion instead, e.g. curl --variable %MY_TOKEN --expand-header "X-Api-Key: {{MY_TOKEN}}" (env names must be identifiers; loader, shell, interpreter and proxy names such as LD_*, PATH or NODE_OPTIONS are refused)';
  inputSchema = {
    type: "object",
    properties: {
      key: {
        type: "string",
        description: "Key of the secret to inject",
      },
      envVar: {
        type: "string",
        description:
          "Environment variable name to set for the child process (single-field form; mutually exclusive with env)",
      },
      env: {
        type: "object",
        additionalProperties: { type: "string" },
        description:
          'Multi-field form: map of environment variable name to secret field, e.g. {USER: "username", PASS: "password"}. ' +
          "One atomic reveal of several fields of this secret; mutually exclusive with envVar/field. At most 16 entries.",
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
      field: {
        type: "string",
        description:
          'Field of a typed secret to inject with envVar (e.g. "username" of a login). Required for ' +
          "login/card secrets in the single-field form; omit for text/note and when using env. The revealed field value is redacted from output.",
      },
    },
    required: ["key", "command"],
  };

  async execute(input: unknown) {
    const { key, envVar, env, command, args = [], cwd, field } = input as Partial<InjectInput>;
    if (!key) throw new Error("key is required");
    if (!command) throw new Error("command is required");
    // Exactly one injection form: envVar (legacy) or env (multi-field).
    if ((envVar !== undefined) === (env !== undefined)) {
      throw new Error("muzzle: exactly one of envVar or env is required");
    }
    if (env !== undefined && field !== undefined) {
      throw new Error("muzzle: env cannot be combined with envVar or field");
    }
    // Checked here as well as in `TcpApi`: a custom `Api` must not be able to
    // reach `Bun.spawn` with a name the Hub would refuse.
    if (env !== undefined) {
      assertValidInjectEnvMap(env);
    } else {
      assertValidInjectEnvVar(envVar as string);
      if (field !== undefined) assertValidField(field);
    }

    const childEnv: Record<string, string> = {};
    if (process.env.PATH !== undefined) childEnv.PATH = process.env.PATH;
    if (process.env.HOME !== undefined) childEnv.HOME = process.env.HOME;

    let redactValues: string[];
    if (env !== undefined) {
      const result = await this.api.getForInjectMany(key, env, command, args);
      for (const [name, fieldName] of Object.entries(env)) {
        const value = result.values[fieldName];
        // The Api layer already validated presence; this is a belt-and-braces
        // guard so a custom Api cannot hand `Bun.spawn` an undefined env value.
        if (typeof value !== "string") {
          throw new Error("muzzle: secrets.inject returned a malformed result");
        }
        childEnv[name] = value;
      }
      // Redact only what the Hub marked sensitive; a Hub that omits the
      // metadata fails closed (the Api layer reports every field sensitive).
      const sensitive = new Set(result.sensitiveFields);
      redactValues = Object.entries(result.values)
        .filter(([fieldName]) => sensitive.has(fieldName))
        .map(([, value]) => value);
    } else {
      const secret = await this.api.getForInject(key, envVar as string, command, args, field);
      childEnv[envVar as string] = secret;
      redactValues = [secret];
    }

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
      redactValues.reduce((sum, value) => sum + Buffer.byteLength(value, "utf8"), 0);
    const [stdout, stderr, exitCode] = await Promise.all([
      readCapped(proc.stdout, readLimit),
      readCapped(proc.stderr, readLimit),
      proc.exited,
    ]);

    return {
      exitCode,
      stdout: this.finalizeOutput(stdout, redactValues),
      stderr: this.finalizeOutput(stderr, redactValues),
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
