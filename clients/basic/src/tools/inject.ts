import { assertValidField, assertValidInjectEnvVar } from "../api";
import { Tool } from ".";

interface InjectInput {
  key: string;
  envVar: string;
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
 * Runs a local command with a secret injected into its environment and redacts
 * the secret from output.
 *
 * The server has already gated `inject=1` and `allowed_bins`; this tool only
 * spawns. The child environment is a whitelist (PATH, HOME, envVar) — the
 * gateway's own environment is never spread in — so gateway credentials
 * cannot be exfiltrated by a command like `sh -c 'echo $TOKEN'`.
 */
export class InjectSecretTool extends Tool {
  name = "inject_secret";
  description =
    "Execute a command with a secret injected into an environment variable; redacts the secret from stdout/stderr. " +
    "Args are passed to the process directly — no shell, so $VAR does not expand; " +
    'use the binary\'s own env expansion instead, e.g. curl --variable %MY_TOKEN --expand-header "X-Api-Key: {{MY_TOKEN}}" (the envVar must be an identifier; loader, shell, interpreter and proxy names such as LD_*, PATH or NODE_OPTIONS are refused)';
  inputSchema = {
    type: "object",
    properties: {
      key: {
        type: "string",
        description: "Key of the secret to inject",
      },
      envVar: {
        type: "string",
        description: "Environment variable name to set for the child process",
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
          'Field of a typed secret to inject (e.g. "username" of a login). Required for ' +
          "login/card secrets; omit for text/note. The revealed field value is redacted from output.",
      },
    },
    required: ["key", "envVar", "command"],
  };

  async execute(input: unknown) {
    const { key, envVar, command, args = [], cwd, field } = input as Partial<InjectInput>;
    if (!key) throw new Error("key is required");
    if (!envVar) throw new Error("envVar is required");
    if (!command) throw new Error("command is required");
    // Checked here as well as in `TcpApi.getForInject`: a custom `Api` must not
    // be able to reach `Bun.spawn` with a name the Hub would refuse.
    assertValidInjectEnvVar(envVar);
    if (field !== undefined) assertValidField(field);

    const secret = await this.api.getForInject(key, envVar, command, args, field);

    const childEnv: Record<string, string> = {};
    if (process.env.PATH !== undefined) childEnv.PATH = process.env.PATH;
    if (process.env.HOME !== undefined) childEnv.HOME = process.env.HOME;
    childEnv[envVar] = secret;

    const proc = Bun.spawn([command, ...args], {
      cwd,
      env: childEnv,
      stdout: "pipe",
      stderr: "pipe",
    });

    // Read a little past the cap so a secret straddling the 1 MiB boundary is
    // still fully present when redaction runs (redact-then-truncate).
    const readLimit = MAX_OUTPUT_BYTES + Buffer.byteLength(secret, "utf8");
    const [stdout, stderr, exitCode] = await Promise.all([
      readCapped(proc.stdout, readLimit),
      readCapped(proc.stderr, readLimit),
      proc.exited,
    ]);

    return {
      exitCode,
      stdout: this.finalizeOutput(stdout, secret),
      stderr: this.finalizeOutput(stderr, secret),
    };
  }

  private finalizeOutput(output: CappedOutput, secret: string): string {
    const redacted = this.redactSecret(output.text, secret);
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
