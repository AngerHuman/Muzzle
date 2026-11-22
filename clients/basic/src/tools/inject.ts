import { Tool } from ".";

interface InjectInput {
  key: string;
  envVar: string;
  command: string;
  args?: string[];
  cwd?: string;
}

/**
 * Runs a local command with a secret injected into its environment and redacts the secret from output.
 */
export class InjectSecretTool extends Tool {
  name = "inject_secret";
  description =
    "Execute a command with a secret injected into an environment variable; redacts the secret from stdout/stderr";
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
    },
    required: ["key", "envVar", "command"],
  };

  async execute(input: unknown) {
    const { key, envVar, command, args = [], cwd } = input as Partial<InjectInput>;
    if (!key) throw new Error("key is required");
    if (!envVar) throw new Error("envVar is required");
    if (!command) throw new Error("command is required");

    const secret = await this.api.get(key);
    if (secret === undefined) {
      throw new Error(`Secret "${key}" not found`);
    }

    const proc = Bun.spawn([command, ...args], {
      cwd,
      env: { ...process.env, [envVar]: secret },
      stdout: "pipe",
      stderr: "pipe",
    });

    const [stdoutRaw, stderrRaw, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);

    return {
      exitCode,
      stdout: this.redactSecret(stdoutRaw, secret),
      stderr: this.redactSecret(stderrRaw, secret),
    };
  }
}
