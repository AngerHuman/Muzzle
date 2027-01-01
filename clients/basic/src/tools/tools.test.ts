import { describe, expect, test } from "bun:test";
import type { SudoRequestResult } from "@muzzle/protocol/sudo";
import { MAX_LIST_ENTRIES } from "@muzzle/protocol/vocabulary";
import { Api, type InjectResult, type SecretSummaryList } from "../api";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";

class MockApi extends Api {
  private readonly secrets: Record<string, Record<string, string>> = {
    my_token: { value: "top-secret-xyz" },
    site_login: { username: "alice@example.com", password: "login-pw-value" },
  };
  lastInjectEnv: Record<string, string> | undefined;

  constructor() {
    super({
      baseUrl: "http://mock",
      tcpPort: 8443,
      clientCert: "mock-cert",
      clientKey: "mock-key",
      serverCert: "mock-server-cert",
      serverCerts: ["mock-server-cert"],
      exclaveId: "ex_test",
      execdSocketPath: "/run/muzzle/exec.sock",
      execdVersionAllowed: "*",
      version: "0.2.0",
    });
  }

  async get(key: string, field?: string): Promise<string> {
    const fields = this.secrets[key];
    if (fields === undefined) throw new Error(`muzzle: not_found: Secret not found.`);
    // Mirror the server: multi-field types (login) have no implicit field.
    const name = field ?? (fields.password !== undefined ? undefined : "value");
    if (name === undefined) {
      throw new Error('muzzle: bad_request: this secret type requires an explicit "field".');
    }
    const value = fields[name];
    if (value === undefined) throw new Error(`muzzle: bad_request: field "${name}" not present.`);
    return value;
  }

  async list(_paging?: { limit?: number; offset?: number }): Promise<SecretSummaryList> {
    return {
      secrets: Object.entries(this.secrets).map(([key, fields]) => ({
        key,
        type: key === "site_login" ? "login" : "text",
        modes: { plain: true, inject: true, browser: false },
        fields: Object.fromEntries(
          Object.entries(fields).map(([name, value]) => [
            name,
            value === "" ? "EMPTY" : "<REDACTED>",
          ]),
        ),
        ...(key === "site_login"
          ? { uris: [{ uri: "https://example.com/login", match: "host" }] }
          : {}),
      })),
      total: Object.keys(this.secrets).length,
      truncated: false,
    };
  }

  async getForInject(
    key: string,
    env: Record<string, string>,
    _command: string,
    _args?: string[],
  ): Promise<InjectResult> {
    this.lastInjectEnv = env;
    const fields = this.secrets[key];
    if (fields === undefined) throw new Error(`muzzle: not_found: Secret not found.`);
    const values: Record<string, string> = {};
    for (const field of Object.values(env)) {
      const value = fields[field];
      if (value === undefined) {
        throw new Error(`muzzle: bad_request: field "${field}" not present.`);
      }
      values[field] = value;
    }
    // Mirror the Hub: a login's password is sensitive, a text value is, a
    // username is not.
    const sensitive = key === "site_login" ? ["password"] : ["value"];
    return { values, sensitiveFields: sensitive.filter((field) => field in values) };
  }

  // The secrets-only tools never call the browser ops; the stubs exist so
  // MockApi stays a valid `Api`.
  async browserOpen(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserNavigate(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserReload(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserSnapshot(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserAct(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserFillSecret(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserScreenshot(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserDownloads(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserDownloadSave(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserClose(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserProfilesList(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserProfileDelete(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  async browserRequestTakeover(): Promise<never> {
    throw new Error("muzzle: not wired");
  }

  // The secrets-only tools never call the sudo gate; the stubs exist so
  // MockApi stays a valid `Api`.
  sudoRequest(): Promise<SudoRequestResult> {
    throw new Error("muzzle: sudo_not_wired: MockApi does not serve sudo");
  }

  sudoReport(): Promise<void> {
    throw new Error("muzzle: sudo_not_wired: MockApi does not serve sudo");
  }

  onSudoRevoke(): () => void {
    throw new Error("muzzle: sudo_not_wired: MockApi does not serve sudo");
  }

  sudoEnabled(): boolean {
    return false;
  }

  waitForReady(): Promise<boolean> {
    return Promise.resolve(true);
  }

  // The secrets-only tools never call the operations plane; the stubs exist
  // so MockApi stays a valid `Api`.
  operationGet(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  operationWait(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  operationClaim(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  operationCancel(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
}

/** The sync inject outcome shape the tests assert on (execute returns a union). */
interface InjectRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/** Runs inject_secret and narrows the sync fast-path outcome for assertions. */
async function runInject(tool: InjectSecretTool, input: unknown): Promise<InjectRunResult> {
  return (await tool.execute(input)) as InjectRunResult;
}

describe("client tools", () => {
  const api = new MockApi();

  test("list_secrets returns the paging envelope with keys, modes and type metadata", async () => {
    const tool = new ListSecretsTool(api);
    const result = (await tool.execute()) as SecretSummaryList;
    expect(result.total).toBe(2);
    expect(result.truncated).toBe(false);
    const login = result.secrets.find((entry) => entry.key === "site_login");
    expect(login?.type).toBe("login");
    // Presence markers, never sizes or values.
    expect(login?.fields).toEqual({ username: "<REDACTED>", password: "<REDACTED>" });
    expect(login?.uris).toEqual([{ uri: "https://example.com/login", match: "host" }]);
    expect(login?.modes).toEqual({ plain: true, inject: true, browser: false });
  });

  test("list_secrets surfaces total/truncated so the agent can page honestly", async () => {
    const pagingApi = new MockApi();
    // Simulate a paged server answer: fewer rows than the vault holds.
    pagingApi.list = async () => ({
      secrets: (await MockApi.prototype.list.call(pagingApi)).secrets.slice(0, 1),
      total: 2,
      truncated: true,
    });
    const tool = new ListSecretsTool(pagingApi);
    const result = (await tool.execute()) as SecretSummaryList;
    expect(result.secrets).toHaveLength(1);
    expect(result.total).toBe(2);
    expect(result.truncated).toBe(true);
  });

  test("get_plain_secret returns value", async () => {
    const tool = new GetPlainSecretTool(api);
    expect(await tool.execute({ key: "my_token" })).toBe("top-secret-xyz");
  });

  test("get_plain_secret surfaces the server denial verbatim", async () => {
    const tool = new GetPlainSecretTool(api);
    await expect(tool.execute({ key: "missing" })).rejects.toThrow(
      "muzzle: not_found: Secret not found.",
    );
  });

  test("get_plain_secret with field returns that field of a typed secret", async () => {
    const tool = new GetPlainSecretTool(api);
    expect(await tool.execute({ key: "site_login", field: "username" })).toBe("alice@example.com");
    // Multi-field types have no implicit field: the caller names one.
    await expect(tool.execute({ key: "site_login" })).rejects.toThrow("requires an explicit");
    await expect(tool.execute({ key: "site_login", field: "totp" })).rejects.toThrow(
      'field "totp" not present',
    );
  });

  test("get_plain_secret rejects a malformed field before any round-trip", async () => {
    const tool = new GetPlainSecretTool(api);
    await expect(tool.execute({ key: "site_login", field: "bad field!" })).rejects.toThrow(
      "field must be 1–64 chars",
    );
    await expect(tool.execute({ key: "site_login", field: "x".repeat(65) })).rejects.toThrow(
      "field must be 1–64 chars",
    );
    // A non-string field is rejected too (not regex-coerced like the old .test()).
    await expect(
      tool.execute({ key: "site_login", field: 42 as unknown as string }),
    ).rejects.toThrow("muzzle: field must be 1–64 chars");
  });

  test("get_plain_secret rejects a missing, non-string or malformed key before any round-trip", async () => {
    const tool = new GetPlainSecretTool(api);
    await expect(tool.execute({})).rejects.toThrow("key must be 1–128 chars");
    await expect(tool.execute({ key: 42 })).rejects.toThrow("key must be 1–128 chars");
    await expect(tool.execute({ key: "" })).rejects.toThrow("key must be 1–128 chars");
    await expect(tool.execute({ key: "bad key!" })).rejects.toThrow("key must be 1–128 chars");
    await expect(tool.execute({ key: "x".repeat(129) })).rejects.toThrow("key must be 1–128 chars");
    // A non-object input fails at the root.
    await expect(tool.execute("not-an-object")).rejects.toThrow("arguments must be an object");
  });

  test("get_plain_secret rejects unknown keys (strict DTO) before any round-trip", async () => {
    const tool = new GetPlainSecretTool(api);
    // A typo'd field name must fail loudly, not silently reveal the default.
    await expect(tool.execute({ key: "my_token", fiel: "value" })).rejects.toThrow(
      'Unknown key "fiel"',
    );
    await expect(tool.execute({ key: "my_token", extra: 1 })).rejects.toThrow(
      'Unknown key "extra"',
    );
  });

  test("inject_secret sends the env map and leaves a non-sensitive field readable", async () => {
    const tool = new InjectSecretTool(api);
    const result = await runInject(tool, {
      key: "site_login",
      env: { SITE_USER: "username" },
      command: "sh",
      args: ["-c", "echo user:$SITE_USER"],
    });

    expect(api.lastInjectEnv).toEqual({ SITE_USER: "username" });
    expect(result.exitCode).toBe(0);
    // A username is not sensitive: the agent asked for it to use it.
    expect(result.stdout.trim()).toBe("user:alice@example.com");
  });

  test("inject_secret injects a login's username and password and redacts only the password", async () => {
    const tool = new InjectSecretTool(api);
    const result = await runInject(tool, {
      key: "site_login",
      env: { SITE_USER: "username", SITE_PASS: "password" },
      command: "sh",
      args: ["-c", 'printf "%s|%s\\n" "$SITE_USER" "$SITE_PASS"; printf "%s\\n" "$SITE_PASS" >&2'],
    });

    expect(api.lastInjectEnv).toEqual({ SITE_USER: "username", SITE_PASS: "password" });
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("alice@example.com|[REDACTED]");
    expect(result.stderr.trim()).toBe("[REDACTED]");
    expect(result.stdout).not.toContain("login-pw-value");
    expect(result.stderr).not.toContain("login-pw-value");
  });

  test("inject_secret refuses a missing or non-object env before any call", async () => {
    const tool = new InjectSecretTool(api);

    await expect(tool.execute({ key: "my_token", command: "sh" })).rejects.toThrow(
      "env is required",
    );
    await expect(tool.execute({ key: "my_token", env: ["value"], command: "sh" })).rejects.toThrow(
      "env is required",
    );
    await expect(tool.execute({ key: "my_token", env: {}, command: "" })).rejects.toThrow(
      "command is required",
    );
  });

  test("inject_secret input borders: wrong types and malformed args/cwd fail locally with exact messages", async () => {
    const tool = new InjectSecretTool(api);
    const bad = [
      [{ command: "sh", env: { A: "value" } }, "key is required"],
      [{ key: "", command: "sh", env: { A: "value" } }, "key is required"],
      [{ key: 42, command: "sh", env: { A: "value" } }, "key is required"],
      [
        { key: "my_token", env: "USER", command: "sh" },
        "env is required: an object mapping env var names to secret fields",
      ],
      [
        { key: "my_token", env: null, command: "sh" },
        "env is required: an object mapping env var names to secret fields",
      ],
      [
        { key: "my_token", env: { A: "value" }, command: "sh", args: "x" },
        "args must be an array of strings",
      ],
      [
        { key: "my_token", env: { A: "value" }, command: "sh", args: ["ok", 1] },
        "args must be an array of strings",
      ],
      [{ key: "my_token", env: { A: "value" }, command: "sh", cwd: 42 }, "cwd must be a string"],
      // Strict unknown-key policy (F16 matrix): a typo'd key fails loudly.
      [{ key: "my_token", env: { A: "value" }, command: "sh", extra: 1 }, 'Unknown key "extra"'],
      ["not-an-object", "arguments must be an object"],
    ] as const;
    for (const [input, message] of bad) {
      await expect(tool.execute(input)).rejects.toThrow(message);
    }
  });

  test("list_secrets drops non-integer paging values instead of throwing; integers pass through", async () => {
    class RecordingApi extends MockApi {
      lastPaging: { limit?: number; offset?: number } | undefined;
      override async list(paging?: {
        limit?: number;
        offset?: number;
      }): Promise<SecretSummaryList> {
        this.lastPaging = paging;
        return super.list(paging);
      }
    }
    const recording = new RecordingApi();
    const tool = new ListSecretsTool(recording);

    await tool.execute({ limit: 10, offset: 5 });
    expect(recording.lastPaging).toEqual({ limit: 10, offset: 5 });

    for (const input of [
      { limit: 1.5 },
      { limit: "5" },
      { limit: Number.NaN },
      { offset: -0.5 },
      { offset: "0" },
      42,
      null,
      undefined,
    ]) {
      await tool.execute(input);
      expect(recording.lastPaging).toEqual({ limit: undefined, offset: undefined });
    }

    // 0 and negatives are integers: they pass through (the server owns the bounds).
    await tool.execute({ limit: 0, offset: -1 });
    expect(recording.lastPaging).toEqual({ limit: 0, offset: -1 });

    // Out-of-range integers also pass through untouched (F16 matrix): the
    // SERVER clamps limit into 1..MAX_LIST_ENTRIES and offset to >= 0 — the
    // server half of that policy is tested in
    // server/src/features/secrets/service.test.ts ("list paging clamp").
    await tool.execute({ limit: MAX_LIST_ENTRIES + 1000, offset: -3 });
    expect(recording.lastPaging).toEqual({ limit: MAX_LIST_ENTRIES + 1000, offset: -3 });
  });

  test("inject_secret leaves the env-name policy to the Hub (open map exception, F16 matrix)", async () => {
    // The client DTO accepts arbitrary env var names and values; the Hub owns
    // the env-name policy, the field names and the map limit. A weird but
    // harmless name reaches getForInject untouched and still gets redacted.
    const tool = new InjectSecretTool(api);
    const result = await runInject(tool, {
      key: "my_token",
      env: { WEIRD_name_9: "value" },
      command: "sh",
      args: ["-c", 'printf %s "$WEIRD_name_9"'],
    });

    expect(api.lastInjectEnv).toEqual({ WEIRD_name_9: "value" });
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("[REDACTED]");
  });

  test("inject_secret redacts the longest sensitive value first", async () => {
    // A value that contains another must be redacted whole: replacing "pw"
    // first would turn "pw-123" into "[REDACTED]-123".
    class ValuesApi extends MockApi {
      override async getForInject(): Promise<InjectResult> {
        return {
          values: { password: "pw-123", totp: "pw" },
          sensitiveFields: ["password", "totp"],
        };
      }
    }
    const tool = new InjectSecretTool(new ValuesApi());
    const result = await runInject(tool, {
      key: "site_login",
      env: { PASS: "password", TOTP: "totp" },
      command: "sh",
      args: ["-c", 'printf "%s|%s" "$PASS" "$TOTP"'],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("[REDACTED]|[REDACTED]");
  });

  test("inject_secret ignores an empty sensitive value instead of shredding the output", async () => {
    // `replaceAll("")` would splice [REDACTED] between every character, so an
    // empty value must be dropped from the redaction set.
    class EmptyApi extends MockApi {
      override async getForInject(): Promise<InjectResult> {
        return { values: { password: "" }, sensitiveFields: ["password"] };
      }
    }
    const tool = new InjectSecretTool(new EmptyApi());
    const result = await runInject(tool, {
      key: "site_login",
      env: { PASS: "password" },
      command: "sh",
      args: ["-c", "printf hello"],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("hello");
  });

  test("inject_secret injects env var and redacts secret from stdout and stderr", async () => {
    const tool = new InjectSecretTool(api);
    const result = await runInject(tool, {
      key: "my_token",
      env: { INJECTED_VAL: "value" },
      command: "sh",
      args: ["-c", "echo out:$INJECTED_VAL; echo err:$INJECTED_VAL >&2"],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("out:[REDACTED]");
    expect(result.stderr.trim()).toBe("err:[REDACTED]");
  });

  test("inject_secret never leaks the gateway env to the child", async () => {
    const savedToken = process.env.TOKEN;
    const savedBaseUrl = process.env.BASE_URL;
    process.env.TOKEN = "gateway-token-value";
    process.env.BASE_URL = "http://gateway.invalid";

    try {
      const tool = new InjectSecretTool(api);
      const result = await runInject(tool, {
        key: "my_token",
        env: { INJECTED_VAL: "value" },
        command: "sh",
        args: ["-c", "env"],
      });

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain("PATH=");
      expect(result.stdout).not.toContain("gateway-token-value");
      expect(result.stdout).not.toContain("http://gateway.invalid");
      expect(result.stdout).not.toContain("TOKEN=");
      expect(result.stdout).not.toContain("BASE_URL=");
      expect(result.stdout).toContain("INJECTED_VAL=[REDACTED]");
    } finally {
      if (savedToken === undefined) delete process.env.TOKEN;
      else process.env.TOKEN = savedToken;
      if (savedBaseUrl === undefined) delete process.env.BASE_URL;
      else process.env.BASE_URL = savedBaseUrl;
    }
  });

  test("inject_secret caps child output at 1 MiB with a marker", async () => {
    const tool = new InjectSecretTool(api);
    const result = await runInject(tool, {
      key: "my_token",
      env: { INJECTED_VAL: "value" },
      command: "sh",
      args: ["-c", "head -c 1200000 /dev/zero | tr '\\0' 'a'"],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain("[output truncated at 1048576 bytes]");
    expect(Buffer.byteLength(result.stdout, "utf8")).toBeLessThan(1_100_000);
  });

  test("inject_secret redacts a secret straddling the 1 MiB boundary before truncating", async () => {
    const tool = new InjectSecretTool(api);
    // 1 048 570 bytes of `a`, then the secret, then one byte. The secret starts
    // before the 1 MiB cap and ends after it: redaction must run on the full
    // captured window or the raw value would survive in the truncated output.
    const result = await runInject(tool, {
      key: "my_token",
      env: { INJECTED_VAL: "value" },
      command: "sh",
      args: [
        "-c",
        "head -c 1048570 /dev/zero | tr '\\0' 'a'; printf '%s' \"$INJECTED_VAL\"; printf 'b'",
      ],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain("top-secret-xyz");
    expect(result.stdout).toContain("[output truncated at 1048576 bytes]");
    expect(Buffer.byteLength(result.stdout, "utf8")).toBeLessThan(1_100_000);
    expect(result.stdout.startsWith("a".repeat(1024))).toBe(true);
  });
});
