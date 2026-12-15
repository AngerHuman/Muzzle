import { describe, expect, test } from "bun:test";
import type { SudoRequestResult, SudoStatusResult } from "@muzzle/protocol/sudo";
import { Api, type SecretSummaryList } from "../api";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";

class MockApi extends Api {
  private readonly secrets: Record<string, Record<string, string>> = {
    my_token: { value: "top-secret-xyz" },
    site_login: { username: "alice@example.com", password: "login-pw-value" },
  };
  lastInjectField: string | undefined;
  injectCalls = 0;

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
        modes: { plain: true, inject: true, rest: false },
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
    _envVar: string,
    _command: string,
    _args?: string[],
    field?: string,
  ): Promise<string> {
    this.injectCalls += 1;
    this.lastInjectField = field;
    return this.get(key, field);
  }

  // The secrets-only tools never call the sudo gate; the stubs exist so
  // MockApi stays a valid `Api`.
  sudoRequest(): Promise<SudoRequestResult> {
    throw new Error("muzzle: sudo_not_wired: MockApi does not serve sudo");
  }

  sudoStatus(): Promise<SudoStatusResult> {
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
    expect(login?.modes).toEqual({ plain: true, inject: true, rest: false });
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
  });

  test("inject_secret passes field through and redacts the field value", async () => {
    const tool = new InjectSecretTool(api);
    const result = await tool.execute({
      key: "site_login",
      field: "username",
      envVar: "SITE_USER",
      command: "sh",
      args: ["-c", "echo user:$SITE_USER"],
    });

    expect(api.lastInjectField).toBe("username");
    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("user:[REDACTED]");
    expect(result.stdout).not.toContain("alice@example.com");
  });

  test("inject_secret injects env var and redacts secret from stdout and stderr", async () => {
    const tool = new InjectSecretTool(api);
    const result = await tool.execute({
      key: "my_token",
      envVar: "INJECTED_VAL",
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
      const result = await tool.execute({
        key: "my_token",
        envVar: "INJECTED_VAL",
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

  test("inject_secret refuses a reserved envVar before the api call and the spawn", async () => {
    const probeApi = new MockApi();
    const tool = new InjectSecretTool(probeApi);

    for (const envVar of ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "NODE_OPTIONS", "1BAD"]) {
      await expect(
        // A missing binary on purpose: a spawn attempt would surface ENOENT
        // instead of the env-name verdict.
        tool.execute({ key: "my_token", envVar, command: "/nonexistent/muzzle-inject-probe" }),
      ).rejects.toThrow("muzzle: envVar");
    }
    expect(probeApi.injectCalls).toBe(0);

    // The guard is precise: a name that only looks loader-ish still injects.
    const result = await tool.execute({
      key: "my_token",
      envVar: "MY_LD_VAR",
      command: "sh",
      args: ["-c", 'printf "%s" "$MY_LD_VAR"'],
    });
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("[REDACTED]");
    expect(probeApi.injectCalls).toBe(1);
  });

  test("inject_secret caps child output at 1 MiB with a marker", async () => {
    const tool = new InjectSecretTool(api);
    const result = await tool.execute({
      key: "my_token",
      envVar: "INJECTED_VAL",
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
    const result = await tool.execute({
      key: "my_token",
      envVar: "INJECTED_VAL",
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
