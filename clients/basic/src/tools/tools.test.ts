import { describe, expect, test } from "bun:test";
import type { SudoRequestResult, SudoStatusResult } from "@muzzle/protocol/sudo";
import { SENSITIVE_FIELD_NAMES_BY_TYPE, type SecretType } from "@muzzle/protocol/vocabulary";
import { Api, type InjectEnvResult, type SecretSummaryList } from "../api";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";

class MockApi extends Api {
  readonly secrets: Record<string, { type: SecretType; fields: Record<string, string> }> = {
    my_token: { type: "text", fields: { value: "top-secret-xyz" } },
    site_login: {
      type: "login",
      fields: {
        username: "alice@example.com",
        password: "login-pw-value",
        totp: "totp-code-123456",
      },
    },
    site_card: {
      type: "card",
      fields: {
        number: "4111-1111-1111-1111",
        code: "card-cvv-321",
        expMonth: "05",
        expYear: "2031",
        brand: "Visa",
        cardholderName: "Alice Example",
      },
    },
  };
  lastInjectField: string | undefined;
  injectCalls = 0;
  injectManyCalls = 0;
  lastInjectEnv: Record<string, string> | undefined;
  /** When true, getForInjectMany reports every field sensitive (the fail-closed shape the Api layer produces when the Hub omits the metadata). */
  failClosedSensitive = false;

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

  private recordFor(key: string): { type: SecretType; fields: Record<string, string> } {
    const entry = this.secrets[key];
    if (entry === undefined) throw new Error(`muzzle: not_found: Secret not found.`);
    return entry;
  }

  async get(key: string, field?: string): Promise<string> {
    const { fields } = this.recordFor(key);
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
      secrets: Object.entries(this.secrets).map(([key, { type, fields }]) => ({
        key,
        type,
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

  async getForInjectMany(
    key: string,
    env: Record<string, string>,
    _command: string,
    _args?: string[],
  ): Promise<InjectEnvResult> {
    this.injectManyCalls += 1;
    this.lastInjectEnv = env;
    const { type, fields } = this.recordFor(key);
    const requested = [...new Set(Object.values(env))];
    const values: Record<string, string> = {};
    for (const name of requested) {
      const value = fields[name];
      if (value === undefined) throw new Error(`muzzle: bad_request: field "${name}" not present.`);
      values[name] = value;
    }
    // Mirror the Hub: sensitivity comes from the type vocabulary, never from
    // the request; foreign fields fail closed as sensitive.
    const vocabulary = SENSITIVE_FIELD_NAMES_BY_TYPE[type];
    const sensitiveFields = this.failClosedSensitive
      ? requested
      : requested.filter((name) => vocabulary.includes(name));
    return { values, type, sensitiveFields };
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
    expect(result.total).toBe(3);
    expect(result.truncated).toBe(false);
    const login = result.secrets.find((entry) => entry.key === "site_login");
    expect(login?.type).toBe("login");
    // Presence markers, never sizes or values.
    expect(login?.fields).toEqual({
      username: "<REDACTED>",
      password: "<REDACTED>",
      totp: "<REDACTED>",
    });
    expect(login?.uris).toEqual([{ uri: "https://example.com/login", match: "host" }]);
    expect(login?.modes).toEqual({ plain: true, inject: true, rest: false });
  });

  test("list_secrets surfaces total/truncated so the agent can page honestly", async () => {
    const pagingApi = new MockApi();
    // Simulate a paged server answer: fewer rows than the vault holds.
    pagingApi.list = async () => ({
      secrets: (await MockApi.prototype.list.call(pagingApi)).secrets.slice(0, 1),
      total: 3,
      truncated: true,
    });
    const tool = new ListSecretsTool(pagingApi);
    const result = (await tool.execute()) as SecretSummaryList;
    expect(result.secrets).toHaveLength(1);
    expect(result.total).toBe(3);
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
    // A field the secret does not carry is denied.
    await expect(tool.execute({ key: "site_login", field: "uris" })).rejects.toThrow(
      'field "uris" not present',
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

describe("inject_secret multi-field env form", () => {
  test("one spawn receives both mapped variables; only sensitive values are redacted", async () => {
    const mock = new MockApi();
    const tool = new InjectSecretTool(mock);
    const result = await tool.execute({
      key: "site_login",
      env: { SITE_USER: "username", SITE_PASS: "password" },
      command: "sh",
      args: ["-c", 'printf "%s|%s\\n" "$SITE_USER" "$SITE_PASS"'],
    });

    expect(mock.injectManyCalls).toBe(1);
    expect(mock.injectCalls).toBe(0);
    expect(mock.lastInjectEnv).toEqual({ SITE_USER: "username", SITE_PASS: "password" });
    expect(result.exitCode).toBe(0);
    // username is not sensitive for a login: it stays readable; the password is redacted.
    expect(result.stdout.trim()).toBe("alice@example.com|[REDACTED]");
    expect(result.stdout).not.toContain("login-pw-value");
  });

  test("card fields redact selectively: number/code redacted, expMonth/expYear/brand/cardholderName stay", async () => {
    const tool = new InjectSecretTool(new MockApi());
    const result = await tool.execute({
      key: "site_card",
      env: {
        CARD_NUMBER: "number",
        CARD_CVV: "code",
        CARD_MONTH: "expMonth",
        CARD_YEAR: "expYear",
        CARD_BRAND: "brand",
        CARD_HOLDER: "cardholderName",
      },
      command: "sh",
      args: [
        "-c",
        'printf "%s|%s|%s|%s|%s|%s\\n" "$CARD_NUMBER" "$CARD_CVV" "$CARD_MONTH" "$CARD_YEAR" "$CARD_BRAND" "$CARD_HOLDER"',
      ],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("[REDACTED]|[REDACTED]|05|2031|Visa|Alice Example");
    expect(result.stdout).not.toContain("4111-1111-1111-1111");
    expect(result.stdout).not.toContain("card-cvv-321");
    // The "05" month survives whole — no partial-redaction oracle.
    expect(result.stdout).toContain("|05|");
  });

  test("redaction is longest-first: a sensitive value containing another is redacted whole", async () => {
    const mock = new MockApi();
    // password "login-pw-value" and totp "login-pw-value-123" — the shorter is
    // a prefix of the longer; redacting short-first would leave "-123" behind.
    const login = mock.secrets.site_login;
    if (login) login.fields.totp = "login-pw-value-123";
    const tool = new InjectSecretTool(mock);
    const result = await tool.execute({
      key: "site_login",
      env: { P: "password", T: "totp" },
      command: "sh",
      args: ["-c", 'printf "%s:%s\\n" "$P" "$T"'],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("[REDACTED]:[REDACTED]");
    expect(result.stdout).not.toContain("login-pw-value");
    expect(result.stdout).not.toContain("-123");
  });

  test("a fail-closed sensitivity list redacts every injected value", async () => {
    const mock = new MockApi();
    mock.failClosedSensitive = true;
    const tool = new InjectSecretTool(mock);
    const result = await tool.execute({
      key: "site_login",
      env: { SITE_USER: "username", SITE_PASS: "password" },
      command: "sh",
      args: ["-c", 'printf "%s|%s\\n" "$SITE_USER" "$SITE_PASS"'],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("[REDACTED]|[REDACTED]");
    expect(result.stdout).not.toContain("alice@example.com");
  });

  test("mixed, empty or malformed env forms are refused before any api call or spawn", async () => {
    const probe = new MockApi();
    const tool = new InjectSecretTool(probe);

    await expect(
      tool.execute({
        key: "site_login",
        envVar: "X",
        env: { Y: "password" },
        command: "/nonexistent/muzzle-probe",
      }),
    ).rejects.toThrow("exactly one of envVar or env");
    await expect(
      tool.execute({ key: "site_login", env: { Y: "password" }, field: "password", command: "sh" }),
    ).rejects.toThrow("env cannot be combined");
    await expect(tool.execute({ key: "site_login", command: "sh" })).rejects.toThrow(
      "exactly one of envVar or env",
    );
    await expect(
      tool.execute({ key: "site_login", env: {}, command: "/nonexistent/muzzle-probe" }),
    ).rejects.toThrow("at least one");
    await expect(
      tool.execute({
        key: "site_login",
        env: { LD_PRELOAD: "password" },
        command: "/nonexistent/muzzle-probe",
      }),
    ).rejects.toThrow("not allowed");
    await expect(
      tool.execute({
        key: "site_login",
        env: { OK: "bad field!" },
        command: "/nonexistent/muzzle-probe",
      }),
    ).rejects.toThrow("field name");
    const tooMany = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`V${i}`, "password"]));
    await expect(
      tool.execute({ key: "site_login", env: tooMany, command: "/nonexistent/muzzle-probe" }),
    ).rejects.toThrow("at most 16");

    expect(probe.injectManyCalls).toBe(0);
    expect(probe.injectCalls).toBe(0);
  });

  test("both secrets straddling the 1 MiB boundary are redacted before truncation", async () => {
    const tool = new InjectSecretTool(new MockApi());
    // 1 048 560 bytes of `a`, then both sensitive values, then one byte: each
    // value starts before the cap and ends after it.
    const result = await tool.execute({
      key: "site_login",
      env: { P: "password", T: "totp" },
      command: "sh",
      args: [
        "-c",
        "head -c 1048560 /dev/zero | tr '\\0' 'a'; printf '%s' \"$P\"; printf '%s' \"$T\"; printf 'b'",
      ],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain("login-pw-value");
    expect(result.stdout).not.toContain("totp-code-123456");
    expect(result.stdout).toContain("[output truncated at 1048576 bytes]");
    expect(Buffer.byteLength(result.stdout, "utf8")).toBeLessThan(1_100_000);
  });

  test("an empty value is ignored by redaction and never crashes the spawn path", async () => {
    const mock = new MockApi();
    const loginEmpty = mock.secrets.site_login;
    if (loginEmpty) loginEmpty.fields.totp = "";
    const tool = new InjectSecretTool(mock);
    const result = await tool.execute({
      key: "site_login",
      env: { P: "password", T: "totp" },
      command: "sh",
      args: ["-c", 'printf "[%s][%s]\\n" "$P" "$T"'],
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout.trim()).toBe("[[REDACTED]][]");
  });
});
