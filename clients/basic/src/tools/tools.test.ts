import { describe, expect, test } from "bun:test";
import { Api, type SecretSummary } from "../api";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";

class MockApi extends Api {
  private readonly secrets: Record<string, string> = {
    my_token: "top-secret-xyz",
  };

  constructor() {
    super({
      baseUrl: "http://mock",
      tcpPort: 8443,
      clientCert: "mock-cert",
      clientKey: "mock-key",
      serverCert: "mock-server-cert",
    });
  }

  async get(key: string): Promise<string> {
    const value = this.secrets[key];
    if (value === undefined) throw new Error(`muzzle: not_found: Secret not found.`);
    return value;
  }

  async list(): Promise<SecretSummary[]> {
    return Object.keys(this.secrets).map((key) => ({
      key,
      modes: { plain: true, inject: true, rest: false },
    }));
  }

  async getForInject(key: string): Promise<string> {
    return this.get(key);
  }
}

describe("client tools", () => {
  const api = new MockApi();

  test("list_secrets returns keys with modes", async () => {
    const tool = new ListSecretsTool(api);
    expect(await tool.execute()).toEqual([
      { key: "my_token", modes: { plain: true, inject: true, rest: false } },
    ]);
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
