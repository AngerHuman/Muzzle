import { describe, expect, test } from "bun:test";
import { Api } from "../api";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";
import { RestRequestTool } from "./rest";

class MockApi extends Api {
  private readonly secrets: Record<string, string> = {
    my_token: "top-secret-xyz",
  };

  constructor() {
    super({ baseUrl: "http://mock", token: "mock-token" });
  }

  async get(key: string): Promise<string | undefined> {
    return this.secrets[key];
  }

  async list(): Promise<string[]> {
    return Object.keys(this.secrets);
  }
}

describe("client tools", () => {
  const api = new MockApi();

  test("list_secrets returns keys", async () => {
    const tool = new ListSecretsTool(api);
    expect(await tool.execute()).toEqual(["my_token"]);
  });

  test("get_plain_secret returns value", async () => {
    const tool = new GetPlainSecretTool(api);
    expect(await tool.execute({ key: "my_token" })).toBe("top-secret-xyz");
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

  test("rest_request substitutes {{SECRET}} and redacts echoed secret", async () => {
    const originalFetch = globalThis.fetch;
    let capturedAuth: string | null | undefined;
    let capturedUrl = "";

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedAuth = new Headers(init?.headers).get("Authorization");
      return new Response("echo: top-secret-xyz", { status: 200, statusText: "OK" });
    }) as typeof fetch;

    try {
      const tool = new RestRequestTool(api);
      const result = await tool.execute({
        key: "my_token",
        url: "https://example.local/api?k={{SECRET}}",
        headers: { Authorization: "Bearer {{SECRET}}" },
      });

      expect(capturedUrl).toBe("https://example.local/api?k=top-secret-xyz");
      expect(capturedAuth).toBe("Bearer top-secret-xyz");
      expect(result.status).toBe(200);
      expect(result.body).toBe("echo: [REDACTED]");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
