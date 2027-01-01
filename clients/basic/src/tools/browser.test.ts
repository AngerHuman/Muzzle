import { describe, expect, test } from "bun:test";
import type { DownloadArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import type {
  OperationClaimResult,
  OperationSnapshot,
  OperationsWaitResult,
} from "@muzzle/protocol/operations";
import { OPS_METHOD_NAMES } from "@muzzle/protocol/vocabulary";
import {
  Api,
  type BrowserActParams,
  type BrowserActResult,
  type BrowserCloseResult,
  type BrowserDownloadSaveParams,
  type BrowserDownloadSaveResult,
  type BrowserFillSecretResult,
  type BrowserNavigateResult,
  type BrowserOpenParams,
  type BrowserOpenResult,
  type BrowserProfilesListResult,
  type BrowserRequestTakeoverResult,
  type BrowserScreenshotResult,
  type BrowserSnapshotResult,
  type InjectResult,
  type SecretSummaryList,
} from "../api";
import { DEST_PATH_MAX_LENGTH } from "../api/download-root";
import { createMcpHandler, type McpResponse } from "../mcp";
import {
  BROWSER_TOOLS,
  BrowserActTool,
  BrowserCloseTool,
  BrowserDownloadSaveTool,
  BrowserDownloadsTool,
  BrowserFillSecretTool,
  BrowserNavigateTool,
  BrowserOpenTool,
  BrowserProfileDeleteTool,
  BrowserProfilesListTool,
  BrowserReloadTool,
  BrowserRequestTakeoverTool,
  BrowserScreenshotTool,
  BrowserSnapshotTool,
  BrowserTool,
  registerBrowserTools,
} from "./browser";
import { OperationContinuationRegistry } from "./operations";

/** A sample download descriptor (navigator file download support). */
const DOWNLOAD_DESCRIPTOR: DownloadArtifactDescriptor = {
  artifactId: "a".repeat(32),
  filename: "report.pdf",
  mimeType: "application/octet-stream",
  byteLength: 5,
  sha256: "b".repeat(64),
  expiresAt: 1_800_000_000_000,
};

/** A recording mock: every browser method logs its args and returns a canned result. */
class MockBrowserApi extends Api {
  readonly calls: { method: string; args: unknown[] }[] = [];
  /** When set, every browser method throws this instead of returning. */
  browserError?: Error;
  /** 0.9.3: when set, browserNavigate answers this instead of the default. */
  navigateResult?: BrowserNavigateResult;
  /** 0.9.19: when set, browserReload answers this instead of the default. */
  reloadResult?: BrowserNavigateResult;
  /** HITP PR 3: when set, browserRequestTakeover answers this instead of the default. */
  takeoverResult?: BrowserRequestTakeoverResult;
  /** HITP PR 3: queued operationWait answers for the takeover tool's inline wait. */
  readonly operationWaitQueue: OperationSnapshot[] = [];
  private lastWaitSnapshot: OperationSnapshot | null = null;
  /** HITP PR 3: the operationClaim answer for the takeover tool. */
  operationClaimResult: OperationClaimResult | null = null;
  /** 0.9.3: when set, browserAct answers this instead of { ok: true }. */
  actResult?: BrowserActResult;
  /** When set, browserNavigate/browserAct answers carry this download descriptor. */
  downloadDescriptor?: DownloadArtifactDescriptor;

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

  private record(method: string, args: unknown[]): void {
    this.calls.push({ method, args });
    if (this.browserError !== undefined) throw this.browserError;
  }

  async browserOpen(params?: BrowserOpenParams, _signal?: AbortSignal): Promise<BrowserOpenResult> {
    this.record("browserOpen", [params ?? {}]);
    // Echo the profile back like the Hub does (created on first use).
    return {
      sessionId: "sess-abc-123",
      ...(params?.profile !== undefined
        ? { profile: params.profile, profileStatus: "created" as const }
        : {}),
    };
  }

  async browserNavigate(
    sessionId: string,
    url: string,
    options?: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: "full" | "compact" | "interactive" | "diff";
      includeScreenshot?: boolean;
    },
  ): Promise<BrowserNavigateResult> {
    this.record("browserNavigate", [sessionId, url, options ?? {}]);
    return (
      this.navigateResult ?? {
        url,
        title: "Login page",
        ...(this.downloadDescriptor !== undefined ? { download: this.downloadDescriptor } : {}),
      }
    );
  }

  async browserReload(
    sessionId: string,
    options?: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: "full" | "compact" | "interactive" | "diff";
      includeScreenshot?: boolean;
    },
  ): Promise<BrowserNavigateResult> {
    this.record("browserReload", [sessionId, options ?? {}]);
    return (
      this.reloadResult ?? {
        url: "https://example.com/",
        title: "Login page",
        ...(this.downloadDescriptor !== undefined ? { download: this.downloadDescriptor } : {}),
      }
    );
  }

  async browserSnapshot(
    sessionId: string,
    options?: { mode?: "full" | "compact" | "interactive" | "diff"; maxDepth?: number },
  ): Promise<BrowserSnapshotResult> {
    this.record("browserSnapshot", [sessionId, options ?? {}]);
    return {
      snapshot:
        '- textbox "Username" [ref=e3]\n- textbox "Password" [ref=e4]\n- button "Sign in" [ref=e5]',
    };
  }

  async browserAct(sessionId: string, params: BrowserActParams): Promise<BrowserActResult> {
    this.record("browserAct", [sessionId, params]);
    return (
      this.actResult ?? {
        ok: true,
        ...(this.downloadDescriptor !== undefined ? { download: this.downloadDescriptor } : {}),
      }
    );
  }

  async browserFillSecret(
    sessionId: string,
    secretKey: string,
    ref?: string,
    field?: string,
  ): Promise<BrowserFillSecretResult> {
    this.record("browserFillSecret", [sessionId, secretKey, ref, field]);
    return { filled: ["username", "password"] };
  }

  async browserScreenshot(sessionId: string): Promise<BrowserScreenshotResult> {
    this.record("browserScreenshot", [sessionId]);
    return { imageBase64: "aGVsbG8=", mimeType: "image/jpeg" };
  }

  async browserDownloads(sessionId: string): Promise<DownloadArtifactDescriptor[]> {
    this.record("browserDownloads", [sessionId]);
    return [DOWNLOAD_DESCRIPTOR];
  }

  async browserDownloadSave(params: BrowserDownloadSaveParams): Promise<BrowserDownloadSaveResult> {
    this.record("browserDownloadSave", [params]);
    return { path: params.destPath, byteLength: 5, sha256: "b".repeat(64) };
  }

  async browserClose(sessionId: string): Promise<BrowserCloseResult> {
    this.record("browserClose", [sessionId]);
    return { ok: true };
  }

  async browserProfilesList(): Promise<BrowserProfilesListResult> {
    this.record("browserProfilesList", []);
    return {
      profiles: [
        {
          name: "work",
          lastUsedAt: 1_800_000_000_000,
          expiresAt: 1_802_592_000_000,
          inUse: false,
        },
        {
          name: "personal",
          lastUsedAt: 1_799_000_000_000,
          expiresAt: 1_801_592_000_000,
          inUse: true,
        },
      ],
    };
  }

  async browserProfileDelete(profile: string): Promise<{ ok: boolean }> {
    this.record("browserProfileDelete", [profile]);
    return { ok: true };
  }

  async browserRequestTakeover(
    sessionId: string,
    reason?: string,
  ): Promise<BrowserRequestTakeoverResult> {
    this.record("browserRequestTakeover", [sessionId, reason]);
    return (
      this.takeoverResult ?? {
        operationId: `op_${"a".repeat(48)}`,
        status: "waiting_human",
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        sessionId,
      }
    );
  }

  // --- unused Api members (stubs so MockBrowserApi stays a valid Api) -----

  async get(): Promise<string> {
    throw new Error("muzzle: not wired");
  }
  async list(): Promise<SecretSummaryList> {
    throw new Error("muzzle: not wired");
  }
  async getForInject(): Promise<InjectResult> {
    throw new Error("muzzle: not wired");
  }
  sudoRequest(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  sudoReport(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  onSudoRevoke(): () => void {
    throw new Error("muzzle: not wired");
  }
  sudoEnabled(): boolean {
    return false;
  }
  waitForReady(): Promise<boolean> {
    return Promise.resolve(true);
  }
  operationGet(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
  operationWait(): Promise<OperationsWaitResult> {
    // HITP PR 3: queued answers for the takeover tool's inline wait; when
    // the queue runs dry the last answer repeats (the poll loop re-reads
    // the same still-active state until its budget elapses).
    const next = this.operationWaitQueue.shift() ?? this.lastWaitSnapshot;
    if (next === null) throw new Error("muzzle: not wired");
    this.lastWaitSnapshot = next;
    return Promise.resolve(next);
  }
  operationClaim(): Promise<OperationClaimResult> {
    if (this.operationClaimResult === null) throw new Error("muzzle: not wired");
    return Promise.resolve(this.operationClaimResult);
  }
  operationCancel(): Promise<never> {
    throw new Error("muzzle: not wired");
  }
}

/**
 * The repeated MockBrowserApi + tool setup pair, collapsed to one helper.
 * Returns both bindings so every test keeps direct access to the api's call
 * log and the tool under test.
 */
function setup<T>(ToolClass: new (api: Api) => T): { api: MockBrowserApi; tool: T } {
  const api = new MockBrowserApi();
  return { api, tool: new ToolClass(api) };
}

describe("browser_open", () => {
  test("returns the sessionId from the Hub", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    const result = (await tool.execute({})) as BrowserOpenResult;
    expect(result.sessionId).toBe("sess-abc-123");
    expect(api.calls).toEqual([{ method: "browserOpen", args: [{}] }]);
  });

  test("surfaces Hub errors verbatim (browser_disabled, navigator_error, ...)", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error("muzzle: browser_disabled: Browser is disabled.");
    const tool = new BrowserOpenTool(api);
    await expect(tool.execute({})).rejects.toThrow(
      "muzzle: browser_disabled: Browser is disabled.",
    );
  });

  test("passes the profile through and returns the profile echo", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    const result = (await tool.execute({ profile: "work" })) as BrowserOpenResult;
    expect(result).toEqual({
      sessionId: "sess-abc-123",
      profile: "work",
      profileStatus: "created",
    });
    expect(api.calls).toEqual([{ method: "browserOpen", args: [{ profile: "work" }] }]);
  });

  test("passes recordVideo and profile together", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    await tool.execute({ recordVideo: true, profile: "work" });
    expect(api.calls).toEqual([
      { method: "browserOpen", args: [{ recordVideo: true, profile: "work" }] },
    ]);
  });

  test("forwards recordVideo only when true (true/false/omitted vector)", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    // true rides the op params; false and omitted do not — the tool boundary
    // forwards only `true` (TcpApi applies the same rule independently), so
    // a simplification to passing the validated value through must not
    // silently start forwarding false.
    await tool.execute({ recordVideo: true });
    await tool.execute({ recordVideo: false });
    await tool.execute({});
    expect(api.calls).toEqual([
      { method: "browserOpen", args: [{ recordVideo: true }] },
      { method: "browserOpen", args: [{}] },
      { method: "browserOpen", args: [{}] },
    ]);
  });

  test("rejects a malformed profile name before any Hub call", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    for (const profile of [
      ".hidden", // leading dot reads as a hidden file
      "-flag", // leading dash reads as an option flag
      "bad name", // whitespace
      "x".repeat(65), // over the 64-char cap
      "",
      42,
    ]) {
      await expect(tool.execute({ profile })).rejects.toThrow("profile must be 1-64 chars");
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects unknown input keys (strict options inherited from the shared DTO)", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    await expect(tool.execute({ profile: "work", bogus: 1 })).rejects.toThrow(
      'Unknown key "bogus".',
    );
    expect(api.calls).toEqual([]);
  });
});

describe("browser_navigate", () => {
  test("passes sessionId and url through, defaults to a compact inline snapshot (0.9.13)", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/login",
    })) as BrowserNavigateResult;
    expect(result).toEqual({ url: "https://example.com/login", title: "Login page" });
    expect(api.calls).toEqual([
      {
        method: "browserNavigate",
        args: [
          "sess-1",
          "https://example.com/login",
          { includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
  });

  test("rejects a non-https URL before any Hub call", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await expect(tool.execute({ sessionId: "sess-1", url: "http://example.com/" })).rejects.toThrow(
      "url must be an https:// URL",
    );
    await expect(tool.execute({ sessionId: "sess-1", url: "file:///etc/passwd" })).rejects.toThrow(
      "url must be an https:// URL",
    );
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://user:pass@example.com/" }),
    ).rejects.toThrow("url must be an https:// URL");
    expect(api.calls).toEqual([]);
  });

  test("SpeedUp Phase 2: passes waitUntil through; includeSnapshot: true defaults the mode to compact (0.9.13)", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/login",
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
    expect(api.calls).toEqual([
      {
        method: "browserNavigate",
        args: [
          "sess-1",
          "https://example.com/login",
          { waitUntil: "domcontentloaded", includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
  });

  test("SpeedUp Phase 2: rejects an unknown waitUntil before any Hub call", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://example.com/", waitUntil: "networkidle" }),
    ).rejects.toThrow("waitUntil must be one of");
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://example.com/", includeSnapshot: "yes" }),
    ).rejects.toThrow("includeSnapshot must be a boolean");
    expect(api.calls).toEqual([]);
  });

  test("0.9.2: passes snapshotMode through with includeSnapshot", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/login",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(api.calls).toEqual([
      {
        method: "browserNavigate",
        args: [
          "sess-1",
          "https://example.com/login",
          { includeSnapshot: true, snapshotMode: "interactive" },
        ],
      },
    ]);
  });

  test("0.9.7: snapshotMode without includeSnapshot normalizes to includeSnapshot: true", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/login",
      snapshotMode: "compact",
    });
    expect(api.calls).toEqual([
      {
        method: "browserNavigate",
        args: [
          "sess-1",
          "https://example.com/login",
          { includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
  });

  test("0.9.7: rejects snapshotMode with an explicit includeSnapshot: false before any Hub call", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await expect(
      tool.execute({
        sessionId: "sess-1",
        url: "https://example.com/",
        includeSnapshot: false,
        snapshotMode: "compact",
      }),
    ).rejects.toThrow("snapshotMode cannot be combined with includeSnapshot: false");
    await expect(
      tool.execute({
        sessionId: "sess-1",
        url: "https://example.com/",
        includeSnapshot: true,
        snapshotMode: "minimal",
      }),
    ).rejects.toThrow("snapshotMode must be one of");
    expect(api.calls).toEqual([]);
  });

  test("0.9.13: navigate snapshot default truth table (client layer only, wire contract untouched)", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    const nav = (extra: Record<string, unknown>) =>
      tool.execute({ sessionId: "sess-1", url: "https://example.com/", ...extra });
    const optionsOf = (callIndex: number) =>
      (api.calls[callIndex]?.args[2] ?? {}) as Record<string, unknown>;

    // omitted includeSnapshot + omitted includeScreenshot -> compact default
    await nav({});
    expect(optionsOf(0)).toEqual({ includeSnapshot: true, snapshotMode: "compact" });
    // explicit includeScreenshot: false behaves like omitted -> compact default
    await nav({ includeScreenshot: false });
    expect(optionsOf(1)).toEqual({
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: false,
    });
    // opt-out: includeSnapshot: false -> sent as-is, NO snapshotMode added
    await nav({ includeSnapshot: false });
    expect(optionsOf(2)).toEqual({ includeSnapshot: false });
    expect(Object.hasOwn(optionsOf(2), "snapshotMode")).toBe(false);
    // opt-out + screenshot: both passed through, no default mode
    await nav({ includeSnapshot: false, includeScreenshot: true });
    expect(optionsOf(3)).toEqual({ includeSnapshot: false, includeScreenshot: true });
    expect(Object.hasOwn(optionsOf(3), "snapshotMode")).toBe(false);
    // includeScreenshot: true with includeSnapshot omitted -> NO default snapshot
    await nav({ includeScreenshot: true });
    expect(optionsOf(4)).toEqual({ includeScreenshot: true });
    expect(Object.hasOwn(optionsOf(4), "includeSnapshot")).toBe(false);
    expect(Object.hasOwn(optionsOf(4), "snapshotMode")).toBe(false);
    // explicit includeSnapshot: true without a mode -> mode defaults to compact
    await nav({ includeSnapshot: true });
    expect(optionsOf(5)).toEqual({ includeSnapshot: true, snapshotMode: "compact" });
    // explicit includeSnapshot: true + mode -> passed as given
    await nav({ includeSnapshot: true, snapshotMode: "full" });
    expect(optionsOf(6)).toEqual({ includeSnapshot: true, snapshotMode: "full" });
    // snapshotMode without includeSnapshot -> normalized to true + given mode
    await nav({ snapshotMode: "interactive" });
    expect(optionsOf(7)).toEqual({ includeSnapshot: true, snapshotMode: "interactive" });
    // snapshotMode + includeScreenshot: true -> mode wins, snapshot kept
    await nav({ snapshotMode: "compact", includeScreenshot: true });
    expect(optionsOf(8)).toEqual({
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    // includeSnapshot: true + includeScreenshot: true -> both, mode defaults compact
    await nav({ includeSnapshot: true, includeScreenshot: true });
    expect(optionsOf(9)).toEqual({
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    // the shared DTO rejection still fires BEFORE the defaults: false + mode
    await expect(nav({ includeSnapshot: false, snapshotMode: "compact" })).rejects.toThrow(
      "snapshotMode cannot be combined with includeSnapshot: false",
    );
    expect(api.calls).toHaveLength(10);
  });

  test("rejects URLs with NUL/C0 control characters before any Hub call", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    // WHATWG new URL() would silently strip these — the DTO must reject
    // them instead of normalizing malformed input (A05).
    for (const url of [
      "https://example.com/\u0000",
      "https://example.com/\u0001",
      "https://example.com/\u001f",
      "https://example.com/\u007f",
      "https://example.com/a\u0000b",
      "https://example.com/\u0000path",
    ]) {
      await expect(tool.execute({ sessionId: "sess-1", url })).rejects.toThrow(
        "url must be an https:// URL",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects an IPv6 literal URL with wording that names the real reason", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    // No credentials are present — the old "without credentials" wording
    // misled agents about why the URL was refused (B12).
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://[2606:4700:4700::1111]/" }),
    ).rejects.toThrow(
      "url must be an https:// URL without credentials, IPv6 literals or control characters",
    );
    expect(api.calls).toEqual([]);
  });

  test("rejects a malformed sessionId before any Hub call", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await expect(
      tool.execute({ sessionId: "bad session!", url: "https://example.com/" }),
    ).rejects.toThrow("sessionId must be 1-64 chars");
    await expect(tool.execute({ sessionId: 42, url: "https://example.com/" })).rejects.toThrow(
      "sessionId must be 1-64 chars",
    );
    expect(api.calls).toEqual([]);
  });

  test("rejects a missing url", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow();
    expect(api.calls).toEqual([]);
  });

  test("surfaces not_allowed from the Hub", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error(
      "muzzle: not_allowed: Target is not allowed by the browser egress policy.",
    );
    const tool = new BrowserNavigateTool(api);
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://evil.example.com/" }),
    ).rejects.toThrow("not_allowed");
  });

  test("exposes the download descriptor when the navigation triggered a file download", async () => {
    const api = new MockBrowserApi();
    api.downloadDescriptor = DOWNLOAD_DESCRIPTOR;
    const tool = new BrowserNavigateTool(api);
    const result = (await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/report",
    })) as BrowserNavigateResult;
    expect(result.download).toEqual(DOWNLOAD_DESCRIPTOR);
  });

  test("omits the download key when no download fired (version skew)", async () => {
    const { tool } = setup(BrowserNavigateTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/login",
    })) as BrowserNavigateResult;
    expect(Object.hasOwn(result, "download")).toBe(false);
  });
});

describe("browser_reload", () => {
  test("0.9.19: reloads the current page with the navigate capture defaults (0.9.13 mirror)", async () => {
    const { api, tool } = setup(BrowserReloadTool);
    const result = (await tool.execute({ sessionId: "sess-1" })) as BrowserNavigateResult;
    expect(result).toEqual({ url: "https://example.com/", title: "Login page" });
    // Both capture flags omitted -> the compact inline snapshot default,
    // resolved on the MCP client layer only (the wire stays opt-in).
    expect(api.calls).toEqual([
      {
        method: "browserReload",
        args: ["sess-1", { includeSnapshot: true, snapshotMode: "compact" }],
      },
    ]);
  });

  test("0.9.19: reload snapshot default truth table (client layer only, wire contract untouched)", async () => {
    const { api, tool } = setup(BrowserReloadTool);
    const reload = (extra: Record<string, unknown>) =>
      tool.execute({ sessionId: "sess-1", ...extra });
    const optionsOf = (callIndex: number) =>
      (api.calls[callIndex]?.args[1] ?? {}) as Record<string, unknown>;

    // opt-out: includeSnapshot: false -> sent as-is, NO snapshotMode added
    await reload({ includeSnapshot: false });
    expect(optionsOf(0)).toEqual({ includeSnapshot: false });
    expect(Object.hasOwn(optionsOf(0), "snapshotMode")).toBe(false);
    // includeScreenshot: true with includeSnapshot omitted -> NO default snapshot
    await reload({ includeScreenshot: true });
    expect(optionsOf(1)).toEqual({ includeScreenshot: true });
    expect(Object.hasOwn(optionsOf(1), "includeSnapshot")).toBe(false);
    // snapshotMode without includeSnapshot -> normalized to true + given mode
    await reload({ snapshotMode: "interactive" });
    expect(optionsOf(2)).toEqual({ includeSnapshot: true, snapshotMode: "interactive" });
    // explicit includeSnapshot: true without a mode -> mode defaults to compact
    await reload({ includeSnapshot: true });
    expect(optionsOf(3)).toEqual({ includeSnapshot: true, snapshotMode: "compact" });
    // waitUntil rides along
    await reload({ waitUntil: "domcontentloaded" });
    expect(optionsOf(4)).toEqual({
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    // the shared DTO rejection still fires BEFORE the defaults: false + mode
    await expect(reload({ includeSnapshot: false, snapshotMode: "compact" })).rejects.toThrow(
      "snapshotMode cannot be combined with includeSnapshot: false",
    );
    expect(api.calls).toHaveLength(5);
  });

  test("0.9.19: rejects a url key, unknown keys and malformed values before any Hub call", async () => {
    const { api, tool } = setup(BrowserReloadTool);
    // url is deliberately NOT a reload field (strict unknown-key rejection).
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://example.com/" }),
    ).rejects.toThrow('Unknown key "url".');
    await expect(tool.execute({ sessionId: "sess-1", bogus: 1 })).rejects.toThrow(
      'Unknown key "bogus".',
    );
    await expect(tool.execute({ sessionId: "sess-1", waitUntil: "networkidle" })).rejects.toThrow(
      "waitUntil must be one of",
    );
    await expect(tool.execute({ sessionId: "sess-1", includeSnapshot: "yes" })).rejects.toThrow(
      "includeSnapshot must be a boolean",
    );
    await expect(tool.execute({ sessionId: "bad session!" })).rejects.toThrow(
      "sessionId must be 1-64 chars",
    );
    await expect(tool.execute({})).rejects.toThrow("sessionId");
    expect(api.calls).toEqual([]);
  });

  test("0.9.19: surfaces not_allowed for a non-HTTPS current document", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error(
      "muzzle: not_allowed: Reload refused: the current document is not an HTTPS page.",
    );
    const tool = new BrowserReloadTool(api);
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("not_allowed");
  });

  test("0.9.19: exposes the download descriptor when the reload triggered a file download", async () => {
    const api = new MockBrowserApi();
    api.downloadDescriptor = DOWNLOAD_DESCRIPTOR;
    const tool = new BrowserReloadTool(api);
    const result = (await tool.execute({ sessionId: "sess-1" })) as BrowserNavigateResult;
    expect(result.download).toEqual(DOWNLOAD_DESCRIPTOR);
  });

  test("0.9.19: assembles mixed [text, image] content when a screenshot is attached", async () => {
    const api = new MockBrowserApi();
    api.reloadResult = {
      url: "https://example.com/",
      title: "Login page",
      screenshot: { imageBase64: "aGVsbG8=", mimeType: "image/jpeg", bytes: 5 },
    };
    const tool = new BrowserReloadTool(api);
    const result = (await tool.execute({
      sessionId: "sess-1",
      includeScreenshot: true,
    })) as Record<string, unknown>;
    const blocks = result.$mcpContent as {
      type: string;
      text?: string;
      data?: string;
      mimeType?: string;
    }[];
    expect(blocks).toHaveLength(2);
    expect(blocks[0]?.type).toBe("text");
    expect(blocks[0]?.text ?? "").not.toContain("aGVsbG8=");
    expect(blocks[1]).toEqual({ type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" });
  });
});

describe("browser_snapshot", () => {
  test("returns the aria snapshot; an omitted mode defaults to compact (0.9.16)", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    const result = (await tool.execute({ sessionId: "sess-1" })) as BrowserSnapshotResult;
    expect(result.snapshot).toContain("ref=e3");
    // 0.9.16: the MCP tool layer sends mode "compact" when the caller omits
    // it, so a follow-up snapshot after a truncated navigate fits the budget
    // instead of failing snapshot_too_large (the wire default stays "full").
    expect(api.calls).toEqual([
      { method: "browserSnapshot", args: ["sess-1", { mode: "compact" }] },
    ]);
  });

  test("0.9.16: an explicit full/interactive mode passes through unchanged", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    await tool.execute({ sessionId: "sess-1", mode: "full" });
    await tool.execute({ sessionId: "sess-1", mode: "interactive" });
    expect(api.calls).toEqual([
      { method: "browserSnapshot", args: ["sess-1", { mode: "full" }] },
      { method: "browserSnapshot", args: ["sess-1", { mode: "interactive" }] },
    ]);
  });

  test("0.9.2: passes mode and maxDepth through", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    await tool.execute({ sessionId: "sess-1", mode: "interactive", maxDepth: 4 });
    expect(api.calls).toEqual([
      { method: "browserSnapshot", args: ["sess-1", { mode: "interactive", maxDepth: 4 }] },
    ]);
    await tool.execute({ sessionId: "sess-1", mode: "compact" });
    expect(api.calls[1]).toEqual({
      method: "browserSnapshot",
      args: ["sess-1", { mode: "compact" }],
    });
  });

  test("0.9.2: rejects an invalid mode / maxDepth / unknown key before any Hub call", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    await expect(tool.execute({ sessionId: "sess-1", mode: "minimal" })).rejects.toThrow(
      "mode must be one of",
    );
    await expect(tool.execute({ sessionId: "sess-1", maxDepth: 0 })).rejects.toThrow(
      "maxDepth must be an integer between 1 and 32",
    );
    await expect(tool.execute({ sessionId: "sess-1", maxDepth: 33 })).rejects.toThrow(
      "maxDepth must be an integer between 1 and 32",
    );
    await expect(tool.execute({ sessionId: "sess-1", selector: ".foo" })).rejects.toThrow();
    expect(api.calls).toEqual([]);
  });

  test("rejects a missing sessionId before any Hub call", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    await expect(tool.execute({})).rejects.toThrow("sessionId");
    await expect(tool.execute("not-an-object")).rejects.toThrow("arguments must be an object");
    expect(api.calls).toEqual([]);
  });

  test("surfaces session_not_found and session_terminated", async () => {
    const { api, tool } = setup(BrowserSnapshotTool);
    api.browserError = new Error("muzzle: session_not_found: Browser session is no longer open.");
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("session_not_found");
    api.browserError = new Error(
      "muzzle: session_terminated: Browser lost connection to this session; close it and open a new one.",
    );
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("session_terminated");
  });
});

describe("browser_act", () => {
  test("click passes action+ref (0.9.21: plus the compact snapshot default)", async () => {
    const { api, tool } = setup(BrowserActTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
    })) as BrowserActResult;
    expect(result.ok).toBe(true);
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          {
            action: "click",
            ref: "e5",
            includeSnapshot: true,
            snapshotMode: "compact",
          },
        ],
      },
    ]);
  });

  test("fill passes action+ref+text", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({ sessionId: "sess-1", action: "fill", ref: "e3", text: "alice" });
    expect(api.calls[0]?.args[1]).toEqual({
      action: "fill",
      ref: "e3",
      text: "alice",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
  });

  test("press passes action+ref+key", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({ sessionId: "sess-1", action: "press", ref: "e4", key: "Enter" });
    expect(api.calls[0]?.args[1]).toEqual({
      action: "press",
      ref: "e4",
      key: "Enter",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
  });

  test("rejects an unknown action before any Hub call", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({ sessionId: "sess-1", action: "evaluate", ref: "e1" }),
    ).rejects.toThrow("action must be one of");
    await expect(tool.execute({ sessionId: "sess-1", action: "hover", ref: "e1" })).rejects.toThrow(
      "action must be one of",
    );
    expect(api.calls).toEqual([]);
  });

  test("rejects missing companion fields per action", async () => {
    const { api, tool } = setup(BrowserActTool);
    // The companion rule runs inside the shared browser-act DTO
    // (@muzzle/protocol/browser-dto) this tool's ActDto extends — one
    // contract with the Hub op params and the navigator control DTO.
    await expect(tool.execute({ sessionId: "sess-1", action: "click" })).rejects.toThrow(
      "ref is required",
    );
    // fill without text
    await expect(tool.execute({ sessionId: "sess-1", action: "fill", ref: "e3" })).rejects.toThrow(
      "fill/type need ref+text",
    );
    // press without key
    await expect(tool.execute({ sessionId: "sess-1", action: "press", ref: "e3" })).rejects.toThrow(
      "press needs ref+key",
    );
    expect(api.calls).toEqual([]);
  });

  test("rejects a malformed ref", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "#btn-submit" }),
    ).rejects.toThrow("ref must look like e12");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "xpath://button" }),
    ).rejects.toThrow("ref must look like e12");
    expect(api.calls).toEqual([]);
  });

  test("accepts a frame-qualified ref (iframe challenge widget, e.g. Turnstile)", async () => {
    // The aria snapshot pierces cross-origin iframes; refs inside frame N
    // are fNeM. The agent clicks the Cloudflare checkbox through this shape.
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({ sessionId: "sess-1", action: "click", ref: "f1e2" });
    expect(api.calls[0]?.args[1]).toEqual({
      action: "click",
      ref: "f1e2",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "f1xe2" }),
    ).rejects.toThrow("ref must look like e12");
  });

  test("click_at passes action+x+y and no ref", async () => {
    const { api, tool } = setup(BrowserActTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      action: "click_at",
      x: 350,
      y: 175,
    })) as BrowserActResult;
    expect(result.ok).toBe(true);
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          {
            action: "click_at",
            x: 350,
            y: 175,
            includeSnapshot: true,
            snapshotMode: "compact",
          },
        ],
      },
    ]);
  });

  test("click_at accepts boundary coordinates 0 and the cap", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({ sessionId: "sess-1", action: "click_at", x: 0, y: 0 });
    await tool.execute({ sessionId: "sess-1", action: "click_at", x: 100000, y: 100000 });
    expect(api.calls[0]?.args[1]).toMatchObject({ action: "click_at", x: 0, y: 0 });
    expect(api.calls[1]?.args[1]).toMatchObject({ action: "click_at", x: 100000, y: 100000 });
  });

  test("SpeedUp Phase 2: a batched actions[] passes through in one call", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "fill", ref: "e2", text: "secret" },
        { action: "press", ref: "e2", key: "Enter" },
        { action: "click", ref: "e3" },
      ],
      includeSnapshot: true,
    });
    // An explicit includeSnapshot: true without a mode defaults the mode to
    // compact (0.9.21, same resolver as navigate/reload).
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          {
            actions: [
              { action: "fill", ref: "e1", text: "alice" },
              { action: "fill", ref: "e2", text: "secret" },
              { action: "press", ref: "e2", key: "Enter" },
              { action: "click", ref: "e3" },
            ],
            includeSnapshot: true,
            snapshotMode: "compact",
          },
        ],
      },
    ]);
  });

  test("0.9.2: passes snapshotMode through with includeSnapshot (single and batch)", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          { action: "click", ref: "e5", includeSnapshot: true, snapshotMode: "compact" },
        ],
      },
    ]);
    await tool.execute({
      sessionId: "sess-1",
      actions: [{ action: "click", ref: "e5" }],
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(api.calls[1]).toEqual({
      method: "browserAct",
      args: [
        "sess-1",
        {
          actions: [{ action: "click", ref: "e5" }],
          includeSnapshot: true,
          snapshotMode: "interactive",
        },
      ],
    });
  });

  test("0.9.7: snapshotMode without includeSnapshot normalizes to includeSnapshot: true (single and batch)", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
      snapshotMode: "full",
    });
    expect(api.calls[0]).toEqual({
      method: "browserAct",
      args: ["sess-1", { action: "click", ref: "e5", includeSnapshot: true, snapshotMode: "full" }],
    });
    await tool.execute({
      sessionId: "sess-1",
      actions: [{ action: "click", ref: "e5" }],
      snapshotMode: "compact",
    });
    expect(api.calls[1]).toEqual({
      method: "browserAct",
      args: [
        "sess-1",
        {
          actions: [{ action: "click", ref: "e5" }],
          includeSnapshot: true,
          snapshotMode: "compact",
        },
      ],
    });
  });

  test("0.9.7: rejects snapshotMode with an explicit includeSnapshot: false before any Hub call", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({
        sessionId: "sess-1",
        action: "click",
        ref: "e5",
        includeSnapshot: false,
        snapshotMode: "full",
      }),
    ).rejects.toThrow("snapshotMode cannot be combined with includeSnapshot: false");
    await expect(
      tool.execute({
        sessionId: "sess-1",
        actions: [{ action: "click", ref: "e5" }],
        includeSnapshot: false,
        snapshotMode: "compact",
      }),
    ).rejects.toThrow("snapshotMode cannot be combined with includeSnapshot: false");
    expect(api.calls).toEqual([]);
  });

  test("0.9.21: browser_act defaults to a compact post-action snapshot (client layer only, wire stays opt-in)", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({ sessionId: "sess-1", action: "click", ref: "e5" });
    const params = api.calls[0]?.args[1] as Record<string, unknown>;
    expect(params.includeSnapshot).toBe(true);
    expect(params.snapshotMode).toBe("compact");
    expect(Object.hasOwn(params, "includeScreenshot")).toBe(false);
  });

  test("0.9.21: act snapshot default truth table (client layer only, wire contract untouched)", async () => {
    const { api, tool } = setup(BrowserActTool);
    const act = (extra: Record<string, unknown>) =>
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e5", ...extra });
    const paramsOf = (callIndex: number) =>
      (api.calls[callIndex]?.args[1] ?? {}) as Record<string, unknown>;

    // both omitted -> compact default (single-action mode)
    await act({});
    expect(paramsOf(0)).toEqual({
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    // (a) opt-out: includeSnapshot: false -> sent as-is, NO snapshotMode
    await act({ includeSnapshot: false });
    expect(paramsOf(1)).toEqual({ action: "click", ref: "e5", includeSnapshot: false });
    expect(Object.hasOwn(paramsOf(1), "snapshotMode")).toBe(false);
    // (b) includeScreenshot: true with includeSnapshot omitted -> NO default
    // snapshot (screenshot only), but includeScreenshot rides along
    await act({ includeScreenshot: true });
    expect(paramsOf(2)).toEqual({ action: "click", ref: "e5", includeScreenshot: true });
    expect(Object.hasOwn(paramsOf(2), "includeSnapshot")).toBe(false);
    expect(Object.hasOwn(paramsOf(2), "snapshotMode")).toBe(false);
    // (c) snapshotMode: "diff" without includeSnapshot -> normalized to
    // includeSnapshot: true + the given mode
    await act({ snapshotMode: "diff" });
    expect(paramsOf(3)).toEqual({
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    // (d) explicit includeSnapshot: true without a mode -> mode defaults to compact
    await act({ includeSnapshot: true });
    expect(paramsOf(4)).toEqual({
      action: "click",
      ref: "e5",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    // (e) batch mode resolves the same default once (the navigator captures
    // after the final action)
    await tool.execute({
      sessionId: "sess-1",
      actions: [
        { action: "click", ref: "e5" },
        { action: "press", ref: "e5", key: "Enter" },
      ],
    });
    expect(paramsOf(5)).toEqual({
      actions: [
        { action: "click", ref: "e5" },
        { action: "press", ref: "e5", key: "Enter" },
      ],
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    // the shared DTO rejection still fires BEFORE the defaults: false + mode
    await expect(act({ includeSnapshot: false, snapshotMode: "compact" })).rejects.toThrow(
      "snapshotMode cannot be combined with includeSnapshot: false",
    );
    expect(api.calls).toHaveLength(6);
  });

  test("SpeedUp Phase 2: actions[] is mutually exclusive with the single-action fields", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({
        sessionId: "sess-1",
        action: "click",
        ref: "e1",
        actions: [{ action: "click", ref: "e2" }],
      }),
    ).rejects.toThrow("exactly one of");
    await expect(
      tool.execute({
        sessionId: "sess-1",
        ref: "e1",
        actions: [{ action: "click", ref: "e2" }],
      }),
    ).rejects.toThrow("exactly one of");
    await expect(tool.execute({ sessionId: "sess-1", actions: [] })).rejects.toThrow(
      "exactly one of",
    );
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("exactly one of");
    expect(api.calls).toEqual([]);
  });

  test("SpeedUp Phase 2: batch items keep the per-action companion rules", async () => {
    const { api, tool } = setup(BrowserActTool);
    // Item missing its required companion fails with the shared message.
    await expect(
      tool.execute({ sessionId: "sess-1", actions: [{ action: "fill", ref: "e1" }] }),
    ).rejects.toThrow("ref is required");
    // Item with an unknown action fails on the whitelist.
    await expect(
      tool.execute({ sessionId: "sess-1", actions: [{ action: "evaluate", ref: "e1" }] }),
    ).rejects.toThrow("action must be one of");
    // Item with an unknown key fails closed (strict items).
    await expect(
      tool.execute({
        sessionId: "sess-1",
        actions: [{ action: "click", ref: "e1", bogus: 1 }],
      }),
    ).rejects.toThrow();
    // Over the batch cap fails.
    await expect(
      tool.execute({
        sessionId: "sess-1",
        actions: Array.from({ length: 17 }, () => ({ action: "click", ref: "e1" })),
      }),
    ).rejects.toThrow("at most 16");
    expect(api.calls).toEqual([]);
  });

  test("click_at rejects negative, float, string, over-cap and missing coordinates", async () => {
    const { api, tool } = setup(BrowserActTool);
    for (const bad of [
      { x: -1, y: 10 },
      { x: 10, y: -1 },
      { x: 1.5, y: 10 },
      { x: 10, y: 2.5 },
      { x: "10", y: 10 },
      { x: 10, y: "10" },
      { x: 100001, y: 10 },
      { x: 10, y: 100001 },
      { x: 10 }, // y missing
      { y: 10 }, // x missing
      {}, // both missing
    ]) {
      await expect(
        tool.execute({ sessionId: "sess-1", action: "click_at", ...bad }),
      ).rejects.toThrow();
    }
    expect(api.calls).toEqual([]);
  });

  test("click_at rejects ref/text/key companions and unknown extra keys", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click_at", x: 1, y: 2, ref: "e1" }),
    ).rejects.toThrow("click_at needs x+y and no ref/text/key");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click_at", x: 1, y: 2, text: "a" }),
    ).rejects.toThrow("click_at needs x+y and no ref/text/key");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click_at", x: 1, y: 2, key: "Enter" }),
    ).rejects.toThrow("click_at needs x+y and no ref/text/key");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click_at", x: 1, y: 2, extra: 1 }),
    ).rejects.toThrow();
    expect(api.calls).toEqual([]);
  });

  test("ref actions reject x/y companions (they were unknown keys before click_at)", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e1", x: 1, y: 2 }),
    ).rejects.toThrow();
    await expect(
      tool.execute({ sessionId: "sess-1", action: "press", ref: "e1", key: "Enter", x: 1 }),
    ).rejects.toThrow();
    expect(api.calls).toEqual([]);
  });

  test("0.9.19: drag passes from/to endpoints and the steps hint", async () => {
    const { api, tool } = setup(BrowserActTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      action: "drag",
      from: { ref: "e3" },
      to: { x: 400, y: 300 },
      steps: 12,
    })) as BrowserActResult;
    expect(result.ok).toBe(true);
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          {
            action: "drag",
            from: { ref: "e3" },
            to: { x: 400, y: 300 },
            steps: 12,
            includeSnapshot: true,
            snapshotMode: "compact",
          },
        ],
      },
    ]);
  });

  test("0.9.19: drag accepts frame-qualified refs, boundary coordinates and boundary steps", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      action: "drag",
      from: { ref: "f1e2" },
      to: { ref: "e9" },
    });
    await tool.execute({
      sessionId: "sess-1",
      action: "drag",
      from: { x: 0, y: 0 },
      to: { x: 100000, y: 100000 },
      steps: 1,
    });
    await tool.execute({
      sessionId: "sess-1",
      action: "drag",
      from: { x: 1, y: 2 },
      to: { x: 3, y: 4 },
      steps: 64,
    });
    expect(api.calls[0]?.args[1]).toEqual({
      action: "drag",
      from: { ref: "f1e2" },
      to: { ref: "e9" },
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(api.calls[1]?.args[1]).toEqual({
      action: "drag",
      from: { x: 0, y: 0 },
      to: { x: 100000, y: 100000 },
      steps: 1,
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(api.calls[2]?.args[1]).toMatchObject({ steps: 64 });
  });

  test("0.9.19: drag requires from+to and forbids the top-level ref/text/key/x/y companions", async () => {
    const { api, tool } = setup(BrowserActTool);
    // Missing endpoints fail with the drag-specific wording.
    await expect(
      tool.execute({ sessionId: "sess-1", action: "drag", to: { ref: "e2" } }),
    ).rejects.toThrow("from is required for the drag action");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "drag", from: { ref: "e1" } }),
    ).rejects.toThrow("to is required for the drag action");
    // The top-level companions are forbidden for drag (the shared companion rule).
    for (const extra of [{ ref: "e1" }, { text: "a" }, { key: "Enter" }, { x: 1, y: 2 }]) {
      await expect(
        tool.execute({
          sessionId: "sess-1",
          action: "drag",
          from: { ref: "e1" },
          to: { ref: "e2" },
          ...extra,
        }),
      ).rejects.toThrow("drag needs from+to and no top-level ref/text/key/x/y");
    }
    expect(api.calls).toEqual([]);
  });

  test("0.9.19: every other action forbids from/to/steps", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e1", from: { ref: "e2" } }),
    ).rejects.toThrow("forbidden for every other action");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e1", to: { x: 1, y: 2 } }),
    ).rejects.toThrow("forbidden for every other action");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e1", steps: 4 }),
    ).rejects.toThrow("forbidden for every other action");
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click_at", x: 1, y: 2, steps: 4 }),
    ).rejects.toThrow("forbidden for every other action");
    expect(api.calls).toEqual([]);
  });

  test("0.9.19: drag endpoints take exactly one of ref or x+y (strict nested DTO)", async () => {
    const { api, tool } = setup(BrowserActTool);
    const drag = (from: unknown, to: unknown) =>
      tool.execute({ sessionId: "sess-1", action: "drag", from, to });
    // Mixing ref with coordinates in one endpoint.
    await expect(drag({ ref: "e1", x: 1, y: 2 }, { ref: "e2" })).rejects.toThrow(
      "drag endpoints take exactly one of ref or x+y",
    );
    await expect(drag({ ref: "e1" }, { ref: "e2", x: 1 })).rejects.toThrow(
      "drag endpoints take exactly one of ref or x+y",
    );
    // An empty or partial endpoint.
    await expect(drag({}, { ref: "e2" })).rejects.toThrow(
      "drag endpoints take exactly one of ref or x+y",
    );
    await expect(drag({ x: 1 }, { ref: "e2" })).rejects.toThrow(
      "drag endpoints take exactly one of ref or x+y",
    );
    // A malformed ref or out-of-range/non-integer coordinates.
    await expect(drag({ ref: "#btn" }, { ref: "e2" })).rejects.toThrow("ref must look like e12");
    await expect(drag({ x: -1, y: 2 }, { ref: "e2" })).rejects.toThrow();
    await expect(drag({ x: 100001, y: 2 }, { ref: "e2" })).rejects.toThrow();
    await expect(drag({ x: 1.5, y: 2 }, { ref: "e2" })).rejects.toThrow();
    // Unknown keys inside an endpoint are rejected (strict nested DTO).
    await expect(drag({ ref: "e1", bogus: 1 }, { ref: "e2" })).rejects.toThrow();
    // steps bounds: 1..64 integers only.
    for (const steps of [0, 65, 1.5, "8"]) {
      await expect(
        tool.execute({
          sessionId: "sess-1",
          action: "drag",
          from: { ref: "e1" },
          to: { ref: "e2" },
          steps,
        }),
      ).rejects.toThrow("steps must be an integer between 1 and 64");
    }
    expect(api.calls).toEqual([]);
  });

  test("0.9.19: a batched drag item rides actions[] and keeps the drag rules", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      actions: [
        { action: "drag", from: { ref: "e1" }, to: { x: 5, y: 5 }, steps: 4 },
        { action: "click", ref: "e2" },
      ],
    });
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: [
          "sess-1",
          {
            actions: [
              { action: "drag", from: { ref: "e1" }, to: { x: 5, y: 5 }, steps: 4 },
              { action: "click", ref: "e2" },
            ],
            includeSnapshot: true,
            snapshotMode: "compact",
          },
        ],
      },
    ]);
    // A batch item missing its drag endpoint fails with the drag wording.
    await expect(
      tool.execute({ sessionId: "sess-1", actions: [{ action: "drag", from: { ref: "e1" } }] }),
    ).rejects.toThrow("to is required for the drag action");
    // A non-drag batch item carrying from fails too.
    await expect(
      tool.execute({
        sessionId: "sess-1",
        actions: [{ action: "click", ref: "e1", from: { ref: "e2" } }],
      }),
    ).rejects.toThrow("forbidden for every other action");
    expect(api.calls).toHaveLength(1);
  });

  test("0.9.19: actions[] is mutually exclusive with the drag fields", async () => {
    const { api, tool } = setup(BrowserActTool);
    await expect(
      tool.execute({
        sessionId: "sess-1",
        actions: [{ action: "click", ref: "e1" }],
        from: { ref: "e2" },
      }),
    ).rejects.toThrow("exactly one of");
    await expect(
      tool.execute({
        sessionId: "sess-1",
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
        actions: [{ action: "click", ref: "e3" }],
      }),
    ).rejects.toThrow("exactly one of");
    expect(api.calls).toEqual([]);
  });

  test("exposes the download descriptor when the action triggered a file download", async () => {
    const api = new MockBrowserApi();
    api.downloadDescriptor = DOWNLOAD_DESCRIPTOR;
    const tool = new BrowserActTool(api);
    const result = (await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e5",
    })) as BrowserActResult;
    expect(result.download).toEqual(DOWNLOAD_DESCRIPTOR);
  });
});

describe("browser_fill_secret", () => {
  test("passes sessionId+secretKey, returns filled field names only", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    const result = (await tool.execute({
      sessionId: "sess-1",
      secretKey: "site-login",
    })) as BrowserFillSecretResult;
    expect(result).toEqual({ filled: ["username", "password"] });
    expect(api.calls).toEqual([
      { method: "browserFillSecret", args: ["sess-1", "site-login", undefined, undefined] },
    ]);
    // No secret values anywhere in the result.
    expect(JSON.stringify(result)).not.toContain("password-value");
    expect(JSON.stringify(result)).not.toContain("alice@example.com");
  });

  test("passes ref+field for a targeted fill", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    await tool.execute({
      sessionId: "sess-1",
      secretKey: "site-login",
      ref: "e4",
      field: "password",
    });
    expect(api.calls[0]?.args).toEqual(["sess-1", "site-login", "e4", "password"]);
  });

  test("rejects ref without field", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    await expect(
      tool.execute({ sessionId: "sess-1", secretKey: "site-login", ref: "e4" }),
    ).rejects.toThrow("field is required when ref is given");
    expect(api.calls).toEqual([]);
  });

  test("rejects a malformed secretKey before any Hub call", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    await expect(tool.execute({ sessionId: "sess-1", secretKey: "bad key!" })).rejects.toThrow(
      "secretKey must be",
    );
    await expect(tool.execute({ sessionId: "sess-1", secretKey: "x".repeat(129) })).rejects.toThrow(
      "secretKey must be",
    );
    expect(api.calls).toEqual([]);
  });

  test("rejects an invalid field value", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    await expect(
      tool.execute({ sessionId: "sess-1", secretKey: "k", ref: "e1", field: "totp" }),
    ).rejects.toThrow("field must be username or password");
    expect(api.calls).toEqual([]);
  });

  test("surfaces the full Hub error vocabulary without leaking values", async () => {
    const { api, tool } = setup(BrowserFillSecretTool);
    const cases: [string, string][] = [
      ["muzzle: secret_unsupported: Secret cannot be used for browser fill.", "secret_unsupported"],
      [
        "muzzle: secret_pending: Secret is pending metadata from its external source.",
        "secret_pending",
      ],
      ["muzzle: not_found: Secret not found.", "not_found"],
      [
        "muzzle: human_required: This step needs a human (MFA/CAPTCHA); out of current scope.",
        "human_required",
      ],
      [
        "muzzle: upstream_unavailable: External secret source is unavailable.",
        "upstream_unavailable",
      ],
      ["muzzle: upstream_auth: External secret source authentication failed.", "upstream_auth"],
      ["muzzle: upstream_timeout: External secret source timed out.", "upstream_timeout"],
      [
        "muzzle: upstream_rate_limited: External secret source rate-limited the request.",
        "upstream_rate_limited",
      ],
      ["muzzle: rate_limited: Too many requests.", "rate_limited"],
      ["muzzle: navigator_error: Navigator request failed.", "navigator_error"],
    ];
    for (const [message, code] of cases) {
      api.browserError = new Error(message);
      await expect(tool.execute({ sessionId: "sess-1", secretKey: "site-login" })).rejects.toThrow(
        code,
      );
      // The error message must not contain secret values.
      expect(message).not.toContain("password-value");
    }
  });
});

describe("browser_screenshot", () => {
  test("returns native MCP image content block", async () => {
    const { api, tool } = setup(BrowserScreenshotTool);
    const result = (await tool.execute({ sessionId: "sess-1" })) as {
      $mcpContent: { type: string; data: string; mimeType: string }[];
    };
    expect(result.$mcpContent).toHaveLength(1);
    expect(result.$mcpContent[0]?.type).toBe("image");
    expect(result.$mcpContent[0]?.data).toBe("aGVsbG8=");
    expect(result.$mcpContent[0]?.mimeType).toBe("image/jpeg");
    expect(api.calls).toEqual([{ method: "browserScreenshot", args: ["sess-1"] }]);
  });

  test("rejects a missing sessionId", async () => {
    const { api, tool } = setup(BrowserScreenshotTool);
    await expect(tool.execute({})).rejects.toThrow("sessionId");
    expect(api.calls).toEqual([]);
  });
});

describe("browser_downloads", () => {
  test("returns the session's download descriptors", async () => {
    const { api, tool } = setup(BrowserDownloadsTool);
    const result = (await tool.execute({ sessionId: "sess-1" })) as DownloadArtifactDescriptor[];
    expect(result).toEqual([DOWNLOAD_DESCRIPTOR]);
    expect(api.calls).toEqual([{ method: "browserDownloads", args: ["sess-1"] }]);
  });

  test("rejects a malformed sessionId before any Hub call", async () => {
    const { api, tool } = setup(BrowserDownloadsTool);
    await expect(tool.execute({ sessionId: "bad session!" })).rejects.toThrow(
      "sessionId must be 1-64 chars",
    );
    await expect(tool.execute({})).rejects.toThrow("sessionId");
    expect(api.calls).toEqual([]);
  });

  test("surfaces download_unsupported and Hub errors verbatim", async () => {
    const { api, tool } = setup(BrowserDownloadsTool);
    api.browserError = new Error(
      "muzzle: download_unsupported: This exclave cannot fetch download bytes directly.",
    );
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("download_unsupported");
  });
});

describe("browser_download_save", () => {
  const VALID = {
    sessionId: "sess-1",
    artifactId: "a".repeat(32),
    destPath: "/tmp/muzzle-download-test/report.pdf",
  };

  test("passes the params through and returns {path, byteLength, sha256}", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    const result = (await tool.execute(VALID)) as BrowserDownloadSaveResult;
    expect(result).toEqual({
      path: VALID.destPath,
      byteLength: 5,
      sha256: "b".repeat(64),
    });
    expect(api.calls).toEqual([{ method: "browserDownloadSave", args: [VALID] }]);
  });

  test("passes overwrite: true through", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    await tool.execute({ ...VALID, overwrite: true });
    expect(api.calls).toEqual([
      { method: "browserDownloadSave", args: [{ ...VALID, overwrite: true }] },
    ]);
  });

  test("rejects a relative destPath before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    for (const destPath of ["report.pdf", "./report.pdf", "tmp/report.pdf", ""]) {
      await expect(tool.execute({ ...VALID, destPath })).rejects.toThrow(
        "destPath must be an absolute path",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects .. traversal in destPath before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    for (const destPath of ["/tmp/../etc/passwd", "/..", "/tmp/foo/../../etc/passwd", "/tmp/.."]) {
      await expect(tool.execute({ ...VALID, destPath })).rejects.toThrow(
        "destPath must be an absolute path",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects control characters in destPath before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    for (const destPath of [
      "/tmp/a\u0000b",
      "/tmp/a\u0001b",
      "/tmp/a\u001fb",
      "/tmp/a\u007fb",
      "/tmp/\u0000report.pdf",
    ]) {
      await expect(tool.execute({ ...VALID, destPath })).rejects.toThrow(
        "destPath must be an absolute path",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("enforces the shared destPath length cap (0.10.14 T44)", async () => {
    // The cap is the api layer's DEST_PATH_MAX_LENGTH, imported by this tool —
    // pin the boundary behaviorally so the two surfaces cannot drift.
    const { api, tool } = setup(BrowserDownloadSaveTool);
    const atCap = `/tmp/${"a".repeat(DEST_PATH_MAX_LENGTH - 5)}`;
    expect(atCap).toHaveLength(DEST_PATH_MAX_LENGTH);
    await tool.execute({ ...VALID, destPath: atCap });
    expect(api.calls).toHaveLength(1);

    const overCap = `${atCap}a`;
    await expect(tool.execute({ ...VALID, destPath: overCap })).rejects.toThrow(
      `at most ${DEST_PATH_MAX_LENGTH} chars`,
    );
    expect(api.calls).toHaveLength(1);
  });

  test("rejects dotfile and muzzle-internal destPath before any call (0.10.4 T26a)", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    for (const destPath of [
      "/home/agent/.bashrc",
      "/home/agent/.ssh/authorized_keys",
      "/tmp/.hidden/x",
      "/tmp/sub/.env",
      "/tmp/muzzle-mcp",
      "/tmp/muzzle-mcp.prev",
      "/tmp/activate.json",
      "/tmp/sub/muzzle-mcp",
    ]) {
      await expect(tool.execute({ ...VALID, destPath })).rejects.toThrow(
        "destPath must not contain dotfile components",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects a malformed artifactId before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    for (const artifactId of ["xyz", "A".repeat(32), "a".repeat(31), "a".repeat(33), 42]) {
      await expect(tool.execute({ ...VALID, artifactId })).rejects.toThrow(
        "artifactId must be 32 lowercase hex characters",
      );
    }
    expect(api.calls).toEqual([]);
  });

  test("rejects missing fields and unknown keys before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    await expect(
      tool.execute({ artifactId: VALID.artifactId, destPath: VALID.destPath }),
    ).rejects.toThrow("sessionId");
    await expect(tool.execute({ sessionId: "sess-1", destPath: VALID.destPath })).rejects.toThrow(
      "artifactId",
    );
    await expect(
      tool.execute({ sessionId: "sess-1", artifactId: VALID.artifactId }),
    ).rejects.toThrow("destPath");
    await expect(tool.execute({ ...VALID, bogus: 1 })).rejects.toThrow('Unknown key "bogus".');
    await expect(tool.execute("not-an-object")).rejects.toThrow("arguments must be an object");
    expect(api.calls).toEqual([]);
  });

  test("rejects a non-boolean overwrite before any call", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    await expect(tool.execute({ ...VALID, overwrite: "yes" })).rejects.toThrow(
      "overwrite must be a boolean",
    );
    expect(api.calls).toEqual([]);
  });

  test("surfaces the save-flow errors verbatim (download_not_found, refusals)", async () => {
    const { api, tool } = setup(BrowserDownloadSaveTool);
    api.browserError = new Error(
      'muzzle: download_not_found: no download descriptor cached for artifactId "a" in session "sess-1"',
    );
    await expect(tool.execute(VALID)).rejects.toThrow("download_not_found");
    api.browserError = new Error(
      'muzzle: download_save_refused: destination "/tmp/x" is a symbolic link',
    );
    await expect(tool.execute(VALID)).rejects.toThrow("download_save_refused");
    api.browserError = new Error(
      'muzzle: download_exists: destination "/tmp/x" already exists (pass overwrite: true to replace it)',
    );
    await expect(tool.execute(VALID)).rejects.toThrow("download_exists");
  });
});

describe("browser_close", () => {
  test("returns ok:true", async () => {
    const { api, tool } = setup(BrowserCloseTool);
    const result = (await tool.execute({ sessionId: "sess-1" })) as BrowserCloseResult;
    expect(result).toEqual({ ok: true });
    expect(api.calls).toEqual([{ method: "browserClose", args: ["sess-1"] }]);
  });

  test("rejects a malformed sessionId before any Hub call", async () => {
    const { api, tool } = setup(BrowserCloseTool);
    await expect(tool.execute({ sessionId: "" })).rejects.toThrow("sessionId");
    expect(api.calls).toEqual([]);
  });

  test("surfaces session_not_found", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error("muzzle: session_not_found: Browser session is no longer open.");
    const tool = new BrowserCloseTool(api);
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("session_not_found");
  });
});

describe("browser_profiles_list", () => {
  test("returns the calling exclave's saved profiles", async () => {
    const { api, tool } = setup(BrowserProfilesListTool);
    const result = (await tool.execute({})) as BrowserProfilesListResult;
    expect(result.profiles).toHaveLength(2);
    expect(result.profiles[0]).toEqual({
      name: "work",
      lastUsedAt: 1_800_000_000_000,
      expiresAt: 1_802_592_000_000,
      inUse: false,
    });
    expect(result.profiles[1]?.inUse).toBe(true);
    expect(api.calls).toEqual([{ method: "browserProfilesList", args: [] }]);
  });

  test("accepts an absent input (no arguments)", async () => {
    const { api, tool } = setup(BrowserProfilesListTool);
    await tool.execute(undefined);
    expect(api.calls).toEqual([{ method: "browserProfilesList", args: [] }]);
  });

  test("rejects any input key before any Hub call (the op takes {})", async () => {
    const { api, tool } = setup(BrowserProfilesListTool);
    await expect(tool.execute({ profile: "work" })).rejects.toThrow('Unknown key "profile".');
    expect(api.calls).toEqual([]);
  });

  test("surfaces Hub errors verbatim (browser_disabled)", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error("muzzle: browser_disabled: Browser is disabled.");
    const tool = new BrowserProfilesListTool(api);
    await expect(tool.execute({})).rejects.toThrow("browser_disabled");
  });
});

describe("browser_profile_delete", () => {
  test("passes the profile name through and returns ok", async () => {
    const { api, tool } = setup(BrowserProfileDeleteTool);
    const result = (await tool.execute({ profile: "work" })) as { ok: boolean };
    expect(result).toEqual({ ok: true });
    expect(api.calls).toEqual([{ method: "browserProfileDelete", args: ["work"] }]);
  });

  test("rejects a malformed profile name before any Hub call", async () => {
    const { api, tool } = setup(BrowserProfileDeleteTool);
    for (const profile of [".hidden", "-flag", "bad name", "x".repeat(65), ""]) {
      await expect(tool.execute({ profile })).rejects.toThrow("profile must be 1-64 chars");
    }
    await expect(tool.execute({})).rejects.toThrow("profile must be 1-64 chars");
    expect(api.calls).toEqual([]);
  });

  test("rejects unknown input keys", async () => {
    const { api, tool } = setup(BrowserProfileDeleteTool);
    await expect(tool.execute({ profile: "work", sessionId: "sess-1" })).rejects.toThrow(
      'Unknown key "sessionId".',
    );
    expect(api.calls).toEqual([]);
  });

  test("surfaces profile_in_use and not_found verbatim", async () => {
    const { api, tool } = setup(BrowserProfileDeleteTool);
    api.browserError = new Error(
      "muzzle: profile_in_use: Profile is bound to a live session; close it first.",
    );
    await expect(tool.execute({ profile: "work" })).rejects.toThrow("profile_in_use");
    api.browserError = new Error("muzzle: not_found: Profile not found.");
    await expect(tool.execute({ profile: "work" })).rejects.toThrow("not_found");
  });
});

describe("tool metadata", () => {
  test("all thirteen tools have distinct names and non-empty descriptions", () => {
    const api = new MockBrowserApi();
    const tools = [
      new BrowserOpenTool(api),
      new BrowserNavigateTool(api),
      new BrowserReloadTool(api),
      new BrowserSnapshotTool(api),
      new BrowserActTool(api),
      new BrowserFillSecretTool(api),
      new BrowserRequestTakeoverTool(api),
      new BrowserScreenshotTool(api),
      new BrowserDownloadsTool(api),
      new BrowserDownloadSaveTool(api),
      new BrowserCloseTool(api),
      new BrowserProfilesListTool(api),
      new BrowserProfileDeleteTool(api),
    ];
    const names = tools.map((t) => t.name);
    expect(names).toEqual([
      "browser_open",
      "browser_navigate",
      "browser_reload",
      "browser_snapshot",
      "browser_act",
      "browser_fill_secret",
      "browser_request_takeover",
      "browser_screenshot",
      "browser_downloads",
      "browser_download_save",
      "browser_close",
      "browser_profiles_list",
      "browser_profile_delete",
    ]);
    expect(new Set(names).size).toBe(13);
    for (const tool of tools) {
      expect(tool.description.length).toBeGreaterThan(20);
      expect(tool.inputSchema).toBeDefined();
    }
  });

  test("no tool schema exposes cookies, CDP, evaluate or arbitrary selectors", () => {
    const api = new MockBrowserApi();
    const tools = [
      new BrowserOpenTool(api),
      new BrowserNavigateTool(api),
      new BrowserReloadTool(api),
      new BrowserSnapshotTool(api),
      new BrowserActTool(api),
      new BrowserFillSecretTool(api),
      new BrowserRequestTakeoverTool(api),
      new BrowserScreenshotTool(api),
      new BrowserDownloadsTool(api),
      new BrowserDownloadSaveTool(api),
      new BrowserCloseTool(api),
      new BrowserProfilesListTool(api),
      new BrowserProfileDeleteTool(api),
    ];
    // Schema property names and enum values must not offer banned capabilities.
    // (Descriptions legitimately mention what is NOT exposed, as warnings.)
    // "download" is NOT banned here: file downloads are a supported feature
    // since navigator file download support (browser_downloads /
    // browser_download_save) — what stays banned is arbitrary file ACCESS
    // (file:// URLs, arbitrary selectors, CDP).
    const banned = ["cookie", "cdp", "evaluate", "selector", "storageState", "file://"];
    for (const tool of tools) {
      const schemaStr = JSON.stringify(tool.inputSchema).toLowerCase();
      for (const word of banned) {
        expect(schemaStr).not.toContain(word.toLowerCase());
      }
      // The only string enums are action (click/fill/type/press/click_at/drag),
      // field (username/password), the navigation waitUntil condition
      // (load/domcontentloaded), the 0.9.2 snapshot modes
      // (full/compact/interactive) and the 0.9.3 autoScreenshot modes
      // (off/on_change) - no arbitrary command vocabulary.
      const schema = tool.inputSchema as {
        properties?: Record<string, { enum?: string[] }>;
      };
      for (const prop of Object.values(schema.properties ?? {})) {
        if (prop.enum !== undefined) {
          for (const value of prop.enum) {
            expect([
              "click",
              "fill",
              "type",
              "press",
              "click_at",
              "drag",
              "username",
              "password",
              "load",
              "domcontentloaded",
              "full",
              "compact",
              "interactive",
              "diff",
              "off",
              "on_change",
            ]).toContain(value);
          }
        }
      }
    }
  });

  test("fill_secret description warns about human_required for MFA", () => {
    const { tool } = setup(BrowserFillSecretTool);
    expect(tool.description).toContain("human_required");
  });

  test("open/close descriptions state the factual session lifecycle (no close imperative)", () => {
    const api = new MockBrowserApi();
    const open = new BrowserOpenTool(api).description;
    expect(open).toContain("across turns");
    expect(open).toContain("browser_close");
    expect(open).toContain("idle timeout");
    const close = new BrowserCloseTool(api).description;
    expect(close).toContain("Close");
    expect(close).toContain("profile lock");
    expect(close).not.toContain("always close sessions when done");
    expect(open).not.toContain("always close sessions when done");
  });

  test("0.9.13: descriptions document the navigate compact-snapshot default and inline visual options", () => {
    const api = new MockBrowserApi();
    // browser_open advertises autoScreenshot for visual tasks
    const open = new BrowserOpenTool(api).description;
    expect(open).toContain('autoScreenshot: "on_change"');
    expect(open).toContain("browser_screenshot");
    // browser_navigate documents the default compact snapshot, the opt-out,
    // the mode detail levels and the includeScreenshot suppression
    const navigate = new BrowserNavigateTool(api).description;
    expect(navigate).toContain('snapshotMode "compact"');
    expect(navigate).toContain("includeSnapshot: false");
    expect(navigate).toContain('snapshotMode "interactive"/"full"');
    expect(navigate).toContain("includeScreenshot: true");
    expect(navigate).toContain("suppresses the default snapshot");
    // the contradictory challenge wording is gone: refs come from the
    // returned snapshot first, a standalone snapshot only if it was omitted
    expect(navigate).not.toContain("take a browser_snapshot and complete");
    expect(navigate).toContain("use the returned snapshot refs");
    expect(navigate).toContain("complete the challenge with browser_act");
    // browser_act documents the same compact-snapshot default (0.9.21), the
    // opt-out, the screenshot suppression and includeScreenshot
    const act = new BrowserActTool(api).description;
    expect(act).toContain('snapshotMode "compact"');
    expect(act).toContain("includeSnapshot: false");
    expect(act).toContain("suppresses the default snapshot");
    expect(act).toContain("includeScreenshot: true");
    // browser_screenshot redirects to the inline options after navigate/act
    const screenshot = new BrowserScreenshotTool(api).description;
    expect(screenshot).toContain("includeScreenshot: true");
    expect(screenshot).toContain('autoScreenshot: "on_change"');
    expect(screenshot).toContain("browser_navigate");
    expect(screenshot).toContain("browser_act");
  });

  test("0.9.16: the browser_snapshot description documents the compact default and the actionable footer", () => {
    const api = new MockBrowserApi();
    const snapshot = new BrowserSnapshotTool(api).description;
    // The default is compact now; full is the explicit verbatim opt-in.
    expect(snapshot).toContain('The default mode is "compact"');
    expect(snapshot).toContain('mode "full" is the verbatim opt-in');
    expect(snapshot).toContain("snapshot_too_large");
    // The truncation footer carries the actionable hint.
    expect(snapshot).toContain("lines omitted to fit budget");
    expect(snapshot).toContain('browser_snapshot(mode="interactive") or maxDepth to narrow');
    // browser_act gained the same compact-snapshot default later (0.9.21).
    const act = new BrowserActTool(api).description;
    expect(act).toContain('snapshotMode "compact"');
    expect(act).toContain("includeSnapshot: false");
  });

  test("0.9.19: the browser_act description documents drag and the browser_reload description documents the reload contract", () => {
    const api = new MockBrowserApi();
    // browser_act documents the drag action: from/to endpoints, ref
    // preferred, coordinates from screenshots, the steps hint and the
    // fresh-snapshot-after-timeout guidance.
    const act = new BrowserActTool(api).description;
    expect(act).toContain("drag");
    expect(act).toContain("from/to endpoint objects");
    expect(act).toContain("{ref}");
    expect(act).toContain("{x, y}");
    expect(act).toContain("browser_screenshot");
    expect(act).toContain("steps");
    expect(act).toContain("take a fresh browser_snapshot before retrying");
    // browser_reload documents: reloads the current page (no url), preserves
    // cookies/storage with a fresh document/JS heap, rejects non-HTTPS pages,
    // and is not safely retryable after a timeout.
    const reload = new BrowserReloadTool(api).description;
    expect(reload).toContain("Reload the current page");
    expect(reload).toContain("cookies and storage survive");
    expect(reload).toContain("no url argument");
    expect(reload).toContain("not_allowed");
    expect(reload).toContain("NOT safely retryable");
    expect(reload).toContain("browser_snapshot");
  });
});

// --- MCP-level: tools/list + tools/call through the real handler -----------------

function allBrowserTools(api: Api) {
  return [
    new BrowserOpenTool(api),
    new BrowserNavigateTool(api),
    new BrowserReloadTool(api),
    new BrowserSnapshotTool(api),
    new BrowserActTool(api),
    new BrowserFillSecretTool(api),
    new BrowserRequestTakeoverTool(api),
    new BrowserScreenshotTool(api),
    new BrowserDownloadsTool(api),
    new BrowserDownloadSaveTool(api),
    new BrowserCloseTool(api),
    new BrowserProfilesListTool(api),
    new BrowserProfileDeleteTool(api),
  ];
}

function makeMcpHandler(api: Api) {
  return createMcpHandler({
    tools: allBrowserTools(api),
    log: () => {},
    version: "0.2.0",
  });
}

function resultOf(response: McpResponse | undefined): Record<string, unknown> {
  if (!response || !("result" in response)) throw new Error("expected a result response");
  return response.result;
}

function errorOf(response: McpResponse | undefined): { code: number; message: string } {
  if (!response || !("error" in response)) throw new Error("expected an error response");
  return response.error;
}

describe("MCP tools/list", () => {
  test("lists all thirteen browser tools with action-only schemas", async () => {
    const handler = makeMcpHandler(new MockBrowserApi());
    // Legacy handshake first.
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const list = await handler.handle({ id: 2, method: "tools/list", params: {} });
    const tools = JSON.parse(JSON.stringify(resultOf(list).tools)) as {
      name: string;
      description: string;
      inputSchema: Record<string, unknown>;
    }[];

    expect(tools.map((t) => t.name)).toEqual([
      "browser_open",
      "browser_navigate",
      "browser_reload",
      "browser_snapshot",
      "browser_act",
      "browser_fill_secret",
      "browser_request_takeover",
      "browser_screenshot",
      "browser_downloads",
      "browser_download_save",
      "browser_close",
      "browser_profiles_list",
      "browser_profile_delete",
    ]);

    // browser_act schema: action enum is the whitelist, no free-form command.
    const byName = (name: string) => {
      const tool = tools.find((t) => t.name === name);
      if (!tool) throw new Error(`missing tool ${name}`);
      return tool;
    };
    const act = byName("browser_act");
    const actProps = act.inputSchema.properties as Record<string, { enum?: string[] }>;
    expect(actProps?.action?.enum).toEqual(["click", "fill", "type", "press", "click_at", "drag"]);
    // ref is required for click/fill/type/press but forbidden for click_at,
    // and action itself is optional at the schema level because a batched
    // call carries actions[] instead — so only sessionId stays in `required`
    // (the companion and single-or-batch mode rules run in the DTO, mirroring
    // the navigator's ActDto).
    expect((act.inputSchema.required as string[]).sort()).toEqual(["sessionId"]);
    // click_at coordinates are integer viewport pixels.
    const actSchema = act.inputSchema as {
      properties?: Record<string, { type?: string }>;
    };
    expect(actSchema.properties?.x?.type).toBe("integer");
    expect(actSchema.properties?.y?.type).toBe("integer");

    // browser_fill_secret schema: field enum is username/password only.
    const fill = byName("browser_fill_secret");
    const fillProps = fill.inputSchema.properties as Record<string, { enum?: string[] }>;
    expect(fillProps?.field?.enum).toEqual(["username", "password"]);
    expect((fill.inputSchema.required as string[]).sort()).toEqual(["secretKey", "sessionId"]);

    // browser_navigate requires sessionId+url.
    const nav = byName("browser_navigate");
    expect((nav.inputSchema.required as string[]).sort()).toEqual(["sessionId", "url"]);

    // browser_reload (0.9.19) requires only the sessionId — no url field.
    const reload = byName("browser_reload");
    expect((reload.inputSchema.required as string[]).sort()).toEqual(["sessionId"]);
    expect(Object.keys(reload.inputSchema.properties as Record<string, unknown>).sort()).toEqual(
      ["includeScreenshot", "includeSnapshot", "sessionId", "snapshotMode", "waitUntil"].sort(),
    );

    // browser_open takes no required args; profile is an optional string.
    const open = byName("browser_open");
    expect(open.inputSchema.required).toBeUndefined();
    const openProps = open.inputSchema.properties as Record<string, { type?: string }>;
    expect(openProps?.profile?.type).toBe("string");
    expect(openProps?.recordVideo?.type).toBe("boolean");

    // browser_profiles_list takes no input properties at all.
    const profilesList = byName("browser_profiles_list");
    expect(profilesList.inputSchema.required).toBeUndefined();
    expect(
      Object.keys((profilesList.inputSchema.properties as Record<string, unknown>) ?? {}),
    ).toEqual([]);

    // browser_profile_delete requires exactly the profile name.
    const del = byName("browser_profile_delete");
    expect((del.inputSchema.required as string[]).sort()).toEqual(["profile"]);
    const delProps = del.inputSchema.properties as Record<string, { type?: string }>;
    expect(delProps?.profile?.type).toBe("string");

    // browser_downloads requires exactly the sessionId.
    const downloads = byName("browser_downloads");
    expect((downloads.inputSchema.required as string[]).sort()).toEqual(["sessionId"]);

    // browser_download_save requires sessionId+artifactId+destPath; overwrite is optional.
    const save = byName("browser_download_save");
    expect((save.inputSchema.required as string[]).sort()).toEqual([
      "artifactId",
      "destPath",
      "sessionId",
    ]);
    const saveProps = save.inputSchema.properties as Record<string, { type?: string }>;
    expect(saveProps?.overwrite?.type).toBe("boolean");
  });
});

describe("MCP tools/call", () => {
  test("routes browser_open through the tool to the Api", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "browser_open", arguments: {} },
    });
    const content = resultOf(call).content as { type: string; text: string }[];
    expect(content[0]?.type).toBe("text");
    const parsed = JSON.parse(content[0]?.text ?? "{}") as BrowserOpenResult;
    expect(parsed.sessionId).toBe("sess-abc-123");
    expect(api.calls).toEqual([{ method: "browserOpen", args: [{}] }]);
  });

  test("rejects a string boolean at the MCP boundary — no coercion before the strict DTO (A30)", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    // A30 observed recordVideo:"true" coerced to true live — that coercion
    // happened in the harness MCP client, NOT in this repo's boundary: the
    // handler passes params.arguments through untransformed and the strict
    // DTO refuses the string. This test locks that in.
    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "browser_open", arguments: { recordVideo: "true" } },
    });
    const result = resultOf(call);
    expect(result.isError).toBe(true);
    const content = result.content as { type: string; text: string }[];
    expect(content[0]?.text).toContain("recordVideo must be a boolean value");
    expect(api.calls).toEqual([]);
  });

  test("rejects an own __proto__ key at the MCP boundary — no silent stripping (A30)", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    // JSON.parse (the wire decode) preserves __proto__ as an OWN key, and
    // the strict DTO's unknown-key loop sees it — the key is rejected, not
    // silently dropped. A30 observed it stripped live; that stripping
    // happened in the harness MCP client before the request reached this repo.
    const args = JSON.parse('{"sessionId":"sess-1","__proto__":{"polluted":true}}');
    expect(Object.hasOwn(args, "__proto__")).toBe(true);
    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "browser_close", arguments: args },
    });
    const result = resultOf(call);
    expect(result.isError).toBe(true);
    const content = result.content as { type: string; text: string }[];
    expect(content[0]?.text).toContain('Unknown key "__proto__".');
    expect(api.calls).toEqual([]);
    // No prototype pollution either.
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  test("routes browser_fill_secret and returns only field names", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: {
        name: "browser_fill_secret",
        arguments: { sessionId: "sess-1", secretKey: "site-login" },
      },
    });
    const content = resultOf(call).content as { type: string; text: string }[];
    const parsed = JSON.parse(content[0]?.text ?? "{}") as BrowserFillSecretResult;
    expect(parsed).toEqual({ filled: ["username", "password"] });
    // Field NAMES are returned (that is the contract); secret VALUES are not.
    // The mock never had values, so the response text is exactly the field list.
    expect(content[0]?.text).not.toContain("alice@");
    expect(content[0]?.text).not.toContain("secret-value");
    expect(content[0]?.text).not.toContain("hunter2");
  });

  test("a DTO rejection answers an isError tool result and never calls the Api", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: {
        name: "browser_navigate",
        arguments: { sessionId: "sess-1", url: "http://insecure.example.com/" },
      },
    });
    const result = resultOf(call);
    expect(result.isError).toBe(true);
    const content = result.content as { type: string; text: string }[];
    expect(content[0]?.text).toContain("https");
    expect(api.calls).toEqual([]);
  });

  test("a Hub error surfaces as an isError tool result with the Hub's code", async () => {
    const api = new MockBrowserApi();
    api.browserError = new Error("muzzle: browser_disabled: Browser is disabled.");
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "browser_open", arguments: {} },
    });
    const result = resultOf(call);
    expect(result.isError).toBe(true);
    const content = result.content as { type: string; text: string }[];
    expect(content[0]?.text).toContain("browser_disabled");
  });

  test("an unknown browser tool name is rejected", async () => {
    const handler = makeMcpHandler(new MockBrowserApi());
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });

    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: { name: "browser_evaluate", arguments: {} },
    });
    expect(errorOf(call).message).toContain("not found");
  });

  test("modern protocol (server/discover) lists and calls browser tools", async () => {
    const api = new MockBrowserApi();
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "server/discover", params: {} });

    const list = await handler.handle({ id: 2, method: "tools/list", params: {} });
    expect(resultOf(list).resultType).toBe("complete");
    const tools = JSON.parse(JSON.stringify(resultOf(list).tools)) as { name: string }[];
    expect(tools).toHaveLength(13);

    const call = await handler.handle({
      id: 3,
      method: "tools/call",
      params: { name: "browser_snapshot", arguments: { sessionId: "sess-1" } },
    });
    expect(resultOf(call).resultType).toBe("complete");
    const content = resultOf(call).content as { type: string; text: string }[];
    const parsed = JSON.parse(content[0]?.text ?? "{}") as BrowserSnapshotResult;
    expect(parsed.snapshot).toContain("ref=e3");
  });
});

describe("BROWSER_TOOLS catalog (F13)", () => {
  /** MCP tool name -> ops method, in wire order (the server's BROWSER_METHODS). */
  const EXPECTED: ReadonlyArray<readonly [string, string]> = [
    ["browser_open", "browser.open"],
    ["browser_navigate", "browser.navigate"],
    ["browser_reload", "browser.reload"],
    ["browser_snapshot", "browser.snapshot"],
    ["browser_act", "browser.act"],
    ["browser_fill_secret", "browser.fill_secret"],
    ["browser_request_takeover", "browser.request_takeover"],
    ["browser_screenshot", "browser.screenshot"],
    ["browser_downloads", "browser.downloads"],
    ["browser_close", "browser.close"],
    ["browser_profiles_list", "browser.profiles.list"],
    ["browser_profile_delete", "browser.profile.delete"],
  ];
  /**
   * Client-local tools with NO Hub op: browser_download_save fetches the
   * bytes over the direct :9444 media path and writes them locally, so it
   * has no ops-method entry (it sits right after browser_downloads in the
   * catalog).
   */
  const CLIENT_LOCAL = ["browser_download_save"];
  const EXPECTED_NAMES = [
    "browser_open",
    "browser_navigate",
    "browser_reload",
    "browser_snapshot",
    "browser_act",
    "browser_fill_secret",
    "browser_request_takeover",
    "browser_screenshot",
    "browser_downloads",
    "browser_download_save",
    "browser_close",
    "browser_profiles_list",
    "browser_profile_delete",
  ];

  test("the catalog instantiates exactly the thirteen browser tools in wire order", () => {
    // The constructor only stores the api; no call is made.
    const stub = {} as Api;
    const tools = BROWSER_TOOLS.map((BrowserTool) => new BrowserTool(stub));
    expect(tools.map((tool) => tool.name)).toEqual(EXPECTED_NAMES);
  });

  test("every op-backed tool's ops method is in the shared protocol catalog", () => {
    for (const [, method] of EXPECTED) {
      expect((OPS_METHOD_NAMES as readonly string[]).includes(method), method).toBe(true);
    }
    // And the catalog lists no browser method without a tool.
    const catalogBrowser = (OPS_METHOD_NAMES as readonly string[]).filter((name) =>
      name.startsWith("browser."),
    );
    expect(catalogBrowser.sort()).toEqual(EXPECTED.map(([, method]) => method).sort());
    // The client-local tools deliberately have no ops method.
    for (const name of CLIENT_LOCAL) {
      expect(EXPECTED_NAMES).toContain(name);
      expect(EXPECTED.map(([toolName]) => toolName)).not.toContain(name);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback (client tools): autoScreenshot/includeScreenshot
// forwarding and the mixed [text, image] MCP content assembly (metadata text
// WITHOUT base64 + a native image block; plain JSON when no image attached).
// ---------------------------------------------------------------------------

describe("0.9.3 inline visual feedback (client tools)", () => {
  const shot = { imageBase64: "aGVsbG8=", mimeType: "image/jpeg" as const, bytes: 5 };

  test("browser_open forwards autoScreenshot and rejects invalid values", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    await tool.execute({ autoScreenshot: "on_change" });
    expect(api.calls).toEqual([{ method: "browserOpen", args: [{ autoScreenshot: "on_change" }] }]);
    await expect(tool.execute({ autoScreenshot: "always" })).rejects.toThrow(
      "autoScreenshot must be one of",
    );
    await expect(tool.execute({ autoScreenshot: true })).rejects.toThrow(
      "autoScreenshot must be one of",
    );
  });

  test("browser_navigate forwards includeScreenshot and rejects non-booleans", async () => {
    const { api, tool } = setup(BrowserNavigateTool);
    await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/",
      includeScreenshot: true,
    });
    expect(api.calls).toEqual([
      {
        method: "browserNavigate",
        args: ["sess-1", "https://example.com/", { includeScreenshot: true }],
      },
    ]);
    await expect(
      tool.execute({ sessionId: "sess-1", url: "https://example.com/", includeScreenshot: "yes" }),
    ).rejects.toThrow("includeScreenshot must be a boolean");
    expect(api.calls).toHaveLength(1);
  });

  test("browser_navigate returns plain JSON when no screenshot is attached", async () => {
    const api = new MockBrowserApi();
    api.navigateResult = {
      url: "https://example.com/",
      title: "Login page",
      screenshotOmitted: "sensitive_page",
    };
    const tool = new BrowserNavigateTool(api);
    const result = await tool.execute({ sessionId: "sess-1", url: "https://example.com/" });
    // No $mcpContent: the plain JSON result (omission markers included).
    expect(result).toEqual({
      url: "https://example.com/",
      title: "Login page",
      screenshotOmitted: "sensitive_page",
    });
  });

  test("browser_navigate assembles mixed [text, image] content when a screenshot is attached", async () => {
    const api = new MockBrowserApi();
    api.navigateResult = {
      url: "https://example.com/",
      title: "Login page",
      screenshot: shot,
    };
    const tool = new BrowserNavigateTool(api);
    const result = (await tool.execute({
      sessionId: "sess-1",
      url: "https://example.com/",
      includeScreenshot: true,
    })) as Record<string, unknown>;
    const blocks = result.$mcpContent as {
      type: string;
      text?: string;
      data?: string;
      mimeType?: string;
    }[];
    expect(blocks).toHaveLength(2);
    expect(blocks[0]?.type).toBe("text");
    // The metadata text carries NO base64 — only the attached markers.
    const text = blocks[0]?.text ?? "";
    expect(text).not.toContain("aGVsbG8=");
    const metadata = JSON.parse(text) as Record<string, unknown>;
    expect(metadata.screenshotAttached).toBe(true);
    expect(metadata.screenshotBytes).toBe(5);
    expect(metadata.screenshot).toBeUndefined();
    expect(metadata.url).toBe("https://example.com/");
    expect(metadata.title).toBe("Login page");
    expect(blocks[1]).toEqual({ type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" });
  });

  test("browser_act forwards includeScreenshot and assembles mixed content", async () => {
    const { api, tool } = setup(BrowserActTool);
    await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(api.calls).toEqual([
      {
        method: "browserAct",
        args: ["sess-1", { action: "click", ref: "e1", includeScreenshot: true }],
      },
    ]);
    api.actResult = {
      ok: true,
      url: "https://example.com/",
      title: "Login page",
      urlChanged: false,
      screenshot: shot,
    };
    const result = (await tool.execute({
      sessionId: "sess-1",
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    })) as Record<string, unknown>;
    const blocks = result.$mcpContent as {
      type: string;
      text?: string;
      data?: string;
      mimeType?: string;
    }[];
    expect(blocks).toHaveLength(2);
    const text = blocks[0]?.text ?? "";
    expect(text).not.toContain("aGVsbG8=");
    const metadata = JSON.parse(text) as Record<string, unknown>;
    expect(metadata.screenshotAttached).toBe(true);
    expect(metadata.ok).toBe(true);
    expect(blocks[1]).toEqual({ type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" });
    // A non-boolean includeScreenshot is refused before any Hub call.
    await expect(
      tool.execute({ sessionId: "sess-1", action: "click", ref: "e1", includeScreenshot: 1 }),
    ).rejects.toThrow("includeScreenshot must be a boolean");
  });

  test("browser_act returns plain JSON when the capture was omitted or unchanged", async () => {
    const { api, tool } = setup(BrowserActTool);
    api.actResult = { ok: true, screenshotOmitted: "too_large" };
    expect(await tool.execute({ sessionId: "sess-1", action: "click", ref: "e1" })).toEqual({
      ok: true,
      screenshotOmitted: "too_large",
    });
    api.actResult = { ok: true, screenshotUnchanged: true };
    expect(await tool.execute({ sessionId: "sess-1", action: "click", ref: "e1" })).toEqual({
      ok: true,
      screenshotUnchanged: true,
    });
  });

  test("MCP wire: a navigate with an attached screenshot answers mixed content blocks", async () => {
    const api = new MockBrowserApi();
    api.navigateResult = {
      url: "https://example.com/",
      title: "Login page",
      screenshot: shot,
    };
    const handler = makeMcpHandler(api);
    await handler.handle({ id: 1, method: "initialize", params: {} });
    await handler.handle({ method: "notifications/initialized" });
    const call = await handler.handle({
      id: 2,
      method: "tools/call",
      params: {
        name: "browser_navigate",
        arguments: { sessionId: "sess-1", url: "https://example.com/", includeScreenshot: true },
      },
    });
    const content = resultOf(call).content as {
      type: string;
      text?: string;
      data?: string;
      mimeType?: string;
    }[];
    expect(content).toHaveLength(2);
    expect(content[0]?.type).toBe("text");
    expect(content[0]?.text ?? "").not.toContain("aGVsbG8=");
    expect(content[1]).toEqual({ type: "image", data: "aGVsbG8=", mimeType: "image/jpeg" });
  });
});

// --- 0.9.18 egress identity: the tool forwards the cancellation signal --------

describe("browser_open tool egress identity plumbing (0.9.18)", () => {
  test("execute forwards the AbortSignal to api.browserOpen", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    const controller = new AbortController();
    let seenSignal: AbortSignal | undefined;
    const original = api.browserOpen.bind(api);
    api.browserOpen = (params?: BrowserOpenParams, signal?: AbortSignal) => {
      seenSignal = signal;
      return original(params, signal);
    };
    await tool.execute({}, controller.signal);
    expect(seenSignal).toBe(controller.signal);
  });

  test("execute without a signal keeps the pre-0.9.18 call shape", async () => {
    const { api, tool } = setup(BrowserOpenTool);
    await tool.execute({ profile: "work" });
    expect(api.calls).toEqual([{ method: "browserOpen", args: [{ profile: "work" }] }]);
  });
});

// --- CR16-02: the real registration loop (src/index.ts delegates to it) -------

describe("browser tool registration loop (registerBrowserTools)", () => {
  test("instantiates all thirteen tools in BROWSER_TOOLS order on the shared skeleton", () => {
    const api = new MockBrowserApi();
    const tools = registerBrowserTools(api, new OperationContinuationRegistry());
    expect(tools.map((t) => t.name)).toEqual([
      "browser_open",
      "browser_navigate",
      "browser_reload",
      "browser_snapshot",
      "browser_act",
      "browser_fill_secret",
      "browser_request_takeover",
      "browser_screenshot",
      "browser_downloads",
      "browser_download_save",
      "browser_close",
      "browser_profiles_list",
      "browser_profile_delete",
    ]);
    expect(tools).toHaveLength(BROWSER_TOOLS.length);
    for (const tool of tools) {
      expect(tool).toBeInstanceOf(BrowserTool);
    }
  });

  test("registers exactly the fill and takeover tools' continuations (instanceof gate)", () => {
    const api = new MockBrowserApi();
    const continuations = new OperationContinuationRegistry();
    const tools = registerBrowserTools(api, continuations);
    const fill = tools.find((t) => t instanceof BrowserFillSecretTool);
    expect(fill).toBeInstanceOf(BrowserFillSecretTool);
    // The registered continuations are the two tools' own adapters, so
    // wait_for_operation claims a ready secret.browser / browser.takeover
    // operation through them.
    expect(continuations.resolve("secret.browser")).toBe(
      (fill as BrowserFillSecretTool).continuation,
    );
    const takeover = tools.find((t) => t instanceof BrowserRequestTakeoverTool);
    expect(takeover).toBeInstanceOf(BrowserRequestTakeoverTool);
    expect(continuations.resolve("browser.takeover")).toBe(
      (takeover as BrowserRequestTakeoverTool).continuation,
    );
  });

  test("acceptsUndefinedInput is true only for browser_open and browser_profiles_list", () => {
    const api = new MockBrowserApi();
    const tools = registerBrowserTools(api, new OperationContinuationRegistry());
    const flagged = tools.filter((t) => t.acceptsUndefinedInput).map((t) => t.name);
    expect(flagged).toEqual(["browser_open", "browser_profiles_list"]);
  });
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 3: the browser_request_takeover tool.
// ---------------------------------------------------------------------------

describe("browser_request_takeover tool (HITP PR 3)", () => {
  const OPERATION_ID = `op_${"a".repeat(48)}`;

  function takeoverSnapshot(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
    return {
      operationId: OPERATION_ID,
      kind: "browser.takeover",
      status: "waiting_human",
      requiresApproval: false,
      summary: "Operator takeover requested",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      ...overrides,
    };
  }

  test("validates the shared input contract (sessionId + bounded reason)", async () => {
    const api = new MockBrowserApi();
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 1 });
    for (const input of [
      {},
      { sessionId: "" },
      { sessionId: "../etc" },
      { sessionId: "s1", reason: "x".repeat(241) },
      { sessionId: "s1", reason: "bad\u0000reason" },
      { sessionId: "s1", unknown: true },
    ]) {
      await expect(tool.execute(input)).rejects.toThrow();
    }
    expect(api.calls).toEqual([]);
  });

  test("forwards sessionId and reason and answers the structured waiting result", async () => {
    const api = new MockBrowserApi();
    api.operationWaitQueue.push(takeoverSnapshot());
    // Budget long enough for at least one poll slice; the mock repeats the
    // still-active snapshot until the budget elapses -> still_waiting.
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 30 });
    const result = (await tool.execute({
      sessionId: "sess-1",
      reason: "please solve the captcha",
    })) as Record<string, unknown>;
    expect(api.calls[0]).toEqual({
      method: "browserRequestTakeover",
      args: ["sess-1", "please solve the captcha"],
    });
    expect(result.status).toBe("waiting_human");
    expect(result.operationId).toBe(OPERATION_ID);
    expect(result.sessionId).toBe("sess-1");
    expect(typeof result.expiresAt).toBe("string");
    expect(result.hint).toContain("wait_for_operation");
  });

  test("an operator release inside the inline window claims once and answers the value-free released result", async () => {
    const api = new MockBrowserApi();
    api.operationWaitQueue.push(takeoverSnapshot({ status: "ready" }));
    api.operationClaimResult = {
      operationId: OPERATION_ID,
      kind: "browser.takeover",
      sessionId: "sess-1",
      releasedBy: "operator:ann",
      releasedAt: new Date().toISOString(),
    } as OperationClaimResult;
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 1000 });
    const result = (await tool.execute({ sessionId: "sess-1" })) as Record<string, unknown>;
    expect(result.released).toBe(true);
    expect(result.sessionId).toBe("sess-1");
    expect(result.hint).toContain("browser_snapshot");
    // Value-free: no releasedBy/releasedAt ride the tool answer.
    expect(Object.keys(result).sort()).toEqual(["hint", "released", "sessionId"]);
  });

  test("a terminal snapshot inside the window answers the structured terminal error", async () => {
    const api = new MockBrowserApi();
    api.operationWaitQueue.push(
      takeoverSnapshot({
        status: "expired",
        decidedAt: new Date().toISOString(),
        errorCode: "operation_expired",
      }),
    );
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 1000 });
    const result = (await tool.execute({ sessionId: "sess-1" })) as Record<string, unknown>;
    expect(result.status).toBe("error");
    expect(result.code).toBe("operation_terminal");
    // The browser.takeover branch: the operator already released, so the
    // message directs the agent to browser_snapshot instead of a retry.
    expect(result.message).toContain("operator already released control");
    expect(result.message).toContain("browser_snapshot");
  });

  test("the registered continuation sanitizes the claim for wait_for_operation", async () => {
    const api = new MockBrowserApi();
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 1 });
    expect(tool.continuation.kind).toBe("browser.takeover");
    const afterClaim = tool.continuation.afterClaim;
    expect(afterClaim).toBeDefined();
    const result = (await afterClaim?.({
      operationId: OPERATION_ID,
      claim: {
        operationId: OPERATION_ID,
        kind: "browser.takeover",
        sessionId: "sess-1",
        releasedBy: "operator:ann",
        releasedAt: new Date().toISOString(),
      } as OperationClaimResult,
    })) as Record<string, unknown>;
    expect(result).toEqual({
      sessionId: "sess-1",
      released: true,
      hint: "Operator released control. Call browser_snapshot to observe the current page state.",
    });
  });

  test("a malformed claim result fails closed", async () => {
    const api = new MockBrowserApi();
    api.operationWaitQueue.push(takeoverSnapshot({ status: "ready" }));
    api.operationClaimResult = {
      operationId: OPERATION_ID,
      kind: "browser.takeover",
      sessionId: 42,
    } as unknown as OperationClaimResult;
    const tool = new BrowserRequestTakeoverTool(api, { inlineWaitMs: 1000 });
    await expect(tool.execute({ sessionId: "sess-1" })).rejects.toThrow("malformed result");
  });
});
