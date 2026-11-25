import { describe, expect, test } from "bun:test";
import { handlePairingLink } from "./pairing-link";

interface Harness {
  redeemed: string[];
  handle(
    path: string,
    headers?: Record<string, string>,
    method?: string,
  ): Promise<Response | undefined>;
}

function harness(options: { token?: string } = {}): Harness {
  const redeemed: string[] = [];
  const deps = {
    async redeem(code: string) {
      redeemed.push(code);
      return code === "good" ? (options.token ?? "session-token") : undefined;
    },
    cookie: () => "muzzle_session=session-token; Path=/; HttpOnly",
  };

  return {
    redeemed,
    handle(path, headers = {}, method = "GET") {
      const url = new URL(`http://muzzle.local${path}`);
      return handlePairingLink(new Request(url.toString(), { method, headers }), url, deps);
    },
  };
}

describe("pairing link", () => {
  test("a top-level navigation redeems the code and sets the cookie", async () => {
    const h = harness();
    const response = await h.handle("/auth/connect/good", {
      accept: "text/html",
      "sec-fetch-mode": "navigate",
    });

    expect(response?.status).toBe(302);
    expect(response?.headers.get("location")).toBe("/clients");
    expect(response?.headers.get("set-cookie")).toContain("muzzle_session=");
    expect(h.redeemed).toEqual(["good"]);
  });

  test("a preview request gets a page with a confirm link and spends nothing", async () => {
    const h = harness();
    const response = await h.handle("/auth/connect/good", { accept: "text/html" });

    expect(response?.status).toBe(200);
    expect(response?.headers.get("content-type")).toContain("text/html");

    const body = await response?.text();
    expect(body).toContain('href="/auth/connect/good?confirm=1"');
    expect(h.redeemed).toEqual([]);
  });

  test("following the confirm link redeems even without Sec-Fetch headers", async () => {
    const h = harness();
    const response = await h.handle("/auth/connect/good?confirm=1", { accept: "text/html" });

    expect(response?.status).toBe(302);
    expect(response?.headers.get("location")).toBe("/clients");
    expect(h.redeemed).toEqual(["good"]);
  });

  test("an unknown or spent code redirects to the expired notice", async () => {
    const h = harness();
    const response = await h.handle("/auth/connect/spent", {
      "sec-fetch-mode": "navigate",
    });

    expect(response?.status).toBe(302);
    expect(response?.headers.get("location")).toBe("/login?pairing=expired");
  });

  test("non-pairing paths are not handled, non-GET is refused", async () => {
    const h = harness();
    expect(await h.handle("/clients")).toBeUndefined();

    const response = await h.handle("/auth/connect/good", {}, "POST");
    expect(response?.status).toBe(405);
    expect(h.redeemed).toEqual([]);
  });
});
