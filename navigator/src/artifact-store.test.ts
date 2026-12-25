/**
 * Unit tests for the navigator ArtifactStore (navigator/src/artifact-store.ts):
 * put/get round-trip with descriptor metadata, 128-bit random ids, the
 * (sessionId, exclaveId, hubBootId, expiresAt) binding, per-artifact expiry
 * (timer + lazy), the hard per-session quota and per-artifact cap, wipe
 * semantics, and the no-content-in-logs invariant.
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { ArtifactStore, ArtifactStoreError } from "./artifact-store";

const SESSION = "bs_store-1";
const OTHER_SESSION = "bs_store-2";
const EXCLAVE = "ex_store-1";
const OTHER_EXCLAVE = "ex_store-2";
const BOOT = "123e4567-e89b-42d3-a456-426614174000";
const OTHER_BOOT = "999e4567-e89b-42d3-a456-426614174000";

function makeStore(overrides: Record<string, unknown> = {}): ArtifactStore {
  return new ArtifactStore({
    sessionQuotaBytes: 1024,
    artifactTtlMs: 60_000,
    maxArtifactBytes: 512,
    ...overrides,
  } as ConstructorParameters<typeof ArtifactStore>[0]);
}

function put(store: ArtifactStore, data: Buffer, overrides: Record<string, unknown> = {}) {
  return store.put({
    sessionId: SESSION,
    exclaveId: EXCLAVE,
    hubBootId: BOOT,
    mimeType: "image/jpeg",
    data,
    ...overrides,
  });
}

describe("ArtifactStore put/get", () => {
  test("put returns a descriptor with computed metadata and get returns the bytes", () => {
    const store = makeStore();
    const data = Buffer.from("jpeg-bytes-0123456789");
    const descriptor = put(store, data);
    expect(descriptor.artifactId).toMatch(/^[0-9a-f]{32}$/);
    expect(descriptor.mimeType).toBe("image/jpeg");
    expect(descriptor.byteLength).toBe(data.length);
    expect(descriptor.sha256).toBe(createHash("sha256").update(data).digest("hex"));
    expect(descriptor.expiresAt).toBeGreaterThan(Date.now());
    const stored = store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT);
    expect(stored).not.toBeNull();
    expect(stored?.data.equals(data)).toBe(true);
    expect(stored?.sha256).toBe(descriptor.sha256);
    expect(store.artifactCount(SESSION)).toBe(1);
    expect(store.usageOf(SESSION)).toBe(data.length);
  });

  test("artifact ids are random and unique across puts", () => {
    const store = makeStore({ sessionQuotaBytes: 1_000_000, maxArtifactBytes: 1000 });
    const ids = new Set(
      Array.from(
        { length: 50 },
        () => put(store, Buffer.from(`payload-${Math.random()}`)).artifactId,
      ),
    );
    expect(ids.size).toBe(50);
  });

  test("get enforces the (sessionId, exclaveId, hubBootId) binding", () => {
    const store = makeStore();
    const descriptor = put(store, Buffer.from("bound-bytes"));
    // Wrong exclave id / boot id / session id all miss — a leaked id alone
    // is not a capability.
    expect(store.get(SESSION, descriptor.artifactId, OTHER_EXCLAVE, BOOT)).toBeNull();
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, OTHER_BOOT)).toBeNull();
    expect(store.get(OTHER_SESSION, descriptor.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.get(SESSION, "0".repeat(32), EXCLAVE, BOOT)).toBeNull();
    // The correctly bound read still works after all the misses.
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)).not.toBeNull();
  });

  test("put validates the structured input (DTO) and the payload shape", () => {
    const store = makeStore();
    expect(() => put(store, Buffer.from("x"), { mimeType: "text/html" })).toThrow(
      ArtifactStoreError,
    );
    expect(() => put(store, Buffer.from("x"), { sessionId: "bad id!" })).toThrow(
      ArtifactStoreError,
    );
    expect(() => put(store, Buffer.from("x"), { hubBootId: "not-a-uuid" })).toThrow(
      ArtifactStoreError,
    );
    expect(() => put(store, "not-a-buffer" as unknown as Buffer)).toThrow(ArtifactStoreError);
  });
});

describe("ArtifactStore caps and quota", () => {
  test("a payload over the per-artifact cap is refused, never truncated", () => {
    const store = makeStore({ maxArtifactBytes: 16 });
    expect(() => put(store, Buffer.alloc(17))).toThrow(ArtifactStoreError);
    try {
      put(store, Buffer.alloc(17));
    } catch (err) {
      expect((err as ArtifactStoreError).code).toBe("artifact_too_large");
    }
    // An empty payload is refused too (byteLength >= 1).
    expect(() => put(store, Buffer.alloc(0))).toThrow(ArtifactStoreError);
    expect(store.artifactCount(SESSION)).toBe(0);
  });

  test("the hard per-session quota refuses instead of evicting", () => {
    const store = makeStore({ sessionQuotaBytes: 100, maxArtifactBytes: 1000 });
    put(store, Buffer.alloc(60, 1));
    expect(() => put(store, Buffer.alloc(60, 2))).toThrow(ArtifactStoreError);
    try {
      put(store, Buffer.alloc(60, 2));
    } catch (err) {
      expect((err as ArtifactStoreError).code).toBe("artifact_quota_exceeded");
    }
    // The first artifact is untouched; quota is per session.
    expect(store.artifactCount(SESSION)).toBe(1);
    expect(store.usageOf(SESSION)).toBe(60);
    expect(store.usageOf(OTHER_SESSION)).toBe(0);
    put(store, Buffer.alloc(40, 3), { sessionId: OTHER_SESSION });
    expect(store.usageOf(OTHER_SESSION)).toBe(40);
  });

  test("deleting an artifact releases its quota", () => {
    const store = makeStore({ sessionQuotaBytes: 100, maxArtifactBytes: 1000 });
    const first = put(store, Buffer.alloc(60, 1));
    expect(() => put(store, Buffer.alloc(60, 2))).toThrow(ArtifactStoreError);
    expect(store.delete(SESSION, first.artifactId)).toBe(true);
    expect(store.usageOf(SESSION)).toBe(0);
    put(store, Buffer.alloc(60, 2));
    expect(store.artifactCount(SESSION)).toBe(1);
    expect(store.delete(SESSION, first.artifactId)).toBe(false);
  });
});

describe("ArtifactStore expiry", () => {
  test("an expired artifact misses on read and is evicted lazily", () => {
    let clock = 1_000_000;
    const store = makeStore({ now: () => clock, artifactTtlMs: 1_000 });
    const descriptor = put(store, Buffer.from("expiring"));
    expect(descriptor.expiresAt).toBe(1_001_000);
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)).not.toBeNull();
    clock += 1_001; // past expiresAt
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.artifactCount(SESSION)).toBe(0);
    expect(store.usageOf(SESSION)).toBe(0);
    expect(store.sessionCount).toBe(0);
  });

  test("the per-artifact expiry timer evicts without a read", async () => {
    const store = makeStore({ artifactTtlMs: 40 });
    const descriptor = put(store, Buffer.from("timed"));
    expect(store.artifactCount(SESSION)).toBe(1);
    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(store.artifactCount(SESSION)).toBe(0);
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)).toBeNull();
  });
});

describe("ArtifactStore wipe", () => {
  test("wipeSession destroys every artifact of the session synchronously", () => {
    const store = makeStore();
    const a = put(store, Buffer.from("a"));
    const b = put(store, Buffer.from("b"));
    put(store, Buffer.from("c"), { sessionId: OTHER_SESSION });
    expect(store.wipeSession(SESSION)).toBe(2);
    expect(store.get(SESSION, a.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.get(SESSION, b.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.artifactCount(SESSION)).toBe(0);
    expect(store.usageOf(SESSION)).toBe(0);
    // The other session is untouched.
    expect(store.artifactCount(OTHER_SESSION)).toBe(1);
    expect(store.wipeSession(SESSION)).toBe(0);
  });

  test("wipeAll destroys every session (navigator teardown)", () => {
    const store = makeStore();
    put(store, Buffer.from("a"));
    put(store, Buffer.from("b"));
    put(store, Buffer.from("c"), { sessionId: OTHER_SESSION });
    expect(store.wipeAll()).toBe(3);
    expect(store.sessionCount).toBe(0);
    expect(store.totalBytes).toBe(0);
  });
});

describe("ArtifactStore logging", () => {
  test("logs carry metadata only — never payload bytes", () => {
    const lines: Record<string, unknown>[] = [];
    const store = makeStore({ log: (fields: Record<string, unknown>) => lines.push(fields) });
    const secretPayload = Buffer.from("s3cret-page-content-must-not-be-logged");
    const descriptor = put(store, secretPayload);
    store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT);
    store.wipeSession(SESSION);
    const rendered = JSON.stringify(lines);
    expect(rendered).toContain(descriptor.artifactId);
    expect(rendered).toContain("artifact.stored");
    expect(rendered).not.toContain("s3cret-page-content-must-not-be-logged");
  });
});

describe("ArtifactStore Phase 1: video/webm per-MIME caps and wiped-except", () => {
  test("video/webm uses the bounded video cap, images keep the 2 MiB-style cap", () => {
    const store = makeStore({ maxArtifactBytes: 16 });
    // An image over the (small test) image cap is refused.
    expect(() => put(store, Buffer.alloc(17, 1), { mimeType: "image/jpeg" })).toThrow(
      ArtifactStoreError,
    );
    // A video uses the separate video cap (MEDIA_MAX_VIDEO_ARTIFACT_BYTES),
    // not the image cap — the test store's maxArtifactBytes only bounds images.
    const video = Buffer.alloc(17, 2);
    const descriptor = put(store, video, { mimeType: "video/webm" });
    expect(descriptor.mimeType).toBe("video/webm");
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)?.data.equals(video)).toBe(true);
  });

  test("a video over the 20 MiB video cap is refused, never truncated", () => {
    const store = makeStore({ sessionQuotaBytes: 64 * 1024 * 1024 });
    const tooBig = Buffer.alloc(20 * 1024 * 1024 + 1, 3);
    expect(() => put(store, tooBig, { mimeType: "video/webm" })).toThrow(ArtifactStoreError);
    try {
      put(store, tooBig, { mimeType: "video/webm" });
    } catch (err) {
      expect((err as ArtifactStoreError).code).toBe("artifact_too_large");
    }
    expect(store.artifactCount(SESSION)).toBe(0);
  });

  test("the per-session quota is shared across images and video", () => {
    const store = makeStore({ sessionQuotaBytes: 100, maxArtifactBytes: 1000 });
    put(store, Buffer.alloc(60, 1), { mimeType: "video/webm" });
    expect(() => put(store, Buffer.alloc(41, 2), { mimeType: "image/jpeg" })).toThrow(
      ArtifactStoreError,
    );
    expect(store.usageOf(SESSION)).toBe(60);
  });

  test("wipeSession keeps the excepted artifact (closed-recording retention)", () => {
    const store = makeStore();
    const old = put(store, Buffer.from("old-screenshot"));
    const recording = put(store, Buffer.from("webm-bytes"), { mimeType: "video/webm" });
    expect(store.wipeSession(SESSION, recording.artifactId)).toBe(1);
    expect(store.get(SESSION, old.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.get(SESSION, recording.artifactId, EXCLAVE, BOOT)).not.toBeNull();
    expect(store.usageOf(SESSION)).toBe(recording.byteLength);
  });
});

describe("ArtifactStore downloads: filename and the application/octet-stream cap", () => {
  test("put with a filename stores it and get exposes it on the StoredArtifact", () => {
    const store = makeStore({ sessionQuotaBytes: 1024 * 1024 });
    const data = Buffer.from("downloaded-bytes");
    const descriptor = put(store, data, {
      mimeType: "application/octet-stream",
      filename: "report.pdf",
    });
    expect(descriptor.mimeType).toBe("application/octet-stream");
    expect(descriptor.filename).toBe("report.pdf");
    const stored = store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT);
    expect(stored).not.toBeNull();
    expect(stored?.filename).toBe("report.pdf");
    expect(stored?.data.equals(data)).toBe(true);
    // An artifact put WITHOUT a filename keeps the field absent.
    const plain = put(store, Buffer.from("screenshot"));
    expect(plain.filename).toBeUndefined();
    expect(store.get(SESSION, plain.artifactId, EXCLAVE, BOOT)?.filename).toBeUndefined();
  });

  test("the filename is DTO-validated (already-sanitized wire shape only)", () => {
    const store = makeStore();
    // Traversal, quotes, semicolons, control chars and leading dots are all
    // refused — producers must run sanitizeDownloadFilename first.
    for (const filename of ["../etc/passwd", 'a"b"c.txt', "a;b.txt", ".hidden", "a\tb.txt"]) {
      expect(() =>
        put(store, Buffer.from("x"), { mimeType: "application/octet-stream", filename }),
      ).toThrow(ArtifactStoreError);
    }
    expect(store.artifactCount(SESSION)).toBe(0);
  });

  test("application/octet-stream is accepted up to the 20 MiB download cap", () => {
    const store = makeStore({ sessionQuotaBytes: 64 * 1024 * 1024 });
    const atCap = Buffer.alloc(20 * 1024 * 1024, 5);
    const descriptor = put(store, atCap, {
      mimeType: "application/octet-stream",
      filename: "at-cap.bin",
    });
    expect(descriptor.byteLength).toBe(20 * 1024 * 1024);
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)?.data.equals(atCap)).toBe(true);
  });

  test("a download over the 20 MiB cap is refused, never truncated", () => {
    const store = makeStore({ sessionQuotaBytes: 64 * 1024 * 1024 });
    const tooBig = Buffer.alloc(20 * 1024 * 1024 + 1, 6);
    expect(() =>
      put(store, tooBig, { mimeType: "application/octet-stream", filename: "too-big.bin" }),
    ).toThrow(ArtifactStoreError);
    try {
      put(store, tooBig, { mimeType: "application/octet-stream", filename: "too-big.bin" });
    } catch (err) {
      expect((err as ArtifactStoreError).code).toBe("artifact_too_large");
    }
    expect(store.artifactCount(SESSION)).toBe(0);
  });

  test("the per-session quota refuses a download that would exceed it", () => {
    const store = makeStore({ sessionQuotaBytes: 100, maxArtifactBytes: 1000 });
    put(store, Buffer.alloc(60, 1), { mimeType: "application/octet-stream", filename: "a.bin" });
    expect(() =>
      put(store, Buffer.alloc(60, 2), { mimeType: "application/octet-stream", filename: "b.bin" }),
    ).toThrow(ArtifactStoreError);
    try {
      put(store, Buffer.alloc(60, 2), {
        mimeType: "application/octet-stream",
        filename: "b.bin",
      });
    } catch (err) {
      expect((err as ArtifactStoreError).code).toBe("artifact_quota_exceeded");
    }
    expect(store.usageOf(SESSION)).toBe(60);
  });

  test("wipeSession clears stored downloads synchronously", () => {
    const store = makeStore({ sessionQuotaBytes: 1024 * 1024 });
    const descriptor = put(store, Buffer.from("download-bytes"), {
      mimeType: "application/octet-stream",
      filename: "wipe-me.bin",
    });
    expect(store.artifactCount(SESSION)).toBe(1);
    expect(store.wipeSession(SESSION)).toBe(1);
    expect(store.get(SESSION, descriptor.artifactId, EXCLAVE, BOOT)).toBeNull();
    expect(store.artifactCount(SESSION)).toBe(0);
    expect(store.usageOf(SESSION)).toBe(0);
  });
});
