/**
 * Unit tests for navigator DTOs (navigator/src/dto.ts).
 *
 * Every structured body the control API accepts is validated through these
 * DTOs. Tests cover the accepted shapes and the rejection cases for each
 * constraint (session id shape, proxy URL shape, navigate URL shape, aria
 * ref shape, action enum, field enum, expectedHost requirement, length caps).
 */
import { describe, expect, test } from "bun:test";
import {
  ActDto,
  CloseDto,
  FillSecretDto,
  KillDto,
  NavigateDto,
  OpenSessionDto,
  ScreenshotDto,
  SessionPathDto,
  SnapshotDto,
} from "./dto";

describe("OpenSessionDto", () => {
  test("accepts a valid open session body", () => {
    const r = OpenSessionDto.validate({
      sessionId: "bs_abc-123",
      proxyUrl: "http://172.28.0.10:8080",
    });
    expect(r.ok).toBe(true);
  });

  test("accepts ignoreHTTPSErrors boolean", () => {
    const r = OpenSessionDto.validate({
      sessionId: "s1",
      proxyUrl: "https://proxy.example:8443",
      ignoreHTTPSErrors: true,
    });
    expect(r.ok).toBe(true);
  });

  test("rejects sessionId with invalid characters", () => {
    for (const id of ["", "a".repeat(65), "has space", "has/slash", "has:colon", "../../etc"]) {
      const r = OpenSessionDto.validate({ sessionId: id, proxyUrl: "http://x:1" });
      expect(r.ok).toBe(false);
    }
  });

  test("rejects proxyUrl with a path", () => {
    const r = OpenSessionDto.validate({
      sessionId: "s1",
      proxyUrl: "http://host:8080/path",
    });
    expect(r.ok).toBe(false);
  });

  test("rejects proxyUrl with whitespace", () => {
    const r = OpenSessionDto.validate({
      sessionId: "s1",
      proxyUrl: "http://ho st:8080",
    });
    expect(r.ok).toBe(false);
  });

  test("rejects non-http(s) proxyUrl scheme", () => {
    const r = OpenSessionDto.validate({
      sessionId: "s1",
      proxyUrl: "socks5://host:1080",
    });
    expect(r.ok).toBe(false);
  });

  test("rejects missing sessionId", () => {
    const r = OpenSessionDto.validate({ proxyUrl: "http://x:1" });
    expect(r.ok).toBe(false);
  });

  test("rejects missing proxyUrl", () => {
    const r = OpenSessionDto.validate({ sessionId: "s1" });
    expect(r.ok).toBe(false);
  });
});

describe("NavigateDto", () => {
  test("accepts a valid https URL", () => {
    for (const url of [
      "https://example.com/",
      "https://example.com/path",
      "https://example.com:8443/path?q=1#frag",
      "https://sub.domain.example/page",
    ]) {
      const r = NavigateDto.validate({ url });
      expect(r.ok).toBe(true);
    }
  });

  test("rejects http (non-TLS) URLs", () => {
    const r = NavigateDto.validate({ url: "http://example.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects URLs with credentials", () => {
    const r = NavigateDto.validate({ url: "https://user:pass@example.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects URLs with whitespace", () => {
    const r = NavigateDto.validate({ url: "https://exam ple.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects non-url strings", () => {
    for (const url of ["not-a-url", "ftp://example.com", "//example.com", ""]) {
      const r = NavigateDto.validate({ url });
      expect(r.ok).toBe(false);
    }
  });
});

describe("ActDto", () => {
  test("accepts each whitelisted action", () => {
    for (const action of ["click", "fill", "type", "press"]) {
      const r = ActDto.validate({ action });
      expect(r.ok).toBe(true);
    }
  });

  test("rejects non-whitelisted actions", () => {
    for (const action of ["evaluate", "goto", "screenshot", "", "CLICK"]) {
      const r = ActDto.validate({ action });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts a valid aria ref", () => {
    const r = ActDto.validate({ action: "click", ref: "e12" });
    expect(r.ok).toBe(true);
  });

  test("rejects malformed refs", () => {
    for (const ref of ["e", "e0x", "ref12", "e-1", "E12", "e 12"]) {
      const r = ActDto.validate({ action: "click", ref });
      expect(r.ok).toBe(false);
    }
  });

  test("enforces text max length 4096", () => {
    const ok = ActDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4096) });
    expect(ok.ok).toBe(true);
    const tooLong = ActDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4097) });
    expect(tooLong.ok).toBe(false);
  });

  test("enforces key max length 64", () => {
    const ok = ActDto.validate({ action: "press", ref: "e1", key: "a".repeat(64) });
    expect(ok.ok).toBe(true);
    const tooLong = ActDto.validate({ action: "press", ref: "e1", key: "a".repeat(65) });
    expect(tooLong.ok).toBe(false);
  });
});

describe("FillSecretDto", () => {
  const base = { expectedHost: "login.example.com" };

  test("accepts a minimal fill body (expectedHost only)", () => {
    const r = FillSecretDto.validate(base);
    expect(r.ok).toBe(true);
  });

  test("accepts username and/or password", () => {
    const r = FillSecretDto.validate({ ...base, username: "alice", password: "s3cret" });
    expect(r.ok).toBe(true);
  });

  test("accepts ref+field targeting", () => {
    const r = FillSecretDto.validate({ ...base, ref: "e3", field: "password", password: "x" });
    expect(r.ok).toBe(true);
  });

  test("REQUIRES expectedHost (P0-8) — rejects when absent", () => {
    const r = FillSecretDto.validate({ username: "alice" });
    expect(r.ok).toBe(false);
  });

  test("rejects expectedHost with uppercase or invalid chars", () => {
    for (const host of ["Login.Example.COM", "host_name", "host:8443", "ho st", ""]) {
      const r = FillSecretDto.validate({ expectedHost: host });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts expectedHost with dots and dashes (valid hostname chars)", () => {
    for (const host of ["login.example.com", "my-host.example", "a.b.c.d"]) {
      const r = FillSecretDto.validate({ expectedHost: host });
      expect(r.ok).toBe(true);
    }
  });

  test("rejects field values outside the enum", () => {
    const r = FillSecretDto.validate({ ...base, field: "totp" });
    expect(r.ok).toBe(false);
  });

  test("enforces username/password max length 1024", () => {
    const ok = FillSecretDto.validate({ ...base, password: "a".repeat(1024) });
    expect(ok.ok).toBe(true);
    const tooLong = FillSecretDto.validate({ ...base, password: "a".repeat(1025) });
    expect(tooLong.ok).toBe(false);
  });

  test("enforces expectedHost max length 255", () => {
    const ok = FillSecretDto.validate({ expectedHost: "a".repeat(255) });
    expect(ok.ok).toBe(true);
    const tooLong = FillSecretDto.validate({ expectedHost: "a".repeat(256) });
    expect(tooLong.ok).toBe(false);
  });
});

describe("SessionPathDto", () => {
  test("accepts a valid session id path segment", () => {
    const r = SessionPathDto.validate({ sessionId: "bs_abc-123.xyz" });
    expect(r.ok).toBe(true);
  });

  test("rejects path traversal in the session id segment", () => {
    // The session id is used as a Map key and URL path segment, not a file
    // path. The regex rejects `/` (the actual traversal vector) and enforces
    // the length cap. Dots are allowed (session ids like "bs_abc.def" are
    // valid) — ".." alone is harmless as a Map key.
    for (const id of ["../etc", "a/b", "a".repeat(65), ""]) {
      const r = SessionPathDto.validate({ sessionId: id });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts session ids with dots, dashes, underscores", () => {
    for (const id of ["bs_abc-123", "session.with.dots", "a_b-c.d"]) {
      const r = SessionPathDto.validate({ sessionId: id });
      expect(r.ok).toBe(true);
    }
  });
});

describe("empty-body DTOs", () => {
  test("SnapshotDto/ScreenshotDto/CloseDto/KillDto accept an empty object", () => {
    for (const Dto of [SnapshotDto, ScreenshotDto, CloseDto, KillDto]) {
      const r = Dto.validate({});
      expect(r.ok).toBe(true);
    }
  });

  test("empty-body DTOs reject non-object bodies", () => {
    for (const Dto of [SnapshotDto, ScreenshotDto, CloseDto, KillDto]) {
      expect(Dto.validate(null).ok).toBe(false);
      expect(Dto.validate("string").ok).toBe(false);
      expect(Dto.validate(42).ok).toBe(false);
      expect(Dto.validate([1, 2]).ok).toBe(false);
    }
  });
});
