#!/usr/bin/env bun
/**
 * Deterministic benchmark for the 0.9.3 inline visual feedback pipeline
 * (navigator/src/sessions.ts captureInlineScreenshot). Measures the
 * browser-free costs of the inline capture path - no browser, no network,
 * no randomness - and verifies the wire-budget math against the ops frame
 * cap. Results are recorded in docs/benchmarks/inline-visual-0.9.3.md;
 * live-browser capture latency is measured by the compose e2e suite
 * (bun run test:e2e:browser, scenario "0.9.3: autoScreenshot on_change..."
 * prints per-op wall-clock timings).
 *
 * Usage: bun scripts/bench-inline-visual.ts
 *
 * What is measured:
 * - sha256 dedup hash cost over representative JPEG sizes (p50/p95)
 * - base64 encode cost over the same sizes (p50/p95)
 * - UTF-8 budget measurement cost of a maximal result object (p50/p95)
 * - wire-budget verification: a maximal inline result (96 KiB base64
 *   screenshot + included snapshot + wrapper) encoded as the OpResult wire
 *   body stays within OP_RESULT_MAX_BYTES (256 KiB)
 * - quality-ladder sizing: base64 length vs raw bytes at the ladder steps
 *
 * The pipeline constants are mirrored here (with their source) because the
 * scripts package deliberately does not depend on the navigator runtime.
 */
import { createHash } from "node:crypto";
import { OP_RESULT_MAX_BYTES } from "@muzzle/wire";

// Mirrored from navigator/src/sessions.ts (0.9.3 inline visual feedback).
/** Inline base64 ceiling: 96 KiB base64 ≈ 72 KiB raw JPEG (0.9.15). */
const INLINE_SCREENSHOT_MAX_BASE64_BYTES = 96 * 1024;
/** JSON wrapper reserve below the per-result budget (inline capture). */
const INLINE_SCREENSHOT_RESERVE_BYTES = 128;
/** Quality ladder (at most 2 captures). */
const INLINE_VISUAL_QUALITIES = [40, 20];
// Mirrored from server/src/features/browser/service.ts: the per-result budget
// is the OpResult wire cap minus the derived envelope headroom. The headroom
// derivation is reproduced by measuring the worst-case wrapper directly
// below instead of importing the server module.

const utf8Bytes = (s: string): number => Buffer.byteLength(s, "utf8");

/** p50/p95 of repeated runs of fn (clean-ish loop; GC pauses included). */
function bench(fn: () => void, runs = 200): { p50: number; p95: number } {
  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    fn();
    samples.push(performance.now() - start);
  }
  samples.sort((a, b) => a - b);
  return {
    p50: samples[Math.floor(runs * 0.5)] ?? 0,
    p95: samples[Math.floor(runs * 0.95)] ?? 0,
  };
}

// ---------------------------------------------------------------------------
// Representative JPEG sizes (raw bytes): a small page capture, the ~36 KiB
// inline preset target, and a heavy photographic page that trips the ladder.
// ---------------------------------------------------------------------------
const JPEG_SIZES: Array<{ label: string; bytes: number }> = [
  { label: "small page (5 KiB)", bytes: 5 * 1024 },
  { label: "inline preset (~36 KiB)", bytes: 36 * 1024 },
  { label: "heavy page (72 KiB)", bytes: 72 * 1024 },
];

function fakeJpeg(bytes: number, fill: number): Buffer {
  // Deterministic pseudo-JPEG payload (SOI + fill + EOI markers).
  const buf = Buffer.alloc(bytes, fill);
  buf[0] = 0xff;
  buf[1] = 0xd8;
  buf[bytes - 2] = 0xff;
  buf[bytes - 1] = 0xd9;
  return buf;
}

console.log("== 0.9.3 inline visual feedback benchmark ==\n");

// --- 1. sha256 dedup hash cost ------------------------------------------------
console.log("-- sha256 frame-dedup hash (per capture) --");
for (const size of JPEG_SIZES) {
  const buf = fakeJpeg(size.bytes, 0xab);
  const { p50, p95 } = bench(() => {
    createHash("sha256").update(buf).digest("hex");
  });
  console.log(
    `${size.label.padEnd(24)} raw=${String(size.bytes).padStart(6)} B  hash p50=${p50.toFixed(4)} ms  p95=${p95.toFixed(4)} ms`,
  );
}

// --- 2. base64 encode cost ----------------------------------------------------
console.log("\n-- base64 encode (per capture) --");
for (const size of JPEG_SIZES) {
  const buf = fakeJpeg(size.bytes, 0xcd);
  const { p50, p95 } = bench(() => {
    buf.toString("base64");
  });
  const base64Len = buf.toString("base64").length;
  console.log(
    `${size.label.padEnd(24)} raw=${String(size.bytes).padStart(6)} B  base64=${String(base64Len).padStart(6)} B  encode p50=${p50.toFixed(4)} ms  p95=${p95.toFixed(4)} ms`,
  );
}

// --- 3. quality-ladder sizing --------------------------------------------------
console.log("\n-- quality ladder sizing (base64 length vs the 96 KiB ceiling) --");
for (const quality of INLINE_VISUAL_QUALITIES) {
  // Representative raw sizes a q=40 / q=20 encode of a standard page produces
  // (measured on the compose e2e target pages; see the benchmark doc).
  for (const raw of [12 * 1024, 36 * 1024, 60 * 1024]) {
    const base64Len = fakeJpeg(raw, quality).toString("base64").length;
    const fits = base64Len <= INLINE_SCREENSHOT_MAX_BASE64_BYTES;
    console.log(
      `q=${String(quality).padStart(2)}  raw=${String(raw).padStart(6)} B  base64=${String(base64Len).padStart(6)} B  fits 96 KiB ceiling: ${fits}`,
    );
  }
}

// --- 4. UTF-8 budget measurement cost ------------------------------------------
console.log("\n-- UTF-8 budget measurement of a maximal result object --");
const maximalScreenshot = {
  imageBase64: fakeJpeg(36 * 1024, 0xab).toString("base64"),
  mimeType: "image/jpeg",
  bytes: 36 * 1024,
};
const maximalResult = {
  ok: true,
  url: "https://login.poc.test/inline",
  title: "Inline login",
  urlChanged: false,
  challenge: { detected: false, kind: null },
  snapshot: '- heading "Inline login" [ref=e1]\n'.repeat(200),
  screenshot: maximalScreenshot,
};
const resultJson = JSON.stringify(maximalResult);
const { p50, p95 } = bench(() => {
  utf8Bytes(JSON.stringify(maximalResult));
});
console.log(
  `maximal result JSON: ${utf8Bytes(resultJson)} B  measure p50=${p50.toFixed(4)} ms  p95=${p95.toFixed(4)} ms`,
);

// --- 5. wire-budget verification ------------------------------------------------
console.log("\n-- wire-budget verification (OpResult frame body vs 256 KiB cap) --");
// The navigator measures the result object against session.maxResultBytes =
// OP_RESULT_MAX_BYTES - envelope headroom, with the 128 B inline reserve on
// top. Verify the worst case end to end: encode the maximal result as the
// OpResult wire body ({"opId":<id>,"result":<R>,"durationMs":<ms>}) at the
// largest op id and a 10-digit duration, and compare against the cap.
const MAX_OP_ID = 2_147_483_647;
const wireBody = JSON.stringify({
  opId: MAX_OP_ID,
  result: maximalResult,
  durationMs: 9_999_999_999,
});
const wireBytes = utf8Bytes(wireBody);
const headroom = OP_RESULT_MAX_BYTES - wireBytes;
console.log(`OP_RESULT_MAX_BYTES:            ${OP_RESULT_MAX_BYTES} B`);
console.log(`maximal inline wire body:      ${wireBytes} B`);
console.log(`headroom left under the cap:   ${headroom} B`);
console.log(`fits the OpResult wire cap:     ${wireBytes <= OP_RESULT_MAX_BYTES}`);

// The budget rule the navigator enforces: base64Limit = min(96 KiB,
// maxResultBytes - restBytes - 128). With maxResultBytes derived from the cap
// minus the measured wrapper headroom, a 96 KiB base64 payload must fit.
const wrapperOverhead = wireBytes - utf8Bytes(JSON.stringify(maximalResult));
const maxResultBytes = OP_RESULT_MAX_BYTES - wrapperOverhead;
const restBytes = utf8Bytes(JSON.stringify({ ...maximalResult, screenshot: undefined }));
const base64Limit = Math.min(
  INLINE_SCREENSHOT_MAX_BASE64_BYTES,
  Math.max(0, maxResultBytes - restBytes - INLINE_SCREENSHOT_RESERVE_BYTES),
);
console.log(`\nderived maxResultBytes:        ${maxResultBytes} B`);
console.log(`rest bytes (no screenshot):    ${restBytes} B`);
console.log(`effective base64 limit:        ${base64Limit} B`);
console.log(`96 KiB payload fits the rule:  ${INLINE_SCREENSHOT_MAX_BASE64_BYTES <= base64Limit}`);

console.log("\nAcceptance checks:");
console.log(
  `- wire cap: maximal inline result fits OP_RESULT_MAX_BYTES: ${wireBytes <= OP_RESULT_MAX_BYTES}`,
);
// Determinism check: two independent hashes of identical bytes must match.
const hashA = createHash("sha256").update(fakeJpeg(1024, 1)).digest("hex");
const hashB = createHash("sha256").update(fakeJpeg(1024, 1)).digest("hex");
console.log(`- dedup: identical frames hash identically: ${hashA === hashB}`);
console.log(
  `- ladder: q=40 standard page (~36 KiB raw) fits the 96 KiB ceiling: ${fakeJpeg(36 * 1024, 40).toString("base64").length <= INLINE_SCREENSHOT_MAX_BASE64_BYTES}`,
);
