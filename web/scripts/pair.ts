#!/usr/bin/env bun
/**
 * Generate a single-use pairing link for the web console.
 *
 * Usage:
 *   MUZZLE_WEB_PASSWORD=... bun run pair [http://localhost:3000]
 *
 * The link is valid for five minutes and signs the browser in with an
 * HTTP-only session cookie.
 */

const baseUrl = (process.argv[2] ?? process.env.MUZZLE_URL ?? "http://localhost:3000").replace(
  /\/+$/,
  "",
);
const password = process.env.MUZZLE_WEB_PASSWORD;

if (!password) {
  console.error("MUZZLE_WEB_PASSWORD is required to create a pairing link.");
  process.exit(1);
}

const authorization = Buffer.from(`muzzle:${password}`).toString("base64");

let response: Response;
try {
  response = await fetch(`${baseUrl}/api/auth/pair`, {
    method: "POST",
    headers: { authorization: `Basic ${authorization}` },
  });
} catch (error) {
  console.error(`Could not reach ${baseUrl}:`, error instanceof Error ? error.message : error);
  process.exit(1);
}

const payload = (await response.json().catch(() => null)) as {
  url?: string;
  expiresIn?: number;
  error?: string;
} | null;

if (!response.ok || !payload?.url) {
  console.error(payload?.error ?? `Pairing request failed with status ${response.status}.`);
  process.exit(1);
}

const minutes = Math.round((payload.expiresIn ?? 300) / 60);

console.log(`\n  Muzzle pairing link (valid for ${minutes} minutes):\n`);
console.log(`  ${payload.url}\n`);
console.log("  Open it in a browser. The link can only be used once.\n");
