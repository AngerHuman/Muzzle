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
  response = await fetch(`${baseUrl}/api/pair`, {
    method: "POST",
    headers: { authorization: `Basic ${authorization}` },
  });
} catch (error) {
  console.error(`Could not reach ${baseUrl}:`, error instanceof Error ? error.message : error);
  process.exit(1);
}

const payload = (await response.json().catch(() => null)) as {
  code?: string;
  expires_in?: number;
  error?: string;
} | null;

if (!response.ok || !payload?.code) {
  console.error(payload?.error ?? `Pairing request failed with status ${response.status}.`);
  process.exit(1);
}

const link = new URL(`/auth/connect/${payload.code}`, baseUrl).href;
const minutes = Math.round((payload.expires_in ?? 300) / 60);

console.log(`\n  Open a link to connect. Links work once and expire in ${minutes} minutes.\n`);
console.log(`  ${link}\n`);
console.log("  Opening it in a browser signs it in and redirects to the console.\n");
