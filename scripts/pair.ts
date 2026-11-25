/**
 * `bun run pair` — issues a one-time browser login link.
 *
 * The command authenticates with HTTP Basic, exactly like the CLI tools the
 * server already supports, and builds the link itself so it never depends on
 * the `Host` header the API saw.
 */

// Top-level `await` needs a module: this turns the CLI script into one.
export {};

const base = (process.env.MUZZLE_URL ?? "http://127.0.0.1:8081").replace(/\/+$/, "");
const username = process.env.MUZZLE_USERNAME ?? "operator";
const password = process.env.MUZZLE_PASSWORD;
const publicUrl = (process.env.MUZZLE_PUBLIC_URL ?? base).replace(/\/+$/, "");

if (!password) {
  console.error(
    [
      "Set MUZZLE_PASSWORD to the gateway password before pairing.",
      "The server prints it on first start; it is also MUZZLE_PASSWORD there.",
    ].join("\n"),
  );
  process.exit(1);
}

const authorization = `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;

let response: Response;
try {
  response = await fetch(`${base}/api/auth/pair`, {
    method: "POST",
    headers: { authorization },
  });
} catch (error) {
  console.error(`Cannot reach ${base}: ${error instanceof Error ? error.message : error}`);
  process.exit(1);
}

if (!response.ok) {
  const detail = await response.text().catch(() => "");
  console.error(`Pairing failed (${response.status}): ${detail || response.statusText}`);
  process.exit(1);
}

const { code, expires_in } = (await response.json()) as { code: string; expires_in: number };
const minutes = Math.max(1, Math.round(expires_in / 60));

console.log(`Open this link in a browser (valid ${minutes} min, single use):`);
console.log(`${publicUrl}/auth/connect/${encodeURIComponent(code)}`);
console.log("");
console.log("Link previews in chat apps do not spend it; only a real page load does.");
