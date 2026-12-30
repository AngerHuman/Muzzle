/**
 * `bun run pair` — issues a one-time pairing code for the web console.
 *
 * The command authenticates with HTTP Basic, exactly like the CLI tools the
 * server already supports, and prints the code together with the login URL
 * so it never depends on the `Host` header the API saw. The server banner
 * prints the same kind of code on startup and rotates it every five minutes.
 *
 * Runs on the host (`bun run pair`) and inside the production server image
 * (`docker exec -it muzzle bun run pair`, 0.10.13 T45 — the runtime stage
 * carries this file; server/Dockerfile).
 */

import { DEFAULT_API_PORT } from "@muzzle/protocol/vocabulary";
import { formatPairingCode } from "../server/src/features/auth/pairing";

/**
 * The base URL the pairing request goes to. Precedence:
 *
 * 1. an explicit `MUZZLE_URL` (always wins, trailing slashes stripped);
 * 2. the `API_PORT` the server itself binds — set in the production image
 *    (the compose/production deployment publishes the API there, e.g. 80),
 *    so `docker exec … bun run pair` targets the port the Hub actually
 *    listens on instead of a stale default;
 * 3. the shared `DEFAULT_API_PORT` for host/dev runs with neither set.
 *
 * `localhost` (not 127.0.0.1) matches the server banner and the Vite default:
 * the session cookie is host-only, so the printed URL must be the same host
 * the operator will open in the browser. F28: the fallback port is the shared
 * DEFAULT_API_PORT so this script cannot drift from the server config.
 *
 * Exported (and the executable body below guarded by `import.meta.main`) so
 * the precedence is unit-testable without running a pairing request.
 */
export function pairBaseUrl(env: Record<string, string | undefined> = process.env): string {
  const explicit = env.MUZZLE_URL?.trim();
  if (explicit) return explicit.replace(/\/+$/, "");
  const port = env.API_PORT?.trim();
  return `http://localhost:${port || DEFAULT_API_PORT}`;
}

if (import.meta.main) {
  const base = pairBaseUrl();
  const username = process.env.MUZZLE_WEB_USERNAME ?? process.env.MUZZLE_USERNAME ?? "operator";
  // Same precedence as the server config: MUZZLE_WEB_PASSWORD, then the legacy
  // MUZZLE_SERVER_PASSWORD, then MUZZLE_PASSWORD.
  const password =
    process.env.MUZZLE_WEB_PASSWORD ??
    process.env.MUZZLE_SERVER_PASSWORD ??
    process.env.MUZZLE_PASSWORD;
  const publicUrl = (process.env.MUZZLE_PUBLIC_URL ?? base).replace(/\/+$/, "");

  if (!password) {
    console.error(
      [
        "Set MUZZLE_WEB_PASSWORD to the gateway password before pairing.",
        "The server prints it on first start; it reads MUZZLE_WEB_PASSWORD (or MUZZLE_SERVER_PASSWORD).",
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
  const pretty = formatPairingCode(code);

  console.log(`Pairing code (valid ${minutes} min, single use): ${pretty}`);
  console.log(`Open ${publicUrl}/login in a browser and enter the code.`);
}
