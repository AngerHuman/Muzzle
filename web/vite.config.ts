import { DEFAULT_API_PORT } from "@muzzle/protocol/vocabulary";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

/**
 * Vite exists here only as the dev server: production bundles are built with
 * `bun build` (see the `build` script). Like opencode, the dev server does not
 * proxy anything — the SPA talks to the real Muzzle server directly over CORS
 * (`MUZZLE_CORS_ORIGIN` on the server must include the dev origin), and the
 * API origin is injected via `VITE_API_BASE` instead of a proxy.
 *
 * F28: the default API origin uses the shared DEFAULT_API_PORT from
 * @muzzle/protocol/vocabulary so the web dev server cannot drift from the
 * server config and compose defaults.
 */
const apiBase = process.env.MUZZLE_URL ?? `http://localhost:${DEFAULT_API_PORT}`;

// `vite dev` exposes process-env vars with a `VITE_` prefix as
// `import.meta.env.*`; see `API_BASE` in src/api.ts.
process.env.VITE_API_BASE ??= apiBase;

export default defineConfig({
  root: "src",
  plugins: [react()],
  server: {
    port: 5173,
  },
});
