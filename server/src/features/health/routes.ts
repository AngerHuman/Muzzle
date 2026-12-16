import type { ServerConfig } from "../../core/config";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { buildCommit, PRODUCT_VERSION } from "../../core/version";

export interface HealthRouteDeps {
  config: ServerConfig;
}

/**
 * `GET /api/health` — the unauthenticated liveness probe, and the console's
 * only source of the running version: the SPA bundle carries none, so a bumped
 * product version never needs a console rebuild to be displayed correctly.
 * `version` is the root `version.txt` read at startup; `commit` is the image's
 * `MUZZLE_COMMIT` (`dev` outside an image).
 */
export function registerHealthRoutes(router: Router, deps: HealthRouteDeps): void {
  router.add("/api/health", {
    GET: () =>
      json({
        ok: true,
        mock: deps.config.buildMock,
        version: PRODUCT_VERSION,
        commit: buildCommit(),
      }),
  });
}
