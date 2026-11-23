import type { ServerConfig } from "../../core/config";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";

export interface HealthRouteDeps {
  config: ServerConfig;
}

export function registerHealthRoutes(router: Router, deps: HealthRouteDeps): void {
  router.add("/api/health", {
    GET: () => json({ ok: true, mock: deps.config.buildMock }),
  });
}
