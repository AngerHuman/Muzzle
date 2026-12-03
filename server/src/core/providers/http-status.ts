/**
 * Provider error → HTTP status, for every feature that surfaces a provider
 * failure (source probe/list, binding, ops).
 *
 * It lives in `core/` because it maps a core type (`ProviderError`) and is
 * needed by more than one feature: `features/external` used to import it from
 * `features/sources`, which made one feature depend on another for a pure
 * function.
 */

import type { ProviderError, RegistryErrorCode } from "./port";

export function httpStatusForProvider(code: ProviderError | RegistryErrorCode): number {
  switch (code) {
    case "not_found":
    case "deleted":
    case "missing":
      return 404;
    case "upstream_timeout":
      return 504;
    case "upstream_rate_limited":
    case "inflight_overflow":
      return 429;
    case "size":
      return 413;
    case "locked":
    case "not_decryptable":
    case "disabled":
    case "revision_mismatch":
      return 409;
    default:
      return 502;
  }
}
