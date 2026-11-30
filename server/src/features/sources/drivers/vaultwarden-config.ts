/**
 * The Vaultwarden config, described once.
 *
 * Validation, the wire redaction set and the console form all read this table,
 * so adding a field here is the whole change — there is no second list to keep
 * in sync, and a field marked `secret` cannot end up unredacted by forgetting.
 *
 * The table must name exactly the fields of `VaultwardenConfig`; `defineSpec`
 * asserts that when this schema is registered, so a rename here fails the build
 * instead of silently dropping the field.
 */

import type { ConfigSchema } from "../config-schema";

export interface VaultwardenConfig {
  email: string;
  /** Master password (stored in `config_json`, never returned in API responses). */
  masterPassword: string;
  /** Optional personal API key pair for accounts with 2FA. */
  clientId?: string;
  clientSecret?: string;
  timeoutMs?: number;
  outputCapBytes?: number;
}

export const VAULTWARDEN_CONFIG = {
  fields: [
    {
      name: "email",
      type: "email",
      required: true,
      maxLength: 255,
      label: "Account email",
      hint: "The email of the Bitwarden/Vaultwarden account that owns the vault.",
    },
    {
      name: "masterPassword",
      type: "secret",
      required: true,
      label: "Master password",
      hint: "Master password used to unlock the vault.",
    },
    {
      name: "clientId",
      type: "string",
      label: "API client ID",
      hint: "Optional personal API client_id (for accounts with 2FA).",
    },
    {
      name: "clientSecret",
      type: "secret",
      label: "API client secret",
      hint: "Optional personal API client_secret matching clientId.",
    },
    {
      name: "timeoutMs",
      type: "int",
      min: 100,
      max: 120_000,
      label: "Timeout (ms)",
    },
    {
      name: "outputCapBytes",
      type: "int",
      min: 1_024,
      max: 16_777_216,
      label: "Response cap (bytes)",
    },
  ],
  together: [["clientId", "clientSecret"]],
} as const satisfies ConfigSchema;
