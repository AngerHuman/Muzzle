/**
 * The Vaultwarden config, described once.
 *
 * Validation, the wire redaction set and the console form all read this table,
 * so adding a field here is the whole change — there is no second list to keep
 * in sync, and a field marked `secret` cannot end up unredacted by forgetting.
 */

import type { ConfigSchema } from "../config-schema";
import type { VaultwardenConfig } from "../types";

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
      name: "clientIdEnv",
      type: "env",
      label: "Client ID env var",
      hint: "Environment variable holding a personal API client_id (optional).",
    },
    {
      name: "clientSecretEnv",
      type: "env",
      label: "Client secret env var",
      hint: "Environment variable holding the matching client_secret.",
    },
    {
      name: "masterPasswordEnv",
      type: "env",
      credential: true,
      label: "Master password env var",
      hint: "Environment variable holding the master password.",
    },
    {
      name: "masterPassword",
      type: "secret",
      label: "Master password",
      hint: "Stored in this server's database; the env var is preferred.",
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
  together: [["clientIdEnv", "clientSecretEnv"]],
  atLeastOneOf: ["masterPassword", "masterPasswordEnv"],
} as const satisfies ConfigSchema;

type SchemaFieldName = (typeof VAULTWARDEN_CONFIG)["fields"][number]["name"];

/**
 * Compile-time: the schema names every field of the config interface and no
 * other. Without this, renaming a schema field silently dropped it from the
 * parsed config while the driver kept reading the old name.
 */
export type VaultwardenConfigCoveredBySchema = AssertNever<
  | Exclude<keyof VaultwardenConfig, SchemaFieldName>
  | Exclude<SchemaFieldName, keyof VaultwardenConfig>
>;

type AssertNever<T extends never> = T;
