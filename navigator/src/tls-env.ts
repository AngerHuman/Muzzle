/**
 * The navigator's TLS env vars — the single owner of the set (F24). The
 * docker entrypoint secure-copies exactly these vars into the root-owned
 * SECURE_TLS_DIR (tightened permissions, re-exported paths) so key material
 * never stays readable at the read-only mount's permissions; main.ts consumes
 * exactly these vars. navigator/src/tls-env.test.ts asserts the three
 * surfaces (this list, the entrypoint's secure_tls_copy calls, the vars
 * main.ts reads) are equal — adding a TLS var means updating all three.
 */
export const NAVIGATOR_TLS_ENV_VARS = [
  "NAVIGATOR_TLS_KEY",
  "NAVIGATOR_TLS_CERT",
  "NAVIGATOR_EGRESS_TLS_KEY",
  "NAVIGATOR_EGRESS_TLS_CERT",
] as const;

export type NavigatorTlsEnvVar = (typeof NAVIGATOR_TLS_ENV_VARS)[number];
