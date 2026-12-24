/**
 * The browser child env allowlist — the SINGLE owner of the vars the browser
 * process may inherit (SSOT F24). Everything else is scrubbed by
 * `buildBrowserEnv` (sessions.ts), the uid-split wrapper
 * (`browser-launcher.sh`) refuses to launch when a supervisor secret reaches
 * the child env, and the unit test asserts the scrub against THIS list, so
 * the three enforcement points cannot drift apart.
 *
 * Adding a var here widens what every browser child inherits — treat each
 * addition as a security decision.
 */
export const BROWSER_ENV_ALLOWLIST = ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TZ"] as const;

export type BrowserEnvAllowlistKey = (typeof BROWSER_ENV_ALLOWLIST)[number];
