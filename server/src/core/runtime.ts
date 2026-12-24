/**
 * The runtime support policy, one owner (F10). The exclave TCP channel needs
 * `Bun.listen` TLS + `getPeerX509Certificate` — on Bun 1.4.0–1.4.4 the TLS
 * listener silently stayed plaintext, so anything below 1.5.0 fails fast with
 * a clear message instead of a dead channel. The repo pins Bun 1.5.0
 * (`.bun-version`, CI, the navigator image); 1.5.x is the tested support
 * line. Bun 1.6+ is newer than the pin: warn instead of failing, so an
 * operator on a newer runtime gets an explicit unsupported-configuration
 * signal rather than a silent one (the channel may still work; the pin
 * remains the supported line).
 *
 * Kept in core (not app.ts) so the policy is unit-testable without pulling
 * the composition root into the test process.
 */
export function requireBunVersion(version: string = Bun.version): void {
  const [major = 0, minor = 0] = version.split(".").map(Number);
  if (major < 1 || (major === 1 && minor < 5)) {
    throw new Error(
      `Muzzle requires Bun >= 1.5.0 for the exclave mTLS TCP channel (muzzle-tcp-v2); running ${version}.`,
    );
  }
  if (major > 1 || minor >= 6) {
    console.warn(
      `[muzzle-server] Bun ${version} is newer than the pinned support line (1.5.x, see .bun-version); ` +
        "the exclave mTLS TCP channel is untested on this runtime.",
    );
  }
}
