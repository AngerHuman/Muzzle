import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { Icon, LogoMark } from "../icons";

const capabilities = [
  {
    icon: "shield" as const,
    title: "Zero-exposure by default",
    text: "Secrets stay on the gateway until an explicit policy allows otherwise.",
  },
  {
    icon: "key" as const,
    title: "Scoped to every action",
    text: "Pin domains and binaries per secret, per client, per mode.",
  },
  {
    icon: "server" as const,
    title: "Self-hosted control plane",
    text: "Your vault, your network, your revocation switch.",
  },
];

const modes = [
  { name: "plain", detail: "explicit opt-in" },
  { name: "inject", detail: "env only, redacted" },
  { name: "rest", detail: "server-side calls" },
];

export function LoginPage({ onLogin }: { onLogin: (password: string) => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;

    return new URLSearchParams(window.location.search).get("pairing") === "expired"
      ? "This pairing link has expired or was already used. Generate a new one with bun run pair."
      : null;
  });
  const passwordRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    passwordRef.current?.focus();

    if (window.location.search) {
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!password || submitting) return;

    setSubmitting(true);
    setError(null);

    try {
      await onLogin(password);
    } catch (loginError) {
      setError(
        loginError instanceof ApiError ? loginError.message : "Unable to sign in. Try again.",
      );
      setSubmitting(false);
    }
  }

  return (
    <div className="login">
      <section className="login__story" aria-label="About Muzzle">
        <div className="login__glow login__glow--one" aria-hidden="true" />
        <div className="login__glow login__glow--two" aria-hidden="true" />

        <div className="brand brand--login">
          <span className="brand__mark brand__mark--large">
            <LogoMark size={28} />
          </span>
          <span className="brand__text">
            <span className="brand__name">Muzzle</span>
            <span className="brand__tag">Web console</span>
          </span>
        </div>

        <div className="login__statement">
          <span className="eyebrow">
            <span className="status-dot" />
            Self-hosted secrets gateway
          </span>
          <h1>
            Agents get access.
            <br />
            <span>Secrets stay here.</span>
          </h1>
          <p>
            A policy layer between autonomous AI agents and the credentials they need. Build
            clients, grant narrow access, and pull the plug the moment something looks wrong.
          </p>

          <div className="login__modes">
            {modes.map((mode) => (
              <span className="mode-chip" key={mode.name}>
                <code>{mode.name}</code>
                <span>{mode.detail}</span>
              </span>
            ))}
          </div>
        </div>

        <div className="login__features">
          {capabilities.map((capability) => (
            <div className="feature" key={capability.title}>
              <span className="feature__icon">
                <Icon name={capability.icon} size={18} />
              </span>
              <div>
                <strong>{capability.title}</strong>
                <p>{capability.text}</p>
              </div>
            </div>
          ))}
        </div>

        <footer className="login__story-foot">
          <span>Muzzle · v0.1.0</span>
          <span>Nothing leaves your infrastructure.</span>
        </footer>
      </section>

      <section className="login__panel">
        <div className="login-card">
          <div className="login-card__mobile-brand">
            <span className="brand__mark">
              <LogoMark size={22} />
            </span>
            <span className="brand__name">Muzzle</span>
          </div>

          <span className="login-card__icon">
            <Icon name="lock" size={21} />
          </span>
          <span className="eyebrow">Restricted workspace</span>
          <h2>Sign in to the console</h2>
          <p className="login-card__intro">
            Enter the gateway password to manage MCP clients, secrets and access policies.
          </p>

          <form onSubmit={handleSubmit} className="login-form">
            <div className="field">
              <label className="field__label" htmlFor="password">
                Password
              </label>
              <div className="password-field">
                <input
                  ref={passwordRef}
                  id="password"
                  className="input"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(event) => {
                    setPassword(event.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Enter access password"
                  autoComplete="current-password"
                />
                <button
                  className="password-field__toggle"
                  type="button"
                  onClick={() => setShowPassword((current) => !current)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  tabIndex={-1}
                >
                  <Icon name={showPassword ? "eye-off" : "eye"} size={17} />
                </button>
              </div>
            </div>

            {error ? (
              <div className="form-error" role="alert">
                <Icon name="alert" size={16} />
                <span>{error}</span>
              </div>
            ) : null}

            <button
              className="button button--primary button--block"
              type="submit"
              disabled={!password || submitting}
            >
              {submitting ? (
                <>
                  <span className="spinner" />
                  Signing in…
                </>
              ) : (
                <>
                  Continue
                  <Icon name="arrow-right" size={16} />
                </>
              )}
            </button>
          </form>

          <div className="login-card__hint">
            <Icon name="info" size={15} />
            <p>
              The demo password is printed in the server output. Override it with{" "}
              <code>MUZZLE_WEB_PASSWORD</code>, or open a pairing link generated with{" "}
              <code>bun run pair</code>.
            </p>
          </div>

          <p className="login-card__foot">
            Session cookies are HTTP-only and expire after 12 hours.
          </p>
        </div>
      </section>
    </div>
  );
}
