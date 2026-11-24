import { useEffect } from "react";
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

/**
 * The console has no password form: the only way in is a single-use pairing
 * link, so the page teaches the CLI step instead of collecting a secret.
 */
export function LoginPage() {
  const error = pairingError();

  useEffect(() => {
    if (window.location.search) {
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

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
          <h2>Sign in with a pairing link</h2>
          <p className="login-card__intro">
            There is no password form. On the machine running Muzzle, generate a one-time link and
            open it in this browser.
          </p>

          {error ? (
            <div className="form-error" role="alert">
              <Icon name="alert" size={16} />
              <span>{error}</span>
            </div>
          ) : null}

          <ol className="login-steps">
            <li>
              <span className="login-steps__index">1</span>
              <div>
                <strong>Run the pairing command</strong>
                <pre className="login-code">
                  <code>bun run pair</code>
                </pre>
              </div>
            </li>
            <li>
              <span className="login-steps__index">2</span>
              <div>
                <strong>Open the printed link</strong>
                <p>
                  It is valid for five minutes and works once. Opening it here signs this browser in
                  and returns you to the console.
                </p>
              </div>
            </li>
          </ol>

          <div className="login-card__hint">
            <Icon name="info" size={15} />
            <p>
              <code>bun run pair</code> asks for the gateway password (the server prints it on first
              start), then issues the link. Link previews in chat apps do not spend it.
            </p>
          </div>

          <p className="login-card__foot">
            The browser keeps an HTTP-only session cookie that expires after 12 hours. The real
            server token never reaches page JavaScript.
          </p>
        </div>
      </section>
    </div>
  );
}

function pairingError(): string | null {
  if (typeof window === "undefined") return null;

  const reason = new URLSearchParams(window.location.search).get("pairing");
  if (reason === "expired") {
    return "This pairing link has expired or was already used. Generate a new one with bun run pair.";
  }
  if (reason === "invalid") {
    return "This pairing link is malformed. Generate a new one with bun run pair.";
  }
  return null;
}
