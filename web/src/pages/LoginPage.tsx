import { useEffect, useRef, useState } from "react";
import { apiErrorMessage, apiErrorStatus, redeemPairCode } from "../api";
import { Button } from "../components/Button";
import { ThemeToggle } from "../components/ThemeToggle";
import type { Theme } from "../hooks/useTheme";
import { Icon, LogoMark } from "../icons";
import type { SessionUser } from "../shared/types";

const capabilities = [
  {
    icon: "shield" as const,
    title: "Zero-exposure by default",
    // 0.10.8 T22: new secrets are deny-by-default — every access mode off,
    // approval required, no exclave grants. Legacy secrets created before
    // per-exclave ACLs were grandfathered with access for every paired
    // exclave until an admin re-scopes them.
    text: "New secrets start fully locked: modes off, approval required, no exclave grants.",
  },
  {
    icon: "key" as const,
    title: "Scoped to every action",
    // Secret policy (mode flags, allowed domains/binaries) is stored on the
    // secret itself; since 0.10.8 T22 each secret also carries a per-exclave
    // access scope with explicit grants, so the copy can claim per-exclave
    // scoping.
    text: "Pin modes, domains and binaries per secret — and grant access per exclave.",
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
  { name: "browser", detail: "Hub-side fills" },
];

const CODE_DIGITS = 6;

interface LoginPageProps {
  /** Called with the identity from the redeem response once the cookie is set. */
  onAuthenticated: (user: SessionUser) => void;
  /** Product version from `/api/health`; `null` until the probe answers. */
  version: string | null;
  /** Theme state from the shell's `useTheme()`, for the corner switcher. */
  theme: Theme;
}

/**
 * The console has no password form: the only way in is a single-use pairing
 * code printed in the server banner (or by `bun run pair`), typed by hand —
 * so the page teaches the CLI step instead of collecting a secret.
 */
export function LoginPage({ onAuthenticated, version, theme }: LoginPageProps) {
  // Only digits are stored; the input renders them grouped as "123 456".
  const [digits, setDigits] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const codeInputRef = useRef<HTMLInputElement>(null);
  /** Set on a wrong-code 401: the effect below refocuses and selects the
   *  field so a typo can be corrected in place without retypeing. */
  const refocusCode = useRef(false);

  const canSubmit = digits.length === CODE_DIGITS && !submitting;
  const display = digits.length > 3 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;

  useEffect(() => {
    if (!error || !refocusCode.current) return;
    refocusCode.current = false;
    const input = codeInputRef.current;
    input?.focus();
    input?.select();
  }, [error]);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;

    setSubmitting(true);
    setError(null);
    try {
      const { user } = await redeemPairCode(digits);
      onAuthenticated(user);
    } catch (cause) {
      const status = apiErrorStatus(cause);
      if (status === 429) {
        setError("Too many attempts. Wait a minute and try a new code.");
      } else if (status === 401) {
        // A wrong guess does NOT spend the issued code (only an exact match
        // consumes it), so a typo can simply be retried within the budget:
        // the digits stay in the field, get selected for immediate
        // correction, and focus returns to the input.
        setError(
          "Wrong code, or it expired. Check the digits — a fresh code is in the server banner.",
        );
        refocusCode.current = true;
        return;
      } else {
        setError(apiErrorMessage(cause, "Sign-in failed. Is the server reachable?"));
      }
      // Anything else (throttled, unreachable) is not a typo: the code is
      // either spent for this minute or never arrived, so clear the field.
      setDigits("");
    } finally {
      setSubmitting(false);
    }
  };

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
            exclaves, grant narrow access, and pull the plug the moment something looks wrong.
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
          <span>{version ? `Muzzle · v${version}` : "Muzzle"}</span>
          <span>Nothing leaves your infrastructure.</span>
        </footer>
      </section>

      <section className="login__panel">
        <div className="login__theme">
          <ThemeToggle theme={theme} compact />
        </div>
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
          <h2>Sign in with a pairing code</h2>
          <p className="login-card__intro">
            There is no password form. The server banner prints a six-digit code (or run{" "}
            <code>bun run pair</code> on the host); type it here.
          </p>

          <form className="login-form" onSubmit={(event) => void handleSubmit(event)}>
            <label className="field">
              <span className="field__label">Pairing code</span>
              <input
                ref={codeInputRef}
                className="input input--mono login-form__code"
                value={display}
                onChange={(event) =>
                  setDigits(event.target.value.replace(/\D/g, "").slice(0, CODE_DIGITS))
                }
                placeholder="123 456"
                inputMode="numeric"
                autoComplete="one-time-code"
                disabled={submitting}
                aria-label="Six-digit pairing code"
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-form-error" : undefined}
              />
            </label>

            {error ? (
              <div className="form-error" role="alert" id="login-form-error">
                <Icon name="alert" size={16} />
                <span>{error}</span>
              </div>
            ) : null}

            <Button type="submit" className="login-form__submit" disabled={!canSubmit}>
              Sign in
            </Button>
          </form>

          <ol className="login-steps">
            <li>
              <span className="login-steps__index">1</span>
              <div>
                <strong>Read the code from the server banner</strong>
                <pre className="login-code">
                  <code>bun run pair</code>
                </pre>
              </div>
            </li>
            <li>
              <span className="login-steps__index">2</span>
              <div>
                <strong>Enter it above</strong>
                <p>
                  The code is valid for five minutes and works once. Signing in sets an HTTP-only
                  session cookie in this browser.
                </p>
              </div>
            </li>
          </ol>

          <div className="login-card__hint">
            <Icon name="info" size={15} />
            <p>
              The banner code rotates every five minutes; <code>bun run pair</code> asks for the
              gateway password and prints a fresh one on demand.
            </p>
          </div>

          <p className="login-card__foot">
            The browser keeps an HTTP-only session cookie that expires after 30 days. The real
            server token never reaches page JavaScript.
          </p>
        </div>
      </section>
    </div>
  );
}
