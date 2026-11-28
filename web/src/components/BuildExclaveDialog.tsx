import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ApiError } from "../api";
import { formatBytes } from "../format";
import { Icon } from "../icons";
import {
  BUILD_TARGETS,
  type BuildExclaveInput,
  type BuildExclaveResponse,
  type BuildTarget,
  type ExclaveRecord,
  getTargetLabel,
} from "../shared/types";

const BUILD_STEPS = [
  "Generating access token",
  "Compiling exclave runtime",
  "Embedding credentials",
  "Preparing artifact",
] as const;

type Phase = "form" | "building" | "success";

interface Props {
  open: boolean;
  onClose: () => void;
  onBuild: (input: BuildExclaveInput) => Promise<BuildExclaveResponse>;
  onBuilt: (response: BuildExclaveResponse) => void;
  onDownload: (exclave: ExclaveRecord) => Promise<void>;
}

export function BuildExclaveDialog({ open, onClose, onBuild, onBuilt, onDownload }: Props) {
  const [phase, setPhase] = useState<Phase>("form");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("http://192.168.1.100");
  const [port, setPort] = useState("8081");
  const [target, setTarget] = useState<BuildTarget>("bun-linux-x64");
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BuildExclaveResponse | null>(null);
  const [step, setStep] = useState(0);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const nameRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;

    setPhase("form");
    setName("");
    setBaseUrl("http://192.168.1.100");
    setPort("8081");
    setTarget("bun-linux-x64");
    setError(null);
    setResult(null);
    setStep(0);
    setDownloadError(null);
    setDownloading(false);

    const timer = window.setTimeout(() => nameRef.current?.focus(), 80);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;

    const originalOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && phase !== "building") onClose();
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = originalOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, phase, onClose]);

  useEffect(() => {
    if (phase !== "building") return;

    setStep(0);
    const timer = window.setInterval(() => {
      setStep((current) => Math.min(current + 1, BUILD_STEPS.length - 1));
    }, 650);

    return () => window.clearInterval(timer);
  }, [phase]);

  if (!open) return null;

  async function startDownload(exclave: ExclaveRecord) {
    setDownloading(true);
    setDownloadError(null);

    try {
      await onDownload(exclave);
    } catch (downloadFailure) {
      setDownloadError(
        downloadFailure instanceof ApiError
          ? downloadFailure.message
          : "The artifact could not be downloaded.",
      );
    } finally {
      setDownloading(false);
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (phase === "building") return;

    const cleanName = name.trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/.test(cleanName)) {
      setError("Use 2–32 letters, numbers, dashes or underscores. Start with a letter or number.");
      nameRef.current?.focus();
      return;
    }

    if (!baseUrl.trim()) {
      setError("Server URL is required.");
      return;
    }

    const portNumber = Number(port);
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65_535) {
      setError("Port must be a whole number between 1 and 65535.");
      return;
    }

    setError(null);
    setPhase("building");

    try {
      const response = await onBuild({
        name: cleanName,
        baseUrl: baseUrl.trim(),
        port: portNumber,
        target,
      });

      setResult(response);
      setPhase("success");
      onBuilt(response);
      await startDownload(response.exclave);
    } catch (buildFailure) {
      setError(
        buildFailure instanceof ApiError
          ? buildFailure.message
          : "The build failed. Check the server and try again.",
      );
      setPhase("form");
    }
  }

  const title =
    phase === "success"
      ? "Exclave built"
      : phase === "building"
        ? "Building exclave"
        : "Build a new exclave";

  return createPortal(
    <div className="dialog-backdrop">
      <button
        className="dialog-backdrop__dismiss"
        type="button"
        onClick={onClose}
        disabled={phase === "building"}
        tabIndex={-1}
        aria-label="Close dialog"
      />
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="build-dialog-title">
        <div className="dialog__head">
          <div>
            <span className="dialog__eyebrow">MCP exclave factory</span>
            <h2 id="build-dialog-title">{title}</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            disabled={phase === "building"}
          >
            <Icon name="x" size={17} />
          </button>
        </div>

        {phase === "success" && result ? (
          <div className="dialog__body">
            <div className="build-success">
              <span className="build-success__icon">
                <Icon name="check-circle" size={28} />
              </span>
              <div>
                <h3>Artifact ready</h3>
                <p>
                  The token is embedded at build time. Hand the file to your agent — no
                  configuration or dotenv required.
                </p>
              </div>
            </div>

            <div className="artifact">
              <span className="artifact__icon">
                <Icon name="terminal" size={19} />
              </span>
              <div className="artifact__copy">
                <span className="artifact__name">{result.fileName}</span>
                <span className="artifact__meta">
                  {result.exclave.name} · {getTargetLabel(result.exclave.target)} ·{" "}
                  {formatBytes(result.exclave.sizeBytes)}
                </span>
              </div>
            </div>

            {downloadError ? (
              <div className="form-error" role="alert">
                <Icon name="alert" size={16} />
                <span>{downloadError}</span>
              </div>
            ) : (
              <p className="download-note">
                <Icon name="check" size={14} />
                {downloading ? "Downloading artifact…" : "Downloaded to your browser"}
              </p>
            )}

            <div className="dialog__actions dialog__actions--split">
              <button
                className="button button--ghost"
                type="button"
                onClick={() => void startDownload(result.exclave)}
                disabled={downloading}
              >
                <Icon name="download" size={16} />
                Download again
              </button>
              <button className="button button--primary" type="button" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        ) : phase === "building" ? (
          <div className="dialog__body">
            <div className="build-progress">
              <div className="build-progress__scene">
                <span className="build-progress__ring" />
                <span className="build-progress__core">
                  <Icon name="terminal" size={22} />
                </span>
              </div>
              <div className="build-progress__copy">
                <strong>Building {name.trim()}</strong>
                <span>Compiling a self-contained exclave with its own access token.</span>
              </div>
            </div>

            <ol className="build-steps">
              {BUILD_STEPS.map((label, index) => {
                const state = index < step ? "done" : index === step ? "active" : "pending";
                return (
                  <li className={`build-step build-step--${state}`} key={label}>
                    <span className="build-step__marker">
                      {state === "done" ? (
                        <Icon name="check" size={12} />
                      ) : state === "active" ? (
                        <span className="spinner spinner--small" />
                      ) : null}
                    </span>
                    <span>{label}</span>
                  </li>
                );
              })}
            </ol>

            <div className="build-progress__bar" aria-hidden="true">
              <span style={{ width: `${((step + 1) / BUILD_STEPS.length) * 100}%` }} />
            </div>

            <p className="dialog__footnote">
              Mock build — this prototype downloads a JSON manifest instead of a compiled binary.
            </p>
          </div>
        ) : (
          <form className="dialog__body" onSubmit={handleSubmit} noValidate>
            <p className="dialog__intro">
              Generate a exclave with the server endpoint baked in. The access token is created
              server-side and never shown on the agent’s machine.
            </p>

            <div className="field">
              <label className="field__label" htmlFor="exclave-name">
                Exclave name
              </label>
              <input
                ref={nameRef}
                id="exclave-name"
                className="input"
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                  if (error) setError(null);
                }}
                placeholder="hermes-anime"
                autoComplete="off"
                spellCheck={false}
                maxLength={32}
              />
              <span className="field__hint">
                Artifact: muzzle-{name.trim() || "<name>"}-&lt;token&gt;.json
              </span>
            </div>

            <div className="field-row">
              <div className="field">
                <label className="field__label" htmlFor="server-url">
                  Server URL
                </label>
                <input
                  id="server-url"
                  className="input"
                  value={baseUrl}
                  onChange={(event) => {
                    setBaseUrl(event.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="http://192.168.1.100"
                  autoComplete="off"
                  spellCheck={false}
                  inputMode="url"
                />
              </div>
              <div className="field field--port">
                <label className="field__label" htmlFor="server-port">
                  Port
                </label>
                <input
                  id="server-port"
                  className="input input--mono"
                  value={port}
                  onChange={(event) => {
                    setPort(event.target.value.replace(/[^\d]/g, ""));
                    if (error) setError(null);
                  }}
                  placeholder="8081"
                  inputMode="numeric"
                  maxLength={5}
                />
              </div>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="build-target">
                Target platform
              </label>
              <div className="select-wrap">
                <select
                  id="build-target"
                  className="select"
                  value={target}
                  onChange={(event) => setTarget(event.target.value as BuildTarget)}
                >
                  {BUILD_TARGETS.map((item) => (
                    <option value={item.value} key={item.value}>
                      {item.label}
                    </option>
                  ))}
                </select>
                <Icon name="chevron-down" size={16} />
              </div>
            </div>

            <div className="callout">
              <Icon name="info" size={17} />
              <p>
                The exclave receives <code>BASE_URL</code> and <code>TOKEN</code> at compile time.
                Revoking it later cuts off access without touching the agent host.
              </p>
            </div>

            {error ? (
              <div className="form-error" role="alert">
                <Icon name="alert" size={16} />
                <span>{error}</span>
              </div>
            ) : null}

            <div className="dialog__actions">
              <button className="button button--ghost" type="button" onClick={onClose}>
                Cancel
              </button>
              <button className="button button--primary" type="submit">
                <Icon name="plus" size={16} />
                Build exclave
              </button>
            </div>
          </form>
        )}
      </div>
    </div>,
    document.body,
  );
}
