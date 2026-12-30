import { DEFAULT_API_PORT } from "@muzzle/protocol/vocabulary";
import { useEffect, useRef, useState } from "react";
import { apiErrorMessage } from "../api";
import { formatBytes } from "../format";
import { Icon } from "../icons";
import {
  BUILD_TARGETS,
  type BuildExclaveInput,
  type BuildExclaveResponse,
  type BuildTarget,
  type ExclaveRecord,
  getTargetLabel,
  MAX_PORT,
} from "../shared/types";
import { Button } from "./Button";
import { SelectWrap } from "./SelectWrap";
import { DialogShell } from "./Ui";

const BUILD_STEPS = [
  "Generating access token",
  "Compiling exclave runtime",
  "Embedding credentials",
  "Preparing artifact",
] as const;

/** The pre-filled server port: the shared Hub API default (0.10.13 DRY-07). */
const DEFAULT_PORT_TEXT = String(DEFAULT_API_PORT);

type Phase = "form" | "building" | "success";

interface Props {
  open: boolean;
  /** Whether the server builds real artifacts or the JSON manifest prototype. */
  mockApi: boolean;
  onClose: () => void;
  onBuild: (input: BuildExclaveInput) => Promise<BuildExclaveResponse>;
  onBuilt: (response: BuildExclaveResponse) => void;
  onDownload: (exclave: ExclaveRecord) => Promise<void>;
}

export function BuildExclaveDialog({
  open,
  mockApi,
  onClose,
  onBuild,
  onBuilt,
  onDownload,
}: Props) {
  const [phase, setPhase] = useState<Phase>("form");
  const [name, setName] = useState("");
  // Empty, not a sample address: this value is baked into the artifact as the
  // server the exclave calls home to. A pre-filled literal is a build that
  // points at someone else's LAN, one untouched field away.
  const [baseUrl, setBaseUrl] = useState("");
  const [port, setPort] = useState(DEFAULT_PORT_TEXT);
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
    setBaseUrl("");
    setPort(DEFAULT_PORT_TEXT);
    setTarget("bun-linux-x64");
    setError(null);
    setResult(null);
    setStep(0);
    setDownloadError(null);
    setDownloading(false);
  }, [open]);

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
      setDownloadError(apiErrorMessage(downloadFailure, "The artifact could not be downloaded."));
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
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > MAX_PORT) {
      setError(`Port must be a whole number between 1 and ${MAX_PORT}.`);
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
      setError(apiErrorMessage(buildFailure, "The build failed. Check the server and try again."));
      setPhase("form");
    }
  }

  const title =
    phase === "success"
      ? "Exclave built"
      : phase === "building"
        ? "Building exclave"
        : "Build a new exclave";

  return (
    <DialogShell
      open={open}
      initialFocusRef={nameRef}
      eyebrow="MCP exclave factory"
      title={title}
      titleId="build-dialog-title"
      onClose={onClose}
      blocked={phase === "building"}
      error={phase === "form" ? error : null}
      onSubmit={phase === "form" ? handleSubmit : undefined}
      submitLabel="Build exclave"
      submitIcon="plus"
      actions={
        phase === "success" && result ? (
          <div className="dialog__actions dialog__actions--split">
            <Button
              variant="ghost"
              icon="download"
              onClick={() => void startDownload(result.exclave)}
              disabled={downloading}
            >
              Download again
            </Button>
            <Button onClick={onClose}>Done</Button>
          </div>
        ) : undefined
      }
    >
      {phase === "success" && result ? (
        <>
          <div className="build-success">
            <span className="build-success__icon">
              <Icon name="check-circle" size={28} />
            </span>
            <div>
              <h3>Artifact ready</h3>
              <p>
                The token is embedded at build time. Hand the file to your agent — no configuration
                or dotenv required.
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
        </>
      ) : phase === "building" ? (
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

          {mockApi ? (
            <p className="dialog__footnote">
              Mock build — this prototype downloads a JSON manifest instead of a compiled binary.
            </p>
          ) : null}
        </div>
      ) : (
        <>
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
              placeholder="demo-media"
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
                placeholder="https://muzzle.example.com"
                autoComplete="off"
                spellCheck={false}
                inputMode="url"
              />
            </div>
            <div className="field">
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
                placeholder={DEFAULT_PORT_TEXT}
                inputMode="numeric"
                maxLength={5}
              />
            </div>
          </div>

          <div className="field">
            <label className="field__label" htmlFor="build-target">
              Target platform
            </label>
            <SelectWrap
              id="build-target"
              value={target}
              onChange={(event) => setTarget(event.target.value as BuildTarget)}
            >
              {BUILD_TARGETS.map((item) => (
                <option value={item.value} key={item.value}>
                  {item.label}
                </option>
              ))}
            </SelectWrap>
          </div>

          <div className="callout">
            <Icon name="info" size={17} />
            <p>
              The exclave receives <code>BASE_URL</code> and <code>TOKEN</code> at compile time.
              Revoking it later cuts off access without touching the agent host.
            </p>
          </div>
        </>
      )}
    </DialogShell>
  );
}
