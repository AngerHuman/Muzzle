import { type ReactElement, useEffect, useRef, useState } from "react";
import type { ExclavePosture } from "../shared/types";
import { Button } from "./Button";
import { copyToClipboard, setupCommand } from "./sudo-format";

export interface SudoHostSetupProps {
  posture: ExclavePosture | null;
  /** Open by default when the operator is here because something is missing. */
  defaultOpen: boolean;
}

/**
 * The collapsible one-command host setup. Open by default exactly when the
 * posture cannot elevate yet (the operator is here because something is
 * missing); closed when the executor is ready, so the healthy path stays
 * quiet. The command is secret-free: the installer mints its own single-use
 * download token over the embedded mTLS credentials, so there is nothing to
 * mint here and nothing that can expire on screen.
 */
export function SudoHostSetup({ posture, defaultOpen }: SudoHostSetupProps): ReactElement {
  const [open, setOpen] = useState(defaultOpen);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const copyTimerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const command = setupCommand(posture?.agentUid ?? null);

  const handleCopy = () => {
    void copyToClipboard(command).then((ok) => {
      setCopyState(ok ? "copied" : "failed");
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopyState("idle");
      }, 2_000);
    });
  };

  return (
    <>
      <button
        type="button"
        className="sudo-setup-toggle"
        aria-expanded={open}
        aria-controls="sudo-host-setup"
        onClick={() => setOpen(!open)}
      >
        Host setup (Linux)
      </button>
      {open ? (
        <div className="sudo-setup" id="sudo-host-setup">
          <div className="sudo-snippet">
            <div className="sudo-snippet__path">On the host, run</div>
            <pre>{command}</pre>
            <Button size="small" variant="ghost" onClick={handleCopy}>
              {copyState === "copied"
                ? "Copied"
                : copyState === "failed"
                  ? "Copy failed — select manually"
                  : "Copy"}
            </Button>
          </div>
          <span className="field__hint">
            Installs muzzle-execd and registers this exclave in host.json. Enable "Allow sudo" first
            if the switch is off — the installer then mints its own single-use download token over
            the binary's embedded mTLS credentials, so the command carries no token. Offline, use
            --execd-file &lt;path&gt; --execd-sha256 &lt;sha256&gt; (and --grant-keys-file
            &lt;path&gt; for the signing keys).
          </span>
        </div>
      ) : null}
    </>
  );
}
