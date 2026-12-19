import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { exclave, posture, settle, sudoState } from "../../test/fixtures";
import { cleanup, click, interact } from "../../test/render";
import { ApiError } from "../api";
import type {
  ExclaveExecutorPosture,
  ExclaveRecord,
  ExclaveSudoState,
  ExecdLatestResponse,
} from "../shared/types";
import { type SudoGateSectionDeps, SudoGateSectionView } from "./SudoGateSection";

// --- fixtures -------------------------------------------------------------------------

/** An executor that reports nothing usable: the "no executor detected" shape. */
const NO_EXECUTOR: ExclaveExecutorPosture = {
  available: false,
  version: null,
  hostId: null,
  pinnedGrantKids: [],
  callerUid: null,
};

// --- fake deps ----------------------------------------------------------------------------

interface UpdateCall {
  id: string;
  patch: { enabled?: boolean };
}
interface PatchCall {
  id: string;
  patch: Partial<ExclaveSudoState>;
}
interface RevokeCall {
  id: string;
  killInFlight: boolean | undefined;
}

/** The default sudo a confirmed update returns: the base state with the patch merged. */
function mergedSudo(patch: { enabled?: boolean }): ExclaveSudoState {
  const base = sudoState();
  return {
    ...base,
    ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
  };
}

/** The latest-release fake; defaults to the installed version (no badge). */
let latestRelease: ExecdLatestResponse = { version: "2.0.0", tag: "execd-v2.0.0" };

function makeDeps(overrides: Partial<SudoGateSectionDeps> = {}): {
  deps: SudoGateSectionDeps;
  patches: PatchCall[];
  updates: UpdateCall[];
  revokes: RevokeCall[];
  refreshes: () => number;
} {
  const patches: PatchCall[] = [];
  const updates: UpdateCall[] = [];
  const revokes: RevokeCall[] = [];
  let refreshCount = 0;
  const base: SudoGateSectionDeps = {
    patchSudo(id, patch) {
      patches.push({ id, patch });
    },
    refresh() {
      refreshCount += 1;
    },
    async updateExclaveSudo(id, patch) {
      updates.push({ id, patch });
      return exclave({ sudo: mergedSudo(patch) });
    },
    async revokeExclaveSudo(id, killInFlight) {
      revokes.push({ id, killInFlight });
      return { revoked: true, pushed: true };
    },
    async fetchLatest() {
      return latestRelease;
    },
  };
  return {
    deps: { ...base, ...overrides },
    patches,
    updates,
    revokes,
    refreshes: () => refreshCount,
  };
}

// --- render harness --------------------------------------------------------------------------

const mountedRoots: Array<{ root: Root; container: HTMLElement }> = [];

function renderSection(
  record: ExclaveRecord,
  deps: SudoGateSectionDeps,
): { container: HTMLElement; setExclave: (next: ExclaveRecord) => void } {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  mountedRoots.push({ root, container });
  act(() => {
    root.render(<SudoGateSectionView exclave={record} deps={deps} />);
  });
  return {
    container,
    setExclave(next: ExclaveRecord) {
      act(() => {
        root.render(<SudoGateSectionView exclave={next} deps={deps} />);
      });
    },
  };
}

function switchButton(scope: ParentNode): HTMLButtonElement | null {
  return scope.querySelector<HTMLButtonElement>(".sudo-switch");
}

afterEach(() => {
  latestRelease = { version: "2.0.0", tag: "execd-v2.0.0" };
  while (mountedRoots.length > 0) {
    const { root, container } = mountedRoots.pop() as { root: Root; container: HTMLElement };
    act(() => root.unmount());
    container.remove();
  }
  cleanup();
  Reflect.deleteProperty(globalThis.navigator, "clipboard");
  Reflect.deleteProperty(document, "execCommand");
});

// --- 1. posture states -------------------------------------------------------------------------

describe("posture states", () => {
  const cases: Array<{
    name: string;
    record: ExclaveRecord;
    tone: string;
    label: string;
    switchDisabled: boolean;
    setup: "hidden" | "open" | "closed";
    contains?: string;
  }> = [
    {
      name: "active linux executor",
      record: exclave({ sudo: sudoState() }),
      tone: "active",
      label: "Linux · muzzle-execd",
      switchDisabled: false,
      setup: "closed",
    },
    {
      name: "linux without an executor",
      record: exclave({ sudo: sudoState({ posture: posture({ executor: NO_EXECUTOR }) }) }),
      tone: "warn",
      label: "Linux · no executor detected",
      switchDisabled: false,
      setup: "open",
      contains: "Run the one-line host setup below to install muzzle-execd",
    },
    {
      name: "linux executor missing the host identity",
      record: exclave({
        sudo: sudoState({
          posture: posture({ executor: { ...posture().executor, hostId: null } }),
        }),
      }),
      tone: "warn",
      label: "Linux · executor not ready",
      switchDisabled: false,
      setup: "open",
      contains: "Missing: host identity",
    },
    {
      name: "macOS",
      record: exclave({ sudo: sudoState({ posture: posture({ os: "darwin" }) }) }),
      tone: "offline",
      label: "macOS · unsupported in v2",
      switchDisabled: false,
      setup: "hidden",
      contains: "Sudo gate v2 supports Linux hosts with systemd only.",
    },
    {
      name: "legacy record with no posture",
      record: exclave({ sudo: sudoState({ posture: null, lastPostureAt: null }) }),
      tone: "offline",
      label: "No posture reported (legacy binary)",
      switchDisabled: false,
      setup: "open",
      contains: "Posture never reported",
    },
    {
      name: "revoked exclave",
      record: exclave({ status: "revoked", sudo: sudoState() }),
      tone: "revoked",
      label: "Revoked",
      switchDisabled: true,
      setup: "hidden",
    },
    {
      name: "outdated execd (2.0.0 outside ^2.1.0) shows the update command; enabling stays open (grants stay blocked server-side)",
      record: exclave({
        sudo: sudoState({
          enabled: false,
          posture: posture({ execdVersionAllowed: "^2.1.0" }),
        }),
      }),
      tone: "warn",
      label: "Linux · execd outdated (2.0.0 not in ^2.1.0)",
      switchDisabled: false,
      setup: "open",
      contains: "sudo ./muzzle-mcp --sudo-gate --allow-uid 1000",
    },
    {
      name: "bootstrap: gate disabled, no posture yet — enabling stays open so the installer can mint over mTLS",
      record: exclave({ sudo: sudoState({ enabled: false, posture: null, lastPostureAt: null }) }),
      tone: "offline",
      label: "No posture reported (legacy binary)",
      switchDisabled: false,
      setup: "open",
    },
    {
      name: "bootstrap: gate disabled, executor missing — enabling stays open",
      record: exclave({
        sudo: sudoState({ enabled: false, posture: posture({ executor: NO_EXECUTOR }) }),
      }),
      tone: "warn",
      label: "Linux · no executor detected",
      switchDisabled: false,
      setup: "open",
    },
    {
      name: "gate disabled on a non-Linux build target — enabling is blocked",
      record: exclave({
        target: "bun-darwin-arm64",
        sudo: sudoState({ enabled: false }),
      }),
      tone: "active",
      label: "Linux · muzzle-execd",
      switchDisabled: true,
      setup: "closed",
      contains: "Sudo gate v2 supports Linux hosts with systemd only.",
    },
    {
      name: "gate disabled with an attested macOS posture — enabling is blocked",
      record: exclave({
        sudo: sudoState({ enabled: false, posture: posture({ os: "darwin" }) }),
      }),
      tone: "offline",
      label: "macOS · unsupported in v2",
      switchDisabled: true,
      setup: "hidden",
      contains: "Sudo gate v2 supports Linux hosts with systemd only.",
    },
    {
      name: "soft update available (2.1.0 > installed 2.0.0, allowed *)",
      record: exclave({ sudo: sudoState() }),
      tone: "warn",
      label: "Linux · update available (execd 2.1.0)",
      switchDisabled: false,
      setup: "closed",
      contains: "execd 2.1.0 is available",
    },
  ];

  for (const testCase of cases) {
    test(testCase.name, async () => {
      if (testCase.name.startsWith("soft update available")) {
        latestRelease = { version: "2.1.0", tag: "execd-v2.1.0" };
      }
      const { deps } = makeDeps();
      const { container } = renderSection(testCase.record, deps);
      await settle();

      const pill = container.querySelector(".status-pill");
      expect(pill?.className).toContain(`status-pill--${testCase.tone}`);
      expect(pill?.textContent).toContain(testCase.label);
      expect(switchButton(container)?.disabled).toBe(testCase.switchDisabled);

      const toggle = container.querySelector(".sudo-setup-toggle");
      if (testCase.setup === "hidden") {
        expect(toggle).toBeNull();
        expect(container.querySelector("#sudo-host-setup")).toBeNull();
      } else {
        expect(toggle?.getAttribute("aria-expanded")).toBe(
          testCase.setup === "open" ? "true" : "false",
        );
        expect(container.querySelector("#sudo-host-setup") !== null).toBe(
          testCase.setup === "open",
        );
      }
      if (testCase.contains) expect(container.textContent).toContain(testCase.contains);
    });
  }

  test("the revoked state drops the revoke and host setup controls", () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ status: "revoked", sudo: sudoState() }), deps);
    expect(container.textContent).not.toContain("Revoke & Kill");
    expect(container.querySelector(".sudo-setup-toggle")).toBeNull();
  });

  test("the meta line reports host, agent uid and kids", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();
    const metas = [...container.querySelectorAll(".sudo-meta")].map((node) => node.textContent);
    expect(metas).toContain("host=host_test_0001 · agentUid=1000 · kids=1");
    // The execd's own version, the allowed range and the latest release.
    expect(metas).toContain("execd=2.0.0 · allowed=* · latest=2.0.0");
  });

  test("an outdated execd shows version, allowed range and the manual update command", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(
      exclave({
        sudo: sudoState({
          enabled: false,
          posture: posture({ execdVersionAllowed: "^2.1.0" }),
        }),
      }),
      deps,
    );
    await settle();
    expect(container.querySelector(".status-pill")?.textContent).toContain(
      "Linux · execd outdated (2.0.0 not in ^2.1.0)",
    );
    expect(container.textContent).toContain("execd=2.0.0 · allowed=^2.1.0");
    expect(container.textContent).toContain("sudo ./muzzle-mcp --sudo-gate --allow-uid 1000");
    expect(container.textContent).not.toContain("--token");
    expect(container.textContent).toContain("--execd-file");
    // The offline fallback is the pinned --execd-file.
    expect(container.textContent).toContain("--execd-sha256 <sha256>");
    // Enabling is NOT blocked by an outdated execd anymore (the bootstrap
    // flow): the Hub still refuses the grants themselves until the update.
    expect(switchButton(container)?.disabled).toBe(false);
    expect(container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded")).toBe(
      "true",
    );
  });

  test("a soft update-available badge does not block the switch", async () => {
    latestRelease = { version: "2.1.0", tag: "execd-v2.1.0" };
    const { deps } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ enabled: false, posture: posture() }) }),
      deps,
    );
    await settle();
    expect(container.querySelector(".status-pill")?.textContent).toContain(
      "Linux · update available (execd 2.1.0)",
    );
    expect(container.textContent).toContain("execd=2.0.0 · allowed=* · latest=2.1.0");
    expect(switchButton(container)?.disabled).toBe(false);
    // The notice is honest about the reuse semantics: a re-run keeps the
    // in-range installed execd; a real upgrade goes through --execd-file.
    expect(container.textContent).toContain("so re-running the installer keeps it");
    expect(container.textContent).toContain("--execd-file <path> --execd-sha256 <sha256>");
  });
});

// --- 2. allow sudo switch -------------------------------------------------------------------------------

describe("allow sudo switch", () => {
  test("success PATCHes {enabled:true} and applies only that field through patchSudo", async () => {
    // The server answers with a full sudo record, but only the mutated field
    // may reach patchSudo: the record has no revision, so a stale posture in
    // the response must not roll back a fresher WS frame.
    const resultSudo = sudoState({ enabled: true });
    const { deps, updates, patches } = makeDeps({
      updateExclaveSudo: async (id, patch) => {
        updates.push({ id, patch });
        return exclave({ sudo: resultSudo });
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: false }) }), deps);

    // Enabling is one click — no confirmation dialog.
    click(".sudo-switch", container);
    await settle();

    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
    expect(updates).toEqual([{ id: "ex_1", patch: { enabled: true } }]);
    expect(patches).toEqual([{ id: "ex_1", patch: { enabled: true } }]);
  });

  test("bootstrap: enabling with no executor installed PATCHes {enabled:true} (the installer mints over mTLS afterwards)", async () => {
    const { deps, updates, patches } = makeDeps();
    const { container } = renderSection(
      exclave({
        sudo: sudoState({ enabled: false, posture: posture({ executor: NO_EXECUTOR }) }),
      }),
      deps,
    );
    await settle();

    // The switch is open even though nothing can elevate yet.
    expect(switchButton(container)?.disabled).toBe(false);
    click(".sudo-switch", container);
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { enabled: true } }]);
    expect(patches).toEqual([{ id: "ex_1", patch: { enabled: true } }]);
  });

  test("a 409 keeps the switch off, patches nothing and shows the server error", async () => {
    const { deps, patches } = makeDeps({
      updateExclaveSudo: async () => {
        throw new ApiError("Sudo gate busy", 409);
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: false }) }), deps);

    click(".sudo-switch", container);
    await settle();

    expect(switchButton(container)?.getAttribute("aria-checked")).toBe("false");
    expect(patches).toEqual([]);
    expect(container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "Sudo gate busy",
    );
  });

  test("an enabled gate can be switched off while the executor is degraded", async () => {
    const { deps, updates } = makeDeps({
      updateExclaveSudo: async (id, patch) => {
        updates.push({ id, patch });
        return exclave({ sudo: sudoState({ enabled: false }) });
      },
    });
    const { container } = renderSection(
      exclave({
        sudo: sudoState({ enabled: true, posture: posture({ executor: NO_EXECUTOR }) }),
      }),
      deps,
    );

    // Fail-closed blocks enabling on a broken host, not disabling.
    expect(switchButton(container)?.disabled).toBe(false);
    click(".sudo-switch", container);
    await settle();

    // The destructive close asks for confirmation first.
    expect(updates).toEqual([]);
    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { enabled: false } }]);
  });

  test("a double click sends a single request", async () => {
    let release: (record: ExclaveRecord) => void = () => {};
    const held = new Promise<ExclaveRecord>((resolve) => {
      release = resolve;
    });
    const { deps, updates } = makeDeps({
      updateExclaveSudo: async (id, patch) => {
        updates.push({ id, patch });
        return held;
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: false }) }), deps);

    click(".sudo-switch", container);
    click(".sudo-switch", container);
    expect(updates).toHaveLength(1);

    release(exclave({ sudo: sudoState({ enabled: true }) }));
    await settle();
    expect(updates).toHaveLength(1);
  });

  test("switching off opens a confirmation; cancel leaves the gate on", async () => {
    const { deps, updates, patches } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-switch", container);
    await settle();

    const dialog = document.querySelector('[role="alertdialog"]');
    expect(dialog?.textContent).toContain("Turn off sudo?");
    expect(dialog?.textContent).toContain(
      "This closes the gate now: pending requests are revoked and any running sudo command is killed. You can enable sudo again later.",
    );
    // Nothing flies before the confirmation.
    expect(updates).toEqual([]);
    expect(patches).toEqual([]);

    click('[role="alertdialog"] .button--ghost');
    await settle();

    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
    expect(updates).toEqual([]);
    expect(patches).toEqual([]);
    expect(switchButton(container)?.getAttribute("aria-checked")).toBe("true");
  });

  test("confirming the close PATCHes {enabled:false} and patches only that field", async () => {
    const { deps, updates, patches } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-switch", container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { enabled: false } }]);
    // Per-field patch: not the full sudo record the server answered with.
    expect(patches).toEqual([{ id: "ex_1", patch: { enabled: false } }]);
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
  });

  test("a failed close keeps the dialog open with the server's wording", async () => {
    const { deps, patches } = makeDeps({
      updateExclaveSudo: async () => {
        throw new ApiError("Hub unreachable", 500);
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-switch", container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(document.querySelector('[role="alertdialog"]')).not.toBeNull();
    expect(document.querySelector('[role="alertdialog"] .form-error')?.textContent).toContain(
      "Hub unreachable",
    );
    expect(patches).toEqual([]);
  });

  test("the refresh button asks for a fresh posture and locks while in flight", async () => {
    let release: () => void = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    let refreshCount = 0;
    const { deps } = makeDeps({
      refresh: () => {
        refreshCount += 1;
        return held;
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    const refresh = (): HTMLButtonElement | null =>
      container.querySelector<HTMLButtonElement>('.icon-button[aria-label="Refresh posture"]');

    expect(refresh()?.disabled).toBe(false);
    click('.icon-button[aria-label="Refresh posture"]', container);
    expect(refreshCount).toBe(1);
    expect(refresh()?.disabled).toBe(true);

    release();
    await settle();
    expect(refresh()?.disabled).toBe(false);
  });
});

// --- 3. revoke & kill ---------------------------------------------------------------------------------------------

describe("revoke & kill", () => {
  test("the button only appears while sudo is enabled", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: false }) }), deps);
    await settle();
    expect(container.textContent).not.toContain("Revoke & Kill");
  });

  test("confirm revokes with kill, patches enabled:false and announces a pushed revocation", async () => {
    const { deps, revokes, patches } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-actions button", container);
    await settle();
    const dialog = document.querySelector('[role="alertdialog"]');
    expect(dialog?.textContent).toContain("Revoke sudo for this exclave?");

    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(revokes).toEqual([{ id: "ex_1", killInFlight: true }]);
    expect(patches).toEqual([{ id: "ex_1", patch: { enabled: false } }]);
    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      "Sudo revoked and kill signal sent to the exclave.",
    );
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();
  });

  test("a revocation the hub could not push is reported honestly", async () => {
    const { deps } = makeDeps({
      revokeExclaveSudo: async () => ({ revoked: true, pushed: false }),
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-actions button", container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      "Exclave is offline — in-flight kill could not be delivered.",
    );
  });

  test("an error keeps the dialog open with the server's wording", async () => {
    const { deps, patches } = makeDeps({
      revokeExclaveSudo: async () => {
        throw new ApiError("Hub unreachable", 500);
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: true }) }), deps);

    click(".sudo-actions button", container);
    await settle();
    click('[role="alertdialog"] .button--danger');
    await settle();

    expect(document.querySelector('[role="alertdialog"]')).not.toBeNull();
    expect(document.querySelector('[role="alertdialog"] .form-error')?.textContent).toContain(
      "Hub unreachable",
    );
    expect(patches).toEqual([]);
  });
});

// --- 4. host setup: the one prefilled command ---------------------------------------------------------------------

describe("host setup", () => {
  const noExecRecord = (): ExclaveRecord =>
    exclave({ sudo: sudoState({ posture: posture({ executor: NO_EXECUTOR }) }) });

  test("is collapsed for a ready executor and open for a missing one", async () => {
    const { deps } = makeDeps();
    const active = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();
    expect(
      active.container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded"),
    ).toBe("false");
    expect(active.container.querySelector("#sudo-host-setup")).toBeNull();

    const noExec = renderSection(noExecRecord(), deps);
    await settle();
    expect(
      noExec.container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded"),
    ).toBe("true");
    expect(noExec.container.querySelector("#sudo-host-setup")).not.toBeNull();
  });

  test("prefills the secret-free command with the posture agent uid", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);
    await settle();

    const snippet = container.querySelector("#sudo-host-setup pre")?.textContent ?? "";
    expect(snippet).toBe("sudo ./muzzle-mcp --sudo-gate --allow-uid 1000");
    // No token anywhere in the setup block.
    expect(container.querySelector("#sudo-host-setup")?.textContent ?? "").not.toContain("--token");
    // The old multi-file setup snippets are gone.
    expect(container.querySelector("#sudo-host-setup")?.textContent ?? "").not.toContain(
      "grant-keys.json",
    );
  });

  test("the hint names the enable-first order, the automatic mTLS mint and the offline fallback", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);
    await settle();

    const hint = container.querySelector("#sudo-host-setup .field__hint")?.textContent ?? "";
    expect(hint).toContain('Enable "Allow sudo" first');
    expect(hint).toContain("embedded mTLS credentials");
    expect(hint).toContain("--execd-file");
    expect(hint).toContain("--grant-keys-file");
  });

  test("prefills <uid> when the posture carries no agent uid", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ posture: posture({ agentUid: null, executor: NO_EXECUTOR }) }) }),
      deps,
    );
    await settle();

    const snippet = container.querySelector("#sudo-host-setup pre")?.textContent ?? "";
    expect(snippet).toBe("sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>");
  });

  test("copying copies the secret-free command", async () => {
    const written: string[] = [];
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: async (text: string) => void written.push(text) },
      configurable: true,
    });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);
    await settle();

    const button = container.querySelector<HTMLButtonElement>(".sudo-snippet button");
    interact(() => {
      button?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();

    expect(written).toEqual(["sudo ./muzzle-mcp --sudo-gate --allow-uid 1000"]);
    expect(button?.textContent).toBe("Copied");
  });

  test("a rejected clipboard falls back to execCommand and still succeeds", async () => {
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: () => Promise.reject(new Error("denied")) },
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", { value: () => true, configurable: true });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);

    const button = container.querySelector<HTMLButtonElement>(".sudo-snippet button");
    interact(() => {
      button?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();

    expect(button?.textContent).toBe("Copied");
  });

  test("when both clipboard paths fail the button offers the manual escape", async () => {
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: async () => Promise.reject(new Error("denied")) },
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", { value: () => false, configurable: true });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);

    const button = container.querySelector<HTMLButtonElement>(".sudo-snippet button");
    interact(() => {
      button?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();

    expect(button?.textContent).toBe("Copy failed — select manually");
  });
});

// --- 5. 404 --------------------------------------------------------------------------------------------------------

describe("gone exclave", () => {
  test("a 404 says the exclave no longer exists and disables the controls", async () => {
    const { deps } = makeDeps({
      updateExclaveSudo: async () => {
        throw new ApiError("Exclave not found", 404);
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState({ enabled: false }) }), deps);

    click(".sudo-switch", container);
    await settle();

    expect(container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "This exclave no longer exists.",
    );
    expect(switchButton(container)?.disabled).toBe(true);
  });
});
