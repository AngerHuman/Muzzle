import { afterEach, describe, expect, test } from "bun:test";
import { EXECD_UNIT_PATH } from "@muzzle/protocol/daemon-unit";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { exclave, posture, settle, sudoState } from "../../test/fixtures";
import { cleanup, click, interact, type } from "../../test/render";
import { ApiError } from "../api";
import type {
  ExclaveExecutorPosture,
  ExclaveRecord,
  ExclaveSudoState,
  SudoSigningKeysResponse,
} from "../shared/types";
import { type SudoGateSectionDeps, SudoGateSectionView } from "./SudoGateSection";

// --- fixtures -------------------------------------------------------------------------

/** An executor that reports nothing usable: the "no executor detected" shape. */
const NO_EXECUTOR: ExclaveExecutorPosture = {
  available: false,
  version: null,
  hostId: null,
  policyHash: null,
  pinnedGrantKids: [],
  callerUid: null,
};

function signingKeys(overrides: Partial<SudoSigningKeysResponse> = {}): SudoSigningKeysResponse {
  return {
    active: {
      kid: "a1b2c3d4e5f60708",
      alg: "ed25519",
      pubPem: "PUB-PEM",
      spkiSha256: "SPKI",
    },
    staged: null,
    grantKeysJson:
      '{\n  "v": 1,\n  "keys": [\n    { "kid": "a1b2c3d4e5f60708", "alg": "ed25519", "pubPem": "PUB-PEM" }\n  ]\n}\n',
    ...overrides,
  };
}

// --- fake deps ----------------------------------------------------------------------------

interface UpdateCall {
  id: string;
  patch: { enabled?: boolean; allowedBins?: string[] };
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
function mergedSudo(patch: { enabled?: boolean; allowedBins?: string[] }): ExclaveSudoState {
  const base = sudoState();
  return {
    ...base,
    ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
    ...(patch.allowedBins !== undefined ? { allowedBins: patch.allowedBins } : {}),
  };
}

function makeDeps(overrides: Partial<SudoGateSectionDeps> = {}): {
  deps: SudoGateSectionDeps;
  patches: PatchCall[];
  updates: UpdateCall[];
  revokes: RevokeCall[];
  refreshes: () => number;
  keyFetches: () => number;
} {
  const patches: PatchCall[] = [];
  const updates: UpdateCall[] = [];
  const revokes: RevokeCall[] = [];
  let refreshCount = 0;
  let keyCount = 0;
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
    async fetchSudoSigningKeys() {
      keyCount += 1;
      return signingKeys();
    },
  };
  return {
    deps: { ...base, ...overrides },
    patches,
    updates,
    revokes,
    refreshes: () => refreshCount,
    keyFetches: () => keyCount,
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
function binsInput(scope: ParentNode): HTMLInputElement | null {
  return scope.querySelector<HTMLInputElement>("#sudo-allowed-bins");
}
function focusBins(scope: ParentNode): void {
  interact(() => {
    binsInput(scope)?.focus();
  });
}
function blurBins(scope: ParentNode): void {
  interact(() => {
    const input = binsInput(scope);
    input?.focus();
    input?.blur();
  });
}
function saveBins(scope: ParentNode): void {
  click(".sudo-field button", scope);
}

afterEach(() => {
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
      contains: "Install and start muzzle-execd on a Linux host to enable sudo.",
    },
    {
      name: "linux executor missing the policy",
      record: exclave({
        sudo: sudoState({
          posture: posture({ executor: { ...posture().executor, policyHash: null } }),
        }),
      }),
      tone: "warn",
      label: "Linux · executor not ready",
      switchDisabled: false,
      setup: "open",
      contains: "Missing: sudo-policy.json",
    },
    {
      name: "macOS",
      record: exclave({ sudo: sudoState({ posture: posture({ os: "darwin" }) }) }),
      tone: "offline",
      label: "macOS · unsupported in v1",
      switchDisabled: false,
      setup: "hidden",
      contains: "Sudo gate v1 supports Linux hosts with systemd only.",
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
  ];

  for (const testCase of cases) {
    test(testCase.name, async () => {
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

  test("the revoked state drops the bins, revoke and host setup controls", () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ status: "revoked", sudo: sudoState() }), deps);
    expect(binsInput(container)).toBeNull();
    expect(container.textContent).not.toContain("Revoke & Kill");
    expect(container.querySelector(".sudo-setup-toggle")).toBeNull();
  });

  test("the meta line reports host, uid, policy and kids with the full hash in the title", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();
    const meta = container.querySelector('.sudo-meta[title^="policy="]');
    expect(meta?.textContent).toBe("host=host_test_0001 · uid=1000 · policy=aaaaaaaa · kids=1");
    expect(meta?.getAttribute("title")).toBe(`policy=${"a".repeat(64)}`);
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

// --- 3. allowed binaries ---------------------------------------------------------------------------------

describe("allowed binaries", () => {
  test("Save sends the canonical array (trim + dedupe) and applies the server record", async () => {
    const { deps, updates, patches } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: ["uname"] }) }),
      deps,
    );

    // A text input never carries line breaks (browsers and happy-dom both
    // strip them), so the canonicalisation input is commas with messy spacing
    // and duplicates.
    type("#sudo-allowed-bins", "  uname , uname , dpkg, ls  ");
    saveBins(container);
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: ["uname", "dpkg", "ls"] } }]);
    // Per-field patch: the owned fields plus the corruption repair, never the
    // full `result.sudo` the server answered with.
    expect(patches).toEqual([
      { id: "ex_1", patch: { allowedBins: ["uname", "dpkg", "ls"], allowedBinsCorrupt: false } },
    ]);

    // lastSynced moved with the server truth: a no-change blur is a no-op.
    blurBins(container);
    await settle();
    expect(updates).toHaveLength(1);
  });

  test("Enter saves just like the Save button", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: ["uname"] }) }),
      deps,
    );

    type("#sudo-allowed-bins", "dpkg");
    interact(() => {
      binsInput(container)?.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }),
      );
    });
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: ["dpkg"] } }]);
  });

  test("a 400 keeps the draft for retry, patches nothing and shows the error", async () => {
    const { deps, patches } = makeDeps({
      updateExclaveSudo: async () => {
        throw new ApiError("Allowed binaries invalid", 400);
      },
    });
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);

    type("#sudo-allowed-bins", "dpkg, bad");
    saveBins(container);
    await settle();

    expect(binsInput(container)?.value).toBe("dpkg, bad");
    expect(patches).toEqual([]);
    expect(container.querySelector('.form-error[role="alert"]')?.textContent).toContain(
      "Allowed binaries invalid",
    );
  });

  test("more than 64 entries blocks the request with a field error", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();

    const many = Array.from({ length: 65 }, (_, index) => `bin${index}`).join(", ");
    type("#sudo-allowed-bins", many);
    saveBins(container);

    expect(container.querySelector(".form-error")?.textContent).toContain("At most 64 entries.");
    expect(updates).toEqual([]);
  });

  test("an entry over 128 characters blocks the request", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();

    type("#sudo-allowed-bins", "a".repeat(129));
    saveBins(container);

    expect(container.querySelector(".form-error")?.textContent).toContain(
      "Each entry must be at most 128 characters.",
    );
    expect(updates).toEqual([]);
  });

  test("an empty list warns deny-all and a wildcard warns about the cap", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: ["uname"] }) }),
      deps,
    );
    await settle();

    type("#sudo-allowed-bins", "");
    expect(container.textContent).toContain("Empty = deny all.");

    type("#sudo-allowed-bins", "*");
    expect(container.textContent).toContain(
      "Allow all binaries (still capped by host sudo-policy.json).",
    );
  });
});

// --- 3b. bins on a degraded gate -----------------------------------------------------------------------

describe("bins on a degraded gate", () => {
  test("an enabled gate keeps the bins visible and saveable without a ready executor", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(
      exclave({
        sudo: sudoState({ enabled: true, posture: posture({ executor: NO_EXECUTOR }) }),
      }),
      deps,
    );

    // The gate is on, the posture degraded: the operator must still see the
    // list and be able to fix it.
    expect(binsInput(container)).not.toBeNull();

    type("#sudo-allowed-bins", "dpkg");
    saveBins(container);
    await settle();

    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: ["dpkg"] } }]);
  });

  test("a corrupt list is visible and repairable even when the posture cannot elevate", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(
      exclave({
        sudo: sudoState({
          enabled: false,
          posture: posture({ executor: NO_EXECUTOR }),
          allowedBins: [],
          allowedBinsCorrupt: true,
        }),
      }),
      deps,
    );

    expect(binsInput(container)).not.toBeNull();
    expect(container.querySelector(".callout--warn")?.textContent).toContain(
      "Stored allowed binaries list is corrupt.",
    );

    // Saving the (empty) list is the repair — no elevatable posture needed.
    saveBins(container);
    await settle();
    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: [] } }]);
  });
});

// --- 4. H19 focus guard ------------------------------------------------------------------------------------

describe("H19 focus guard", () => {
  test("a focused input keeps its draft when server truth arrives; blur saves when dirty", async () => {
    const { deps, updates } = makeDeps();
    const { container, setExclave } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: ["uname"] }) }),
      deps,
    );
    await settle();

    focusBins(container);
    type("#sudo-allowed-bins", "uname, dpkg");

    // A refresh/WS frame changes the stored bins while the operator is typing.
    setExclave(exclave({ sudo: sudoState({ allowedBins: ["uname", "ls"] }) }));
    expect(binsInput(container)?.value).toBe("uname, dpkg");

    blurBins(container);
    await settle();
    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: ["uname", "dpkg"] } }]);
  });

  test("an unfocused input adopts the new server truth", async () => {
    const { deps } = makeDeps();
    const { container, setExclave } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: ["uname"] }) }),
      deps,
    );
    await settle();

    setExclave(exclave({ sudo: sudoState({ allowedBins: ["ls"] }) }));
    expect(binsInput(container)?.value).toBe("ls");
  });
});

// --- 5. corrupt bins -------------------------------------------------------------------------------------------

describe("corrupt bins", () => {
  test("warns, starts empty, and Save repairs with an empty list", async () => {
    const { deps, updates } = makeDeps();
    const { container } = renderSection(
      exclave({ sudo: sudoState({ allowedBins: [], allowedBinsCorrupt: true }) }),
      deps,
    );

    expect(container.querySelector(".callout--warn")?.textContent).toContain(
      "Stored allowed binaries list is corrupt.",
    );
    expect(binsInput(container)?.value).toBe("");

    saveBins(container);
    await settle();
    expect(updates).toEqual([{ id: "ex_1", patch: { allowedBins: [] } }]);
  });
});

// --- 6. revoke & kill ---------------------------------------------------------------------------------------------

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

// --- 7. kid mismatch ---------------------------------------------------------------------------------------------

describe("host signing key mismatch", () => {
  test("warns when the executor does not pin the active kid", async () => {
    const { deps } = makeDeps({
      fetchSudoSigningKeys: async () =>
        signingKeys({
          active: { kid: "other_kid", alg: "ed25519", pubPem: "PUB", spkiSha256: "S" },
        }),
    });
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();

    // A stale pin auto-expands Host setup: the warning is never hidden behind
    // a collapsed disclosure.
    expect(container.querySelector(".sudo-setup .callout--warn")?.textContent).toContain(
      "does not pin the Hub's active signing key (other_kid)",
    );
  });

  test("stays quiet when the kid matches", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();

    expect(container.querySelector(".sudo-setup .callout--warn")).toBeNull();
  });
});

// --- 8. host setup ------------------------------------------------------------------------------------------------

describe("host setup", () => {
  test("is collapsed for a ready executor and open for a missing one", async () => {
    const { deps } = makeDeps();
    const active = renderSection(exclave({ sudo: sudoState() }), deps);
    await settle();
    expect(
      active.container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded"),
    ).toBe("false");
    expect(active.container.querySelector("#sudo-host-setup")).toBeNull();

    const noExec = renderSection(
      exclave({ sudo: sudoState({ posture: posture({ executor: NO_EXECUTOR }) }) }),
      deps,
    );
    await settle();
    expect(
      noExec.container.querySelector(".sudo-setup-toggle")?.getAttribute("aria-expanded"),
    ).toBe("true");
    expect(noExec.container.querySelector("#sudo-host-setup")).not.toBeNull();
  });

  test("renders the unit, keys, executor and policy snippets", async () => {
    const { deps } = makeDeps();
    const { container } = renderSection(exclave({ sudo: sudoState() }), deps);

    click(".sudo-setup-toggle", container);
    await settle();

    const setup = container.querySelector("#sudo-host-setup")?.textContent ?? "";
    expect(setup).toContain(EXECD_UNIT_PATH);
    expect(setup).toContain("Description=Muzzle Host Root Executor");
    expect(setup).toContain('"kid": "a1b2c3d4e5f60708"'); // grantKeysJson
    expect(setup).toContain("/run/muzzle/exec.sock"); // executor.json example
    expect(setup).toContain("systemctl-app"); // sudo-policy.json example
    expect(setup).toContain("Replace ex_a1b2c3d4 with this exclave's id (ex_1).");
  });

  test("a failed key fetch degrades to a placeholder instead of crashing", async () => {
    const { deps } = makeDeps({
      fetchSudoSigningKeys: async () => {
        throw new ApiError("no keys", 500);
      },
    });
    const { container } = renderSection(
      exclave({ sudo: sudoState({ posture: posture({ executor: NO_EXECUTOR }) }) }),
      deps,
    );
    await settle();

    expect(container.querySelector("#sudo-host-setup")?.textContent).toContain(
      "# Could not load Hub signing keys",
    );
  });
});

// --- 9. copy -------------------------------------------------------------------------------------------------------

describe("snippet copy", () => {
  const noExecRecord = (): ExclaveRecord =>
    exclave({ sudo: sudoState({ posture: posture({ executor: NO_EXECUTOR }) }) });

  function clickFirstCopy(scope: ParentNode): HTMLButtonElement | null {
    const button = scope.querySelector<HTMLButtonElement>(".sudo-snippet button");
    interact(() => {
      button?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    return button;
  }

  test("a successful clipboard write flips the button to Copied", async () => {
    const written: string[] = [];
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: async (text: string) => void written.push(text) },
      configurable: true,
    });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);

    const button = clickFirstCopy(container);
    await settle();

    expect(button?.textContent).toBe("Copied");
    expect(written).toHaveLength(1);
  });

  test("a rejected clipboard falls back to execCommand and still succeeds", async () => {
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: () => Promise.reject(new Error("denied")) },
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", { value: () => true, configurable: true });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);

    const button = clickFirstCopy(container);
    await settle();

    expect(button?.textContent).toBe("Copied");
  });

  test("when both paths fail the button offers the manual escape", async () => {
    Object.defineProperty(globalThis.navigator, "clipboard", {
      value: { writeText: async () => Promise.reject(new Error("denied")) },
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", { value: () => false, configurable: true });
    const { deps } = makeDeps();
    const { container } = renderSection(noExecRecord(), deps);

    const button = clickFirstCopy(container);
    await settle();

    expect(button?.textContent).toBe("Copy failed — select manually");
  });
});

// --- 10. 404 --------------------------------------------------------------------------------------------------------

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
