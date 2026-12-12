import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, click, interact, render } from "../../test/render";
import type { SudoRequestRecord } from "../shared/types";
import { SudoRequestDetailDialog } from "./SudoRequestDetailDialog";

afterEach(cleanup);

const BIN_SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const OUT_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/** A complete approved-and-reported record; a test overrides only its fields. */
function sudoRecord(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return {
    id: "sreq_01",
    exclaveId: "ex_1",
    sessionId: "sess-1",
    hostId: "host-prod-01",
    callerUid: 1000,
    profile: "default",
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: BIN_SHA,
    argsCount: 2,
    argsPreview: "restart nginx",
    args: ["restart", "nginx"],
    cwd: "/srv/app",
    reason: "Reload nginx after cert update",
    status: "approved",
    timeoutMs: 30_000,
    jti: "jti_01",
    grantExpiresAt: "2026-12-12T10:00:30.000Z",
    exitCode: 0,
    signal: null,
    durationMs: 1_200,
    stdoutBytes: 412,
    stderrBytes: 0,
    truncated: false,
    outputSha256: OUT_SHA,
    createdAt: "2026-12-12T09:59:00.000Z",
    reportedAt: "2026-12-12T09:59:01.200Z",
    ...overrides,
  };
}

function renderDialog(
  props: { record?: SudoRequestRecord | null; open?: boolean; exclaveName?: string } = {},
) {
  const calls = { close: 0, viewOps: [] as string[] };
  render(
    <SudoRequestDetailDialog
      open={props.open ?? true}
      record={props.record === undefined ? sudoRecord() : props.record}
      exclaveName={props.exclaveName ?? "prod"}
      onClose={() => {
        calls.close += 1;
      }}
      onViewExclaveOps={(exclaveId) => {
        calls.viewOps.push(exclaveId);
      }}
    />,
  );
  return calls;
}

function dialog(): HTMLElement {
  const element = document.querySelector<HTMLElement>(".dialog");
  if (!element) throw new Error("no dialog rendered");
  return element;
}

/** The value cell of the labelled `.detail-meta__item`, by its label. */
function metaValue(label: string): string {
  const items = [...dialog().querySelectorAll<HTMLElement>(".detail-meta__item")];
  const item = items.find((el) => el.querySelector(".detail-meta__label")?.textContent === label);
  if (!item) throw new Error(`no meta item labelled ${label}`);
  return item.querySelector(".detail-meta__value")?.textContent ?? "";
}

function actionButton(label: "View exclave ops" | "Close"): HTMLButtonElement {
  const buttons = [...dialog().querySelectorAll<HTMLButtonElement>(".dialog__actions button")];
  const button = buttons.find((el) => el.textContent?.includes(label));
  if (!button) throw new Error(`no action button labelled ${label}`);
  return button;
}

describe("SudoRequestDetailDialog", () => {
  test("renders every field of an approved, reported record", () => {
    renderDialog();
    const scope = dialog();

    // Header: eyebrow, badge with the command, status pill.
    expect(scope.textContent).toContain("Sudo request");
    const title = scope.querySelector("h2");
    expect(title?.textContent).toContain("systemctl");
    expect(title?.textContent).toContain("approved");
    expect(scope.querySelector(".status-pill--ok")).not.toBeNull();

    // Execution block.
    expect(metaValue("Command")).toBe("systemctl");
    expect(metaValue("Exec path")).toBe("/usr/bin/systemctl");
    expect(metaValue("Arguments")).toBe("restart nginx");
    expect(metaValue("Working directory")).toBe("/srv/app");
    expect(metaValue("Reason")).toContain("Reload nginx after cert update");
    expect(metaValue("Reason")).toContain("Exclave-supplied");

    // Identity grid.
    expect(metaValue("Request ID")).toBe("sreq_01");
    expect(metaValue("Exclave")).toBe("prod (ex_1)");
    expect(metaValue("Session ID")).toBe("sess-1");
    expect(metaValue("Host ID")).toBe("host-prod-01");
    expect(metaValue("Caller UID")).toBe("1000");
    expect(metaValue("Profile")).toBe("default");
    expect(metaValue("Timeout")).toBe("30000 ms");

    // Grant & integrity.
    expect(metaValue("Binary SHA-256")).toBe(BIN_SHA);
    expect(metaValue("Grant JTI")).toBe("jti_01");
    expect(metaValue("Grant expires")).toContain("Dec 12, 2026");
    expect(metaValue("Created")).toContain("Dec 12, 2026");
    expect(metaValue("Reported")).toContain("Dec 12, 2026");

    // Outcome.
    expect(metaValue("Exit code")).toBe("0");
    expect(metaValue("Signal")).toBe("—");
    expect(metaValue("Duration")).toBe("1.2 s");
    expect(metaValue("Stdout / Stderr")).toBe("412 B / 0 B");
    expect(metaValue("Truncated")).toBe("No");
    expect(metaValue("Output SHA-256")).toBe(OUT_SHA);

    // The non-disclosure footnote.
    expect(scope.querySelector(".dialog__footnote")?.textContent).toBe(
      "Command stdout/stderr is never stored by the gateway; only byte counts and SHA-256 digest are recorded.",
    );
  });

  test("a pending record shows the null dash everywhere nothing was reported", () => {
    renderDialog({
      record: sudoRecord({
        status: "pending",
        sessionId: null,
        profile: null,
        jti: null,
        grantExpiresAt: null,
        exitCode: null,
        signal: null,
        durationMs: null,
        stdoutBytes: null,
        stderrBytes: null,
        outputSha256: null,
        reportedAt: null,
      }),
    });
    const scope = dialog();
    expect(scope.querySelector(".status-pill--warn")).not.toBeNull();

    expect(metaValue("Session ID")).toBe("—");
    expect(metaValue("Profile")).toBe("—");
    expect(metaValue("Grant JTI")).toBe("—");
    expect(metaValue("Grant expires")).toBe("—");
    expect(metaValue("Reported")).toBe("—");
    expect(metaValue("Exit code")).toBe("—");
    expect(metaValue("Signal")).toBe("—");
    expect(metaValue("Duration")).toBe("—");
    expect(metaValue("Stdout / Stderr")).toBe("—");
    // Not reported yet: truncated is unknown, not "No".
    expect(metaValue("Truncated")).toBe("—");
    expect(metaValue("Output SHA-256")).toBe("—");

    // The execution block still renders.
    expect(metaValue("Command")).toBe("systemctl");
    expect(metaValue("Arguments")).toBe("restart nginx");
  });

  test("zero bytes render as 0 B, never the null dash", () => {
    renderDialog({ record: sudoRecord({ stdoutBytes: 0, stderrBytes: 0 }) });
    expect(metaValue("Stdout / Stderr")).toBe("0 B / 0 B");
  });

  test("a missing output side keeps its own dash", () => {
    renderDialog({ record: sudoRecord({ stdoutBytes: 0, stderrBytes: null }) });
    expect(metaValue("Stdout / Stderr")).toBe("0 B / —");
  });

  test("empty args render as None", () => {
    renderDialog({ record: sudoRecord({ args: [] }) });
    expect(metaValue("Arguments")).toBe("None");
  });

  test("long args and reason render as text, never HTML", () => {
    const reason = `${"x".repeat(300)} <b>bold</b> <script>alert(1)</script>`;
    renderDialog({ record: sudoRecord({ args: ["--all", "--flag=<v>"], reason }) });
    const scope = dialog();

    // No element came from the record's text: everything is a text node.
    expect(scope.querySelector("script")).toBeNull();
    expect(scope.querySelector("b")).toBeNull();
    expect(metaValue("Reason")).toContain("<b>bold</b>");
    expect(metaValue("Reason")).toContain(`<script>alert(1)</script>`);
    // Each arg is its own monospace token.
    const tokens = [...scope.querySelectorAll("code")].map((el) => el.textContent);
    expect(tokens).toEqual(["--all", "--flag=<v>"]);
  });

  test("View exclave ops reports the exclave id and closes the dialog", () => {
    const calls = renderDialog();
    click(".dialog__actions .button--ghost");
    expect(calls.viewOps).toEqual(["ex_1"]);
    expect(calls.close).toBe(1);
  });

  test("Close and Escape close the dialog", () => {
    const calls = renderDialog();
    interact(() => {
      actionButton("Close").dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });
    expect(calls.close).toBe(1);
    interact(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    });
    expect(calls.close).toBe(2);
  });

  test("a null record or a closed dialog renders nothing", () => {
    renderDialog({ record: null });
    expect(document.querySelector(".dialog")).toBeNull();
    renderDialog({ open: false });
    expect(document.querySelector(".dialog")).toBeNull();
  });
});
