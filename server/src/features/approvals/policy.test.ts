import { describe, expect, test } from "bun:test";
import { type CapabilityPolicyContext, StaticCapabilityPolicyEvaluator } from "./policy";

/**
 * The static capability policy evaluator (0.10.0 PR 2): the single hook every
 * capability adapter consults before serving a request. These tests pin the
 * 0.10.0 static matrix — sudo `always` → allow, `approve` → require_approval
 * (echoing the adapter-prepared summary/details), `lease` → deny with the
 * stable `policy_not_supported` code, and secret.* by the row's
 * `require_approval` flag. No scoring logic exists in 0.10.0.
 */

const evaluator = new StaticCapabilityPolicyEvaluator();

function sudoCtx(policy: "always" | "approve" | "lease"): CapabilityPolicyContext {
  return {
    kind: "sudo.exec",
    exclaveId: "ex_1",
    sudoPolicy: policy,
    summary: "sudo systemctl restart nginx",
    details: { command: "systemctl" },
  };
}

describe("StaticCapabilityPolicyEvaluator: sudo.exec", () => {
  test("policy 'always' allows the sync grant mint", () => {
    expect(evaluator.evaluate(sudoCtx("always"))).toEqual({ decision: "allow" });
  });

  test("policy 'approve' requires approval and echoes the sanitized summary/details", () => {
    expect(evaluator.evaluate(sudoCtx("approve"))).toEqual({
      decision: "require_approval",
      summary: "sudo systemctl restart nginx",
      details: { command: "systemctl" },
    });
  });

  test("policy 'approve' falls back to default summary/details when the adapter prepared none", () => {
    const decision = evaluator.evaluate({
      kind: "sudo.exec",
      exclaveId: "ex_1",
      sudoPolicy: "approve",
    });
    expect(decision).toEqual({
      decision: "require_approval",
      summary: "Sudo execution requires approval.",
      details: {},
    });
  });

  test("policy 'lease' denies with the stable policy_not_supported code", () => {
    expect(evaluator.evaluate(sudoCtx("lease"))).toEqual({
      decision: "deny",
      code: "policy_not_supported",
      message: "Sudo policy 'lease' is not supported.",
    });
  });

  test("an absent sudo policy reads as 'always' (the legacy default)", () => {
    const decision = evaluator.evaluate({ kind: "sudo.exec", exclaveId: "ex_1" });
    expect(decision).toEqual({ decision: "allow" });
  });
});

describe("StaticCapabilityPolicyEvaluator: secret.*", () => {
  test("require_approval = false allows plain and inject", () => {
    for (const kind of ["secret.plain", "secret.inject", "secret.browser"] as const) {
      expect(evaluator.evaluate({ kind, exclaveId: "ex_1", secretRequireApproval: false })).toEqual(
        { decision: "allow" },
      );
    }
  });

  test("require_approval = true requires approval and echoes the sanitized metadata", () => {
    expect(
      evaluator.evaluate({
        kind: "secret.plain",
        exclaveId: "ex_1",
        secretRequireApproval: true,
        summary: "Read secret api-key",
        details: { secretId: "sec_1", key: "api-key", mode: "plain" },
      }),
    ).toEqual({
      decision: "require_approval",
      summary: "Read secret api-key",
      details: { secretId: "sec_1", key: "api-key", mode: "plain" },
    });
  });

  test("require_approval absent reads as false (servers predating the column)", () => {
    expect(evaluator.evaluate({ kind: "secret.inject", exclaveId: "ex_1" })).toEqual({
      decision: "allow",
    });
  });

  test("no static decision carries policyMeta in 0.10.0 (the scoring seam stays empty)", () => {
    const decisions = [
      evaluator.evaluate(sudoCtx("always")),
      evaluator.evaluate(sudoCtx("approve")),
      evaluator.evaluate(sudoCtx("lease")),
      evaluator.evaluate({ kind: "secret.plain", exclaveId: "ex_1", secretRequireApproval: true }),
    ];
    for (const decision of decisions) {
      expect("policyMeta" in decision ? decision.policyMeta : undefined).toBeUndefined();
    }
  });
});
