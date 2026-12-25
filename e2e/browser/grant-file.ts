/**
 * Grant-file parsing for the e2e exclave agent — the SHARED production
 * grant parser (@muzzle/protocol/egress-dto EgressGrantDto, SSOT F04), the
 * same class the production TcpApi validates the internal browser.open
 * grant with, so the e2e agent cannot drift from the production
 * accept/reject contract.
 *
 * Extracted from exclave-agent.ts so the contract test
 * (grant-file.test.ts) can import the parser without starting the agent
 * loop. The e2e-only file handoff itself (host writes
 * <state>/grants/grant-<sessionId>.json, the agent picks it up) stays in
 * exclave-agent.ts and still feeds a REAL EgressManager.
 */
import { EgressGrantDto } from "@muzzle/protocol/egress-dto";
import type { EgressGrant } from "@muzzle/protocol/egress-policy";

/**
 * Parse one grant-file payload with the shared production grant DTO.
 * Returns null on any invalid shape (fail closed — the agent logs and skips
 * the file). STRICT: unknown keys are rejected, exactly like the production
 * client boundary.
 */
export function parseGrantFile(raw: unknown): EgressGrant | null {
  const parsed = EgressGrantDto.validate(raw);
  return parsed.ok ? parsed.value : null;
}
