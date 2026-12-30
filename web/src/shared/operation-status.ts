/**
 * The truthful presentation of one operation status in the console (0.10.7
 * T4). A row that reached `consumed` but carries an `errorCode` is a
 * post-consume materialization failure — the consume happened but the run
 * never did, and no grant or value was minted — so it renders as an error,
 * never as a clean "ok" consumption. The wire status stays `consumed` (the
 * storage contract is unchanged); only the presentation tells the truth.
 * Shared by the approvals queue and the detail dialog so the two can never
 * disagree.
 */

/** The status pill tone per operation status. */
const STATUS_TONE: Record<string, string> = {
  pending: "warn",
  waiting_human: "warn",
  ready: "active",
  consumed: "ok",
  denied: "err",
  failed: "err",
  expired: "offline",
  cancelled: "offline",
  revoked: "revoked",
};

/** True when a `consumed` operation carries an error code: its materialization failed. */
export function isFailedMaterialization(status: string, errorCode: string | undefined): boolean {
  return status === "consumed" && errorCode !== undefined;
}

/** The status pill tone; a failed materialization renders as an error, never "ok". */
export function operationStatusTone(status: string, errorCode?: string): string {
  if (isFailedMaterialization(status, errorCode)) return "err";
  return STATUS_TONE[status] ?? "offline";
}

/** The status label; a failed materialization reads "failed", not a clean "consumed". */
export function operationStatusLabel(status: string, errorCode?: string): string {
  return isFailedMaterialization(status, errorCode) ? "failed" : status;
}
