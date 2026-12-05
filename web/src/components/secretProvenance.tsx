import { formatRelative, isoOf } from "../format";
import { Icon } from "../icons";
import type { SecretFreshness, SecretRecord } from "../shared/types";

interface BoundFlag {
  label: string;
  title: string;
  tone: "err" | "warn" | "offline";
}

/** ISO timestamp of the last cache sync, or `null` when not in `cache` mode. */
export function syncedAtIsoOf(freshness: SecretFreshness | undefined): string | null {
  return freshness?.mode === "cache" ? isoOf(freshness.syncedAt) : null;
}

/**
 * How old the served copy is. `op` mode reads the value from the source on
 * every op, so there is no age to report; a missing field is an older server,
 * which is not the same thing as a fresh sync.
 */
export function freshnessText(freshness: SecretFreshness | undefined): string {
  if (!freshness || freshness.mode === "local") return "freshness unknown";
  if (freshness.mode === "op") return "read from the source per op";
  return freshness.syncedAt ? `synced ${formatRelative(freshness.syncedAt)}` : "never synced";
}

/** One human sentence per pending reason; used by both the table pill and the dialog. */
function pendingReasonText(secret: SecretRecord): string {
  switch (secret.pendingReason) {
    case "not_decryptable":
      return "The source (or this item) cannot be decrypted right now. The next successful sync clears this automatically.";
    case "unknown_type":
      return `The provider reports a type Muzzle cannot map${secret.providerItemType ? ` (${secret.providerItemType})` : ""}, so the item imports as custom and stays unrevealable until a type mapping exists.`;
    case "empty_fields":
      return "The item has no readable fields upstream. The next sync that sees at least one field clears this automatically.";
    default:
      return "The item's metadata is insufficient to serve it. The next successful sync clears this automatically.";
  }
}

/** Upstream state flags shared between the secrets table row and the bound edit dialog. */
function boundFlagsOf(secret: SecretRecord): BoundFlag[] {
  const flags: BoundFlag[] = [];

  if (secret.externalDeletedAt) {
    flags.push({
      label: "Deleted upstream",
      title: `The source moved this item to its trash on ${secret.externalDeletedAt}. Ops against it fail until it is restored or unbound.`,
      tone: "err",
    });
  }

  if (secret.missing && !secret.externalDeletedAt) {
    flags.push({
      label: "Missing upstream",
      title: `The source stopped reporting this item${secret.missingSince ? ` on ${secret.missingSince}` : ""}. The saved policy is preserved; ops fail until the item returns.`,
      tone: "err",
    });
  }

  if (secret.pending && !secret.missing && !secret.externalDeletedAt) {
    flags.push({
      label: "Pending",
      title: pendingReasonText(secret),
      tone: "warn",
    });
  }

  if (secret.sourceEnabled === false) {
    flags.push({
      label: "Source disabled",
      title: "The owning source is disabled, so the value cannot be served.",
      tone: "offline",
    });
  }

  return flags;
}

/** Upstream state the operator has to act on, shown as status pills. */
export function BoundFlags({ secret }: { secret: SecretRecord }) {
  const flags = boundFlagsOf(secret);
  if (flags.length === 0) return null;

  return (
    <span className="scope-list">
      {flags.map((flag) => (
        <span
          className={`status-pill status-pill--${flag.tone}`}
          key={flag.label}
          title={flag.title}
        >
          <span className="status-dot" />
          {flag.label}
        </span>
      ))}
    </span>
  );
}

/** Full-sentence callouts for upstream states inside the bound secret dialog. */
export function BoundUpstreamCallouts({ secret }: { secret: SecretRecord }) {
  const flags = boundFlagsOf(secret);
  if (flags.length === 0) return null;

  return (
    <>
      {flags.map((flag) => {
        const toneClass =
          flag.tone === "err"
            ? "callout callout--danger"
            : flag.tone === "warn"
              ? "callout callout--warn"
              : "callout";
        return (
          <div className={toneClass} key={flag.label}>
            <Icon name="alert" size={17} />
            <p>
              <strong>{flag.label}.</strong> {flag.title}
            </p>
          </div>
        );
      })}
    </>
  );
}
