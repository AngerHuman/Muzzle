import { FIELD_RE, KEY_RE, MAX_KEY_LENGTH } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsOptional,
  IsString,
  JsonSchema,
  Matches,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { type Api, FIELD_MESSAGE, isWaitingHumanResult } from "../api";
import { Tool } from ".";
import {
  claimOperationOnce,
  INLINE_APPROVAL_WAIT_MS,
  type InlineWaitOptions,
  type OperationContinuation,
  operationConsumedResult,
  operationTerminalResult,
  readSecretPlainClaim,
  waitInlineForOperation,
} from "./operations";

const KEY_MESSAGE = `muzzle: key must be 1–${MAX_KEY_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

/**
 * The `get_plain_secret` tool input (AGENTS.md: tool input validation goes
 * through @muzzle/validator, not handwritten `"key" in input` / casts).
 * STRICT options: unknown keys are rejected — a typo like `fiel` instead of
 * `field` must fail loudly rather than silently changing which secret field
 * is revealed. `field` stays optional (text/note secrets reveal their single
 * `value` field without it); the Hub owns which fields a typed secret
 * actually has. Exported for the catalog parity tests (catalog.test.ts). The
 * advertised inputSchema is DERIVED from this DTO (CR16-12: Dto.toJsonSchema).
 */
@JsonSchema({
  fields: {
    key: { description: "Key of the secret to get" },
    field: {
      description:
        'Field of a typed secret (e.g. "username", "password" for a login; "number" for a card); required for login/card secrets, omit for text/note',
    },
  },
  note: "Strict DTO: unknown keys and malformed key/field shapes are rejected before any round-trip. 0.10.0 PR 2: an approval-gated secret (require_approval) answers waiting_human with an operationId — the tool waits briefly inline, then returns the structured waiting_human result; the value is revealed only at operations.claim (poll wait_for_operation). The tool is therefore neither read-only nor idempotent.",
})
export class GetPlainSecretInputDto extends Validator {
  @Matches(KEY_RE, KEY_MESSAGE)
  @IsString(KEY_MESSAGE)
  key: string;

  @Matches(FIELD_RE, FIELD_MESSAGE)
  @IsString(FIELD_MESSAGE)
  @IsOptional()
  field?: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

export class GetPlainSecretTool extends Tool {
  name = "get_plain_secret";
  override readonly annotations = {
    title: "Get secret value",
    // 0.10.0 PR 2: an approval-gated secret turns this read into a
    // state-changing flow — a Hub-side operation is created and later
    // consumed one-shot at claim time — so the tool is neither read-only
    // nor idempotent any more.
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  } as const;
  description =
    "Get a secret value as plain text. Text/note secrets reveal their single `value` field; " +
    "login and card secrets require an explicit `field` (see list_secrets for the field names). " +
    "To use a value in a command without passing it as an argument, prefer inject_secret, which " +
    "injects fields into environment variables and redacts them from the command output. " +
    "If the secret requires human approval, the tool waits briefly for a decision; when none " +
    "arrives it returns a structured waiting_human result with the operationId — poll " +
    "wait_for_operation with it to receive the value once approved.";
  // The advertised schema is DERIVED from the DTO above (CR16-12:
  // Dto.toJsonSchema); the DTO remains the validation boundary (strict
  // unknown-key rejection).
  inputSchema = GetPlainSecretInputDto.toJsonSchema();

  /** The inline approval-wait budget (default ~5 s; test seam overrides it). */
  private readonly inlineWaitMs: number;

  constructor(api: Api, options: InlineWaitOptions = {}) {
    super(api);
    this.inlineWaitMs = options.inlineWaitMs ?? INLINE_APPROVAL_WAIT_MS;
  }

  /**
   * The `secret.plain` continuation registered in the
   * OperationContinuationRegistry (0.10.0 PR 2): the wait_for_operation ready
   * path claims the operation and this adapter hands the revealed value to
   * the agent — the same answer the sync fast-path gives. No local state is
   * needed, so there is no beforeClaim hook.
   */
  readonly continuation: OperationContinuation = {
    kind: "secret.plain",
    afterClaim: (ctx) => readSecretPlainClaim(ctx.claim).value,
  };

  async execute(input: unknown, signal?: AbortSignal) {
    const validated = GetPlainSecretInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { key, field } = validated.value;
    // The Api layer re-validates the field (assertValidField) as defense in
    // depth; the Hub owns the final word on which fields a secret has.
    const result = await this.api.get(key, field, signal);
    if (!isWaitingHumanResult(result)) {
      // Sync fast-path unchanged: the bare value.
      return result;
    }
    // Approval-gated secret (0.10.0 PR 2): a short abortable inline wait
    // over operations.wait slices; a decision inside the window continues
    // seamlessly through the one-shot operations.claim.
    const waited = await waitInlineForOperation(this.api, result.operationId, {
      totalMs: this.inlineWaitMs,
      signal,
    });
    if (waited.outcome === "still_waiting") {
      return {
        status: "waiting_human",
        operationId: result.operationId,
        expiresAt: result.expiresAt,
        summary: result.summary,
      };
    }
    if (waited.outcome === "consumed") return operationConsumedResult(waited.snapshot);
    if (waited.outcome === "terminal") return operationTerminalResult(waited.snapshot);
    const claimed = await claimOperationOnce(this.api, result.operationId, signal);
    if (claimed.outcome === "error") return claimed.result;
    return readSecretPlainClaim(claimed.claim).value;
  }
}
