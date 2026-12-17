# Muzzle — repository rules

## Structured input validation MUST use `@muzzle/validator`

Any place that validates or parses **structured input** — REST bodies and query
strings, op params, MCP tool inputs, environment/configuration values, version
strings, grant payloads, DTO-shaped wire messages — MUST declare a DTO class
`extends Validator` from `packages/validator/src/index.ts` (`@muzzle/validator`),
using the decorators (`@IsString`, `@Matches`, `@IsIn`, `@Min`/`@Max`, `@IsInt`,
`@CoerceNumber`, `@Trim`, `@IsBlankAsAbsent`, `@IsOptional`, `@Default`,
`@Transform`, `@IsArrayOf`, `@ValidateNested`, `@Custom`, …) — **not** handwritten
`typeof` / `.trim()` / `.test()` / `.length` / `Number.is*` checks.

```ts
// BAD — handwritten checks, easy to drift from the wire contract:
if (typeof raw.limit !== "string" || !/^\d+$/.test(raw.limit)) throw …;
const limit = Number(raw.limit);
if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw …;

// GOOD — one declarative DTO extending Validator:
class RequestsQueryDto extends Validator {
  @Max(MAX_REQUESTS_LIMIT, LIMIT_MESSAGE)
  @Min(1, LIMIT_MESSAGE)
  @IsInt(LIMIT_MESSAGE)
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString(LIMIT_MESSAGE)
  limit?: number;
}

const parsed = RequestsQueryDto.validate(raw);
if (!parsed.ok) throw …;
```

Rules of thumb:

- DTO classes `extends Validator` and inherit fully-typed static
  `Dto.validate(input)` / `Dto.validatePartial(input)` — no
  `static readonly validate = compileDto(Dto)` boilerplate. The plan is cached
  per concrete subclass constructor; the default `validateOptions` is
  `{ abortEarly: true }`.
- **Never pass an unbound `Dto.validate` method reference to a helper** — the
  static uses `this`. Pass the DTO class (`ValidatorClass<T>`) instead and call
  `Dto.validate<T>(input)` inside the helper (`parseDto(Dto, raw)`,
  `parseDtoPartial(Dto, raw)`, `parseSudoDto(Dto, raw)`, `readCredentialBody(Dto, body)`,
  `envInt(Dto, raw, fallback)`, …).
- Subclasses that need non-default options override the static field:
  `static override readonly validateOptions: CompileOptions = { abortEarly: true, rootMessage: … }`.
  Include `abortEarly: true` explicitly in any override.
- The callable `compile` / `compilePartial` / `CompiledValidator<T>` API remains
  available for non-DTO, wire and test uses.
- Lift the first issue into the feature's error type (server: `parseDto` /
  `invalid` → 422, sudo: `SudoError("bad_request", message, { reason: field })`).
- Custom predicates belong in `@Custom` / `@ValidateBy` (a predicate returning a
  `string` is that failure's exact message), not in `if` chains around the DTO.
- `@IsArrayOf` item messages (`itemMessage`, `itemMaxLengthMessage`,
  `itemNoNulMessage`, `maxSizeMessage`) accept a `MessageText` (string or
  builder) and render `$property` as the item path (`args[1]`), so one template
  yields per-index messages. `itemNoNul: true` rejects string items containing
  `\0` after the type/length checks (default message
  `$property must not contain NUL`).
- `isAbsolutePath` (absolute, `..`-free path) is exported from
  `@muzzle/validator` — import it instead of redefining it locally; compose it
  for stricter shapes (e.g. a control-char ban on top).
- **Decorator order is TC39 bottom-up**: the decorator closest to the field runs
  first. Put base/transform decorators (`@IsString`, `@Trim`, `@IsBlankAsAbsent`,
  `@IsOptional`, `@Default`, `@CoerceNumber`) **below** the constraint decorators
  (`@Matches`, `@Min`, `@Max`, `@IsInt`, `@IsIn`) they must precede. In particular
  `@IsBlankAsAbsent` must run before `@CoerceNumber`, or `""` becomes `0`.
- `@Default` combined with `@IsBlankAsAbsent` may not fire on blank input — prefer
  handling the absent case in the caller (`value ?? fallback`).
- Error messages must echo the **raw** input (`Invalid before "00"`, not `0`), so
  message-bearing checks on strings must run before `@CoerceNumber`.

### Documented exceptions

Handwritten parsing is allowed **only** for domain logic that is not a DTO shape,
and each such site carries a one-line comment saying why (see the rule below):
OS/external formats (`/etc/passwd`, sudoers, `SO_PEERCRED`), low-level wire
framing in the dependency-free `packages/protocol|wire|tunnel`, dynamic
schema-driven validation where the field set is data, byte-exact cursor
round-trips, and web-UI inline UX validation. If you add an exception, add the
comment; if you remove one, delete the comment.

## Language

- Write all comments, documentation, test descriptions, and user-facing text in English only.
- Never introduce Cyrillic, CJK, or any other non-Latin script characters anywhere in the repository — including comments, docs, tests, and commit messages. Keep new text in English/Latin script.

## Other conventions

- Patch-level changes only land as `fix:`/`refactor:`/`chore:` commits.
- Run `bun run check`, `bun run typecheck`, `bun test` (and `bun run test:e2e`
  for wire-level changes) before pushing.
