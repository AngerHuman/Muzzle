# Muzzle — repository rules

## Structured input validation MUST use `@muzzle/validator`

Any place that validates or parses **structured input** — REST bodies and query
strings, op params, MCP tool inputs, environment/configuration values, version
strings, grant payloads, DTO-shaped wire messages — MUST declare a DTO class and
run it through `compile` / `compileDto` (server) from `packages/validator/src/index.ts`
(`@muzzle/validator`), using the decorators (`@IsString`, `@Matches`, `@IsIn`,
`@Min`/`@Max`, `@IsInt`, `@CoerceNumber`, `@Trim`, `@IsBlankAsAbsent`,
`@IsOptional`, `@Default`, `@Transform`, `@IsArrayOf`, `@ValidateNested`,
`@Custom`, …) — **not** handwritten `typeof` / `.trim()` / `.test()` /
`.length` / `Number.is*` checks.

```ts
// BAD — handwritten checks, easy to drift from the wire contract:
if (typeof raw.limit !== "string" || !/^\d+$/.test(raw.limit)) throw …;
const limit = Number(raw.limit);
if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw …;

// GOOD — one declarative DTO, compiled once:
class RequestsQueryDto {
  @Max(MAX_REQUESTS_LIMIT, LIMIT_MESSAGE)
  @Min(1, LIMIT_MESSAGE)
  @IsInt(LIMIT_MESSAGE)
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString(LIMIT_MESSAGE)
  limit?: number;

  static readonly validator = compileDto(RequestsQueryDto);
}
```

Rules of thumb:

- Compile the DTO once (`static readonly validator = compileDto(Dto)`) and reuse
  it; `compile` caches the plan per class.
- Lift the first issue into the feature's error type (server: `parseDto` /
  `invalid` → 422, sudo: `SudoError("bad_request", message, { reason: field })`).
- Custom predicates belong in `@Custom` / `@ValidateBy` (a predicate returning a
  `string` is that failure's exact message), not in `if` chains around the DTO.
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

## Other conventions

- Patch-level changes only land as `fix:`/`refactor:`/`chore:` commits.
- Run `bun run check`, `bun run typecheck`, `bun test` (and `bun run test:e2e`
  for wire-level changes) before pushing.
