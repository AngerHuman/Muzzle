import { describe, expect, test } from "bun:test";
import { planFor } from "./compiler";
import {
  type CompiledValidator,
  compile,
  Default,
  IsArrayOf,
  IsBoolean,
  IsEnum,
  IsInt,
  IsNullable,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  Transform,
  Type,
  ValidateNested,
  type ValidationIssue,
} from "./index";

function failures(validator: CompiledValidator<unknown>, input: unknown): ValidationIssue[] {
  const result = validator(input);
  expect(result.ok).toBe(false);
  if (result.ok) throw new Error("expected validation to fail");
  return result.issues;
}

const firstIssue = (validator: CompiledValidator<unknown>, input: unknown): ValidationIssue =>
  failures(validator, input)[0] as ValidationIssue;

class RefreshDto {
  @IsEnum(["cache", "op"] as const, { message: '"refresh.mode" must be "cache" or "op".' })
  mode: "cache" | "op";

  @Max(86_400_000, { message: "ttl bad" })
  @Min(1_000, { message: "ttl bad" })
  @IsInt({ message: "ttl bad" })
  @IsNullable()
  @IsOptional()
  ttlMs?: number | null;
}

describe("compile", () => {
  test("calling the compiled validator returns the parsed value", () => {
    const v = compile(RefreshDto);
    const ok = v({ mode: "op", ttlMs: 60_000 });
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.value).toEqual({ mode: "op", ttlMs: 60_000 });
    expect(v({ mode: "cache" }).ok).toBe(true);
  });

  test("the compiled validator is a function; the plan is cached per class", () => {
    const v = compile(RefreshDto, { abortEarly: true });
    expect(typeof v).toBe("function");
    expect(v({ mode: "op" }).ok).toBe(true);
    expect(planFor(RefreshDto)).toBe(planFor(RefreshDto));

    // Same cached plan, per-call options: the root message changes, the class is not re-walked.
    const other = compile(RefreshDto, { abortEarly: true, rootMessage: "root bad" });
    expect(firstIssue(other, null)).toEqual({ path: "", code: "type", message: "root bad" });
    expect(firstIssue(v, null).message).toBe("Expected an object.");
  });

  test("one plan per class; options (abortEarly, unknownKeyMessage) apply per call", () => {
    const input = { mode: "nope", ttlMs: 5 };
    expect(failures(compile(RefreshDto, { abortEarly: true }), input)).toHaveLength(1);
    expect(failures(compile(RefreshDto), input).length).toBeGreaterThan(1);

    class Dto {
      @IsString()
      a: string;
    }
    const withMessage = (unknownKeyMessage: string | ((key: string) => string)) =>
      compile(Dto, { unknownKeys: "reject", unknownKeyMessage });
    expect(firstIssue(withMessage("msg-a"), { a: "x", extra: 1 }).message).toBe("msg-a");
    expect(firstIssue(withMessage("msg-b"), { a: "x", extra: 1 }).message).toBe("msg-b");
    const makeMsg = (prefix: string) => (key: string) => `${prefix}:${key}`;
    expect(firstIssue(withMessage(makeMsg("a")), { a: "x", extra: 1 }).message).toBe("a:extra");
    expect(firstIssue(withMessage(makeMsg("b")), { a: "x", extra: 1 }).message).toBe("b:extra");
  });

  test("non-object input produces a single root issue", () => {
    const v = compile(RefreshDto, { rootMessage: "root bad" });
    for (const input of [null, 42, "x", [1], undefined]) {
      const result = v(input);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.issues).toEqual([{ path: "", code: "type", message: "root bad" }]);
      }
    }
  });

  test("abortEarly stops at the first issue; default collects all", () => {
    class Dto {
      @IsString()
      a: string;
      @IsInt()
      b: number;
      @IsBoolean()
      c: boolean;
    }
    expect(failures(compile(Dto), { a: 1, b: "x", c: 0 })).toHaveLength(3);
    const early = failures(compile(Dto, { abortEarly: true }), { a: 1, b: "x", c: 0 });
    expect(early).toHaveLength(1);
    expect(early[0]?.path).toBe("a");
  });

  test('unknownKeys: "strip" drops unknown keys, "reject" reports them', () => {
    class Dto {
      @IsString()
      a: string;
    }
    const stripped = compile(Dto)({ a: "x", extra: 1 });
    expect(stripped.ok).toBe(true);
    if (stripped.ok) expect(stripped.value).toEqual({ a: "x" });

    const rejected = failures(
      compile(Dto, {
        unknownKeys: "reject",
        unknownKeyMessage: (key) => `Unknown "modes" key "${key}".`,
      }),
      { a: "x", extra: 1 },
    );
    expect(rejected).toEqual([
      { path: "extra", code: "unknownKey", message: 'Unknown "modes" key "extra".' },
    ]);
  });

  test("nested paths: refresh.ttlMs and uris[1].uri", () => {
    class UriDto {
      @IsString()
      uri: string;
      @IsEnum(["default", "host"] as const)
      @Default("default")
      match: "default" | "host";
    }
    class Envelope {
      @ValidateNested()
      @Type(() => RefreshDto)
      refresh: RefreshDto;
      @IsArrayOf(() => UriDto)
      uris: UriDto[];
    }
    const v = compile(Envelope);
    const bad = failures(v, {
      refresh: { mode: "op", ttlMs: 5 },
      uris: [{ uri: "ok" }, { uri: 42 }],
    });
    expect(bad.map((issue) => issue.path)).toEqual(["refresh.ttlMs", "uris[1].uri"]);
    const ok = v({ refresh: { mode: "op" }, uris: [{ uri: "ok" }] });
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.value.uris[0]?.match).toBe("default");
  });

  test("DTO inheritance: subclass sees base fields and adds its own; base stays clean", () => {
    class Base {
      @IsString()
      a: string;
    }
    class Child extends Base {
      @IsInt()
      b: number;
    }
    class Sibling extends Base {
      @IsBoolean()
      c: boolean;
    }
    const child = compile(Child)({ a: "x", b: 1 });
    expect(child.ok).toBe(true);
    expect(firstIssue(compile(Child), { a: "x" }).path).toBe("b");

    const base = compile(Base)({ a: "x" });
    expect(base.ok).toBe(true);
    // the base class must not have picked up the subclass fields
    const baseBad = compile(Base)({ a: "x", b: 1, c: true });
    expect(baseBad.ok).toBe(true);
    if (baseBad.ok) expect(Object.keys(baseBad.value)).toEqual(["a"]);

    const sibling = compile(Sibling)({ a: "x", c: false });
    expect(sibling.ok).toBe(true);
  });

  test("a missing field's fallback message keeps the first check's constraints", () => {
    class Dto {
      @IsString()
      @MaxLength(5)
      s: string;
    }
    const bad = firstIssue(compile(Dto), {});
    expect(bad.code).toBe("maxLength");
    expect(bad.message).toBe("s must be shorter than or equal to 5 characters");
  });

  test("inherited fields validate once: one issue per failure, one transform run", () => {
    let transforms = 0;
    class Base {
      @IsString()
      @Transform((value) => {
        transforms += 1;
        return value;
      })
      a: string;
    }
    class Child extends Base {
      @IsInt()
      b: number;
    }
    class Grandchild extends Child {
      @IsBoolean()
      c: boolean;
    }
    const bad = failures(compile(Child), { a: 42, b: 1 });
    expect(bad).toHaveLength(1);
    expect(bad[0]?.path).toBe("a");
    expect(transforms).toBe(1);
    const good = compile(Child)({ a: "x", b: 2 });
    expect(good.ok).toBe(true);
    expect(transforms).toBe(2);
    // A three-level chain must not accumulate the ancestors' rules either.
    expect(failures(compile(Grandchild), { a: 1, b: 1.5, c: 1 })).toHaveLength(3);
  });

  test("null without a check passes through (class-validator parity)", () => {
    class Dto {
      @Default(0)
      n: number;
    }
    const result = compile(Dto)({ n: null });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value.n).toBeNull();
  });

  test("defaults inside nested DTOs and arrays", () => {
    class Modes {
      @IsBoolean()
      @Default(false)
      plain: boolean;
      @IsBoolean()
      @Default(true)
      inject: boolean;
    }
    class Dto {
      @ValidateNested()
      @Type(() => Modes)
      modes: Modes;
      @IsArrayOf("string")
      @Default(() => [])
      tags: string[];
    }
    const result = compile(Dto)({ modes: {} });
    expect(result.ok).toBe(true);
    if (result.ok)
      expect(result.value).toEqual({ modes: { plain: false, inject: true }, tags: [] });
  });

  test("SSOT P0 F02: @IsArrayOf with DTO items inherits parent unknownKeys", () => {
    class ItemDto {
      @IsString()
      uri: string;
    }
    class Envelope {
      @IsArrayOf(() => ItemDto)
      items: ItemDto[];
    }

    // Default (strip): unknown keys in items are dropped.
    const stripped = compile(Envelope)({ items: [{ uri: "https://x", extra: 1 }] });
    expect(stripped.ok).toBe(true);
    if (stripped.ok) expect(stripped.value.items).toEqual([{ uri: "https://x" }]);

    // Parent reject: unknown keys in items are rejected (inherited).
    const rejected = compile(Envelope, { unknownKeys: "reject" })({
      items: [{ uri: "https://x", extra: 1 }],
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.issues[0]?.code).toBe("unknownKey");
      expect(rejected.issues[0]?.path).toBe("items[0].extra");
    }

    // Explicit per-field override: strip even when parent rejects.
    class OverrideEnvelope {
      @IsArrayOf(() => ItemDto, { unknownKeys: "strip" })
      items: ItemDto[];
    }
    const overridden = compile(OverrideEnvelope, { unknownKeys: "reject" })({
      items: [{ uri: "https://x", extra: 1 }],
    });
    expect(overridden.ok).toBe(true);
  });
});
