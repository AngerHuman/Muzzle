import { describe, expect, test } from "bun:test";
import {
  ArrayMaxSize,
  ArrayMinSize,
  CoerceNumber,
  Custom,
  compile,
  Default,
  IsArray,
  IsArrayOf,
  IsBlankAsAbsent,
  IsBoolean,
  IsDefined,
  IsEnum,
  IsInt,
  IsNotEmpty,
  IsNullable,
  IsNumber,
  IsObject,
  IsOptional,
  IsString,
  isAbsolutePath,
  Matches,
  Max,
  MaxBytes,
  MaxLength,
  Min,
  MinLength,
  OmitWhen,
  Transform,
  Trim,
  Type,
  ValidateNested,
} from "./index";

const validateDto = <T>(Dto: new () => T, input: unknown) => compile(Dto)(input);

const ok = (Dto: new () => unknown, input: unknown): void =>
  expect(validateDto(Dto, input).ok).toBe(true);
const fail = (Dto: new () => unknown, input: unknown): void =>
  expect(validateDto(Dto, input).ok).toBe(false);
/** Validates, asserts failure, and returns the issues for assertions. */
const failures = (Dto: new () => unknown, input: unknown) => {
  const result = validateDto(Dto, input);
  expect(result.ok).toBe(false);
  return result.ok ? [] : result.issues;
};

class Primitives {
  @IsString()
  s: string;
  @IsNotEmpty()
  @IsString()
  ne: string;
  @IsNumber()
  n: number;
  @IsInt()
  i: number;
  @IsBoolean()
  b: boolean;
  @IsObject()
  r: Record<string, unknown>;
  @IsEnum(["a", "b"] as const)
  e: "a" | "b";
}

const primitives = { s: "x", ne: "x", n: 1.5, i: 3, b: false, r: {}, e: "a" } as const;

describe("primitives", () => {
  test("each type reports its class-validator constraint key", () => {
    ok(Primitives, primitives);
    const issues = failures(Primitives, {
      s: 1,
      ne: "",
      n: Number.NaN,
      i: 1.5,
      b: 1,
      r: [],
      e: "c",
    });
    expect(issues.map((issue) => issue.path).sort()).toEqual(["b", "e", "i", "n", "ne", "r", "s"]);
    expect(issues.map((issue) => issue.code).sort()).toEqual([
      "isBoolean",
      "isEnum",
      "isInt",
      "isNotEmpty",
      "isNumber",
      "isObject",
      "isString",
    ]);
  });

  test("IsInt rejects NaN, Infinity, fractions and strings; accepts safe integers", () => {
    class Dto {
      @IsInt()
      i: number;
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, "3", null]) fail(Dto, { i: bad });
    ok(Dto, { i: Number.MAX_SAFE_INTEGER });
    fail(Dto, { i: Number.MAX_SAFE_INTEGER + 1 });
  });

  test("null vs undefined: null rejected by default, allowed with IsNullable; undefined skips with IsOptional", () => {
    class Dto {
      @IsString()
      a: string;
      @IsString()
      @IsNullable()
      b: string | null;
      @IsString()
      @IsOptional()
      c?: string;
    }
    const withNull = validateDto(Dto, { a: "x", b: null });
    expect(withNull.ok).toBe(true);
    if (withNull.ok) expect(withNull.value.b).toBeNull();
    fail(Dto, { a: null, b: null });
    expect(failures(Dto, { b: null })[0]?.code).toBe("isString");
    const optional = validateDto(Dto, { a: "x", b: null, c: undefined });
    expect(optional.ok).toBe(true);
    if (optional.ok) expect("c" in optional.value).toBe(false);
  });

  test("Trim + IsNotEmpty rejects whitespace-only strings", () => {
    class Dto {
      @IsNotEmpty()
      @Trim()
      @IsString()
      s: string;
    }
    fail(Dto, { s: "  " });
    ok(Dto, { s: " x " });
  });
});

describe("constraints", () => {
  class Numbers {
    @Min(1)
    @Max(10)
    n: number;
  }
  class Strings {
    @MinLength(2)
    @MaxLength(3)
    s: string;
  }
  class Bytes {
    @MaxBytes(4)
    s: string;
  }
  class Digits {
    @Matches(/^\d+$/)
    s: string;
  }

  test("Min/Max and MinLength/MaxLength are inclusive and type-checked", () => {
    for (const n of [1, 10]) ok(Numbers, { n });
    for (const n of [0, 11, "5"]) fail(Numbers, { n });
    for (const s of ["ab", "abc", "💥"]) ok(Strings, { s }); // 💥 is 2 UTF-16 code units
    for (const s of ["a", "abcd"]) fail(Strings, { s });
  });

  test("MaxBytes measures UTF-8 bytes; Matches applies to strings only", () => {
    for (const s of ["abcd", "💥", "é"]) ok(Bytes, { s }); // 4, 4, 2 bytes
    fail(Bytes, { s: "💥💥" }); // 8 bytes
    ok(Digits, { s: "123" });
    fail(Digits, { s: "12a" });
    fail(Digits, { s: 123 });
  });

  test("IsArray with min/max size", () => {
    class Maxed {
      @ArrayMaxSize(2)
      @IsArray()
      a: unknown[];
    }
    class Mined {
      @ArrayMinSize(2)
      @IsArray()
      a: unknown[];
    }
    ok(Maxed, { a: [1, 2] });
    fail(Maxed, { a: [1, 2, 3] });
    fail(Maxed, { a: "no" });
    ok(Mined, { a: [1, 2] });
    fail(Mined, { a: [1] });
  });

  test("custom message overrides the default; IsDefined reports isDefined", () => {
    class Message {
      @IsString("custom text")
      s: string;
    }
    expect(failures(Message, { s: 1 })[0]?.message).toBe("custom text");

    class Defined {
      @IsString()
      @IsDefined("need it")
      s: string;
    }
    const [missing] = failures(Defined, {});
    expect(missing?.code).toBe("isDefined");
    expect(missing?.message).toBe("need it");
  });
});

describe("collections", () => {
  test("IsArrayOf validates primitive items and the array size", () => {
    class Items {
      @IsArrayOf("string", { itemTrim: true, itemNonEmpty: true, itemMaxLength: 3 })
      a: string[];
    }
    class Sized {
      @IsArrayOf("number", { maxSize: 2 })
      a: number[];
    }
    ok(Items, { a: [" x ", "ab"] });
    fail(Items, { a: "no" });
    expect(failures(Items, { a: ["ok", "  ", "toolong", 5] }).map((issue) => issue.path)).toEqual([
      "a[1]",
      "a[2]",
      "a[3]",
    ]);
    ok(Sized, { a: [1, 2] });
    expect(failures(Sized, { a: [1, 2, 3] })[0]?.code).toBe("maxSize");
  });

  test("IsArrayOf with nested DTO items reports element paths", () => {
    class Item {
      @IsNotEmpty()
      @IsString()
      uri: string;
    }
    class Dto {
      @IsArrayOf(() => Item, { nonObjectMessage: "entry must be an object" })
      items: Item[];
    }
    const issues = failures(Dto, { items: [{ uri: "ok" }, { uri: "" }, "nope"] });
    expect(issues.map((issue) => issue.path)).toEqual(["items[1].uri", "items[2]"]);
    expect(issues[1]?.message).toBe("entry must be an object");
  });

  test("IsArrayOf renders function-form nonObjectMessage for child DTO items", () => {
    class Item {
      @IsString()
      uri: string;
    }
    class Dto {
      @IsArrayOf(() => Item, {
        nonObjectMessage: (args) => `${args.property} must be an object`,
      })
      items: Item[];
    }
    const issues = failures(Dto, { items: [{ uri: "ok" }, "nope"] });
    expect(issues[0]?.path).toBe("items[1]");
    expect(issues[0]?.message).toBe("items[1] must be an object");
  });

  test("IsArrayOf renders $property per item index", () => {
    class Dto {
      @IsArrayOf("string", {
        message: "$property must be an array of strings",
        maxSize: 2,
        maxSizeMessage: "$property must be at most $constraint1 entries",
        itemMessage: "$property must be a string",
        itemMaxLength: 3,
        itemMaxLengthMessage: "$property must be at most $constraint1 characters",
      })
      args: string[];
    }
    expect(failures(Dto, { args: "no" })[0]?.message).toBe("args must be an array of strings");
    expect(failures(Dto, { args: ["a", "b", "c"] })[0]?.message).toBe(
      "args must be at most 2 entries",
    );
    expect(failures(Dto, { args: ["ok", 7] })[0]?.message).toBe("args[1] must be a string");
    expect(failures(Dto, { args: ["ok", "toolong"] })[0]?.message).toBe(
      "args[1] must be at most 3 characters",
    );
  });

  test("IsArrayOf accepts function-form messages", () => {
    class Dto {
      @IsArrayOf("string", {
        message: (args) => `${args.property} is not an array`,
        maxSize: 2,
        maxSizeMessage: (args) => `${args.property} holds ${String(args.value)} entries`,
        itemMessage: (args) => `${args.property} is not a string`,
        itemMaxLength: 2,
        itemMaxLengthMessage: (args) => `${args.property} is too long`,
      })
      args: string[];
    }
    expect(failures(Dto, { args: 5 })[0]?.message).toBe("args is not an array");
    expect(failures(Dto, { args: ["a", "b", "c"] })[0]?.message).toBe("args holds a,b,c entries");
    expect(failures(Dto, { args: ["ok", 7] })[0]?.message).toBe("args[1] is not a string");
    expect(failures(Dto, { args: ["ok", "toolong"] })[0]?.message).toBe("args[1] is too long");
  });

  test("IsArrayOf itemNoNul rejects NUL items after the length checks", () => {
    class Dto {
      @IsArrayOf("string", { itemMaxLength: 3, itemNoNul: true })
      args: string[];
    }
    class Custom {
      @IsArrayOf("string", { itemNoNul: true, itemNoNulMessage: "$property has a NUL" })
      args: string[];
    }
    ok(Dto, { args: ["ok", ""] });
    // Default message renders the item path.
    expect(failures(Dto, { args: ["a\0b"] })[0]?.message).toBe("args[0] must not contain NUL");
    expect(failures(Dto, { args: ["a\0b"] })[0]?.code).toBe("noNul");
    expect(failures(Custom, { args: ["ok", "nu\0l"] })[0]?.message).toBe("args[1] has a NUL");
    // Precedence: an over-long NUL item answers maxLength, not noNul.
    expect(failures(Dto, { args: ["toolong\0"] })[0]?.code).toBe("maxLength");
    // Precedence: a non-string item answers type, not noNul.
    expect(failures(Dto, { args: [7] })[0]?.code).toBe("type");
  });

  test("isAbsolutePath accepts absolute `..`-free paths only", () => {
    expect(isAbsolutePath("/usr/bin/uname")).toBe(true);
    expect(isAbsolutePath("/")).toBe(true);
    expect(isAbsolutePath("usr/bin/uname")).toBe(false);
    expect(isAbsolutePath("/usr/../bin/uname")).toBe(false);
    expect(isAbsolutePath("..")).toBe(false);
    expect(isAbsolutePath(42)).toBe(false);
    expect(isAbsolutePath(null)).toBe(false);
    expect(isAbsolutePath(undefined)).toBe(false);
  });

  test("ValidateNested + Type validate a child DTO with dotted paths", () => {
    class Child {
      @IsInt()
      ttlMs: number;
    }
    class Dto {
      @ValidateNested()
      @Type(() => Child)
      child: Child;
    }
    ok(Dto, { child: { ttlMs: 5 } });
    expect(failures(Dto, { child: { ttlMs: "x" } })[0]?.path).toBe("child.ttlMs");
    fail(Dto, { child: 5 });
  });

  test("ValidateNested({ each: true }) validates an array of child DTOs", () => {
    class Child {
      @IsString()
      name: string;
    }
    class Dto {
      @ValidateNested({ each: true })
      @Type(() => Child)
      children: Child[];
    }
    const good = validateDto(Dto, { children: [{ name: "a" }, { name: "b" }] });
    expect(good.ok).toBe(true);
    const bad = validateDto(Dto, { children: [{ name: "a" }, { name: 2 }] });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues.map((issue) => issue.path)).toEqual(["children[1].name"]);
  });

  test("$property is substituted in @Custom messages and @IsDefined", () => {
    class Dto {
      @Custom((value) => (typeof value === "string" ? true : 'Field "$property" must be text.'))
      a: string;
      @IsString("bad")
      @IsDefined('Field "$property" is required.')
      b: string;
    }
    expect(failures(Dto, { a: 1, b: "x" })[0]?.message).toBe('Field "a" must be text.');
    expect(failures(Dto, { a: "x" })[0]?.message).toBe('Field "b" is required.');
  });

  test("partial skips missing fields/defaults; nested DTOs inherit, strict opts out", () => {
    class Child {
      @IsString()
      a: string;
      @IsInt()
      b: number;
    }
    class Dto {
      @IsString()
      name: string;
      @IsInt()
      @Default(3)
      count: number;
      @ValidateNested()
      @Type(() => Child)
      child: Child;
      @ValidateNested({ strict: true })
      @Type(() => Child)
      strictChild: Child;
    }
    const empty = compile(Dto, { partial: true })({});
    expect(empty.ok).toBe(true);
    if (empty.ok) expect("count" in empty.value).toBe(false);

    // the nested DTO inherits partial: a missing `b` is fine
    expect(compile(Dto, { partial: true })({ child: { a: "x" } }).ok).toBe(true);
    // strict nested DTOs are fully validated even in a partial parent
    expect(compile(Dto, { partial: true })({ strictChild: { a: "x" } }).ok).toBe(false);
    // full mode still requires the parent and the nested fields
    expect(compile(Dto)({ child: { a: "x" } }).ok).toBe(false);
  });

  test("stacked decorators compose without a wrapper", () => {
    class Dto {
      @MaxLength(3, "too long")
      @IsNotEmpty("need text")
      @IsString("need text")
      @IsOptional()
      s?: string;
    }
    ok(Dto, {});
    ok(Dto, { s: "ab" });
    expect(failures(Dto, { s: "" })[0]?.message).toBe("need text");
    expect(failures(Dto, { s: "abcd" })[0]?.message).toBe("too long");
  });

  test("Custom predicate returns pass or a message", () => {
    class Dto {
      @Custom((v) => (typeof v === "number" && v % 2 === 0 ? true : "must be even"))
      n: number;
    }
    ok(Dto, { n: 2 });
    expect(failures(Dto, { n: 3 })[0]?.message).toBe("must be even");
  });
});

describe("omission", () => {
  test("IsBlankAsAbsent drops undefined, null and the empty string, keeps real values", () => {
    class Blank {
      @IsBlankAsAbsent()
      v?: string;
    }
    for (const input of [{}, { v: undefined }, { v: null }, { v: "" }]) {
      const result = validateDto(Blank, input);
      expect(result.ok).toBe(true);
      if (result.ok) expect("v" in result.value).toBe(false);
    }
    class Checked {
      @MinLength(2, "too short")
      @IsBlankAsAbsent()
      v?: string;
    }
    const good = validateDto(Checked, { v: "ab" });
    expect(good.ok).toBe(true);
    if (good.ok) expect(good.value.v).toBe("ab");
    expect(failures(Checked, { v: " " })[0]?.message).toBe("too short");
    class Falsy {
      @IsBlankAsAbsent()
      @IsInt()
      n?: number;
      @IsBlankAsAbsent()
      @IsBoolean()
      b?: boolean;
    }
    const zeros = validateDto(Falsy, { n: 0, b: false });
    expect(zeros.ok).toBe(true);
    if (zeros.ok) expect(zeros.value).toEqual({ n: 0, b: false });
  });

  test("OmitWhen decides on the raw value, before transforms and checks", () => {
    class Dto {
      @IsString()
      @Transform((v) => String(v).toUpperCase())
      @OmitWhen((v) => v === "skip")
      s?: string;
    }
    const omitted = validateDto(Dto, { s: "skip" });
    expect(omitted.ok).toBe(true);
    if (omitted.ok) expect("s" in omitted.value).toBe(false);
    const kept = validateDto(Dto, { s: "keep" });
    expect(kept.ok).toBe(true);
    if (kept.ok) expect(kept.value.s).toBe("KEEP");
  });

  test("OmitWhen alone leaves a missing field absent (no synthetic required)", () => {
    class Dto {
      @OmitWhen((v) => v === 0)
      n?: number;
    }
    const missing = validateDto(Dto, {});
    expect(missing.ok).toBe(true);
    if (missing.ok) expect("n" in missing.value).toBe(false);
    const zero = validateDto(Dto, { n: 0 });
    expect(zero.ok).toBe(true);
    if (zero.ok) expect("n" in zero.value).toBe(false);
  });

  test("@IsNullable wins over @OmitWhen; @Default is applied, never omitted", () => {
    class Nullable {
      @IsString()
      @OmitWhen((v) => v === null)
      @IsNullable()
      s?: string | null;
    }
    const result = validateDto(Nullable, { s: null });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value.s).toBeNull();
    class Defaulted {
      @Default("fallback")
      @OmitWhen((v) => v === "fallback")
      s: string;
    }
    const defaulted = validateDto(Defaulted, {});
    expect(defaulted.ok).toBe(true);
    if (defaulted.ok) expect(defaulted.value.s).toBe("fallback");
  });
});

describe("transforms and defaults", () => {
  test("Trim runs where it stands: below the check trims first", () => {
    class Before {
      @Matches(/^x+$/)
      @Trim()
      s: string;
    }
    class After {
      @Trim()
      @Matches(/^x+$/)
      s: string;
    }
    const trimmed = validateDto(Before, { s: " xx " });
    expect(trimmed.ok).toBe(true);
    if (trimmed.ok) expect(trimmed.value.s).toBe("xx");
    expect(validateDto(After, { s: " xx " }).ok).toBe(false);
  });

  test("CoerceNumber converts before the numeric checks", () => {
    class Dto {
      @Max(10)
      @Min(1)
      @IsInt()
      @CoerceNumber()
      n: number;
    }
    const ok = validateDto(Dto, { n: "7" });
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.value.n).toBe(7);
    expect(validateDto(Dto, { n: "abc" }).ok).toBe(false);
  });

  test("Transform applies an arbitrary function", () => {
    class Dto {
      @Transform((v) => String(v).toUpperCase())
      @IsString()
      s: string;
    }
    const result = validateDto(Dto, { s: "abc" });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value.s).toBe("ABC");
  });

  test("Default substitutes primitives and calls factories per parse", () => {
    class Dto {
      @Default(42)
      n: number;
      @Default(() => ({ fresh: true }))
      o: { fresh: boolean };
      @Default("x")
      s: string;
    }
    const first = validateDto(Dto, {});
    const second = validateDto(Dto, {});
    expect(first.ok && second.ok).toBe(true);
    if (first.ok && second.ok) {
      expect(first.value.n).toBe(42);
      expect(first.value.o).toEqual({ fresh: true });
      expect(first.value.o).not.toBe(second.value.o); // factory, not shared reference
      expect(first.value.s).toBe("x");
    }
    // explicit undefined also gets the default; explicit values win
    expect(validateDto(Dto, { n: 1 }).ok).toBe(true);
    const overridden = validateDto(Dto, { n: 7 });
    if (overridden.ok) expect(overridden.value.n).toBe(7);
  });
});
