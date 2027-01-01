import { describe, expect, test } from "bun:test";
import { planFor } from "./compiler";
import {
  type CompileOptions,
  IsInt,
  IsOptional,
  IsString,
  Min,
  Validator,
  type ValidatorClass,
} from "./index";

describe("Validator (static-inheritance base class)", () => {
  test("inherited validate is fully typed and returns the parsed value", () => {
    class FooDto extends Validator {
      @IsString()
      name: string;

      @Min(1)
      @IsInt()
      @IsOptional()
      count?: number;
    }

    const ok = FooDto.validate({ name: "x", count: 3 });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      // T is inferred from the `this` type — no cast needed.
      expect(ok.value.name).toBe("x");
      expect(ok.value.count).toBe(3);
    }

    const bad = FooDto.validate({ name: 42 });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.path).toBe("name");
  });

  test("inherited validatePartial skips absent fields (PATCH mode)", () => {
    class PatchDto extends Validator {
      @IsString()
      name: string;

      @Min(1)
      @IsInt()
      count: number;
    }

    // Full validate requires both fields.
    expect(PatchDto.validate({ name: "x" }).ok).toBe(false);
    // Partial validate skips the absent field.
    const partial = PatchDto.validatePartial({ name: "x" });
    expect(partial.ok).toBe(true);
    if (partial.ok) expect(partial.value).toEqual({ name: "x" });
  });

  test("the plan is cached per concrete subclass constructor", () => {
    class A extends Validator {
      @IsString()
      a: string;
    }
    class B extends Validator {
      @IsString()
      b: string;
    }

    expect(planFor(A)).toBe(planFor(A));
    expect(planFor(A)).not.toBe(planFor(B));
    // Calling validate twice reuses the same cached plan.
    A.validate({ a: "x" });
    expect(planFor(A)).toBe(planFor(A));
  });

  test("default validateOptions is abortEarly: true", () => {
    class Multi extends Validator {
      @IsString()
      a: string;

      @IsString()
      b: string;
    }

    // Both fields are invalid; abortEarly stops at the first.
    const result = Multi.validate({ a: 1, b: 2 });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.issues).toHaveLength(1);
  });

  test("static validateOptions override changes rootMessage and abortEarly", () => {
    class Custom extends Validator {
      static override readonly validateOptions: CompileOptions = {
        abortEarly: true,
        rootMessage: "custom root message",
      };

      @IsString()
      a: string;

      @IsString()
      b: string;
    }

    // Non-object input uses the overridden rootMessage.
    const root = Custom.validate(null);
    expect(root.ok).toBe(false);
    if (!root.ok) expect(root.issues[0]?.message).toBe("custom root message");

    // abortEarly: true still stops at the first field issue.
    const fields = Custom.validate({ a: 1, b: 2 });
    expect(fields.ok).toBe(false);
    if (!fields.ok) expect(fields.issues).toHaveLength(1);
  });

  test("subclass without override inherits the base default (abortEarly: true)", () => {
    class Plain extends Validator {
      @IsString()
      a: string;

      @IsString()
      b: string;
    }

    expect(Plain.validateOptions).toEqual({ abortEarly: true });
    const result = Plain.validate({ a: 1, b: 2 });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.issues).toHaveLength(1);
  });

  test("ValidatorClass<T> accepts a DTO class and calls validate with this bound", () => {
    class HelperDto extends Validator {
      @IsString()
      value: string;
    }

    function useHelper<T>(Dto: ValidatorClass<T>, raw: unknown) {
      return Dto.validate<T>(raw);
    }

    const result = useHelper(HelperDto, { value: "ok" });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value.value).toBe("ok");
  });

  test("validateOrThrow returns the parsed value when valid", () => {
    class ThrowDto extends Validator {
      @IsString()
      name: string;
    }

    const value = ThrowDto.validateOrThrow({ name: "x" }, () => new Error("unused"));
    expect(value.name).toBe("x");
  });

  test("validateOrThrow throws toError(issues) when invalid", () => {
    class ThrowDto extends Validator {
      @IsString()
      name: string;
    }

    let seen: readonly { path: string }[] = [];
    expect(() =>
      ThrowDto.validateOrThrow({ name: 42 }, (issues) => {
        seen = issues;
        return new Error(`bad ${issues[0]?.path}`);
      }),
    ).toThrow("bad name");
    expect(seen[0]?.path).toBe("name");
  });
});
