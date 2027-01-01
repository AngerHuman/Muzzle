import { describe, expect, test } from "bun:test";
import {
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsOptional,
  IsString,
  JsonSchema,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
} from "./index";

describe("toJsonSchema emitter (CR16-12)", () => {
  test("emits type/properties/required from the validation decorators", () => {
    class FooDto extends Validator {
      @IsString()
      name: string;

      @Min(1)
      @Max(10)
      @IsInt()
      @IsOptional()
      count?: number;

      @IsBoolean()
      @IsOptional()
      flag?: boolean;
    }

    expect(FooDto.toJsonSchema()).toEqual({
      type: "object",
      properties: {
        name: { type: "string" },
        count: { type: "integer", minimum: 1, maximum: 10 },
        flag: { type: "boolean" },
      },
      required: ["name"],
      additionalProperties: true,
    });
  });

  test("additionalProperties is false exactly when validateOptions reject unknown keys", () => {
    class StrictDto extends Validator {
      static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;

      @IsString()
      a: string;
    }
    class LenientDto extends Validator {
      @IsString()
      a: string;
    }

    expect(StrictDto.toJsonSchema().additionalProperties).toBe(false);
    expect(LenientDto.toJsonSchema().additionalProperties).toBe(true);
  });

  test("enum comes from @IsIn", () => {
    class EnumDto extends Validator {
      @IsIn(["a", "b"])
      @IsString()
      kind: string;
    }

    expect(EnumDto.toJsonSchema().properties).toEqual({
      kind: { type: "string", enum: ["a", "b"] },
    });
  });

  test("base-class fields come first and subclass @JsonSchema fields override wording", () => {
    class BaseDto extends Validator {
      @IsString()
      @IsOptional()
      shared?: string;
    }

    @JsonSchema({ fields: { shared: { description: "subclass wording" } } })
    class SubDto extends BaseDto {
      @IsString()
      own: string;
    }

    const schema = SubDto.toJsonSchema();
    expect(Object.keys(schema.properties as Record<string, unknown>)).toEqual(["shared", "own"]);
    expect((schema.properties as Record<string, Record<string, unknown>>).shared).toEqual({
      type: "string",
      description: "subclass wording",
    });
    expect(schema.required).toEqual(["own"]);
  });

  test("field @JsonSchema metadata merges over the derived fragment", () => {
    class MetaDto extends Validator {
      @JsonSchema({ description: "the name", title: "Name", deprecated: true })
      @IsString()
      name: string;
    }

    expect(MetaDto.toJsonSchema().properties).toEqual({
      name: { type: "string", description: "the name", title: "Name", deprecated: true },
    });
  });

  test("nested DTOs emit recursively with their own options", () => {
    class ChildDto extends Validator {
      static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;

      @IsString()
      value: string;

      @IsInt()
      @IsOptional()
      n?: number;
    }

    class ParentDto extends Validator {
      @ValidateNested()
      @Type(() => ChildDto)
      @IsOptional()
      child?: ChildDto;
    }

    expect(ParentDto.toJsonSchema().properties).toEqual({
      child: {
        type: "object",
        properties: { value: { type: "string" }, n: { type: "integer" } },
        required: ["value"],
        additionalProperties: false,
      },
    });
  });

  test("@IsArrayOf emits items (primitive and nested DTO)", () => {
    class ItemDto extends Validator {
      @IsString()
      action: string;
    }

    class ArrayDto extends Validator {
      @IsArrayOf("string")
      @IsOptional()
      args?: string[];

      @IsArrayOf(() => ItemDto)
      @IsOptional()
      items?: ItemDto[];
    }

    expect(ArrayDto.toJsonSchema().properties).toEqual({
      args: { type: "array", items: { type: "string" } },
      items: {
        type: "array",
        items: {
          type: "object",
          properties: { action: { type: "string" } },
          required: ["action"],
          additionalProperties: true,
        },
      },
    });
  });

  test("the result is cached, frozen and stably identical per subclass", () => {
    class CachedDto extends Validator {
      @IsString()
      a: string;
    }

    const first = CachedDto.toJsonSchema();
    expect(CachedDto.toJsonSchema()).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.properties)).toBe(true);

    class OtherDto extends Validator {
      @IsString()
      a: string;
    }
    expect(OtherDto.toJsonSchema()).not.toBe(first);
  });

  test("@JsonSchema metadata is ignored by validate()", () => {
    class IgnoredDto extends Validator {
      @JsonSchema({ description: "doc only", minimum: 5 })
      @IsString()
      name: string;
    }

    // The metadata minimum does not leak into validation.
    expect(IgnoredDto.validate({ name: "x" }).ok).toBe(true);
    expect(IgnoredDto.validate({ name: 42 }).ok).toBe(false);
  });

  test("class-level keywords override the derived additionalProperties (documented leniency)", () => {
    @JsonSchema({ additionalProperties: false, note: "lenient DTO, strict advertised shape" })
    class LenientDto extends Validator {
      @IsString()
      @IsOptional()
      limit?: string;
    }

    const schema = LenientDto.toJsonSchema();
    expect(schema.additionalProperties).toBe(false);
    expect("note" in schema).toBe(false);
  });

  test("the emitter-consumed `optional` marker keeps a ValidateIf-guarded field out of required", () => {
    class GuardedDto extends Validator {
      @JsonSchema({ optional: true })
      @IsArrayOf("string")
      actions?: string[];
    }

    expect(GuardedDto.toJsonSchema().required).toBeUndefined();
  });

  test("an unknown @JsonSchema fields key throws a descriptive error (CR22-04)", () => {
    class BaseDto extends Validator {
      @IsString()
      name: string;
    }

    @JsonSchema({ fields: { nme: { description: "misspelled" } } })
    class TypoDto extends BaseDto {}

    expect(() => TypoDto.toJsonSchema()).toThrow(
      /@JsonSchema fields key "nme" matches no field on TypoDto/,
    );
  });

  test("an inherited @JsonSchema fields key stays valid (CR22-04 inheritance preserved)", () => {
    class BaseDto extends Validator {
      @IsString()
      @IsOptional()
      shared?: string;
    }

    @JsonSchema({ fields: { shared: { description: "subclass wording" } } })
    class SubDto extends BaseDto {
      @IsString()
      own: string;
    }

    // Emits without throwing; the inherited-field override still applies.
    const schema = SubDto.toJsonSchema();
    expect((schema.properties as Record<string, Record<string, unknown>>).shared).toEqual({
      type: "string",
      description: "subclass wording",
    });
  });

  test("@IsNullable emits a nullable type union and validation still accepts null (CR22-04)", () => {
    class NullableDto extends Validator {
      @IsString()
      @IsNullable()
      note: string | null;
    }

    const schema = NullableDto.toJsonSchema();
    expect((schema.properties as Record<string, Record<string, unknown>>).note).toEqual({
      type: ["string", "null"],
    });
    // Runtime validation is unchanged by the schema hint.
    expect(NullableDto.validate({ note: null }).ok).toBe(true);
    expect(NullableDto.validate({ note: "x" }).ok).toBe(true);
    expect(NullableDto.validate({ note: 42 }).ok).toBe(false);
  });

  test("@IsIn + @IsNullable widens the enum too, so the schema cannot reject null (CR22-04)", () => {
    class NullableEnumDto extends Validator {
      @IsIn(["a", "b"])
      @IsString()
      @IsNullable()
      kind: string | null;
    }

    // JSON Schema applies type and enum conjunctively: the enum must admit
    // null as well (the JSON null VALUE — not the string "null"), or the
    // emitted schema rejects what validation accepts.
    expect(
      (NullableEnumDto.toJsonSchema().properties as Record<string, Record<string, unknown>>).kind,
    ).toEqual({ type: ["string", "null"], enum: ["a", "b", null] });
    expect(NullableEnumDto.validate({ kind: null }).ok).toBe(true);
    expect(NullableEnumDto.validate({ kind: "a" }).ok).toBe(true);
    expect(NullableEnumDto.validate({ kind: "c" }).ok).toBe(false);
    expect(NullableEnumDto.validate({ kind: 42 }).ok).toBe(false);
    // The widening admits JSON null, not the literal string "null".
    expect(NullableEnumDto.validate({ kind: "null" }).ok).toBe(false);
  });

  test("@IsIn + @IsNullable without a type hint still emits a null-admitting schema (CR22-04)", () => {
    class NoTypeHintDto extends Validator {
      @IsIn(["a", "b"])
      @IsNullable()
      kind: string | null;
    }

    const kind =
      (NoTypeHintDto.toJsonSchema().properties as Record<string, Record<string, unknown>>).kind ??
      {};
    expect(kind).toEqual({ enum: ["a", "b", null] });
    expect("type" in kind).toBe(false);
    expect(NoTypeHintDto.validate({ kind: null }).ok).toBe(true);
    expect(NoTypeHintDto.validate({ kind: "b" }).ok).toBe(true);
    expect(NoTypeHintDto.validate({ kind: "c" }).ok).toBe(false);
  });

  test("@IsNullable never duplicates an existing null in the emitted enum or type (CR22-04)", () => {
    class AlreadyNullDto extends Validator {
      @IsIn(["a", null])
      @IsString()
      @IsNullable()
      kind: string | null;
    }

    const kind = (
      AlreadyNullDto.toJsonSchema().properties as Record<string, Record<string, unknown>>
    ).kind;
    expect(kind).toEqual({ type: ["string", "null"], enum: ["a", null] });
    expect(AlreadyNullDto.validate({ kind: null }).ok).toBe(true);
    expect(AlreadyNullDto.validate({ kind: "a" }).ok).toBe(true);
  });
});
