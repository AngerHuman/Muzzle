# `@muzzle/validator`: DTO-валидация на стандартных декораторах

> **Статус:** реализовано и влито в `refactor/muzzle-validator-candidate`.
> **Стек:** Bun 1.4.5, TypeScript 7 (`strict`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`),
> Biome 2.6.8. **Без** `experimentalDecorators` / `emitDecoratorMetadata` / `reflect-metadata`.

## 1. Решение

Валидация серверных DTO вынесена в `@muzzle/validator` — пакет на **стандартных TC39-декораторах**
(`ClassFieldDecoratorContext`) и TC39 Decorator Metadata (`context.metadata`). Декораторы названы
как в [class-validator](https://www.npmjs.com/package/class-validator); движок отдаёт
`compile(Dto).validate()` с плоскими `{ path, message, code }`. Совместимый фасад
(`validate` / `validateSync` / `ValidationError[]`) удалён как неиспользуемый: серверу нужен один
текст для 422, а не дерево ошибок.

Движок хранит на каждом поле **упорядоченный массив коллбеков** и компилирует класс один раз в
статический план (`WeakMap<Class, Plan>`); опции применяются на каждом вызове, поэтому разные
наборы опций не перекомпилируют класс. Метаданные пишутся copy-on-write: наследник получает копию
коллбеков базового класса (те же объекты), поэтому сборка цепочки мерджит её по identity и не
запускает правило дважды.

**Порядок — закон.** TC39 применяет декораторы снизу вверх, и коллбеки исполняются в этом порядке:
`@IsOptional()`, `@IsNullable()`, `@Default()`, `@Trim()` должны стоять **ниже** проверок, которые
они должны предшествовать. Это отличается от class-validator, где порядок декораторов не важен.

Типы полей и вложенные DTO указываются явно (`@IsString()`, `@ValidateNested() @Type(() => X)`),
без `design:type`. Кросс-полевая и доменная логика остаётся в функциях-обёртках фич — декораторы
не превращаются в DSL для бизнес-правил.

## 2. Пакет

```
packages/validator/src/
├── index.ts          # Публичные экспорты
├── types.ts          # ValidationOptions, ValidationArguments, ValidationIssue, CompileOptions
├── compiler.ts       # COW-метаданные, FieldStep-пайплайн, кэш compile()
├── decorators.ts     # Проверки, optionality, трансформации, ValidateNested/Type, IsArrayOf

```

### 2.1. API движка

| Что                        | Результат                                                                  |
| -------------------------- | -------------------------------------------------------------------------- |
| `compile(Dto, options)`    | `{ validate(input) }`, где issues — плоские `{ path, message, code }`      |
| `compileDto(Dto, options)` | серверная обёртка: `{ abortEarly: true, ...options }` (один текст для 422) |

`CompileOptions`: `unknownKeys` (`"strip"` / `"reject"`), `abortEarly`, `partial`, `rootMessage`,
`unknownKeyMessage`. `ValidationOptions` декоратора: `message` (строка или функция от
`ValidationArguments`) и `validateIf`.

`partial` — режим PATCH: отсутствующие (`undefined`) поля пропускаются до коллбеков, поэтому
`@Default` не срабатывает и обязательные проверки не падают. Вложенные DTO наследуют режим;
`@ValidateNested({ strict: true })` оставляет конкретного ребёнка строгим (например, `refresh` в
sources: если он передан, `mode` обязателен). Create и PATCH используют один DTO: create —
`validator`, patch — `patchValidator` (`compilePartialDto`).

### 2.2. Декораторы

| class-validator                                                                                                                   | здесь                                                        |
| --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `@IsString`, `@IsNotEmpty`, `@IsNumber(options?)`, `@IsInt`, `@IsBoolean`, `@IsEnum`, `@IsObject`, `@IsArray`, `@IsDate`, `@IsIn` | 1:1                                                          |
| `@Min`, `@Max`, `@MinLength`, `@MaxLength`, `@Matches`                                                                            | 1:1 (плюс строковый overload `Matches(pattern, modifiers?)`) |
| `@ArrayMinSize`, `@ArrayMaxSize`                                                                                                  | 1:1                                                          |
| `@IsOptional`                                                                                                                     | `undefined` пропускается; `null` — нет (см. §4)              |
| `@IsDefined`                                                                                                                      | 1:1: падает и на `undefined`, и на `null`                    |
| `@ValidateNested` + `@Type(() => Child)`                                                                                          | 1:1                                                          |
| `@ValidateIf`, `@Allow`, `@ValidateBy`                                                                                            | 1:1 (синхронные валидаторы)                                  |

Расширения сверх class-validator (нужны серверу, аналога там нет): `@MaxBytes` (UTF-8-байты),
`@IsNullable` (явный `null`), `@OmitWhen`, `@IsBlankAsAbsent`, `@Default`, `@Trim`,
`@CoerceNumber`, `@Transform`, `@IsArrayOf` (массив типизированных элементов), `@Custom`.

```ts
import {
  compile,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Type,
  ValidateNested,
} from "@muzzle/validator";

class AddressDto {
  @IsString()
  @IsNotEmpty()
  street!: string;
}

class UserDto {
  @IsString()
  @IsNotEmpty()
  name!: string;

  @IsOptional()
  @IsInt()
  age?: number;

  @ValidateNested()
  @Type(() => AddressDto)
  address!: AddressDto;
}

const result = compile(UserDto).validate({ name: "", tags: [] });
// { ok: false, issues: [
//   { path: "name", code: "isNotEmpty", message: "name should not be empty" },
//   { path: "name", code: "isString", message: "name must be a string" }, ...] }
```

## 3. Как встроено в монорепо

- `packages/protocol` — единственный источник wire-vocabulary: границы, regex, словарь полей
  секрета, caps, `FIELD_MARKERS`, формы записей и `AdminEvent`. DTO и web-формы выводятся из него.
- `server/src/core/validation.ts` — `parseDto`-адаптер: `validator.validate(raw)` → `HttpError(422, message)`,
  контракт ошибок не менялся.
- Server DTO: `secrets`, `sources`, `exclaves`, `vault`, `hub`, `auth`.
- Web: формы секретов строятся из словаря полей; тестовые фабрики — `web/test/fixtures.ts`.

## 4. Отклонения от class-validator

- **Порядок декораторов семантичен** (±class-validator): применяются снизу вверх; контрольные
  декораторы (`IsOptional`, `IsNullable`, `Default`, `Trim`, `ValidateIf`, `OmitWhen`) ставятся ниже
  проверок.
- **`@IsOptional` не пропускает `null`.** В class-validator `null` и `undefined` — «пустые»; здесь
  `null` — отдельное значение wire-контракта: его принимает `@IsNullable()` (ниже проверок), иначе
  проверка на `null` падает.
- **Фасада `validate`/`validateSync`/`ValidationError[]` нет:** удалён как неиспользуемый;
  движок отдаёт плоские issues, сервер превращает первый в 422.
- **Нет validation schemas / `registerDecorator` / `Container` / `getMetadataStorage`** —
  инфраструктура class-validator, не нужная монорепо; `ValidateBy` покрывает кастомные проверки.
- **Каталог предикатов неполный:** портированы используемые и базовые; `IsEmail`, `IsUrl`,
  `IsUUID` и остальные добавляются по мере надобности — это механические однострочные проверки.

## 5. Проверка

```bash
bun test                      # unit + integration
bun run typecheck             # все workspaces
bun run test:e2e              # compiled binary ↔ real server
bun run bench:server          # 30-check black-box contract bench
bun run verify                # check → typecheck → coverage → bench:server → e2e
```
