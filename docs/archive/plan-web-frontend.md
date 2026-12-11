# Приведение фронта в порядок

База: ветка `refactor-front-end`, `web/src` — ~12.6k строк с тестами, React 19 + обычный
CSS, без роутер-библиотеки, без стейт-библиотеки, единственная рантайм-зависимость
`react`/`react-dom` (`web/package.json`).

Проверка на каждом этапе:

```bash
bun run check                 # biome
bun run typecheck             # tsc по воркспейсам
bun test                      # web/*.test.tsx через happy-dom preload
bun run test:coverage && bun run coverage:check
```

## 0. Сверка с разбором

Разбор верен в фактах и спорен в диагнозе. Проверенные числа:

| Тезис аудита                              | Что в коде                                                                                                                                                                                          | Вердикт                                                     |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| «Общие вещи не вынесены»                  | Все 4 list-страницы импортируют `PageHeader`/`InlineError`/`TableLoading`/`EmptyState` из `web/src/components/Ui.tsx`; `StatCard` — 2 страницы (Exclaves, Secrets). Все 7 диалогов на `DialogShell` | вынесено больше, чем звучит                                 |
| «Кнопки собираются руками»                | 27 мест с `className="button …"` (primary 5, primary+small 4, ghost 7, ghost+small 2, quiet+small 6, danger 2, один модификатор) + 9 мест `icon-button`                                             | подтверждается                                              |
| «Нет layout-компонентов»                  | `.panel`/`.panel__head`/`.panel__head--toolbar`/`.panel__padded`/`.panel__foot` — по 4 страницам; `.table-wrap` + `.data-table` — в 5 файлах и 2 диалогах                                           | подтверждается, но лечится таблицей/панелью, а не Box/Stack |
| «Стор: локальный setState»                | `web/src/shared/admin-live.tsx` — единственный контекст (live-канал, не доменный стор); каждая страница держит `data/loading/error` + `load()` в `useCallback`+`useEffect`                          | факт верен, претензия — неверного направления               |
| «API: raw fetch везде»                    | `fetch(` только в `web/src/api.ts` (4 вхождения); типизированные функции на все эндпоинты                                                                                                           | не подтверждается                                           |
| «`instanceof ApiError` живёт в 13 местах» | 17 мест вне `api.ts`; `apiErrorMessage` применён в 8                                                                                                                                                | подтверждается                                              |

Ключевое расхождение — по стору. opencode не использует zustand/jotai/redux: у него свой
`createSimpleContext` (провайдер + `use()` + gate по `ready`, ~20 строк,
`packages/ui/src/context/helper.tsx:3-43`), `@tanstack/solid-query` как единственный
query-провайдер (`packages/app/package.json:82`, `packages/app/src/app.tsx:38-50`) и
собственный нормализованный data-слой с инвалидацией по событиям
(`packages/client/src/solid/data.ts:273-326`). То есть лечится это не библиотекой, а двумя
встроенными хуками и сохранением `AdminLiveContext` — поэтому этап 3 ниже без новых
зависимостей.

## 1. Что берём из opencode

| Практика                                                                                   | Где у opencode                                                                                                                                              | Как применяем                                                              |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Варианты компонента — пропсы + CSS, без `cva`/`clsx`/`twMerge`                             | `packages/ui/src/actions/button/button.tsx:6-28,42-46`, `button.css:41-58`                                                                                  | `Button`/`IconButton` с теми же классами, что уже есть в `index.css`       |
| Раздельные `Button` и `IconButton` (не обёртка)                                            | `icon-button.tsx:6-13,34-37`                                                                                                                                | два компонента, у `IconButton` обязательный `label`                        |
| Compound через контекст и `useId`                                                          | `forms/field/field.tsx:17-28,266-271`                                                                                                                       | `Field` с `label`/`hint`, если формы продолжат расти                       |
| Layout — CSS-классы страницы, примитивов нет                                               | в `packages/ui/src/layout` один `Divider` (`divider.tsx:6-21`); страница из `.settings-panel/.settings-tab-body/.settings-section` (`settings.css:594-809`) | панель/таблица как доменные компоненты, никакого `Stack`/`Box`             |
| Явные состояния загрузки/ошибки с дискриминантом                                           | `home/sessions/load-machine.ts:37-82`, селекторы `:184-189`                                                                                                 | форма `{ data, loading, error }` из одного хука, ветвление — в `DataTable` |
| Единая функция текста ошибки                                                               | `runtime/server/errors.ts:32-54`, `shell/layout/helpers.ts:68-78`                                                                                           | `apiErrorMessage` + `apiErrorStatus` вместо 17 копий идиома                |
| Контракт — единственный источник типов, направление «клиент → контракт, никогда не сервер» | `AGENTS.md:2`, `packages/protocol/src/api.ts:242`, `packages/httpapi-codegen/README.md:11`                                                                  | воркспейс `@muzzle/contract` с DTO и путями, без кодогенератора            |
| Линт-правила, которые не дают архитектуре откатиться                                       | `package.json:21` (`ast-grep scan`), `script/ast-grep/sgconfig.yml`                                                                                         | `scripts/check-web-rules.ts` в `bun run check`                             |

Что из opencode не переносим: Solid-стор, Effect-клиент, `@tanstack/solid-query`,
3211-строчный сгенерированный клиент и генератор `packages/httpapi-codegen`, `*.lab.tsx`
(внутренняя «лаборатория» вместо Storybook), Tailwind.

## 2. Этапы

### Этап 1 — примитив кнопки

Цель: один вариант-API вместо 27 + 9 ручных наборов классов.

Новое: `web/src/components/Button.tsx`

```tsx
export type ButtonVariant = "primary" | "ghost" | "quiet" | "danger";
export type ButtonSize = "default" | "small";
export interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "type"> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: IconName;
  loading?: boolean;
  type?: "button" | "submit";
}
export function Button(props: ButtonProps): ReactElement;
export function IconButton(props: IconButtonProps): ReactElement; // aria-label обязателен
```

- Классы те же: `button`, `button--${variant}`, `button--small`. `index.css` не трогаем —
  визуально ноль изменений.
- `loading` → `<span className="spinner" />` вместо иконки, `disabled || loading`,
  `aria-busy`.
- `className` мёржится после базы: этим живёт `login-form__submit` в `pages/LoginPage.tsx`.
- Миграция: `pages/*.tsx` (17 кнопок), `components/{Ui,SecretDialog,BuildExclaveDialog,
  AddSourceDialog,SourceItemsDialog,ConfirmDialog,ExclaveDetailDialog,Toast,Sidebar,Topbar}.tsx`.

Готово, когда `grep -rn 'className="button' web/src --include=*.tsx` даёт только
`Button.tsx`, и `bun test` зелёный (тесты страниц ищут по роли/тексту, их правки не нужны).

Тест: `components/Button.test.tsx` — варианты и размеры дают классы, `loading` даёт
`disabled`+`aria-busy` и убирает иконку, `className` дописывается в конец, `type` по
умолчанию `button`.

### Этап 2 — панель, таблица, ячейки

Цель: убрать 4 копии скелета таблицы и ветку `loading/error/empty` из страниц.

Новое:

- `components/Panel.tsx` — `Panel`, `PanelHead({ title, count, actions, toolbar })`,
  `PanelPadded`, `PanelFoot`.
- `components/DataTable.tsx` — `{ rows, columns, loading, error, empty, onRetry, getKey }`;
  внутри `.table-wrap` + `.data-table` + `TableLoading` + `InlineError`/`EmptyState` в
  одну ячейку с `colSpan`.
- `components/cells.tsx` — `IdentityCell` (иконка + имя + подпись), `FlagCell`
  (plain/inject/rest), `ClipCell` (обрезка с `title`), `MonoCell`, `Pill`.

Порядок миграции по одному экрану: Secrets, Sources, Exclaves, Logs, затем
`ExclaveDetailDialog` и `SourceItemsDialog` (у них свои `table-wrap`/`data-table`).

Готово, когда ни в одной странице нет тернарника `loading ? <TableLoading/> : error ? …`,
а `.table-wrap`/`.data-table` встречаются только в `DataTable.tsx`.

Риск — переусложнение. Страховка: обобщать только после второй страницы, а не сразу по
четырём; если колонка просит `render: () => null`, это признак, что экран не подходит под
`DataTable` и остаётся на `Panel` + своей таблице.

### Этап 3 — `useAsync` / `useAction`

Цель: одна машина вместо четырёх. Сейчас хуков на файл: Logs 19, Exclaves 16, Secrets 14,
Sources 12.

Новое: `web/src/hooks/useAsync.ts`, `web/src/hooks/useAction.ts`

```ts
useAsync<T>(load: () => Promise<T>, opts: { deps: unknown[]; fallback: string; enabled?: boolean })
  -> { data: T | null; error: string | null; loading: boolean; reload(): void; setData(update): void }

useAction<Args extends unknown[], R>(fn: (...args: Args) => Promise<R>)
  -> { run(...args: Args): Promise<R | null>; pending: boolean; error: string | null; reset(): void }
```

- Счётчик поколений отбрасывает устаревший ответ: нужен Logs при пагинации и Sources при
  двух параллельных чтениях (`/sources` и `/sources/kinds`).
- Текст ошибки собирается внутри через `apiErrorMessage(cause, fallback)` — идиом уходит из
  страниц.
- `setData` нужен live-каналу: Logs мержит хвост из сокета, Exclaves — presence. Это не
  отдельный механизм оптимистичных апдейтов, а одна дверь для «данные пришли не из fetch».
- `useAction` убирает триплеты `deleting`/`saveError`/`reset` в Exclaves, Secrets и диалогах.

Готово, когда в 4 страницах нет `useEffect(() => { void load(); }, [load])`.

Тесты: `hooks/useAsync.test.ts` — ответ прошлых `deps` не перезаписывает текущий, `fallback`
при неизвестной ошибке, `reload`, `enabled: false`; `hooks/useAction.test.ts` — `pending`,
ошибка, `reset`.

### Этап 4 — один идиом ошибки

- `apiErrorMessage(cause, fallback)` на все 17 мест.
- `apiErrorStatus(cause): number | null` для ветвлений: `LoginPage` 429/401,
  `SourcesPage`/`kinds` 404.

Готово, когда `grep -rn 'instanceof ApiError' web/src` даёт только `api.ts`, а `ApiError`
пропадает из импортов страниц и диалогов.

### Этап 5 — `@muzzle/contract`

Сейчас `server/src/features/{secrets,exclaves,auth,sources}/types.ts` и
`web/src/shared/types.ts` независимо объявляют `SecretRecord`, `ExclaveRecord`,
`SessionUser`, `SourceKindDescriptor`.

- Новый воркспейс `packages/contract`: только типы и константы, ноль рантайм-зависимостей —
  `src/index.ts`, `src/routes.ts` (пути `/api/*` одним списком вместо строк в `api.ts` и
  `router.add`), `src/dto/*.ts`.
- Сервер и веб импортируют DTO оттуда; в `web/src/shared/types.ts` остаются только UI-хелперы
  (`SECRET_TYPE_LABELS`, `isBoundSecret`, `draftTo*Body`, guard'ы) и реэкспорт DTO.
- Направление зависимостей как в `opencode/AGENTS.md:2`: контракт не знает ни о сервере, ни о
  вебе.
- `packages/contract/src` добавить в `PRODUCT_ROOTS` в `scripts/check-coverage.ts`, иначе
  дрейф не заметят.

Кодогенератор, как у opencode, не берём: там `HttpApi` на Effect-схемах плюс генератор на
1800 строк и 3211-строчный клиент. На ~20 REST-эндпоинтов цена машинерии выше выигрыша;
переносим принцип единого контракта, а не инструмент.

### Этап 6 — гейты

`scripts/check-web-rules.ts`, вызывается из `bun run check`, падает если:

- `fetch(` встречается вне `web/src/api.ts`;
- `className="button` встречается вне `components/Button.tsx`;
- `instanceof ApiError` встречается вне `web/src/api.ts`;
- `web/src` импортирует из `server/` или `packages/protocol` (только `packages/contract`).

Дешёвый аналог `ast-grep`-правил, которые opencode гоняет в `lint`
(`opencode/package.json:21`, `script/ast-grep/sgconfig.yml`).

## 3. Порядок и стоимость

| Этап                    | Новых строк   | Минус в страницах | Риск            | Коммит                                                 |
| ----------------------- | ------------- | ----------------- | --------------- | ------------------------------------------------------ |
| 1 Button/IconButton     | ~90 + 60 тест | ~120              | низкий          | `refactor(web): button primitive`                      |
| 2 Panel/DataTable/cells | ~230 + тест   | ~300              | средний         | `refactor(web): panel and table primitives`            |
| 3 useAsync/useAction    | ~110 + тест   | ~80               | средний (гонки) | `refactor(web): async resource and action hooks`       |
| 4 ошибки                | ~15           | ~40               | низкий          | `refactor(web): one error-message idiom`               |
| 5 contract              | ~250 перенос  | ~200              | средний         | `refactor(contract,web,server): shared DTOs and paths` |
| 6 гейты                 | ~60           | —                 | низкий          | `chore(web): lint rules for the frontend`              |

1 и 4 механические. 2 идёт на зелёных тестах. 3 после 2, потому что `DataTable` задаёт форму,
под которую `useAsync` отдаёт `{ data, loading, error }`. 5 независим, но удобнее последним,
когда тексты ошибок уже централизованы.

## 4. Что сознательно не делаем

- Tailwind, `cva`, `clsx`, `twMerge`: у opencode варианты — data-атрибуты и CSS
  (`button.tsx:42-46`, `button.css:41-58`), наш класс-вариант даёт то же без зависимостей.
- zustand/jotai/redux, tanstack-query, react-router, Storybook. Роутинг на 5 маршрутов и
  `readRoute()`/`pushState` в `App.tsx` дешевле библиотеки.
- Дробление `components/` по таксономии `actions/data-display/…` — при 8-10 файлах это
  накладные расходы. Порог: 12 файлов или 400 строк в файле.
- Свой слой тем: переменные в `:root` (`index.css:15-48`) уже играют роль семантического слоя.
- Никакого стора ради стора: `AdminLiveContext` остаётся единственным, доменного общего
  состояния у нас нет.

## 4a. Что сделано

Этапы 1–4 закрыты; 5 (контракт) и 6 (гейты) не делались — решение заказчика.

| Этап                    | Коммит    | Итог                                                              |
| ----------------------- | --------- | ----------------------------------------------------------------- |
| 1 Button/IconButton     | `db31148` | 36 мест свелись к двум компонентам, `Button.test.tsx` (10 тестов) |
| 2 Panel/DataTable/cells | `2844bc5` | −62 строки в страницах, `DataTable.test.tsx` (8 тестов)           |
| 3 useAsync/useAction    | `ee1ba6d` | Secrets и Sources на хуках, 10 тестов на хуки                     |
| 4 один идиом ошибки     | `54468e6` | `instanceof ApiError` живёт только в `api.ts`                     |

Отклонения от плана, сознательные:

1. `useAsync` не применён к `ExclavesPage` и `LogsPage`. Exclaves только засевает
   live-провайдер и держит данные там — хук создал бы вторую копию. Logs мержит
   страницу с живым хвостом, листает назад по курсору и пересобирает таблицу после
   разрыва сокета: его машина остаётся как есть. Из четырёх «копий одной машины»
   две действительно были одной.
2. `ExclaveDetailDialog` и `SourceItemsDialog` остались со своими таблицами: их
   loading и empty — обычный текст вне таблицы, а не строка `<td>`.
3. Гейты этапа 6 не поставлены, поэтому инварианты держатся на ревью: `fetch(`
   только в `api.ts`, `className="button` только в `Button.tsx`,
   `instanceof ApiError` только в `api.ts`.

## 4b. Правила, которые держатся на договорённости

Два места выглядят как разнобой, но выбраны сознательно — записаны здесь, чтобы новое
место делало так же, а не «как получилось». Гейтов в CI нет (этап 6 не делаем), так что
единственный носитель этих правил — код и этот раздел.

1. **Ошибка чтения либо заменяет таблицу, либо лежит баннером поверх неё.**
   Баннер (`PanelPadded` + `InlineError` над `DataTable`) — когда под ним есть прошлое
   успешное чтение, которое стоит показать: Logs продолжает листать историю по REST при
   мёртвом хвосте, Sources остаётся рабочим со устаревшими строками. Замена таблицы —
   когда ошибка означает «данных нет»: Exclaves и Secrets это и есть весь экран, и
   устаревшие строки выдали бы себя за текущие. Баннер и пустое состояние одновременно
   не показываются (`empty={!error ? … : null}`), иначе экран рассказывает две истории
   сразу. Доккомментарий к `InlineError` — то же правило рядом с кодом.
2. **Открытые диалоги — стек, а не набор слушателей.** Escape и Tab обрабатывает только
   верхний диалог; блокировка скролла — счётчик, а не сохранённое значение. Диалогу
   ничего не нужно делать, чтобы попасть в стек: это внутри `DialogShell`.
3. **Ошибка действия: тост в строке, inline в диалоге.** Скачивание артефакта из строки
   таблицы отвечает тостом — в строке нет места для текста, и уводить оператора из списка
   незачем. То же скачивание внутри `BuildExclaveDialog` отвечает inline-ошибкой: диалог
   уже занимает экран, сообщение должно быть рядом с кнопкой, которая его вызвала, а тост
   всплыл бы поверх модалки. Два разных ответа — не разнобой, а разные места.

## 5. Открытые решения

1. Этап 5 (контракт) — сейчас или после 1-4? Рекомендую после: он трогает сервер и веб
   одним коммитом и лучше ложится на уже централизованные тексты ошибок.
2. Добавлять `web/src` в манифест покрытия `scripts/check-coverage.ts`? Рекомендую сначала
   прогнать `test:coverage` и посмотреть, у каких файлов нет `SF`-записи.
3. Гейты этапа 6 — grep-скрипт или GritQL-плагин biome? Рекомендую скрипт: 60 строк и ноль
   конфигурации.
