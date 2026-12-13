# План реализации поддержки MCP 2026-07-28 (Muzzle)

## 1. Находки из исследования OpenCode V2 и MCP SDK

Исследованы исходники OpenCode V2 (`/home/hatgor/Projects/AngerHuman/mistral-oss/opencode`) и используемый им SDK `@modelcontextprotocol/client@2.4.0`.

### 1.1. Как OpenCode выбирает modern (`2026-07-28`) vs `legacy`

- **Настройка протокола** (`packages/core/src/mcp/client.ts:363, 1065-1070`):
  - `protocol: "legacy"` → `versionNegotiation: undefined` → сразу отправляется классический `initialize` без зонда `server/discover`.
  - `protocol: "auto"` (значение по умолчанию) → `versionNegotiation: { mode: "auto", probe: { timeoutMs: Math.min(5000, startup) } }`. SDK отправляет зонд `server/discover`.
  - `protocol: "2026-07-28"` → `{ mode: { pin: "2026-07-28" } }` — только `server/discover`, без fallback в legacy.
- **Fallback на legacy для stdio** (`packages/core/src/mcp/stdio.ts:92-99`, `packages/core/src/mcp/client.ts:551-560`):
  - `McpStdio` выставляет `pid` и `stderr: null`, чтобы SDK распознал stdio-транспорт: для stdio неотвеченный зонд `server/discover` (таймаут, закрытие процесса или JSON-RPC `-32601 Method not found`) трактуется как `legacy`.
  - Если legacy-сервер закрылся на зонде, `client.ts:551-560` респавнит его с `protocol: "legacy"`, но **только если `options.roots !== false`** (то есть только для приватного, нешаренного соединения).

### 1.2. Как работает `pool: true` и почему сейчас возникает 4409

- **Условие включения пула** (`packages/core/src/mcp/index.ts:793-796`):

  ```ts
  const pooled =
    config.pool === true &&
    config.protocol !== "legacy" &&
    (config.type === "remote" || environment.local === true)
  ```

  При `"protocol": "legacy"` в `~/.config/opencode/opencode.json` пул **полностью отключён**.
- **Поведение при `protocol: "auto"` + `pool: true`** (`packages/core/src/mcp/pool.ts:36-40, 171-174`):
  - Пул пытается открыть общее соединение (`shared: true`, `options.roots = false`).
  - Если сервер не поддержал `server/discover` (ушёл в `legacy`), ключ помечается в `unpoolable` как `"legacy"` на время жизни процесса, и каждая Location (каталог) открывает собственный приватный процесс `muzzle`.
- **Критическое требование для local stdio-серверов — фиксированный `cwd`** (`packages/core/src/mcp/pool.ts:55-68, 111-121`, `packages/core/test/mcp/pool.test.ts:199-249`):
  - Ключ пула `McpPool.key` для `type: "local"` включает разрешённый `cwd` (`McpStdio.resolveCwd(options.directory, target.config.cwd)`).
  - Если `cwd` не указан в конфиге OpenCode, он равен `directory` каждой Location → ключи разных каталогов не совпадают → OpenCode всё равно поднимет отдельный процесс на каждый каталог!
  - Для шаринга одного процесса `muzzle` между каталогами в `~/.config/opencode/opencode.json` необходимо:
    1. Убрать `"protocol": "legacy"` (оставить `"auto"` по умолчанию или указать `"2026-07-28"`).
    2. Добавить фиксированный `"cwd"` (например, `"cwd": "~"` или `"cwd": "/"`).
    3. Оставить `"pool": true`.
- **Как устраняется 4409 / `backoff` / `terminal`**:
  - При работающем пуле OpenCode держит **ровно один** процесс `muzzle` на все каталоги (завершая его только когда последний каталог отцепится).
  - Один процесс ⇒ одна активная exclave-сессия к hub (`server/src/features/hub/service.ts`) ⇒ конфликта close 4409 (`duplicate`) не возникает.

### 1.3. Контракт MCP `2026-07-28` (изменения относительно `2024-11-05`)

1. **Метод `server/discover` вместо `initialize` + `notifications/initialized`**:
   - В `2026-07-28` протокол stateless: клиент НЕ отправляет `initialize` и НЕ отправляет `notifications/initialized`.
   - Запрос зонда (`@modelcontextprotocol/client@2.4.0`, `buildProbeRequest`):

     ```json
     {
       "jsonrpc": "2.0",
       "id": 1,
       "method": "server/discover",
       "params": {
         "_meta": {
           "io.modelcontextprotocol/protocolVersion": "2026-07-28",
           "io.modelcontextprotocol/clientInfo": { "name": "opencode", "version": "..." },
           "io.modelcontextprotocol/clientCapabilities": {}
         }
       }
     }
     ```
   - Ожидаемый ответ (`DiscoverResultSchema`, `packages/core/test/mcp/events.test.ts:36-43`):

     ```json
     {
       "jsonrpc": "2.0",
       "id": 1,
       "result": {
         "resultType": "complete",
         "supportedVersions": ["2026-07-28"],
         "capabilities": { "tools": {} },
         "_meta": {
           "io.modelcontextprotocol/serverInfo": { "name": "muzzle", "version": "1.0.0" }
         }
       }
     }
     ```

     (Поля `ttlMs: 0` и `cacheScope: "private"` опциональны **только здесь**: схема `DiscoverResultSchema` имеет `.catch(0)` / `.catch("private")`, но их можно возвращать явно.)
   - **`ttlMs` / `cacheScope` в list-результатах обязательны** (`SEP-2549`, cacheable results). В modern-схемах `ListToolsResultSchema`, `ListPromptsResultSchema`, `ListResourcesResultSchema`, `ListResourceTemplatesResultSchema` и `ReadResourceResultSchema` (`src-CeKsbNLO.mjs:2855-2900, 3115-3160`) стоит `ttlMs: z.number().int().min(0)` и `cacheScope: z.enum(["public", "private"])` — **без дефолтов**; отсутствие любого из полей ломает валидацию:
     > `Invalid result for tools/list: - ttlMs: expected number, received undefined - cacheScope: expected one of "public"|"private"`
   - Muzzle возвращает `ttlMs: 60000` (список инструментов статичен на время жизни процесса) и `cacheScope: "private"` (совпадает с catch-дефолтом `server/discover`). В legacy-ответах (`2024-11-05`) этих полей нет вовсе — схемы той ревизии их не знают.
2. **Обязательное поле `resultType: "complete"` во всех ответах**:
   - SDK строго проверяет наличие `resultType` в каждом успешном ответе от `2026-07-28` сервера (`src-CeKsbNLO.mjs:3959`):
     > `Invalid result for ${method}: missing required resultType — servers implementing protocol revision 2026-07-28 MUST include it`
   - Это касается `server/discover`, `tools/list`, `tools/call`, `ping`, `resources/list`, `prompts/list`.
   - В legacy-режиме (`2024-11-05`) поле `resultType` добавлять не нужно.
3. **`tools/call` без `notifications/initialized`**:
   - В текущем `clients/basic/src/index.ts:103` стоит проверка `if (!initialized)` → `-32002 Server not initialized`.
   - В modern-режиме клиент сразу после `server/discover` вызывает `tools/list` и `tools/call`, никогда не посылая `notifications/initialized`. Проверка `initialized` должна применяться только в legacy-режиме.
4. **Отсутствие `roots` в shared-соединении**:
   - При `shared: true` OpenCode не объявляет `roots` (`client.ts:423`). Muzzle `roots` не использует — изменений не требуется.
5. **Опциональные расширения `2026-07-28` (не требуются для Muzzle)**:
   - `input_required` / elicitation, `events/*` (SEP-3415), `skills/*`, `x-mcp-header` (SEP-2243), `subscriptions/listen`. Muzzle — tools-only сервер (`capabilities: { tools: {} }`), реализовывать их не нужно.

---

## 2. План реализации (Muzzle)

Сервер (`server/`), контракт `docs/archive/protocol-v1.md` и `scripts/contract-bench.ts` изменений не требуют: меняется только stdio MCP-слой в `clients/basic/` и e2e-тесты.

### Шаг 1. Вынести обработку JSON-RPC из `clients/basic/src/index.ts` в отдельный модуль

- **Новый файл**: `clients/basic/src/mcp.ts`
- **Зачем**: сейчас вся логика диспетчеризации MCP-методов зашита в top-level цикл `for await` в `clients/basic/src/index.ts`. Выделение чистого обработчика `createMcpHandler({ tools, log })` позволит покрыть оба протокола быстрыми unit-тестами без спавна процесса.
- **Типы**:
  - Расширить `id` с `number` до `number | string` (по спецификации JSON-RPC 2.0).
  - Типизировать `params._meta?: Record<string, unknown>`.

### Шаг 2. Реализовать дуальный режим (`2026-07-28` + legacy `2024-11-05`)

- **Состояние протокола в обработчике**:
  - `era: "unknown" | "legacy" | "modern" = "unknown"`
  - `legacyInitialized = false`
- **Согласование версии**:
  - При `method === "server/discover"`:
    - Переключить `era = "modern"`.
    - Вернуть:

      ```ts
      {
        resultType: "complete",
        supportedVersions: ["2026-07-28"],
        capabilities: { tools: {} },
        _meta: { "io.modelcontextprotocol/serverInfo": { name: "muzzle", version: "1.0.0" } },
      }
      ```

  - При `method === "initialize"`:
    - Переключить `era = "legacy"`.
    - Вернуть прежний ответ:

      ```ts
      {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "muzzle", version: "1.0.0" },
      }
      ```

  - При `method === "notifications/initialized"`:
    - Установить `legacyInitialized = true`, залогировать `"Server initialized"`.
  - Дополнительно для stateless-устойчивости: если на любом запросе пришло `params?._meta?.["io.modelcontextprotocol/protocolVersion"] === "2026-07-28"`, считать запрос относящимся к `modern`.
- **Форматирование ответов**:
  - Вспомогательная функция `formatResult(result, isModern)`:
    - Если `isModern`, возвращает `{ resultType: "complete", ...result }`.
    - Иначе возвращает `result` без изменений (полная обратная совместимость с `2024-11-05`).
  - Применить ко всем методам: `tools/list`, `tools/call`, `ping`, `resources/list`, `prompts/list`.
- **Проверка инициализации в `tools/call`**:
  - В `legacy` (или `unknown` без modern `_meta`): если `!legacyInitialized` → ошибка `-32002 "Server not initialized"` (поведение сохраняется 1-в-1).
  - В `modern`: `tools/call` выполняется сразу без `notifications/initialized`.

### Шаг 3. Обновить `clients/basic/src/index.ts`

- Подключить `createMcpHandler` из `./mcp`.
- Сохранить существующий цикл `readLines(Bun.stdin.stream(), ...)`, `session.stop()` и `process.exit(0)` при закрытии `stdin`.

### Шаг 4. Обновить e2e-хелпер и тесты

- **`e2e/helpers/mcp.ts`**:
  - Добавить метод `discover()` (отправляет `server/discover` с `_meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"`, проверяет `resultType === "complete"` и `supportedVersions.includes("2026-07-28")`).
  - Расширить `toolsList()` / `callTool()` / `ping()` (или добавить опцию проверки `resultType`) для проверки modern-ответов.
- **`e2e/binary.e2e.ts`**:
  - Оставить все существующие legacy (`2024-11-05`) e2e-тесты без изменений.
  - Добавить e2e-сценарий для `2026-07-28`: `discover()` → `toolsList()` → `callTool()` (без `initialize` и `notifications/initialized`), проверить, что ответы содержат `resultType: "complete"`.

### Шаг 5. Обновить конфиг OpenCode (после сборки бинаря)

- В `~/.config/opencode/opencode.json` для сервера `muzzle`:
  - Убрать `"protocol": "legacy"` (или заменить на `"protocol": "auto"`).
  - Добавить `"cwd": "~"` (фиксированный рабочий каталог).
  - Сохранить `"pool": true`.

---

## 3. План спайка (проверка `pool: true` в OpenCode до правок Muzzle)

Цель спайка — убедиться на практике, что OpenCode V2 действительно шарит один локальный stdio MCP-процесс между несколькими каталогами по протоколу `2026-07-28`.

### 3.1. Тестовый MCP-сервер

Создать однофайловый скрипт `scripts/spike-mcp-2026.ts` (на чистом Bun, без зависимостей):

- При старте запоминает `startedAt = new Date().toISOString()` и пишет в `stderr`: `[spike-mcp] started pid=${process.pid} cwd=${process.cwd()}`.
- Читает JSON-RPC строки из `Bun.stdin.stream()`.
- Обрабатывает:
  - `server/discover` → `{ resultType: "complete", supportedVersions: ["2026-07-28"], capabilities: { tools: {} }, _meta: { "io.modelcontextprotocol/serverInfo": { name: "spike-mcp-2026", version: "0.0.1" } } }`
  - `tools/list` → `{ resultType: "complete", tools: [{ name: "whoami", description: "Return server process PID and start time", inputSchema: { type: "object", properties: {} } }] }`
  - `tools/call` (`whoami`) → `{ resultType: "complete", content: [{ type: "text", text: JSON.stringify({ pid: process.pid, cwd: process.cwd(), startedAt }) }] }`
  - `ping` → `{ resultType: "complete" }`

### 3.2. Конфиг OpenCode для спайка

Временно добавить в `~/.config/opencode/opencode.json` в секцию `mcp`:

```json
"spike-2026": {
  "type": "local",
  "command": ["bun", "/home/hatgor/Projects/AngerHuman/Muzzle-worktrees/mcp-pool-2026/scripts/spike-mcp-2026.ts"],
  "cwd": "~",
  "pool": true
}
```

### 3.3. Шаги проверки

1. Открыть OpenCode в каталоге A, вызвать tool `spike-2026` → `whoami`. Зафиксировать `pid` и `startedAt`.
2. Открыть вторую сессию / Location в каталоге B, вызвать `spike-2026` → `whoami`.
3. **Критерии успеха**:
   - `pid` и `startedAt` в каталоге A и каталоге B **совпадают**.
   - `pgrep -af spike-mcp-2026` показывает **ровно 1 процесс**.
   - При закрытии каталога A процесс продолжает жить и отвечать в каталоге B; при закрытии последнего каталога процесс завершается.
4. После проверки удалить `spike-2026` из `~/.config/opencode/opencode.json` (и сам скрипт, либо оставить в `scripts/` если нужен как референс).

---

## 4. Тесты и верификация

1. **Unit-тесты** (`clients/basic/src/mcp.test.ts`):
   - `server/discover` возвращает `resultType: "complete"`, `supportedVersions: ["2026-07-28"]`, `capabilities: { tools: {} }`, `_meta["io.modelcontextprotocol/serverInfo"]`.
   - Modern flow: `server/discover` → `tools/list` → `tools/call` → `ping` работают без `initialize` / `notifications/initialized`, каждый ответ содержит `resultType: "complete"`.
   - Legacy flow: `initialize` → `tools/call` до `notifications/initialized` возвращает `-32002`; после `notifications/initialized` → `tools/call` успешен; ответы НЕ содержат `resultType`.
   - Строковые и числовые JSON-RPC `id`.
   - Неизвестный метод возвращает `-32601`.
2. **E2E-тесты** (`bun run test:e2e`):
   - Существующие legacy-тесты проходят без изменений.
   - Новый e2e-тест проверяет скомпилированный бинарь по протоколу `2026-07-28`.
3. **Полная проверка**:
   - `bun run verify` (`check` → `typecheck` → `coverage` → `bench` → `e2e`).

---

## 5. Риски и открытые вопросы

- **Забытый `cwd` в конфиге OpenCode**: если в `~/.config/opencode/opencode.json` не указать фиксированный `"cwd"` для `muzzle`, `McpPool.key` будет разным для каждого каталога и OpenCode всё равно запустит по процессу на каталог (с теми же 4409). Нужно явно зафиксировать это в инструкции по настройке.
- **Оставленный `"protocol": "legacy"` в конфиге OpenCode**: полностью отключает `pool: true` на стороне OpenCode (`index.ts:795`).
- **Переподключение после падения процесса**: в пуле OpenCode падение общего процесса переводит все каталоги в `failed`, а при следующем `connect` поднимается один новый процесс (`pool.test.ts:234-241`). Со стороны Muzzle при закрытии `stdin` вызывается `session.stop()`, поэтому старая exclave-сессия корректно закрывается.
- **Документация**: `docs/archive/protocol-v1.md` описывает admin WS и exclave TCP (не MCP stdio), поэтому менять её не нужно. Если есть README/docs по настройке OpenCode для Muzzle — стоит добавить примечание про `"pool": true` и `"cwd"`.
