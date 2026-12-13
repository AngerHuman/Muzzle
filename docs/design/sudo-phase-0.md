# Sudo Gate v2 — План Фазы 0 (v2 Event-plane, Posture, Конкурентный MCP)

> **Status: РЕАЛИЗОВАНО (исторический план).** Фаза 0 закрыта в
> `feat/sudo-gate-v2`; event-plane, posture, клиентский `onEvent` и конкурентный
> MCP работают; `onEventAck` остаётся опциональным и в `app.ts` не подключён.
> Ниже — план того, как это делалось, а не описание текущего контракта.

**База:** `main@6ba1e13` (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Инвариант Фазы 0 — строго zero-behavior-change:**

- `Ready.sudoEnabled` остаётся `false` для всех эксклавов;
- никаких новых MCP-инструментов, никаких новых REST-маршрутов, никаких изменений в `OPS_METHOD_NAMES` и `ExclaveRecord`;
- существующие бинари, контрактные бенчи и весь `bun run verify` остаются зелёными на каждом чекпоинте.

---

## Зачем нужна Фаза 0

В `main@6ba1e13` v2-транспорт (`@muzzle/wire` + `@muzzle/tunnel`) уже содержит примитивы `Attest.posture`, `Ready.sudoEnabled`, `Event`/`EventAck`, `Op.idempotencyKey`/`Op.deadlineMs`, но четыре шва остаются незамкнутыми:

1. `HubServer` (`packages/tunnel/src/hub.ts:191-202`) не имеет метода отправки `Event` с проверкой фазы (`ready`/`draining`) и генерацией `eventId`.
2. `ports-v2.ts` хардкодит `sudoEnabled: false` (`:324`), не сохраняет `attest.posture` (`:310-329`), отбрасывает `op.deadlineMs`/`op.idempotencyKey` (`:352-357`) и оставляет `onEventAck` неподключённым (`:395`).
3. Клиентский фасад (`clients/basic/src/channel/assemble.ts:199-261`, `types.ts:106-129`) не экспонирует `onEvent` и `sudoEnabled()`, а `posture` задаётся только статическим объектом.
4. Цикл `clients/basic/src/index.ts:57-65` последовательно `await`-ит каждый `tools/call`, а `notifications/cancelled` в `clients/basic/src/mcp.ts:159-161` — заглушка. Любая долгая команда (например `apt` или будущий `approve`) заморозит `ping`, `notifications/cancelled` и все `secrets.*` вызовы на этом процессе.

Фаза 0 закрывает ровно эти 4 шва без ввода доменной логики sudo.

---

## Пошаговый план (маленькие шаги с зелёными чекпоинтами)

### Шаг 0.1 — `HubServer.sendEvent` в `@muzzle/tunnel`

**Файлы:**

- `packages/tunnel/src/hub.ts`
- `packages/tunnel/src/hub.test.ts`

**Изменения:**

- Добавить в интерфейс `HubServer` (`packages/tunnel/src/hub.ts:191-202`):

  ```ts
  /**
   * Sends an `EVENT` on the admitted tunnel (allowed in `ready` and `draining`).
   * Allocates a per-tunnel monotonic `eventId` (1..MAX_OP_ID). Returns the sent
   * `eventId`, or `null` when no admitted tunnel is in an eligible phase or the
   * write failed.
   */
  sendEvent(exclaveId: ExclaveId, event: { kind: string; payload: unknown }): number | null;
  ```
- Внутри `createHubServer` завести `eventSeqByTunnel = new WeakMap<Tunnel, number>()` (автоочистка при GC туннеля):
  1. Найти `tunnel = admitted.get(exclaveId)` и `phaseState = phases.get(tunnel)`.
  2. Разрешать отправку только при `phaseState.phase === "ready" || phaseState.phase === "draining"` (нормативная матрица в `docs/design/muzzle-tunnel.md:168, 180` — `sudo.revoke` обязан уходить и в `draining`, но никогда в `handshaking`).
  3. Выделить следующий `eventId`: `const prev = eventSeqByTunnel.get(tunnel) ?? 0; const eventId = prev >= MAX_OP_ID ? 1 : prev + 1;`.
  4. Отправить `tunnel.send(Event.build({ eventId, kind: event.kind, payload: event.payload }))`. Если `false` — вернуть `null` (не инкрементировать счётчик); иначе сохранить `eventId` и вернуть его.
  - _Важно:_ `tunnel.send()` в `packages/tunnel/src/tunnel.ts:403-408` закрывает туннель при ошибке кодирования (`maxBody` 8 KiB у `Event`). Вызывающий код (nudge'и решения/`sudo.revoke` в будущем) обязан слать только компактные пейлоады — гранты через `Event` не ходят.
- `onEventAck` уже обрабатывается inline в `packages/tunnel/src/hub.ts:685-698` — без изменений.

**Тесты (`packages/tunnel/src/hub.test.ts`):**

- `sendEvent` в `ready` возвращает `1, 2, ...`, клиент получает `Event` и автоматически шлёт `EventAck`, вызывается `ops.onEventAck(exclaveId, { eventId })`.
- `sendEvent` в `draining` разрешён и доставляется; в `handshaking` или для неизвестного `exclaveId` возвращает `null`.
- После переподключения/eviction `eventId` нового туннеля начинается с `1`.
- При закрытом/переполненном сокете `sendEvent` возвращает `null`.

**Чекпоинт 0.1:** `bun test packages/tunnel && bun run typecheck`.

---

### Шаг 0.2 — Порты в `server/src/core/ops.ts` + колонки posture в БД и `features/exclaves`

**Архитектурные ограничения (`server/test/architecture.test.ts`):**

- `core/*` не импортирует `features/*` (`:141-148`);
- SQL живёт строго в `features/*/repository.ts` (`:350-361`);
- фичи импортируют друг друга только через `index.ts` без циклов (`:159-167, :408-410`).

**Файлы:**

- `server/src/core/ops.ts`
- `server/src/core/db.ts`
- `server/src/features/exclaves/{types,repository,service,index}.ts`
- `server/test/db-migration.test.ts`

**Изменения:**

1. **`server/src/core/ops.ts`:**
   - Добавить транспортно-нейтральный порт `ExclaveEventPort`:

     ```ts
     /** Narrow hub push port so downstream features (e.g. sudo) never import `features/hub`. */
     export interface ExclaveEventPort {
       sendEvent(exclaveId: string, kind: string, payload: unknown): number | null;
     }
     ```
   - Расширить `OpsPeer` опциональным `readonly sessionId?: string;` (уже присутствует на `TunnelExclaveConnection` в `ports-v2.ts:89`), чтобы будущий `features/sudo/ops.ts` читал `sessionId` без каста к hub-типам.
2. **`server/src/core/db.ts`:**
   - Добавить в `exclaves` (`SCHEMA`, `server/src/core/db.ts:140-157`) две nullable-колонки:
     - `last_posture_json TEXT`
     - `last_posture_at TEXT`
   - Добавить `migrateExclavesPostureColumns(db)` (по образцу `migrateExclavesRotationColumns` в `:440-449`) и вызвать её в `openDatabase()` (`:460-468`).
   - _Примечание:_ колонки `sudo_enabled`, `sudo_policy`, `sudo_allowed_bins` и таблица `sudo_requests` остаются на Фазе 1, чтобы Фаза 0 не несла мёртвую доменную схему.
3. **`server/src/features/exclaves/`:**
   - `types.ts`: добавить `last_posture_json: string | null; last_posture_at: string | null;` в `ExclaveRow` (`:17-40`). `ExclaveRecord` и REST/WS-ответы **не меняются**.
   - `repository.ts`: добавить обе колонки в `EXCLAVE_SELECT` (`:4-9`) и функцию `updateExclavePosture(db, id, postureJson, now = new Date().toISOString()): void`.
   - `service.ts` и `index.ts`: реэкспортировать `updateExclavePosture` рядом с `touchExclaveSeen`.

**Тесты (`server/test/db-migration.test.ts`):**

- Миграция БД без `last_posture_json`/`last_posture_at` добавляет обе колонки со значением `NULL`, повторный `openDatabase` идемпотентен.
- `updateExclavePosture` сохраняет JSON и timestamp; для несуществующего `exclaveId` — no-op.

**Чекпоинт 0.2:** `bun test server/test/db-migration.test.ts server/test/architecture.test.ts && bun run typecheck`.

---

### Шаг 0.3 — Проводка `ports-v2.ts` и `ExclaveTcpTransport`

**Файлы:**

- `server/src/features/hub/ports-v2.ts`
- `server/src/features/hub/transport-tcp-exclave.ts`
- `server/src/features/hub/ports-v2.test.ts`
- `server/src/features/hub/transport-tcp-exclave-v2.test.ts`

**Изменения:**

1. **`server/src/features/hub/ports-v2.ts`:**
   - В `HubPortsV2Deps` (`:53-60`) добавить два опциональных хука (оба с safe-дефолтами):

     ```ts
     /** Computes `Ready.sudoEnabled` from persisted state + attested posture. Default: `false`. */
     resolveSudoEnabled?: (exclaveId: string, posture: Record<string, unknown>) => boolean;
     /** Notified inline when an exclave acknowledges a hub `Event`. */
     onEventAck?: (exclaveId: string, eventId: number) => void;
     ```
   - В `authPort.onAttest` (`:310-329`):
     - Если `attest.posture` — непустой plain object (`Object.keys(attest.posture).length > 0`), сериализовать в JSON и при размере ≤ 8 KiB (`MAX_POSTURE_BYTES = 8 * 1024`) вызвать `updateExclavePosture(db, exclaveId, postureJson)`. Пустой `{}` (текущие бинари) оставляет `last_posture_json` нетронутым; oversize-поза логируется `console.warn` и игнорируется (не рвёт handshake).
     - В `Ready.build`: `sudoEnabled: Boolean(deps.resolveSudoEnabled?.(exclaveId, attest.posture))` (в Фазе 0 колбэк не передаётся → всегда `false`).
   - В `opsPort.onOp` (`:352-357`):
     - Пробросить метаданные v2-фрейма в `payload`:

       ```ts
       const payload: Record<string, unknown> = {
         type: "op",
         opId: op.opId,
         method: op.method,
         params: op.params,
         deadlineMs: op.deadlineMs,
         ...(op.idempotencyKey !== undefined ? { idempotencyKey: op.idempotencyKey } : {}),
       };
       ```

       (`vault/ops.ts` игнорирует эти поля — zero behavior change.)
   - В `opsPort` (`:395`): подключить `onEventAck(exclaveId, ack)`:
     - Если для `exclaveId` есть живое соединение — вызвать `hub.heartbeat` (ack события подтверждает живость пира);
     - Вызвать `deps.onEventAck?.(exclaveId, ack.eventId)`.
2. **`server/src/features/hub/transport-tcp-exclave.ts`:**
   - `ExclaveTcpTransport` реализует `ExclaveEventPort`:

     ```ts
     sendEvent(exclaveId: string, kind: string, payload: unknown): number | null {
       return this.hubServer?.sendEvent(exclaveId, { kind, payload }) ?? null;
     }
     ```
   - Прокинуть опциональные `resolveSudoEnabled` и `onEventAck` из `ExclaveTcpTransportDeps` в `createHubPortsV2`.

**Тесты (`ports-v2.test.ts`, `transport-tcp-exclave-v2.test.ts`):**

- `onAttest` с непустым `posture` пишет `last_posture_json`/`last_posture_at` в SQLite; пустой `{}` не перезаписывает; `posture` > 8 KiB отбрасывается без падения handshake.
- `resolveSudoEnabled` управляет `Ready.sudoEnabled`, по умолчанию `false`.
- `onOp` передаёт `deadlineMs` и `idempotencyKey` в `ExclaveOpsHandler.handle`.
- `ExclaveTcpTransport.sendEvent` доставляет `Event` подключённому клиенту, а приходящий `EventAck` триггерит `onEventAck`; для отключённого эксклава `sendEvent` возвращает `null`.

**Чекпоинт 0.3:** `bun test server && bun run typecheck`.

---

### Шаг 0.4 — Клиентский канал: `onEvent`, `sudoEnabled()`, ленивый `posture` (`clients/basic/src/channel/`)

**Файлы:**

- `clients/basic/src/channel/types.ts`
- `clients/basic/src/channel/assemble.ts`
- `clients/basic/src/exclave/session.ts`
- `clients/basic/src/exclave/session.test.ts`

**Изменения:**

1. **`clients/basic/src/channel/types.ts`:**
   - Добавить тип `ExclaveEvent = { eventId: number; kind: string; payload: unknown }` (совпадает с `Event` из `@muzzle/wire`).
   - Расширить `ExclaveIdentityOptions.posture` (`:60-61`):

     ```ts
     /** ATTEST `posture` — static snapshot or per-attempt probe (re-run on reconnect). */
     posture?: Record<string, unknown> | (() => Record<string, unknown> | Promise<Record<string, unknown>>);
     ```
   - Расширить интерфейс `ExclaveSession` (`:106-129`):
     - `sudoEnabled(): boolean;`
     - `onEvent(callback: (event: ExclaveEvent) => void): () => void;`
2. **`clients/basic/src/channel/assemble.ts`:**
   - Добавить `let sudoEnabled = false;` и `const eventCallbacks = new Set<(event: ExclaveEvent) => void>();`.
   - В `buildAttest` (`:189-198`): если `identity.posture` — функция, вызывать её на **каждой** попытке подключения в `try/catch` с fallback на `{}` (упавший/недоступный локальный сокет `execd` никогда не должен ломать handshake для секретов!).
   - В `onReady(ready)` (`:225`): `sudoEnabled = ready.sudoEnabled; policy.resetDuplicates();`.
   - При переходе в `connecting` / `backoff` / `terminal` / `closed` / `onDisconnected`: сбрасывать `sudoEnabled = false`.
   - Добавить в `handlers` (`:199-261`):

     ```ts
     onEvent(event) {
       for (const callback of Array.from(eventCallbacks)) {
         try {
           callback({ eventId: event.eventId, kind: event.kind, payload: event.payload });
         } catch {
           // A throwing subscriber must never trip the tunnel's 1011 port-failure close.
         }
       }
     },
     ```

     _Критично:_ `onEvent` синхронный и не делает `await`, поэтому read-loop в `packages/tunnel/src/exclave.ts:477-484` немедленно отправляет `EventAck` и не блокирует следующие фреймы.
   - Вернуть `sudoEnabled: () => sudoEnabled` и `onEvent(cb)` с функцией отписки.
3. **`clients/basic/src/exclave/session.ts`:** реэкспортировать `ExclaveEvent`.

**Тесты (`clients/basic/src/exclave/session.test.ts`):**

- Серверный `Event` доходит в `session.onEvent`, клиент автоматически шлёт `EventAck`; отписка работает; исключение в колбэке не рвёт туннель.
- `session.sudoEnabled()` отражает `Ready.sudoEnabled` (`false` до `READY`, `true` при `sudoEnabled: true`, сброс в `false` после разрыва).
- Ленивый `posture: () => ...` вызывается на каждом реконнекте; при исключении в `posture()` handshake всё равно завершается с `{}`.

**Чекпоинт 0.4:** `bun test clients/basic/src/exclave/session.test.ts && bun run typecheck`.

---

### Шаг 0.5 — Конкурентный `tools/call` и `notifications/cancelled` в `clients/basic/`

**Файлы:**

- `clients/basic/src/tools/index.ts`
- `clients/basic/src/mcp.ts`
- `clients/basic/src/index.ts`
- `clients/basic/src/mcp.test.ts`

**Изменения:**

1. **`clients/basic/src/tools/index.ts` (`:10`):**
   - Расширить сигнатуру опциональным параметром:

     ```ts
     abstract execute(input: unknown, signal?: AbortSignal): Promise<unknown>;
     ```

     Существующие инструменты (`GetPlainSecretTool`, `ListSecretsTool`, `InjectSecretTool`) не требуют правок и полностью совместимы.
2. **`clients/basic/src/mcp.ts`:**
   - Константа `MAX_CONCURRENT_TOOL_CALLS = 32` (защита от неограниченного роста `inFlight`).
   - В `McpHandler` (`:33-35`) добавить `abortAll(reason?: string): void;`.
   - Внутри `createMcpHandler` завести `const inFlight = new Map<JsonRpcId, AbortController>();`.
   - В `case "tools/call"` (`:123-145`):
     - Проверить cap `inFlight.size >= MAX_CONCURRENT_TOOL_CALLS` → `{ id, error: { code: -32000, message: "Too many concurrent tool calls" } }`.
     - Если `id !== undefined`: создать `AbortController`, записать в `inFlight` (если `inFlight.has(id)` — вернуть `-32600 Duplicate request id`), передать `controller.signal` в `tool.execute(args, controller.signal)`.
     - В `finally`: удалить `id` из `inFlight` (только если в карте всё ещё наш `controller`).
     - Если `controller.signal.aborted`: вернуть `undefined` (по спецификации MCP отменённый запрос не должен присылать результат — подавляем ответ).
   - В `case "notifications/cancelled"` (`:159-161`):
     - Прочитать `requestId = params?.requestId` (`typeof === "string" || typeof === "number"`).
     - Если есть активный `inFlight.get(requestId)` — вызвать `controller.abort(params?.reason)` и удалить из `inFlight`.
     - Для совместимости с существующими тестами: если `id !== undefined`, сохранить возврат `{ id, result: formatResult({}, modern) }`; для штатной нотификации (`id === undefined`) вернуть `undefined`.
   - Реализовать `abortAll(reason)`: дернуть `controller.abort(reason)` для всех записей `inFlight` и очистить карту.
3. **`clients/basic/src/index.ts` (`:57-71`):**
   - Выделить чистую функцию/хелпер (или inline в `index.ts`) раздельной диспетчеризации:
     - **Синхронные/управляющие методы** (`server/discover`, `initialize`, `notifications/initialized`, `notifications/cancelled`, `tools/list`, `ping`, `resources/list`, `prompts/list`, неизвестные) по-прежнему `await`-ятся в цикле чтения `stdin` → **100% сохраняется порядок legacy-инициализации** (`notifications/initialized` + `tools/call` в одном чанке `stdin` никогда не гоняются!).
     - **`tools/call`** запускается конкурентно **без блокировки** `for await` и регистрируется в `const pendingCalls = new Set<Promise<void>>()`:

       ```ts
       const task = handler
         .handle(msg)
         .then((response) => {
           if (response) console.log(JSON.stringify({ jsonrpc: "2.0", ...response }));
         })
         .catch((error) => {
           log(`Unhandled tools/call error: ${error instanceof Error ? error.message : String(error)}`);
         })
         .finally(() => {
           pendingCalls.delete(task);
         });
       pendingCalls.add(task);
       ```
     - На EOF `stdin` (`:67-71`): вызвать `handler.abortAll("stdin_closed")`, дождаться `Promise.race([Promise.allSettled(pendingCalls), Bun.sleep(1_000)])`, затем `await session.stop(); process.exit(0);`.

**Тесты (`clients/basic/src/mcp.test.ts`):**

- Медленный `tools/call` #1 не блокирует `ping`, `tools/list` и быстрый `tools/call` #2 (ответ #2 приходит раньше #1).
- `notifications/cancelled { requestId: 1 }` переводит `signal.aborted === true` внутри `tool.execute`, ответ для #1 подавляется (`undefined`).
- `notifications/cancelled` для неизвестного `requestId` — безопасный no-op.
- `abortAll()` абортит все активные вызовы и очищает `inFlight`.
- Превышение `MAX_CONCURRENT_TOOL_CALLS` возвращает `-32000`.
- Существующие legacy (`2024-11-05`) и modern (`2026-07-28`) тесты проходят без изменений.

**Чекпоинт 0.5:** `bun test clients/basic && bun run typecheck`.

---

### Шаг 0.6 — Полная верификация и критерии приёмки Фазы 0

**Команды проверки:**

```sh
bun run verify   # biome check → typecheck → coverage gate → bench:server → e2e
```

**Acceptance Criteria:**

1. **Zero behavior change:**
   - Для всех эксклавов `Ready.sudoEnabled === false`.
   - `tools/list` отдаёт ровно прежние 3 инструмента (`get_plain_secret`, `list_secrets`, `inject_secret`).
   - `GET /api/exclaves` и `GET /ws/admin` не меняют форму `ExclaveRecord`.
   - `OPS_METHOD_NAMES` и `server/test/contract/ops-v1.json` не изменены.
2. **Event-plane замкнут с обеих сторон:**
   - `HubServer.sendEvent` / `ExclaveTcpTransport.sendEvent` доставляют `Event` в `ready` и `draining`, `onEventAck` отрабатывает inline, клиентский фасад отдаёт `onEvent` без блокировки read-loop.
3. **Posture и v2 Op-метаданные готовы к Фазе 1:**
   - `Attest.posture` персистится в `exclaves.last_posture_json`/`last_posture_at` (только непустой, с капом 8 KiB).
   - `idempotencyKey` и `deadlineMs` доходят до `ExclaveOpsHandler.handle`.
4. **Конкурентный MCP:**
   - Долгий `tools/call` не блокирует `ping`/`tools/list`/другие `tools/call`, отменяется через `notifications/cancelled` и корректно сворачивается на EOF `stdin`.
5. **Чистота границ:** `server/test/architecture.test.ts` (0 нарушений), `bun run verify` зелёный, `coverage:check` зелёный.
