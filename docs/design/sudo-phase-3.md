# Sudo Gate v2 — План Фазы 3 (Клиент `clients/basic/`: UDS-клиент, Posture, `TcpApi`, `SudoExecTool`)

> **Status: РЕАЛИЗОВАНО (шаги 3.0–3.4; e2e — Фаза 5).** База `feat/sudo-gate-v2` после Фаз 0–2. Фаза 0 уже пробросила ленивый `identity.posture`, `onEvent` и `sudoEnabled()` в `clients/basic/src/channel/assemble.ts`; Фаза 2 реализовала `muzzle-execd` и перенесла UDS-контракт в `@muzzle/protocol/execd`. Клиентская часть sudo (`execd`-клиент, posture, `TcpApi.sudo.*`, `SudoExecTool`) реализована в этой Фазе. Нормативный транспортный контракт — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

**База:** `main@6ba1e13` + Фазы 0–2 (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Границы Фазы 3:** только `clients/basic/` (и чтение `@muzzle/protocol/sudo` + `@muzzle/protocol/execd`). Без изменений в `server/` и `web/`, кроме уже landed P0-фикса в `clients/execd/src/verify.ts` (см. шаг 3.0).

---

## 0. Инварианты и audit-ограничения для Фазы 3

1. **Один exclave = один агент = одна admitted mTLS-сессия.** Мультиплексор на паузе; `pool: true` — внешнее поведение OpenCode; `clients/basic` не делит сессию между процессами (дубликат получает `4409 session_conflict { retryAfterMs }`, close-коды строго из `packages/wire/src/close.ts:12-24`).
2. **Никакого root и никакого `Bun.spawn` в `SudoExecTool`:** `clients/basic` остаётся непривилегированным процессом под UID агента; всё привилегированное исполнение идёт через UDS `/run/muzzle/exec.sock` в `muzzle-execd` (Фаза 2).
3. **Linux-only v1:** на `macOS`/`Windows` (`process.platform !== "linux"`) `SudoExecTool` **не регистрируется** в `tools/list`, UDS-сокет не опрашивается, `Attest.posture` отдаёт `executor.available = false`, и `clients/basic` продолжает работать для секретов без деградации. Поскольку `process.platform` неизменен на время жизни процесса, каталог `tools/list` остаётся статическим (совместимость с кэшированием MCP `2026-07-28`, `clients/basic/src/mcp.ts:12-17`).
4. **Grant только в `OpResult`, `Event` только nudge:** в v1 auto-approve `sudo.request` возвращает `{ status: "approved", requestId, grant: { payloadB64, sigB64 }, timeoutMs, grantExpiresAt }` в `OpResult` (до 128 KiB). `Event sudo.revoke` (8 KiB) переносит только `{ reason, killInFlight }`.
5. **`Op.deadlineMs` — клиентский RPC-дедлайн (10 s):** для `sudo.request`/`sudo.status`/`sudo.report` сохраняется стандартный `TcpApi` таймаут 10 s (`clients/basic/src/api/tcp.ts:22`), тогда как бюджет выполнения команды на хосте передаётся в `params.timeoutMs`.
6. **Отказ `muzzle-execd` не ломает секреты:** недоступный сокет `/run/muzzle/exec.sock` (`ENOENT`/`EACCES`/`ECONNREFUSED`) никогда не роняет старт `clients/basic` и не мешает `secrets.*`.

---

## 1. File-by-file план изменений в `clients/basic/`

### 1.1. `clients/basic/src/config.ts`

- Добавить опциональное поле `execdSocketPath: string` в `Config` (`MUZZLE_EXECD_SOCKET`, дефолт `"/run/muzzle/exec.sock"`). Не требует вшивания при сборке (`clients/basic/build.sh` не меняется).

### 1.2. `clients/basic/src/execd/client.ts` (+ `client.test.ts`)

Тонкий UDS-клиент протокола Фазы 2 (`docs/design/sudo-phase-2.md` §3):

```ts
export interface ExecdClient {
  probe(): Promise<ExecdProbeResult | null>;
  prepare(input: ExecdPrepareParams, signal?: AbortSignal): Promise<ExecdPrepareResult>;
  exec(grant: SudoGrantEnvelope, timeoutMs: number, signal?: AbortSignal): Promise<ExecdExecResult>;
  cancel(jti: string, reason?: string): Promise<boolean>;
}
```

- **Контракт:** типы и константы — только из `@muzzle/protocol/execd` (`ExecdPrepareParams`, `ExecdProbeResult`, `ExecdExecResult`, `EXECD_ERROR_CODES`, `MAX_UDS_RESPONSE_BYTES`). Локальных копий не заводить.
- **Framing:** NDJSON через существующий `readLines(stream, { maxBytes })` (`clients/basic/src/framing.ts`); лимит ответа `MAX_UDS_RESPONSE_BYTES = 4 MiB` (совпадает с writer cap в Фазе 2).
- **Таймауты:** `probe`/`prepare`/`cancel` — `5_000 ms`; `exec` — `timeoutMs + 15_000 ms` (запас на `SIGTERM → 3s → SIGKILL` в `muzzle-execd`).
- **Ошибки сокета:**
  - `probe()` при `ENOENT`/`ECONNREFUSED`/`EACCES`/таймауте возвращает `null` (не бросает).
  - `prepare()`/`exec()` при недоступном сокете бросают `muzzle: execd_unavailable: host executor is not reachable at <path>`.
  - Ошибки протокола UDS (`policy_denied`, `binary_changed`, `grant_replayed`, `grant_expired`, `executor_busy`, …) рендерятся единообразно: `muzzle: execd: <code>: <message>`.
- **Отмена (`signal` в `exec`):** при `signal.addEventListener("abort", ...)` клиент шлёт `cancel(jti)` по отдельному короткому UDS-соединению (не рвёт основной сокет до прихода финального ответа/EOF). Страховочный таймер `KILL_GRACE_MS + 2_000 = 5_000 ms`: если после `abort` ответа нет — уничтожить основной сокет, чтобы не подвесить MCP `tools/call`/shutdown на EOF `stdin`.

### 1.3. `clients/basic/src/exclave/posture.ts` (+ `posture.test.ts`)

- Функция `collectPosture(execd: ExecdClient, platform = process.platform, arch = process.arch): Promise<ExclavePosture>`:
  - На не-Linux: сразу возвращает `{ os, arch, executor: { available: false, version: null, hostId: null, policyHash: null, pinnedGrantKids: [], callerUid: null } }` без обращения к UDS.
  - На Linux: вызывает `await execd.probe()`. Если `null` или не прошло `isValidPosture` — возвращает `executor.available = false`. Поле `profiles` из `ExecdProbeResult` в `ExclavePosture` **не попадает**: маппить только `available/version/hostId/policyHash/pinnedGrantKids/callerUid`.
  - Валидируется через `isValidPosture` из `@muzzle/protocol/sudo` до отправки в `Attest.posture`.
- Передаётся в `createExclaveSession({ ..., identity: { posture: () => collectPosture(execd) } })` (ленивый хук из Фазы 0 Шаг 0.4), поэтому после `SIGHUP` (ротация `grant-keys.json` или смена `sudo-policy.json`) и реконнекта Hub получает свежие `pinnedGrantKids` и `policyHash`.

### 1.4. `clients/basic/src/api/{index,sudo-correlation,tcp}.ts`

- **`clients/basic/src/api/index.ts` (`:53-67`):** добавить методы в абстрактный `Api`:

  ```ts
  abstract sudoRequest(
    params: SudoRequestParams,
    idempotencyKey: string,
  ): Promise<SudoRequestResult>;
  abstract sudoStatus(requestId: string): Promise<SudoStatusResult>;
  abstract sudoReport(params: SudoReportParams): Promise<void>;
  abstract onSudoRevoke(listener: (event: SudoRevokeEventPayload) => void): () => void;
  abstract sudoEnabled(): boolean;
  /** Resolves true once the session is `ready` again (Phase 0 hook), false on timeout/abort. */
  abstract waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean>;
  ```
- **`clients/basic/src/api/sudo-correlation.ts`:** порт `SudoDecisionCorrelator` из `5b0672f` с обновлением типа на `SudoDecisionEventPayload` (`{ requestId, decision }`, **без гранта** — каркас готов под будущий TODO `approve`, в v1 auto-approve не активируется, но покрывается unit-тестами).

  > **Примечание (pre-merge cleanup, F31):** этот каркас (`sudo-correlation.ts`, `SUDO_DECISIONS`/`SudoDecision`/`SudoDecisionEventPayload`, wiring `sudo.decision` в `tcp.ts`) удалён как мёртвый — в v1 `wait()` никто не вызывает. Nudge `sudo.decision` вернётся вместе с реализацией `approve`.
- **`clients/basic/src/api/tcp.ts`:**
  - Расширить `private request(method, params, options?: { idempotencyKey?: string })`: прокинуть `idempotencyKey` в `Op.build({ opId, method, params, deadlineMs: this.timeoutMs, ...(idempotencyKey ? { idempotencyKey } : {}) })` (`packages/wire/src/messages/ops.ts:50`).
  - В конструкторе подписаться на `session.onEvent((event) => this.handleEvent(event))` (Фаза 0):
    - `event.kind === "sudo.revoke"`: валидировать `{ reason, killInFlight }`, отклонить ожидающих в корреляторе и оповестить всех `revokeListeners`.
    - `event.kind === "sudo.decision"`: валидировать `{ requestId, decision }` и передать в `SudoDecisionCorrelator.resolve(...)` (резерв под TODO `approve`).
    - Неизвестные `event.kind` молча игнорируются (deny-by-default).
  - При `session.onStateChange` (переход из `"ready"`): `rejectAll(...)` и `correlator.rejectAll("session_lost")`. **Не** уведомлять `revokeListeners` и **не** инкрементировать `revokeEpoch`: транзиентный разрыв не является revoke и не должен срывать `sudo.status` recovery. Уже запущенная в `muzzle-execd` команда управляется таймаутом/`cancel`.
  - `sudoRequest`: проверяет `capabilities.includes("sudo.request")` (per-call gate, `tcp.ts:110-113`), проверяет `session.sudoEnabled()` (быстрый локальный отказ `muzzle: sudo_disabled: sudo is not enabled for this exclave`), отправляет `OP sudo.request` с `idempotencyKey` и валидирует `SudoRequestResult`.
  - `sudoStatus`: отправляет `OP sudo.status { requestId }` и валидирует `SudoStatusResult`.
  - `sudoReport`: отправляет `OP sudo.report` (ошибки логируются в stderr и не пробрасываются поверх результата команды).
  - Неизвестные коды ошибок и `overloaded`/`rate_limited` рендерятся verbatim через существующий `formatServerError` (`tcp.ts:212-218`) без слепого авто-ретрая.

### 1.5. `clients/basic/src/tools/sudo.ts` (+ `sudo.test.ts`)

`SudoExecTool` (адаптированный порт из `5b0672f`, **без `Bun.spawn`**):

- `name = "sudo_exec"`, `inputSchema`: `{ command (required), args?, cwd?, profile?, reason (required), timeoutMs? }` — лимиты из `SUDO_REQUEST_LIMITS` (`@muzzle/protocol/sudo`).
- Состояние инстанса:
  - `revokeEpoch = 0` (инкрементируется на `sudo.revoke`, перепроверяется перед `execd.exec` — защита от H1 Race B);
  - `activeExecs = new Set<string>()` (активные `jti`, которые нужно отменить при `sudo.revoke { killInFlight: true }`).
- **Поток `execute(input, signal?: AbortSignal)`:**
  1. Локальная валидация `input` по `SUDO_REQUEST_LIMITS`; проверка `signal?.aborted` и `api.sudoEnabled()`.
  2. `epochBefore = this.revokeEpoch`.
  3. **Шаг 1 (UDS `prepare`):** `prepared = await execd.prepare({ command, args, cwd, profile }, signal)` — быстрый локальный fail-closed по `/etc/muzzle/sudo-policy.json`, плюс получение `hostId`, `callerUid`, `execPath`, `binarySha256`, нормализованного `cwd`, `profile`.
  4. **Шаг 2 (Hub `sudo.request` + recovery через `sudo.status`):**
     - `requestId = "sr_" + crypto.randomUUID()`; он передаётся **и** в `params.requestId`, **и** как `idempotencyKey`: без `params.requestId` сервер сгенерит другой PK, и `sudoStatus(requestId)` вернёт `not_found`.
     - `timeoutMs = Math.min(input.timeoutMs ?? prepared.maxTimeoutMs, prepared.maxTimeoutMs)` — грант всегда в пределах профиля; Hub-дефолт 60 s не должен ломать профиль с `maxTimeoutMs < 60 s`.
     - Вызов `api.sudoRequest({ requestId, command: prepared.command, execPath: prepared.execPath, binarySha256: prepared.binarySha256, hostId: prepared.hostId, callerUid: prepared.callerUid, profile: prepared.profile, args: prepared.argv, cwd: prepared.cwd, reason, timeoutMs }, requestId)`.
     - **Recovery при разрыве связи после отправки `OP`:** если `sudoRequest` упал с потерей сессии/таймаутом (`exclave session lost` / `timed out`), инструмент ждёт переподключения сессии до `RECOVERY_WAIT_MS = 10_000` (уважая `signal` и `revokeEpoch`), затем вызывает `api.sudoStatus(requestId)`:
       - если `status === "approved"` и `grant !== null` → используем **тот же** grant (без минта нового `jti`!);
       - если `not_found` или `grant === null` → возвращаем ошибку агенту (никакого авто-повтора с новым `jti`).
     - Если сервер вернул `status === "pending"` (будущий TODO `approve`): в v1 это недостижимо; при появлении `approve` инструмент ждёт nudge в `SudoDecisionCorrelator`, затем забирает grant через `sudoStatus(requestId)`.
  5. **Шаг 3 (Финальный fail-closed gate до запуска):**
     - Проверить `this.revokeEpoch === epochBefore` и `!signal?.aborted` — иначе бросить `muzzle: sudo_denied: revoked before execution` (грант не отправляется в `muzzle-execd`).
     - Извлечь `jti` из `grant.payloadB64` (для `cancel(jti)`).
  6. **Шаг 4 (UDS `exec`):**
     - Добавить `jti` в `activeExecs`, выполнить `result = await execd.exec(grant, timeoutMs, signal)`, в `finally` удалить `jti` из `activeExecs`.
     - Если во время `exec` пришёл `EVENT sudo.revoke { killInFlight: true }` — немедленно вызвать `void execd.cancel(jti, event.reason)`.
     - Если пришёл `notifications/cancelled` (`signal` aborted) — `execd.exec` сам отправит `execd.cancel(jti, "mcp_cancelled")`.
  7. **Шаг 5 (Аудит `sudo.report`):**
     - Fire-and-forget `void api.sudoReport({ requestId, jti, exitCode, signal: result.signal, durationMs, stdoutBytes, stderrBytes, truncated: stdoutTruncated || stderrTruncated, outputSha256 }).catch(...)`.
  8. Вернуть `{ exitCode, signal, durationMs, stdout, stderr, stdoutTruncated, stderrTruncated }`.

### 1.6. `clients/basic/src/index.ts`

- Создать `execd = createExecdClient({ socketPath: config.execdSocketPath, log })`.
- Передать `identity: { posture: () => collectPosture(execd) }` в `createExclaveSession`.
- Добавить `new SudoExecTool(api, execd)` в `tools` **только при `process.platform === "linux"`**.
- На EOF `stdin`: существующий `handler.abortAll("stdin_closed")` (Фаза 0) вызовет `cancel(jti)` для активных `sudo_exec` перед `session.stop()`.

---

> **Review notes:**
> - `prepared.maxOutputBytes` — advisory в v1: грант несёт серверный дефолт
>   1 MiB, а `muzzle-execd` сужает его локальным профилем. Не добавляй новое
>   wire-поле без отдельного изменения контракта Фазы 1.
> - **Same-UID trap:** executor — per-UID; он не различает агентов под одним UID.
>   Дизайн исходит из «один exclave = один агент»; для реальной изоляции нужны
>   разные UID/контейнеры.

## 2. Порядок маленьких шагов с зелёными чекпоинтами

- **Шаг 3.0 — пререквизит Phase 2 (уже landed):**
  - `clients/execd/src/verify.ts` больше не отвергает грант, если серверный дефолт `maxOutputBytes`/`timeoutMs` больше узкого профиля: `runner.ts` применяет `min(grant, profile, config)` при спавне. Регрессионные тесты: `verify.test.ts` («narrow profile clamps…»), `runner.test.ts` (grant 1 MiB + profile 4 KiB).
  - **Чекпоинт 3.0:** `bun test clients/execd/src/verify.test.ts clients/execd/src/runner.test.ts`.
- **Шаг 3.1 — `clients/basic/src/execd/client.ts` + `config.ts`:**
  - Реализовать UDS-клиент (`probe`, `prepare`, `exec`, `cancel`, `AbortSignal`) и `execdSocketPath` в `config.ts`.
  - **Чекпоинт 3.1:** `bun test clients/basic/src/execd/client.test.ts clients/basic/src/config.test.ts` (тест против тестового UDS-сервера и против `clients/execd` в non-root режиме).
- **Шаг 3.2 — `clients/basic/src/exclave/posture.ts`:**
  - Реализовать `collectPosture`, подключить в `index.ts` через ленивый `identity.posture`.
  - **Чекпоинт 3.2:** `bun test clients/basic/src/exclave/posture.test.ts clients/basic/src/exclave/session.test.ts`.
- **Шаг 3.3 — `TcpApi` sudo-методы + `sudo-correlation.ts`:**
  - Портировать `sudo-correlation.ts` (nudge-only), добавить `sudoRequest`/`sudoStatus`/`sudoReport`/`onSudoRevoke` и `idempotencyKey` в `clients/basic/src/api/{index,tcp}.ts`.
  - **Чекпоинт 3.3:** `bun test clients/basic/src/api/` (unit с mock `ExclaveSession`: `idempotencyKey` в `Op`, `sudoEnabled` gate, `EVENT sudo.revoke`, `EVENT sudo.decision` nudge, неизвестный `event.kind` игнорируется).
- **Шаг 3.4 — `SudoExecTool` (`clients/basic/src/tools/sudo.ts`) + подключение в `index.ts`:**
  - Реализовать `SudoExecTool` с `prepare → sudoRequest (+ sudoStatus recovery) → exec → sudoReport`, `revokeEpoch` (Race B), `cancel(jti)` на `sudo.revoke` и `notifications/cancelled`; Linux-only регистрация в `index.ts`.
  - **Чекпоинт 3.4:** `bun test clients/basic/src/tools/sudo.test.ts clients/basic/src/tools/tools.test.ts`.
- **Шаг 3.5 — Полная проверка клиента и покрытия:**
  - `bun test clients/basic && bun run build:client && bun run typecheck && bun run check && bun run coverage:check`.

---

## 3. Тестовая матрица и Acceptance Criteria

**Обязательные unit-сценарии:**

- `execd/client`: `ENOENT`/`EACCES` → `probe()` возвращает `null`, `prepare()`/`exec()` дают явную ошибку `execd_unavailable`; ответ > `MAX_UDS_RESPONSE_BYTES` (4 MiB) отклоняется; `AbortSignal` шлёт `cancel(jti)`, а при отсутствии ответа за 5 s сокет уничтожается.
- `posture`: на `darwin`/`win32` UDS не открывается и `executor.available === false`; на `linux` без сокета — `available: false`; при рабочем `probe` — валидный `ExclavePosture` с `pinnedGrantKids`/`policyHash`.
- `SudoExecTool`:
  - Happy path v1 auto-approve (`prepare` → `sudo.request` → `exec` → `sudo.report` с `outputSha256`);
  - `sudoEnabled === false` → локальный отказ `sudo_disabled` без обращения к `execd.exec`;
  - Потеря соединения после `sudo.request` → реконнект → `sudo.status` возвращает тот же grant → `exec` выполняется ровно один раз;
  - `EVENT sudo.revoke` в полёте до `exec` (`revokeEpoch` Race B) → fail-closed, `execd.exec` не вызывается;
  - `EVENT sudo.revoke { killInFlight: true }` во время `exec` → вызывается `execd.cancel(jti)`;
  - `notifications/cancelled` (`AbortSignal`) во время `exec` → вызывается `execd.cancel(jti)`;
  - Ошибка `sudo.report` не ломает возврат `exitCode`/`stdout`/`stderr` агенту;
  - Параллельно идущий `sudo_exec` не блокирует `get_plain_secret` / `ping` (проверка интеграции с Фазой 0).

**Acceptance Criteria Фазы 3:**

1. На Linux при `sudo_enabled = 0` `SudoExecTool` отказывает fail-closed и не запускает команды; при отсутствии `muzzle-execd` секреты работают без ошибок.
2. На macOS/Windows `tools/list` не содержит `sudo_exec`, `posture.executor.available = false`.
3. `clients/basic` компилируется (`bun run build:client`) без новых runtime-зависимостей и без вшитых sudo-конфигов.
4. `bun test`, `bun run coverage:check`, `bun run typecheck`, `bun run check` — зелёные.
