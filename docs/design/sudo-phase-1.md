# Sudo Gate v2 — План Фазы 1 (Серверный срез `features/sudo`, подпись грантов, миграция БД)

> **Status: РЕАЛИЗОВАНО (исторический план).** Серверный срез sudo, подпись
> грантов, миграции и REST-роуты shipped в `feat/sudo-gate-v2`;
> `Ready.sudoEnabled` вычисляется, `Attest.posture` сохраняется;
> `onEventAck` остаётся опциональным и в `app.ts` не подключён; `sudo.*` есть в `OPS_METHOD_NAMES`. Ниже — план Фазы 1; текущий
> контракт — `server/README.md`, `docs/design/sudo-gate.md` и
> `packages/protocol/src/*`. Нормативный транспортный контракт —
> `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

**База:** `main@6ba1e13` + завершённая Фаза 0 (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Границы Фазы 1:** только `@muzzle/protocol` и `server/` — **без** host executor (`clients/execd/` — Фаза 2), **без** `SudoExecTool` (`clients/basic/` — Фаза 3) и **без** Web UI (`web/` — Фаза 4).

---

## 0. Ограничения из docs-audit (2026-12), влияющие на Фазу 1

1. **Никаких ссылок и допущений из `docs/archive/protocol-v1.md`:** только v2 wire (`MZ2\0`, `docs/design/muzzle-tunnel.md`, `packages/wire/src/*`). Фреймов `0x08`/`0x09`/`0x0a` из старого `5b0672f` нет — используются `Attest.posture` (`0x03`), `Ready.sudoEnabled` (`0x04`), `Op`/`OpResult`/`ErrorMessage` (`0x10..0x12`), `Event`/`EventAck` (`0x20..0x21`).
2. **Лимиты кадров и доставка гранта:**
   - Глобальный wire-кап 512 KiB, `Op`/`OpResult` — **128 KiB** (`OP_FRAME_MAX_BYTES`, `packages/wire/src/messages/ops.ts:24`), `Event` — **8 KiB** (`packages/wire/src/messages/events.ts:8`).
   - Подписанный grant (`{ payloadB64, sigB64 }`) возвращается **только в `OpResult`** (`sudo.request` и `sudo.status`), **никогда в `Event`**. `Event` несёт только компактные nudge-пейлоады (`sudo.revoke`/`sudo.state` в v1; nudge решения — в TODO `approve`).
3. **`ErrorMessage.retryable` обязателен** (`packages/wire/src/messages/ops.ts:90-91`): каждый sudo-код обязан иметь явный флаг `retryable` в `ports-v2.ts` (`RETRYABLE_OP_ERRORS`, `server/src/features/hub/ports-v2.ts:70-77`), а `overloaded` (`retryable: true`, `packages/tunnel/src/hub.ts:670-672`) учитывается в матрице ошибок.
4. **Close-коды не изобретаем:** единственный источник — `packages/wire/src/close.ts:12-24`. Sudo ops **никогда не закрывают сокет**; отзыв всего эксклава использует существующий `4403 revoked`, дубликат сессии — `4409 session_conflict` со структурным `retryAfterMs` (`packages/tunnel/src/hub.ts:439`).
5. **`Op.deadlineMs` — клиентский:** сервер не исполняет дедлайн по `Op.deadlineMs` (`clients/basic/src/api/tcp.ts:22`). В Фазе 1 бюджет исполнения команды задаётся через `params.timeoutMs` (клампится на сервере), а срок годности гранта — через `grantTtlSec` (≤ 60 s).
6. **Один admitted mTLS на эксклав:** мультиплексор вне scope; `pool: true` — внешнее поведение OpenCode. Серверная логика Фазы 1 не опирается на шаринг сессии.
7. **Архитектурные инварианты (`server/test/architecture.test.ts`):**
   - `features/sudo` не импортирует `features/hub` — пуши идут через `ExclaveEventPort` (`server/src/core/ops.ts`, Фаза 0) и `AdminEventSink` (`broadcast`);
   - `features/exclaves` не импортирует `features/sudo` (иначе цикл `exclaves → sudo → exclaves`): проекция `ExclaveSudoState` на `ExclaveRecord` делается либо через `@muzzle/protocol/sudo` прямо из `ExclaveRow`, либо через инжектируемый в `app.ts` enricher (как `enrichRecords` в `server/src/app.ts:325`);
   - SQL — только в `features/sudo/repository.ts` (`architecture.test.ts:404-406`); слои `routes → service → repository` (`:393-395`).
8. **CSRF / Auth:** все мутирующие REST-эндпоинты под `requireAdmin()` (`server/src/features/auth/service.ts:236-251`) и существующим `crossSiteMutation` Origin-guard (`server/src/app.ts:142-146`, cookie `SameSite=Lax`).

---

## 1. Скоуп Фазы 1: v1 (auto-approve) vs TODO

### Входит в v1 (реализуется в Фазе 1)

- **Режим по умолчанию — `always` (auto-approve)**, но **только при `sudo_enabled = 1`** (выключено по умолчанию — fail-closed) и только после прохождения полного гейта: `posture` (Linux + `executor.available`) → `sudo_enabled = 1` → `sudo_allowed_bins` (пустой список = deny-all, `"*"` — явный opt-in, `basename(execPath) === command`).
- **`sudo.request`:** валидация → идемпотентность по `(exclave_id, idempotency_key)` → генерация one-shot гранта с уникальным `jti` (TTL ≤ 60 s) и подписью Ed25519 → запись `sudo_requests` (`status = 'approved'`, `decision_actor = 'auto'`) → возврат `{ status: "approved", requestId, grant: { payloadB64, sigB64 }, timeoutMs, grantExpiresAt }` в `OpResult` + запись в `ops_log`.
- **`sudo.status`:** по `{ requestId }` (привязка к `exclave_id`!) возвращает статус запроса и **тот же самый** `{ grant: { payloadB64, sigB64 } }` до `grant_expires_at` (если ещё не отработал `sudo.report` и не истёк); нового `jti` не минтит.
- **`sudo.report`:** фиксирует `exit_code`, `signal`, `duration_ms`, `stdout_bytes`, `stderr_bytes`, `truncated`, `output_sha256`, `reported_at` в `sudo_requests` (+ попадает в `ops_log` штатным путём) и **немедленно стирает `grant_payload_b64 = NULL, grant_sig_b64 = NULL`**.
- **Подпись и ротация ключей:** отдельный ключ подписи грантов Ed25519 (опционально ML-DSA-65), `kid = sha256(spkiDer)[:16]`, доменный префикс `"muzzle-sudo-grant-v1\0"`, staged-ключ для 2-шаговой ротации, `GET /api/sudo/signing-keys`, `GET /api/sudo/rotation-status?kid=…`.
- **Отзыв и очистка:**
  - `PATCH /api/exclaves/:id/sudo` (`enabled`, `allowedBins`; `policy` в v1 принимает только `'always'`, `'approve'`/`'lease'` возвращают `422` до реализации TODO).
  - `POST /api/exclaves/:id/sudo/revoke` (`{ killInFlight }`): ставит `sudo_enabled = 0`, стирает неиспользованные `grant_payload_b64`/`grant_sig_b64`, шлёт `Event sudo.revoke { reason: "operator_revoked", killInFlight }` через `ExclaveEventPort`, шлёт `exclave.updated`.
  - `GET /api/sudo/requests?exclaveId=&status=&before=&limit=&requestId=` — аудит-история (курсорная пагинация, без COUNT; `limit` 1..200, `requestId` — detail-чтение).
  - `ExpiryCoordinator` (порт из `5b0672f`): активная зачистка `grant_payload_b64`/`grant_sig_b64` по `grant_expires_at` + prune записей старше 30 дней; каскадная зачистка и отзыв при `revokeExclave` (`4403`).
- **Общий rate-gate:** `composeExclaveOps(vaultOps, sudoOps)` в `app.ts` применяет единое скользящее окно `opsLimit / opsWindowMs` ко всем `op` (и `secrets.*`, и `sudo.*`), чтобы `sudo.*` не удваивал бюджет.

### Остаётся в TODO (не активируется в v1)

- [ ] Режимы `policy = "approve"` (состояние `pending`, `POST /api/sudo/requests/:id/decide`, nudge решения) и `policy = "lease"` (`POST /api/exclaves/:id/sudo/grant`). Колонка `sudo_policy` уже допускает `'always'|'approve'|'lease'` в `CHECK`, но speculative pending/lease-expiry код удалён в pre-merge cleanup (F43), а REST-мутации `approve`/`lease` не открываются в v1.
- [ ] Step-up аутентификация для `approve`/`grant` (свежесть `admin_sessions` + повторный пароль, позже WebAuthn). `revoke` остаётся без step-up.
- [ ] Каналы подтверждения (UI `ApprovalsPage`, Telegram/out-of-band).

---

## 2. Контракты, схема БД, подпись и ошибки (file-by-file)

### 2.1. `@muzzle/protocol` (`packages/protocol/`)

- **`packages/protocol/package.json`:** добавить экспорт `"./sudo": "./src/sudo.ts"`.
- **`packages/protocol/src/vocabulary.ts:45`:** расширить `OPS_METHOD_NAMES`:

  ```ts
  export const OPS_METHOD_NAMES = [
    "secrets.list",
    "secrets.get",
    "secrets.inject",
    "sudo.request",
    "sudo.status",
    "sudo.report",
  ] as const;
  ```
- **`packages/protocol/src/sudo.ts`** (новый файл, v2-контракт без v1 frame-типов):
  - `POSTURE_OSES = ["linux", "darwin", "win32"] as const`
  - `SUDO_POLICIES = ["always", "approve", "lease"] as const` (в v1 активен только `"always"`)
  - `SUDO_REQUEST_STATUSES = ["pending", "approved", "denied", "expired", "revoked"] as const`
  - `SUDO_DECISIONS = ["approve", "deny", "expired"] as const` — планировалось для nudge решения; в shipped-контракт не вошло (вернётся с `approve`)
  - `SUDO_REVOKE_REASONS = ["operator_revoked", "policy_disabled", "lease_expired"] as const`
  - `SUDO_GRANT_ALGS = ["ed25519", "ml-dsa-65"] as const`
  - `SUDO_GRANT_DOMAIN_PREFIX = "muzzle-sudo-grant-v1\0"`
  - `SUDO_REQUEST_LIMITS`: `maxCommandLength: 1024`, `maxExecPathLength: 1024`, `maxArgs: 128`, `maxArgLength: 1024`, `maxCwdLength: 1024`, `maxReasonLength: 512`, `maxRequestIdLength: 128`, `maxHostIdLength: 128`, `maxProfileLength: 64`, `minTimeoutMs: 1_000`, `maxTimeoutMs: 600_000`, `minGrantTtlSec: 5`, `maxGrantTtlSec: 60`, `maxOutputBytes: 1_048_576`.
  - Типы и runtime-guard'ы:
    - `ExclaveExecutorPosture`: `{ available: boolean; version: string | null; hostId: string | null; policyHash: string | null; pinnedGrantKids: string[]; callerUid: number | null }`
    - `ExclavePosture`: `{ os: PostureOs; arch: string; executor: ExclaveExecutorPosture }` + `isValidPosture(v)` + `canPostureElevate(p)` (строго `p.os === "linux" && p.executor.available && p.executor.hostId !== null && p.executor.policyHash !== null && p.executor.pinnedGrantKids.length > 0 && p.executor.callerUid !== null && p.executor.callerUid > 0`).
    - `SudoGrantPayload`: `{ v: 1; kid: string; alg: SudoGrantAlg; jti: string; requestId: string; exclaveId: string; hostId: string; callerUid: number; profile: string | null; execPath: string; binarySha256: string; argv: string[]; cwd: string; runAsUid: number; runAsGid: number; timeoutMs: number; maxOutputBytes: number; iat: number; exp: number }`.
    - `SudoGrantEnvelope`: `{ payloadB64: string; sigB64: string }`.
    - `SudoRequestParams`: `{ command: string; execPath: string; binarySha256: string; hostId: string; callerUid: number; profile?: string; args?: string[]; cwd: string; reason: string; timeoutMs?: number; requestId?: string }`.
    - `SudoRequestResult`:
      - `{ status: "approved"; requestId: string; grant: SudoGrantEnvelope; timeoutMs: number; grantExpiresAt: string }`
      - `{ status: "pending"; requestId: string; expiresAt: string }` (резерв под TODO `approve`)
    - `SudoStatusParams`: `{ requestId: string }`.
    - `SudoStatusResult`: `{ requestId: string; status: SudoRequestStatus; grant: SudoGrantEnvelope | null; timeoutMs: number | null; grantExpiresAt: string | null; expiresAt: string | null; reported: boolean }`.
    - `SudoReportParams`: `{ requestId: string; jti?: string; exitCode: number | null; signal?: string | null; durationMs: number; stdoutBytes: number; stderrBytes: number; truncated: boolean; outputSha256: string | null }`.
    - Event-пейлоады (оба маленькие, << 8 KiB, **без гранта**):
      - payload решения `{ requestId, decision }` — только TODO `approve`, в v1 не существует
      - `SudoRevokeEventPayload`: `{ reason: SudoRevokeReason; killInFlight: boolean }`
    - `ExclaveSudoState`, `SudoRequestRecord`, `isExclaveSudoState`, `isSudoRequestRecord`.
- **`packages/protocol/src/admin.ts:304-347`:** аддитивно добавить в `AdminEvent`:
  - `{ type: "exclave.updated"; exclave: ExclaveRecord }`
  - `{ type: "sudo.resolved"; id: string; status: SudoRequestStatus }` — shipped-форма F63: минимальный nudge, не запись аудита
  - опциональное поле `sudo?: ExclaveSudoState` на `ExclaveRecord` (`packages/protocol/src/admin.ts:29-46`).

### 2.2. SQLite-схема и миграции (`server/src/core/db.ts`)

- **Колонки в `exclaves`** (в дополнение к `last_posture_json`/`last_posture_at` из Фазы 0):

  ```sql
  sudo_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sudo_enabled IN (0,1)),
  sudo_policy TEXT NOT NULL DEFAULT 'always' CHECK (sudo_policy IN ('always','approve','lease')),
  sudo_allowed_bins TEXT NOT NULL DEFAULT '[]',
  sudo_lease_expires_at TEXT
  ```

  - идемпотентная `migrateExclavesSudoColumns(db)` в `openDatabase()` (`server/src/core/db.ts:451-470`).
- **Таблица `sudo_requests`** (без FK на `exclaves`, чтобы аудит переживал hard delete — как `ops_log` в `server/src/core/db.ts:14-15`):

  ```sql
  CREATE TABLE IF NOT EXISTS sudo_requests (
    id TEXT PRIMARY KEY,
    exclave_id TEXT NOT NULL,
    session_id TEXT,
    idempotency_key TEXT,
    host_id TEXT NOT NULL,
    caller_uid INTEGER NOT NULL CHECK (caller_uid > 0),
    profile TEXT,
    command TEXT NOT NULL,
    exec_path TEXT NOT NULL,
    binary_sha256 TEXT NOT NULL,
    args_json TEXT NOT NULL DEFAULT '[]',
    cwd TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','revoked')),
    decision_actor TEXT,
    decided_at TEXT,
    expires_at TEXT,
    timeout_ms INTEGER NOT NULL,
    jti TEXT UNIQUE,
    grant_payload_b64 TEXT,
    grant_sig_b64 TEXT,
    grant_expires_at TEXT,
    exit_code INTEGER,
    signal TEXT,
    duration_ms INTEGER,
    stdout_bytes INTEGER,
    stderr_bytes INTEGER,
    truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
    output_sha256 TEXT,
    reported_at TEXT,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sudo_requests_exclave ON sudo_requests(exclave_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_sudo_requests_status ON sudo_requests(status, expires_at);
  CREATE INDEX IF NOT EXISTS idx_sudo_requests_grant_exp
    ON sudo_requests(grant_expires_at) WHERE grant_payload_b64 IS NOT NULL;
  CREATE UNIQUE INDEX IF NOT EXISTS idx_sudo_requests_idempotency
    ON sudo_requests(exclave_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
  ```

### 2.3. Конфигурация и подпись грантов (`server/src/core/config.ts`, `server/src/features/sudo/signing.ts`)

- **Новые поля `ServerConfig` (`server/src/core/config.ts`):**
  - `sudoSigningKeyPath?: string` (`MUZZLE_SUDO_SIGNING_KEY_PATH`)
  - `sudoSigningPubPath?: string` (`MUZZLE_SUDO_SIGNING_PUB_PATH`)
  - `sudoSigningKeyNextPath?: string` (`MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH`) — staged-ключ для ротации
  - `sudoSigningPubNextPath?: string` (`MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH`)
  - `sudoSigningAlg: SudoGrantAlg` (`MUZZLE_SUDO_SIGNING_ALG`, default `"ed25519"`)
  - `sudoGrantTtlSec: number` (`MUZZLE_SUDO_GRANT_TTL_SEC`, default `60`, кламп `5..60`)
  - `sudoDefaultTimeoutMs: number` (`MUZZLE_SUDO_DEFAULT_TIMEOUT_MS`, default `60_000`)
- **`server/src/features/sudo/signing.ts`:**
  - `ensureSudoSigningKeys(config): SudoGrantSigner` — по образцу `ensureServerCertificate` (`server/src/core/tls.ts:116-188`):
    - Хранилище по умолчанию: `<dbDir>/sudo-grant-key.pem` (`0600`) и `<dbDir>/sudo-grant-pub.pem` (`0644`); для `:memory:` — in-memory генерация.
    - Half-pair (есть только key или только pub), неразбираемый PEM или несовпадение SPKI → **abort старта** с именами файлов.
    - Вычисляет `spkiSha256 = sha256(spkiDer)` и `kid = spkiSha256.slice(0, 16)`.
    - Если заданы `NextPath` (строго оба!) — загружает `staged: SudoPublicKeyInfo` (не подписывает им, отдаёт в `/api/sudo/signing-keys` и проверяет в `/api/sudo/rotation-status`).
  - `signGrant(payload: SudoGrantPayload): SudoGrantEnvelope`:
    - `payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")`;
    - `signingInput = Buffer.concat([Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"), Buffer.from(payloadB64, "ascii")])`;
    - `sig = crypto.sign(null, signingInput, activePrivateKey)` → `sigB64 = sig.toString("base64url")`.
  - `verifyGrantSignature(envelope, pubKeys): SudoGrantPayload | null` — экспортируется для unit/contract-тестов на сервере и совпадает 1-в-1 с проверкой в будущем `clients/execd/`.

### 2.4. Серверный срез `server/src/features/sudo/`

- **`types.ts`:** `SudoRequestRow`, `ExclaveSudoRow`, `SudoServiceDeps` (`db`, `config`, `signer`, `eventPort: ExclaveEventPort`, `adminEvents: { broadcast(e: AdminEvent): void }`, `expiry?: { arm(): void }`), `SudoErrorCode`.
- **`validation.ts`:** `@muzzle/validator` DTO (как в `server/src/features/vault/ops.ts:238-290` и `5b0672f/validation.ts`):
  - `validateSudoRequestParams`: строгая проверка `command` (без `/`), `execPath` (абсолютный, без `..`, без NUL/управляющих символов, **`basename(execPath) === command`**), `binarySha256` (`^[0-9a-f]{64}$`), `hostId`, `callerUid` (целое `>= 1`), `cwd` (абсолютный, без `..`), `args` (`≤ 128 × 1024`), `reason` (непустая, `≤ 512`), `timeoutMs` (клампится в `1_000..600_000`, не отвергается).
  - `validateSudoStatusParams`: `{ requestId }`.
  - `validateSudoReportParams`: `{ requestId, jti?, exitCode, signal?, durationMs, stdoutBytes, stderrBytes, truncated, outputSha256? }`.
  - REST DTO: `validatePolicyPatch` (в v1 `policy` может быть только `"always"` или отсутствовать; `"approve"`/`"lease"` → `422 "Only policy 'always' is enabled in v1."`), `validateRevokeBody`, `parseRequestsQuery` (`before` cursor + `limit 1..200`, default `200`; `requestId` — detail-чтение по F63).
- **`repository.ts`:** весь SQL фичи (`getExclaveSudoRow`, `updateSudoPolicy`, `createSudoRequest`, `findSudoRequestByIdempotency`, `getSudoRequestForExclave`, `recordSudoReportAndScrubGrant`, `scrubExpiredGrants`, `scrubGrantsForExclave`, `revokePendingForExclave`, `getNextSudoDeadlines`, `listSudoRequestRows`, `pruneSudoRequests(db, nowMs)` — 30 дней).
- **`service.ts`:**
  - `evaluateSudoGate(state, command, nowMs)`:
    1. `posture === null` → `sudo_unavailable { reason: "no_posture" }`
    2. `posture.os !== "linux"` → `sudo_unavailable { reason: "unsupported_os" }`
    3. `!canPostureElevate(posture)` → `sudo_unavailable { reason: "executor_unavailable" }`
    4. `!state.enabled` → `sudo_disabled { reason: "disabled" }`
    5. `allowedBins` corrupt → `server_error { reason: "scope_corrupt", scope: "sudo_bins" }`
    6. `allowedBins` пуст или `!allowedBins.includes("*") && !allowedBins.includes(command)` → `bin_not_allowed { reason: "scope", scope: "sudo_bins", command }`.
  - `handleSudoRequest(deps, exclaveId, sessionId, params, idempotencyKey)`:
    - Гейт `evaluateSudoGate`.
    - Определить `idemKey = idempotencyKey ?? params.requestId ?? null`.
    - Если `idemKey !== null` и строка `(exclaveId, idemKey)` уже существует:
      - сравнить `(host_id, caller_uid, exec_path, binary_sha256, args_json, cwd, profile)`; несовпадение → `bad_request { reason: "idempotency_mismatch" }`;
      - совпадение + `status === "approved"` + `grant_payload_b64 !== null` + `reported_at === null` + `now < grant_expires_at` → вернуть **тот же** `{ status: "approved", requestId, grant: { payloadB64, sigB64 }, timeoutMs, grantExpiresAt }` (без нового `jti`);
      - совпадение, но grant уже истёк/стёрт/использован → `sudo_expired { reason: "grant_expired", requestId }` (не минтить второй `jti`!).
    - Иначе (новый запрос в v1 `always`):
      - `requestId = params.requestId ?? "sr_" + crypto.randomUUID()` (при коллизии PK — перегенерация);
      - `jti = crypto.randomUUID()`, `iat = Math.floor(nowMs / 1000)`, `exp = iat + config.sudoGrantTtlSec`;
      - `envelope = deps.signer.signGrant({ v: 1, kid, alg, jti, requestId, exclaveId, hostId, callerUid, profile: params.profile ?? null, execPath, binarySha256, argv: params.args ?? [], cwd, runAsUid: 0, runAsGid: 0, timeoutMs, maxOutputBytes: SUDO_REQUEST_LIMITS.maxOutputBytes, iat, exp })`;
      - `createSudoRequest(...)` со `status: "approved"`, `decisionActor: "auto"`, `grantExpiresAt: new Date(exp * 1000).toISOString()`;
      - `deps.adminEvents.broadcast({ type: "sudo.resolved", id: requestId, status: "approved" })`; `deps.expiry?.arm()`;
      - вернуть `{ status: "approved", requestId, grant: envelope, timeoutMs, grantExpiresAt }`.
  - `handleSudoStatus(deps, exclaveId, requestId)`:
    - Ищет по `(exclaveId, requestId)`; нет → `not_found`.
    - Если `grant_payload_b64 !== null` и `grant_expires_at <= now` → лениво стирает `grant_payload_b64/sig` (возвращает `grant: null`).
    - Возвращает `SudoStatusResult` (с `{ payloadB64, sigB64 }`, если `status === "approved"` и `reported_at === null` и `now < grant_expires_at`).
  - `handleSudoReport(deps, exclaveId, report)`:
    - Обновляет строку по `(exclaveId, requestId)` (и если передан `jti` — сверяет с `row.jti`), **затирает `grant_payload_b64 = NULL, grant_sig_b64 = NULL`**; нет строки → `not_found`.
  - `updateExclaveSudoPolicy(deps, exclaveId, patch, presence)`:
    - При `enabled: true` проверяет `canPostureElevate(state.posture)` (иначе `409`).
    - При `enabled: false`: затирает неистёкшие grant-блобы, переводит `pending → revoked`, пушит `Event sudo.revoke { reason: "policy_disabled", killInFlight: true }`, шлёт `exclave.updated`.
  - `revokeExclaveSudo(deps, exclaveId, killInFlight, presence)`:
    - Ставит `sudo_enabled = 0`, затирает grant-блобы, пушит `Event sudo.revoke { reason: "operator_revoked", killInFlight }`, шлёт `exclave.updated`.
  - `onExclaveRevoked(deps, exclaveId)`: каскадный хук при `4403` — затирает grant-блобы и переводит `pending → revoked`.
  - `getSudoRotationStatus(db, config, expectKid)`: проверяет все не-отозванные эксклавы с `sudo_enabled = 1`: свежесть (`now - last_seen_at <= rotationWindowMs`) + `posture.executor.pinnedGrantKids.includes(expectKid)`.
- **`expiry.ts`:** порт `ExpiryCoordinator` из `5b0672f` + новая ветка `scrubExpiredGrants(db, now)` по `MIN(grant_expires_at) WHERE grant_payload_b64 IS NOT NULL` (один `setTimeout.unref()`, ноль фоновых запросов на простаивающем сервере).
- **`ops.ts`:** `createSudoOpsHandler(deps)` для `sudo.request`, `sudo.status`, `sudo.report` (rate-limit НЕ внутри — единый в `composeExclaveOps`).
- **`routes.ts`:**
  - `PATCH /api/exclaves/:id/sudo`
  - `POST /api/exclaves/:id/sudo/revoke`
  - `GET /api/sudo/requests`
  - `GET /api/sudo/signing-keys`
  - `GET /api/sudo/rotation-status`
- **`index.ts`:** публичный barrel фичи.

### 2.5. Композиция в `server/src/app.ts` и `core/ops.ts`

- **`server/src/core/ops.ts`:** добавить `composeExclaveOps(handlers: ExclaveOpsHandler[], config: ServerConfig): ExclaveOpsHandler` — единое скользящее окно `rateGate` (`opsLimit / opsWindowMs`) до роутинга по `method`, объединённый `describe().capabilities`, проброс `oversize`. Из `server/src/features/vault/ops.ts:370-380` вынести `rateGate` в `composeExclaveOps` (или оставить опцию `skipRateGate` при композиции, чтобы unit-тесты `createVaultOpsHandler` напрямую не сломались).
- **`server/src/app.ts`:**
  - `const sudoSigner = ensureSudoSigningKeys(config);`
  - `const sudoExpiry = new ExpiryCoordinator(...)`; `sudoExpiry.arm()` на старте, `sudoExpiry.stop()` в `stopMuzzleServer`.
  - В `logPruneTimer` (`:408`) добавить `pruneSudoRequests(db)`.
  - Прокинуть `resolveSudoEnabled: (exclaveId) => isExclaveSudoReady(db, exclaveId)` в `ExclaveTcpTransport` (Фаза 0).
  - Подключить `composeExclaveOps([vaultOps, sudoOps], config)` вместо голого `vaultOps`.
  - Подключить `onExclaveRevoked` в `POST /api/exclaves/:id/revoke` (или колбэк из `exclaves/routes.ts` / `hub.revokeExclave`).
  - Зарегистрировать `registerSudoRoutes(router, ...)`.

### 2.6. Матрица кодов ошибок и `retryable` (`ports-v2.ts:70-77`)

| Код ошибки         | Когда возникает                                                                                      | `retryable` | Закрывает сокет? |
| ------------------ | ---------------------------------------------------------------------------------------------------- | ----------- | ---------------- |
| `bad_request`      | невалидная схема params, `basename(execPath) !== command`, `callerUid === 0`, `idempotency_mismatch` | `false`     | нет              |
| `not_found`        | неизвестный `requestId` (или чужой `exclaveId`) в `sudo.status` / `sudo.report`                      | `false`     | нет              |
| `sudo_unavailable` | нет `posture`, `os !== "linux"`, `executor.available === false`                                      | `false`     | нет              |
| `sudo_disabled`    | `sudo_enabled = 0` (или `lease_expired` в TODO)                                                      | `false`     | нет              |
| `bin_not_allowed`  | `command` не в `sudo_allowed_bins` (пустой список = deny-all)                                        | `false`     | нет              |
| `sudo_expired`     | повторный `sudo.request` по уже истёкшему/потраченному `idempotencyKey`                              | `false`     | нет              |
| `rate_limited`     | исчерпано общее скользящее окно `opsLimit / opsWindowMs`                                             | `true`      | нет              |
| `overloaded`       | переполнена очередь `opQueue` в `HubServer` (`packages/tunnel/src/hub.ts:670`)                       | `true`      | нет              |
| `busy`             | зарезервирован под async cap                                                                         | `true`      | нет              |
| `server_error`     | `scope_corrupt` (`sudo_allowed_bins` битый JSON) или внутренний сбой                                 | `true`      | нет              |

Close-коды — исключительно из `packages/wire/src/close.ts:12-24` (`4403`, `4409 { retryAfterMs }`, `1002`, `1009`, `1011`).

---

## 3. Порядок маленьких шагов с зелёными чекпоинтами

### Шаг 1.1 — Контракт `@muzzle/protocol` (`sudo.ts`, `vocabulary.ts`, `admin.ts`)

- Создать `packages/protocol/src/sudo.ts`, прописать `"./sudo"` в `packages/protocol/package.json`.
- Расширить `OPS_METHOD_NAMES` (`vocabulary.ts:45`) и `AdminEvent` / `ExclaveRecord.sudo?` (`admin.ts`).
- Добавить unit-тесты на `isValidPosture`, `canPostureElevate` (Linux vs macOS/Windows, `callerUid=0`), `isExclaveSudoState`, `isSudoRequestRecord` в `packages/protocol/src/index.test.ts`.
- **Чекпоинт 1.1:** `bun test packages/protocol && bun run typecheck` _(обновить assertions на список `OPS_METHOD_NAMES` в `server/test/contract.test.ts`, если оно проверяет точный список)_.

### Шаг 1.2 — Миграция БД (`server/src/core/db.ts`) + `ExclaveRow` + `ServerConfig`

- Добавить `sudo_enabled`, `sudo_policy`, `sudo_allowed_bins`, `sudo_lease_expires_at` в `exclaves` + `migrateExclavesSudoColumns(db)`.
- Добавить таблицу `sudo_requests` и 4 индекса в `SCHEMA`.
- Добавить поля `sudo_*` в `server/src/features/exclaves/{types,repository,service}.ts` и опциональную проекцию `sudo` в `toExclaveRecord` (через `@muzzle/protocol/sudo`, без импорта `features/sudo`).
- Добавить `MUZZLE_SUDO_*` поля в `server/src/core/config.ts`.
- **Тесты:** `server/test/db-migration.test.ts` (миграция старой БД, дефолты `sudo_enabled=0, sudo_policy='always', sudo_allowed_bins='[]'`, `UNIQUE(jti)`, частичный `UNIQUE(exclave_id, idempotency_key)`, `CHECK(caller_uid > 0)`), `server/test/config.test.ts`.
- **Чекпоинт 1.2:** `bun test server/test/db-migration.test.ts server/test/config.test.ts server/test/architecture.test.ts`.

### Шаг 1.3 — Подпись грантов (`server/src/features/sudo/signing.ts`)

- Реализовать `ensureSudoSigningKeys`, `signGrant`, `verifyGrantSignature`, поддержку `ed25519` (дефолт), опционального `ml-dsa-65` и staged-ключа (`NextPath`).
- **Тесты (`server/src/features/sudo/signing.test.ts`):** генерация и персист `0600`/`0644`, повторная загрузка с тем же `kid`, abort на half-pair / битом PEM / mismatch SPKI, подпись + верификация, tamper в `payloadB64` или `sigB64` → `null`, ротация multi-key (staged + active).
- **Чекпоинт 1.3:** `bun test server/src/features/sudo/signing.test.ts && bun run typecheck`.

### Шаг 1.4 — Репозиторий, валидация, доменный сервис и `ExpiryCoordinator`

- Создать `server/src/features/sudo/{types,validation,repository,service,expiry}.ts`.
- Реализовать `handleSudoRequest` (auto-approve + one-shot grant + idempotency), `handleSudoStatus` (тот же grant до expiry), `handleSudoReport` (аудит + затирание grant-блоба), `updateExclaveSudoPolicy`, `revokeExclaveSudo`, `onExclaveRevoked`, `getSudoRotationStatus`, `ExpiryCoordinator` (с `scrubExpiredGrants`).
- **Тесты:** `server/src/features/sudo/service.test.ts` и `expiry.test.ts` — все ветки гейта (no_posture, macOS/win32 unsupported_os, disabled, bin_not_allowed, scope_corrupt, `"*"`, `basename(execPath) !== command`), idempotency replay vs mismatch vs expired, `sudo.status` до/после `sudo.report` и после `grant_expires_at`, `ExpiryCoordinator` затирает `grant_payload_b64`/`sig` субсекундно, `rotation-status` gate.
- **Чекпоинт 1.4:** `bun test server/src/features/sudo && bun test server/test/architecture.test.ts`.

### Шаг 1.5 — `ops.ts`, `composeExclaveOps`, `routes.ts` и интеграция в `app.ts`

- Создать `server/src/features/sudo/{ops,routes,index}.ts`.
- Добавить `composeExclaveOps` в `server/src/core/ops.ts` (единый `rateGate`), подключить в `server/src/app.ts` вместе с `sudoSigner`, `sudoExpiry`, `pruneSudoRequests`, `resolveSudoEnabled`, `onExclaveRevoked`, `registerSudoRoutes`.
- Проверить `RETRYABLE_OP_ERRORS` в `server/src/features/hub/ports-v2.ts:70-77` (все sudo-коды домена — `retryable: false`; `rate_limited`/`server_error`/`busy` — `true`).
- **Тесты (`server/test/sudo.test.ts`):** end-to-end через `startMuzzleServer` + `connectExclave`:
  - `Attest.posture` (Linux executor) → `PATCH enabled=true` → реконнект → `Ready.sudoEnabled === true`;
  - macOS posture → `PATCH enabled=true` → `409`, `Ready.sudoEnabled === false`;
  - `sudo.request` → валидная Ed25519 подпись в `OpResult`, запись в `sudo_requests` и `ops_log`;
  - повторный `sudo.request` с тем же `idempotencyKey` возвращает **тот же `jti`**; другой `argv` с тем же `idempotencyKey` → `bad_request`;
  - `sudo.status` отдаёт тот же grant до expiry, а после `sudo.report` → `grant: null, reported: true`, колонки в SQLite = `NULL`;
  - `POST /api/exclaves/:id/sudo/revoke` → клиент получает `Event sudo.revoke` + авто-`EventAck`, `sudo_enabled` становится `0`, следующий `sudo.request` → `sudo_disabled`;
  - `POST /api/exclaves/:id/revoke` (`4403`) затирает неиспользованные grant-блобы;
  - общий rate-limit: `secrets.*` + `sudo.*` делят одно окно `opsLimit / opsWindowMs`;
  - `GET /api/sudo/signing-keys` + `GET /api/sudo/rotation-status?kid=…`;
  - `PATCH policy: "approve"` или `"lease"` → `422` в v1;
  - CSRF Origin-guard на мутациях `/api/exclaves/:id/sudo*` → `403`.
- **Чекпоинт 1.5:** `bun test server/test/sudo.test.ts server/test/architecture.test.ts && bun run typecheck`.

### Шаг 1.6 — Исполняемая контрактная матрица `server/test/contract/sudo-v2.json`

- Создать `server/test/contract/sudo-v2.json` и подключить прогон в `server/test/contract.test.ts` (независимые векторы для `sudo.request`, `sudo.status`, `sudo.report`, кодов ошибок, `retryable`, `overloaded`/rate-limit, `socketAlive: true` на всех op-ошибках).
- **Чекпоинт 1.6:** `bun test server/test/contract.test.ts`.

### Шаг 1.7 — Полная верификация Фазы 1

- Прогнать `bun run verify` (`biome check` → `typecheck` → `coverage:check` → `bench:server` → `e2e`).

---

## 4. Критерии приёмки Фазы 1

1. **Безопасность и дефолты:** для всех новых и мигрированных эксклавов `sudo_enabled = 0`, `sudo_allowed_bins = '[]'` (deny-all), `Ready.sudoEnabled = false` пока оператор явно не включил sudo на Linux-хосте с валидной `posture`.
2. **One-shot и криптография:** каждый одобренный `sudo.request` возвращает Ed25519-подписанный `SudoGrantEnvelope` в `OpResult` (никогда в `Event`), привязанный к `(exclaveId, hostId, callerUid, execPath, binarySha256, argv, cwd, jti, iat, exp)`. Повтор по `idempotencyKey` и `sudo.status` не минтят новый `jti`. После `sudo.report` и после `grant_expires_at` grant-блобы в БД затёрты (`NULL`).
3. **Ротация ключей:** `GET /api/sudo/signing-keys` и `GET /api/sudo/rotation-status?kid=…` поддерживают 2-шаговую ротацию по `pinnedGrantKids` из `Attest.posture`; битый/половинный ключ рвёт старт сервера.
4. **Аудит и отзыв:** каждый `sudo.request`/`sudo.status`/`sudo.report` попадает в `ops_log` и `sudo_requests`; `POST .../sudo/revoke` и `PATCH enabled=false` доставляют `Event sudo.revoke` и мгновенно блокируют новые гранты; `revokeExclave` (`4403`) каскадно чистит гранты.
5. **Единый rate-limit и ошибки:** `secrets.*` и `sudo.*` делят одно окно; каждый `ErrorMessage` несёт корректный `retryable`; close-коды не выходят за `packages/wire/src/close.ts:12-24`.
6. **Границы и совместимость:** `server/test/architecture.test.ts` — 0 нарушений; старые `clients/basic` без sudo-тулов проходят `bench:server` и `e2e` без изменений; весь `bun run verify` зелёный.
