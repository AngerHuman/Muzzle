# Sudo Gate v2 — План Фазы 4 (Web Console `web/` — минимальный v1)

> **Planning synthesis (2026-12-12):** два независимых планировщика (Antigravity + Vibe Mistral) сверили этот план с кодом Фаз 1–3. Итоговые решения, обязательные к реализации:
> - **Posture не пушится по WS** (`updateExclavePosture` пишет только в БД): показывать `Posture as of …` и кнопку Refresh (`resync` / REST list), иначе бейдж stale после re-attest.
> - **`sudo.requested` в v1 не рассылается** (есть только `sudo.resolved` при idempotent replay): UI не строит на них состояние; `notify` pass-through, аудит — Logs.
> - **410 на sudo-REST не существует**: обрабатывать 400/404/409/422/500 + network, 401 — глобально.
> - `GET /api/sudo/signing-keys` → `{ active, staged: … | null, grantKeysJson }`; `grant-keys.json` брать готовым `grantKeysJson`, не собирать вручную.
> - `isExclaveRecord`: невалидный `sudo` не должен ронять всю строку — UI падает на `LEGACY_SUDO` (guard в секции).
> - `Revoke & Kill` — с `ConfirmDialog` (не step-up), `pushed:false` показывать честно.
> - `rotation-status` UI и `/api/sudo/requests` UI — НЕ в v1 (Phase 5).
> - Мутации гейта — только server-confirmed; после PATCH применять `record.sudo` через `patchSudo`, не полный `upsert` (H29).
> - Posture-состояния: active / Linux no-executor / Linux executor-not-ready / macOS-Windows unsupported / legacy null / revoked.

> **Status (на базе `main@6ba1e13`):** в Web Console sudo UI **не реализован**. В `main@6ba1e13` `ExclaveDetailDialog.tsx` показывает только присутствие, метаданные и историю сессий, `AdminLiveProvider` (`web/src/shared/admin-live.tsx:135-156`) не обрабатывает `exclave.updated` и не имеет `patchSudo`, а `web/src/api.ts` не содержит `/api/sudo/*` вызовов. Этот документ описывает **план Фазы 4**, выполняемой **после Фаз 0 и 1** (и параллельно или после Фаз 2–3). Нормативный транспортный контракт — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

**База:** `main@6ba1e13` + Фазы 0–1 (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Границы Фазы 4:** только `web/` (плюс чтение `@muzzle/protocol/sudo` и `@muzzle/protocol/daemon-unit`). Никаких `ApprovalsPage`, `approve`/`lease` UI, lease-таймеров, step-up диалогов и `launchd`-сниппетов в v1.

---

## 0. Скоуп v1 vs TODO в Web Console

### Входит в v1

- Секция **`SudoGateSection`** внутри `ExclaveDetailDialog.tsx` (`web/src/components/ExclaveDetailDialog.tsx:235`, между баннером конфликтов и `Session history`):
  1. **Posture badge:**
     - `Linux · muzzle-execd (host=…, uid=…, policy=…, kids=…)` (зелёный `active`) — когда `canPostureElevate(posture) === true`;
     - `Linux · no executor detected` (`warn`) — `os === "linux"`, `executor.available === false`;
     - `macOS / Windows (unsupported in v1)` (`offline`) — `os === "darwin" | "win32"`;
     - `No posture reported (legacy binary)` (`offline`) — `posture === null`.
  2. **Галка «Allow sudo» (`enabled`):** выключена по умолчанию (`sudo_enabled = 0`), заблокирована при `!canPostureElevate(posture)` или `exclave.status === "revoked"`. Явная подпись v1-режима: _«Auto-approve (always): every call is signed by Hub, audited in Logs, and capped by `/etc/muzzle/sudo-policy.json` on the host.»_
  3. **Поле `allowedBins` (серверный fail-fast allowlist):**
     - пустой список → предупреждение `Empty = deny all`;
     - `"*"` → предупреждение `Allow all binaries (still capped by host sudo-policy.json)`;
     - сохранение по blur / Enter / кнопке Save с защитой от потери фокуса и H19-правилом (`lastSyncedBins` обновляется только после подтверждения сервера).
  4. **Кнопка `Revoke & Kill` (`POST /api/exclaves/:id/sudo/revoke { killInFlight: true }`):** активна при `enabled === true`, без step-up (отзыв всегда мгновенный).
  5. **Сниппеты установки `muzzle-execd` (для Linux):**
     - показываются при `!canPostureElevate(posture)` и доступны под сворачиваемым блоком «Host setup» при активном executor'е;
     - подгружают публичный ключ(и) Hub'а из `GET /api/sudo/signing-keys`:
       - `/etc/systemd/system/muzzle-execd.service` (из `@muzzle/protocol/daemon-unit`),
       - `/etc/muzzle/grant-keys.json` (с актуальными `active` + `staged` ключами),
       - пример `/etc/muzzle/executor.json` и узкого `/etc/muzzle/sudo-policy.json`,
       - кнопка `Copy` с fallback без `navigator.clipboard`.
- **Admin Live (`AdminLiveProvider`):** обработка `exclave.updated` и узкий апдейтер `patchSudo(exclaveId, patch)` (паттерн H29 из `5b0672f`: мутация sudo-секции не перезаписывает свежие WS-поля `connected`/`lastSeenAt`/`conflictCount`).
- **Logs (`LogsPage.tsx`):** фильтр `method` автоматически подхватывает `sudo.request`, `sudo.status`, `sudo.report` из `OPS_METHOD_NAMES` (`packages/protocol/src/vocabulary.ts:45`).

### Остаётся в TODO (не делаем в Фазе 4)

- [ ] Селектор `policy` (`approve` / `lease`), кнопки `Grant 15m / 1h / 4h`, таймер обратного отсчёта lease.
- [ ] Страница `/approvals` (`ApprovalsPage.tsx`), бейдж pending-счётчика в `Sidebar`, по-токенный рендер `argv` + недоверенный блок `reason`.
- [ ] Step-up диалог (повторный пароль / WebAuthn) на `Approve`/`Grant`.
- [ ] Переключатель `systemd` / `launchd` (macOS — TODO).

---

## 1. File-by-file план изменений в `web/`

### 1.1. `web/src/shared/types.ts` (+ `types.test.ts`)

- Реэкспортировать типы и guard'ы из `@muzzle/protocol/sudo`: `ExclavePosture`, `ExclaveSudoState`, `SudoPolicy`, `SudoRequestRecord`, `isExclaveSudoState`, `isSudoRequestRecord`, `canPostureElevate`.
- Константа `LEGACY_SUDO: ExclaveSudoState = { enabled: false, policy: "always", allowedBins: [], leaseExpiresAt: null, posture: null, lastPostureAt: null }`.
- В `isExclaveRecord` проверять опциональное поле `sudo`: если присутствует — обязано проходить `isExclaveSudoState` (половинчатый/битый `sudo`-объект отбрасывается целиком).
- Типы REST-ответов `SudoSigningKeysResponse` (`{ active, staged?, grantKeysJson }`) и `SudoRotationStatusResponse`.

### 1.2. `web/src/shared/admin-live.tsx` (+ `admin-live.test.tsx`)

- В `AdminLive` (`web/src/shared/admin-live.tsx:24-46`) добавить:

  ```ts
  /** Narrow functional update of `exclave.sudo` (H29): never clobbers live WS presence fields. */
  patchSudo(exclaveId: string, patch: Partial<ExclaveSudoState>): void;
  ```
- В `switch (event.type)` (`:136-155`) при `phaseRef.current === "live"`:
  - Добавить `case "exclave.updated":` → `if (isExclaveRecord(event.exclave)) setExclaves((current) => mergeExclave(current, event.exclave));`
  - `sudo.requested` / `sudo.resolved` пробрасываются в `notify(event)` без мутации `exclaves`.
- Реализовать `patchSudo` через функциональный `setExclaves((current) => ...)` (обновляет только `item.sudo = { ...(item.sudo ?? LEGACY_SUDO), ...patch }`).

### 1.3. `web/src/api.ts` (+ `api.test.ts`)

Все запросы используют общий `request<T>()` (`credentials: "include"`, `cache: "no-store"`, `401 → UNAUTHORIZED_EVENT`, CSRF защищён Origin-guard на сервере):

- `updateExclaveSudo(id: string, patch: { enabled?: boolean; allowedBins?: string[] }): Promise<ExclaveRecord>` → `PATCH /api/exclaves/:id/sudo`
- `revokeExclaveSudo(id: string, killInFlight = true): Promise<{ revoked: true; pushed: boolean }>` → `POST /api/exclaves/:id/sudo/revoke`
- `fetchSudoSigningKeys(): Promise<SudoSigningKeysResponse>` → `GET /api/sudo/signing-keys`
- `fetchSudoRotationStatus(kid?: string): Promise<SudoRotationStatusResponse>` → `GET /api/sudo/rotation-status`

### 1.4. `web/src/components/SudoGateSection.tsx` (+ `SudoGateSection.test.tsx`)

Порт базы из `5b0672f` с удалением `policy`/`lease`/`launchd` и адаптацией под `muzzle-execd`:

- **Пропсы:** `{ exclave: ExclaveRecord }`. Никогда не подписывается на сырой WS — читает `exclave.sudo` (живой проп от `AdminLiveProvider`) и после каждой REST-мутации вызывает `live.patchSudo(exclaveId, patch)`.
- **Защита от гонок:** `busyRef` реентерабельности (повторный клик во время HTTP-запроса игнорируется до старта промиса), `binsFocused` ref (обновление по WS не перезатирает ввод оператора), `lastSyncedBins` ref (обновляется только после успешного PATCH).
- **Подгрузка ключей для сниппета:** `fetchSudoSigningKeys()` запрашивается один раз при раскрытии блока «Host setup» (или автоматически, если `!canPostureElevate`), с обработкой ошибки (если запрос упал — показывается сниппет с плейсхолдером `<paste pubPem from GET /api/sudo/signing-keys>` и предупреждением).
- **Индикатор расхождения `pinnedGrantKids`:** если `posture.executor.pinnedGrantKids` не содержит `signingKeys.active.kid`, показать явный warn-баннер _«Host executor does not pin the Hub's active signing key (`kid`): update `/etc/muzzle/grant-keys.json` and send SIGHUP.»_ — экономит часы отладки при установке и ротации!

### 1.5. `web/src/components/ExclaveDetailDialog.tsx` (+ `ExclaveDetailDialog.test.tsx`)

- Вставить `<SudoGateSection exclave={exclave} />` сразу после блока `conflicts` (`:234`) и перед `detail-sessions` (`:236`).
- Существующая логика `sessions` и `onDownload`/`onDelete` не меняется.

### 1.6. `web/src/index.css`

- Перенести только нужные CSS-классы для `SudoGateSection` (`switch`, `sudo-section`, `sudo-snippet`, `sudo-warn`) из `5b0672f`, без новых CSS-предупреждений Biome.

---

## 2. Порядок маленьких шагов с зелёными чекпоинтами

- **Шаг 4.1 — Типы, REST-клиент и `AdminLiveProvider`:**
  - Обновить `web/src/shared/types.ts`, `web/src/shared/admin-live.tsx`, `web/src/api.ts`.
  - **Чекпоинт 4.1:** `bun test web/src/shared/types.test.ts web/src/shared/admin-live.test.tsx web/src/api.test.ts && bun run typecheck`.
- **Шаг 4.2 — `SudoGateSection.tsx` + CSS:**
  - Реализовать `SudoGateSection` (posture badge, галка «Allow sudo», `allowedBins`, `Revoke & Kill`, Linux-сниппеты `muzzle-execd.service` + `grant-keys.json` + `sudo-policy.json`, warn при mismatch `kid`).
  - **Чекпоинт 4.2:** `bun test web/src/components/SudoGateSection.test.tsx`.
- **Шаг 4.3 — Подключение в `ExclaveDetailDialog.tsx` + проверка `LogsPage`:**
  - Встроить `<SudoGateSection />`, обновить `ExclaveDetailDialog.test.tsx` и проверить фильтр `sudo.*` в `LogsPage.test.tsx`.
  - **Чекпоинт 4.3:** `bun test web && bun run build:web && bun run typecheck && bun run check`.

---

## 3. Тестовая матрица и Acceptance Criteria

**Обязательные unit/component-тесты (`web/`):**

- `admin-live.test.tsx`: `exclave.updated` обновляет `exclaves` в `live`; `patchSudo` обновляет только `sudo`, не стирая свежие `connected`/`lastSeenAt`/`conflictCount`.
- `SudoGateSection.test.tsx`:
  - Все 4 состояния posture badge (Linux executor active, Linux no executor, macOS/Windows unsupported, legacy null posture).
  - Галка «Allow sudo» заблокирована при `!canPostureElevate` и при `status === "revoked"`; переключение шлёт `PATCH /api/exclaves/:id/sudo` и обновляет `live.patchSudo`.
  - `allowedBins`: `Empty = deny all`, `"*"` warning, неудачный PATCH не отравляет `lastSyncedBins`, фокус на инпуте защищает черновик от WS-перезаписи.
  - `Revoke & Kill` шлёт `POST .../sudo/revoke { killInFlight: true }` и переводит `enabled: false`.
  - Нет селектора `approve`/`lease`, нет lease-пресетов, нет `launchd`-кнопок.
  - Блок сниппетов рендерит `muzzle-execd.service` + `grant-keys.json` из `fetchSudoSigningKeys()`, показывает предупреждение при несовпадении `pinnedGrantKids` и `active.kid`.
  - Реентерабельность: двойной клик по switch/save не отправляет два параллельных HTTP-запроса.
- `LogsPage.test.tsx`: `sudo.request` / `sudo.status` / `sudo.report` доступны в фильтре методов.

**Acceptance Criteria Фазы 4:**

1. Оператор может включить/выключить «Allow sudo», настроить `allowedBins`, нажать `Revoke & Kill` и скопировать рабочие конфиги `muzzle-execd` с реальным `pubPem` Hub'а из одного диалога эксклава.
2. При деградации `/ws/admin` мутации продолжают работать через REST и не откатываются при повторном открытии диалога.
3. `bun test web`, `bun run build:web`, `bun run typecheck`, `bun run check` — зелёные, новых runtime-зависимостей нет.
