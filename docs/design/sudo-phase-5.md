# Sudo Gate v2 — План Фазы 5 (E2E, Root VM/CI, Cutover, Пилот и Rollback)

> **Status: РЕАЛИЗОВАНО (автоматизированное ядро).** `e2e/sudo.e2e.ts` покрывает A1 и root-цикл B (полный auto-approve, audit-scrub, replay, policy/binary, restart-replay, refused UID, 422, revoke + concurrency). Root-сценарии идут через настоящий скомпилированный `muzzle-execd` под `sudo -n` и скипаются без sudo; `MUZZLE_E2E_REQUIRE_ROOT=1` в release-gate превращает этот skip в падение. Остаются ручными: A4 (`sudo.status` recovery после обрыва), A6 (2-шаговая ротация ключа), B3 (битые права policy на диске), B4 (`systemd-run --scope` kill) — они покрыты unit/smoke-тестами и `scripts/smoke-execd-root.sh`. Нормативный транспортный контракт — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

**База:** `main@6ba1e13` + Фазы 0–4 (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Цель Фазы 5:** доказать сквозную корректность и безопасность v1 (Variant 4 + auto-approve, Linux-only), задать обязательный root-gate в Linux VM/CI, выкатить с безопасным дефолтом `sudo_enabled = 0`, провести узкий пилот и зафиксировать многоуровневый rollback.

---

## 0. Аудит-инварианты, проверяемые в Фазе 5

1. **Один exclave = один агент = одна admitted mTLS-сессия:** дубликат `clients/basic` получает `4409 session_conflict { retryAfterMs }`; close-коды строго из `packages/wire/src/close.ts:12-24`; мультиплексор не участвует.
2. **Grant только в `OpResult` (128 KiB), `Event` только nudge (8 KiB):** e2e проверяет, что `sudo.request` и `sudo.status` возвращают `{ grant: { payloadB64, sigB64 } }` в `OpResult`, а `Event sudo.revoke` переносит только `{ reason, killInFlight }`.
3. **Никаких тестовых бэкдоров в продакшн-бинаре `muzzle-execd`:** скомпилированный `muzzle-execd` **не имеет** флага `--allow-non-root`. Для non-root CI-уровня e2e запускает `startExecdServer` in-process из `clients/execd/src/server.ts` с DI-инъекцией `PeerCredReader`; для root-уровня запускается **настоящий скомпилированный бинарь `muzzle-execd`** под настоящим `root`.
4. **v1 auto-approve (`always`), Linux-only, `sudo_enabled = 0` по умолчанию:** все e2e-сценарии проверяют v1 без `approve`/`lease`/step-up; `TODO`-сценарии явно помечены на будущее.

---

## 1. Файлы и структура E2E (`e2e/`)

- **`e2e/helpers/execd.ts`** (новый хелпер):
  - `rootAvailable()` — гейт root-уровня: `process.platform === "linux"` +
    существующий `/run/systemd/system` + `sudo -n true`. Root-профили
    (`runAsUid: 0`) отказывают без systemd scope
    (`requireSystemdScopeForRoot`), поэтому хост без настоящего systemd
    скипает suite, а не роняет его.
  - `RootExecd` (Linux root VM/CI): `RootExecd.start(...)` берёт
    `dist/muzzle-execd` (собирает `bun run build:execd`, если бинаря нет),
    раскладывает реальные `0644 root:root` конфиги и `0700` state-каталог с
    `jti.db`, ставит `socketGroup` на группу тест-пользователя (демон чвоунит
    сокет) и запускает скомпилированный `muzzle-execd` как root через
    `sudo -n`; `restart()` перезапускает тот же каталог — jti-защита должна
    пережить рестарт. Тестовых бэкдоров в бинаре нет: тест-процесс только
    оркестрирует файлы и процесс.
  - `readServerSigningKey` / `signTestGrant` — гранты подписываются настоящим
    ключом Hub, теми же байтами, что и `server/.../signing.ts`.
- **`e2e/sudo.e2e.ts`** (новый файл, переписанная матрица из `5b0672f/e2e/sudo.e2e.ts` под Variant 4).
- **`package.json:34`:** расширить `"test:e2e": "bun test ./e2e/binary.e2e.ts ./e2e/sudo.e2e.ts"` (входит в `bun run verify`).

---

## 2. Двухуровневая матрица E2E-сценариев

### Уровень A — Всегда исполняется в `bun run test:e2e` и CI (без root)

1. **A1. Unprivileged / без `muzzle-execd` (обратная совместимость):**
   - Скомпилированный `clients/basic` без запущенного `muzzle-execd` подключается к реальному `server/`.
   - `Attest.posture` фиксирует `executor.available === false`; `Ready.sudoEnabled === false`.
   - `PATCH /api/exclaves/:id/sudo { enabled: true }` → `409 Conflict`.
   - Вызов MCP `sudo_exec` (на Linux) → `sudo_disabled`/`execd_unavailable`; на macOS `tools/list` вообще не содержит `sudo_exec`.
   - `list_secrets`, `get_plain_secret`, `inject_secret` работают без регрессии.
2. **A2. Полный цикл v1 auto-approve (`RootExecd` + реальный `server/` + скомпилированный `clients/basic`):**
   - `clients/basic` с `MUZZLE_EXECD_SOCKET` → `Attest.posture` сообщает `hostId`, `policyHash`, `pinnedGrantKids`, `callerUid`.
   - При `sudo_enabled = 0` → `sudo_exec` отклоняется (`sudo_disabled`).
   - Оператор включает `PATCH /api/exclaves/:id/sudo { enabled: true, allowedBins: ["echo", "sleep"] }` → после реконнекта `Ready.sudoEnabled === true`.
   - `sudo_exec { command: "echo", args: ["ok"], reason: "smoke" }` → `prepare` → `OP sudo.request` (подписанный Ed25519 grant в `OpResult`) → `exec` → `OP sudo.report` → ответ агенту `{ exitCode: 0, stdout: "ok\n" }`.
   - Проверка БД: запись в `ops_log` и `sudo_requests` (`status = 'approved'`, `decision_actor = 'auto'`, `exit_code = 0`, `output_sha256 != null`, **`grant_payload_b64 IS NULL`**, **`grant_sig_b64 IS NULL`**).
3. **A3. Безопасность грантов (replay + подмена файла + `policy_denied`):**
   - **Replay:** перехваченный `{ payloadB64, sigB64 }` подаётся напрямую в UDS второй раз → `grant_replayed` (в т.ч. после рестарта `jti.db`).
   - **Подмена бинаря между `prepare` и `exec`:** копия тестового скрипта/бинаря меняется между шагами → `binary_changed`, запуск не происходит.
   - **Потолок локальной политики:** сервер разрешил `allowedBins: ["*"]`, но локальный `sudo-policy.json` запрещает аргумент → `prepare`/`exec` отказывают (`policy_denied`).
   - **Недопустимый режим в v1:** `PATCH { policy: "approve" }` и `{ policy: "lease" }` → `422`.
4. **A4. `reconnect + sudo.status` recovery (без повторного `jti`):**
   - Симулировать обрыв соединения после сохранения `sudo.request` на сервере (до доставки `OpResult`).
   - После реконнекта `clients/basic` забирает **тот же** grant (`jti` совпадает!) через `OP sudo.status { requestId }` и завершает `exec` + `sudo.report`.
5. **A5. `revoke { killInFlight: true }`, `notifications/cancelled` и конкурентность MCP:**
   - Запустить долгий `sudo_exec` (дерево с внучатым `sleep`), параллельно вызвать `get_plain_secret` и `ping` → секреты и `ping` отвечают мгновенно (Фаза 0 не блокирует).
   - Вызвать `POST /api/exclaves/:id/sudo/revoke { killInFlight: true }` → приходит `Event sudo.revoke`, `EventAck` уходит inline, внучатый `sleep` убит (PGID), `sudo_enabled` стал `0`.
   - Отдельный тест: `notifications/cancelled` по MCP отменяет активный `sudo_exec` через `execd.cancel(jti)`.
6. **A6. 2-шаговая ротация ключа подписи грантов (`SIGHUP`):**
   - Сервер стартует с `active = kid_old` и `staged = kid_new`.
   - `GET /api/sudo/rotation-status?kid=<kid_new>` → `safeToRotate: false`.
   - Обновить `grant-keys.json` (`[kid_old, kid_new]`), послать `SIGHUP` / reload, переподключить `clients/basic` → `rotation-status?kid=<kid_new>` → `safeToRotate: true`.
   - Переключить активный ключ сервера на `kid_new` → `sudo_exec` продолжает работать без пересборки `clients/basic`.

### Уровень B — Real-root Linux VM / Privileged CI (обязательный pre-release gate)

Запускается с настоящим скомпилированным `muzzle-execd` под `root` (`rootAvailable() ? describe : describe.skip` в обычной среде, **обязателен без skip** в выделенной Linux/systemd VM или GitHub Actions Linux runner с `sudo` перед релизом):

1. **B1. Реальный `SO_PEERCRED`:** подключение от UID, который входит в группу
   `muzzle-sudo` (проходит файловые права на `0750`/`0660`), но отсутствует в
   `allowedUids` → немедленный отказ `peer_unauthorized` + запись в `journald`.
   Отдельный тест: `nobody`/чужой UID без группы не может даже traverse `0750`
   runtime dir — это file-permission слой, а не `SO_PEERCRED`.
2. **B2. Реальный root-запуск с чистым окружением:** команда под `euid === 0` выполняется с чистым `PATH`/`HOME`, без переменных агента и сервера; `outputSha256` совпадает; в `journald` есть структурированная JSON-запись аудита без сырого `stdout`.
3. **B3. Права файлов fail-closed:** `chmod 0666 /etc/muzzle/sudo-policy.json` + `SIGHUP` → немедленный `deny-all` (`policy_unavailable`); попытка исполнить бинарь, принадлежащий не-root или `0777` → `binary_unsafe`.
4. **B4. Реальный cgroup v2 (`systemd-run --scope`) kill:** `revoke { killInFlight: true }` и `timeoutMs` гарантированно убивают внучатый процесс, ушедший в фон (`setsid` / double-fork).
5. **B5. `jti` replay через `systemctl restart muzzle-execd`:** повторная подача использованного гранта после перезапуска демона → `grant_replayed`.

---

## 3. Порядок шагов с зелёными чекпоинтами

- **Шаг 5.1:** реализовать `e2e/helpers/execd.ts` (`rootAvailable()` + `RootExecd`) и Уровень A (`A1`–`A6`) в `e2e/sudo.e2e.ts`.
  - **Чекпоинт 5.1:** `bun test ./e2e/sudo.e2e.ts` (Уровень A зелёный, Уровень B корректно skipped без root).
- **Шаг 5.2:** добавить Уровень B (`B1`–`B5`) и прогнать его в Linux VM / systemd-контейнере с реальным `root`.
  - **Чекпоинт 5.2:** 100% pass `A1`–`A6` + `B1`–`B5` на Linux с `systemd`.
- **Шаг 5.3:** подключить `e2e/sudo.e2e.ts` в `package.json:34` (`test:e2e`) и прогнать полный `bun run verify`.
  - **Чекпоинт 5.3:** `bun run verify` (biome check → typecheck → test:coverage → coverage:check → bench:server → test:e2e) — 0 ошибок.

---

## 4. Cutover, Пилот и Rollback

### 4.1. Cutover Gate (критерии выкладки v1)

1. `bun run verify` зелёный, `server/test/architecture.test.ts` — 0 нарушений.
2. Пройден Уровень B (`B1`–`B5`) на реальной Linux/systemd машине с скомпилированным `muzzle-execd`.
3. Все P0-пункты аудита 2026-12 актуальны (отчёты `docs/audit/` удалены — история в git); результат спайка `fexecve`/`execveat` (Фаза 2) зафиксирован в TODO.
4. Дефолты при деплое **строго fail-closed:** `sudo_enabled = 0`, `sudo_policy = 'always'`, `sudo_allowed_bins = '[]'` для всех существующих и новых эксклавов. Существующие бинари `clients/basic` продолжают работать без пересборки (миграции и протокол аддитивны).

### 4.2. План узкого пилота (1 хост, 1 эксклав)

1. Обновить Hub (`server/` + `web/dist`), убедиться, что `GET /api/sudo/signing-keys` отдаёт активный Ed25519 `kid`, а существующий флот эксклавов переподключился без `4402`/`4409`.
2. Установить `muzzle-execd` на **один** Linux-хост, положить `/etc/muzzle/{executor,grant-keys,sudo-policy}.json` (`0644 root:root`) с **предельно узким профилем** — например, только `systemctl status|restart -- <один-сервис>`. **Не включать `apt`, `docker`, пакетные менеджеры и широкие флаги в пилоте v1** (до внедрения `approve`/step-up и `fexecve`-hardening).
3. Пересобрать и выкатить `clients/basic` только для пилотного эксклава. Проверить в Web UI (`ExclaveDetailDialog`), что posture badge зелёный и `pinnedGrantKids` совпадает с `active.kid`.
4. Задать `allowedBins = ["systemctl"]`, включить галку **«Allow sudo»**.
5. Прогнать контрольный вызов агентом, проверить три независимых следа: `LogsPage` (`ops_log`), `GET /api/sudo/requests` (`grant_payload_b64 = NULL` после `sudo.report`), и `journalctl -u muzzle-execd`.

### 4.3. Многоуровневый Rollback (мгновенный, без потери данных)

| Уровень                                                        | Действие                                                                                                  | Время эффекта | Что происходит                                                                                                                                                                         |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1. Per-exclave (Web UI / API)**                              | `POST /api/exclaves/:id/sudo/revoke { killInFlight: true }` (кнопка `Revoke & Kill`)                      | < 1 s         | `sudo_enabled = 0`, гранты в БД стёрты, `Event sudo.revoke` отправлен, активный процесс убит                                                                                           |
| **2. Хостовый (даже при недоступном/скомпрометированном Hub)** | `systemctl stop muzzle-execd` **или** `{"v":1,"profiles":[]}` в `/etc/muzzle/sudo-policy.json` + `SIGHUP` | мгновенно     | Удаляется `/run/muzzle/exec.sock` и убиваются cgroups, либо executor уходит в `deny-all`; `clients/basic` продолжает работать для секретов                                             |
| **3. Откат ключа подписи**                                     | Удалить скомпрометированный `kid` из `/etc/muzzle/grant-keys.json` + `SIGHUP`                             | мгновенно     | Любой ранее выданный grant этим ключом отвергается с `grant_invalid_signature`                                                                                                         |
| **4. Откат сервера**                                           | Запустить предыдущий образ `server/` (v2-ветки)                                                           | 1 рестарт     | Миграции БД строго аддитивны (существующие таблицы `secrets`/`exclaves`/`sessions`/`ops_log` не ломаются); клиенты видят `Ready.sudoEnabled = false` и продолжают работать с секретами |
| **5. Полный kill эксклава**                                    | `POST /api/exclaves/:id/revoke`                                                                           | < 1 s         | Закрытие mTLS кодом `4403 revoked` + каскадная очистка грантов                                                                                                                         |

### 4.4. Критерии выхода из пилота (дорожная карта v2)

Расширение пилота на `apt` или весь флот открывается **только после** закрытия TODO из `docs/design/sudo-gate.md` §6:

1. `fexecve` / `execveat(AT_EMPTY_PATH)` hardening в `clients/execd/src/runner.ts` (устранение остаточного TOCTOU-окна).
2. Интерактивные режимы `approve` / `lease` + `ApprovalsPage` + step-up аутентификация (свежесть сессии + повторный пароль / WebAuthn) + внешние каналы подтверждения.
3. _(При необходимости жёсткого удалённого kill и неподдельного отчёта)_ узкий Teleport-style control-канал `muzzle-execd → Hub` (без переноса mTLS-ключей агентов).
