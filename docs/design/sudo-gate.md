# Sudo Gate v2 — дизайн (Variant 4: Host Root Executor + Signed One-Shot Grants)

**Статус:** реализовано в `feat/sudo-gate-v2` @ `8e3d83c` (Фазы 0–5); это
дизайн-запись shipped-поведения. Описанные ниже `approve`/`lease`, step-up,
Web Approvals и fd-exec hardening остаются TODO, а удалённые в pre-merge cleanup
заготовки (коррелятор решений и его nudge) в текущий контракт не входят.

**Связанные решения:** мультиплексор на паузе (`feat/mcp-multiplexer`). Sudo Gate **не опирается** на шаринг сессии между MCP-инстансами.

---

## 0. Решения v1 (зафиксировано)

- **Approval model:** v1 работает в режиме **auto-approve (`always`)**, но каждый
  `sudo.request` всё равно идёт через Hub (OP → SQLite → `ops_log`/audit) и
  разрешён только при `sudo_enabled=1` для exclave (UI-галка «Allow sudo»).
  `approve`/`lease`, step-up и каналы подтверждения (UI и не только) — **TODO,
  не v1**.
- **Grant delivery:** grant **не кладём в `Event`** (8 KiB). При auto-approve
  `sudo.request` сразу возвращает `{ status: "approved", grant, sig,
  timeoutMs }` в OP-результате; после реконнекта grant забирается через
  `sudo.status` poll. `Event` несёт только компактные nudge'и (`sudo.revoke`,
  `sudo.state`); отложенного решения в v1 нет. Отдельный Grant-фрейм —
  возможная оптимизация позже, не в v1.
- **fexecve/TOCTOU:** спайк делаем, но реализацию hardening'а откладываем в
  TODO вместе с каналами подтверждения. v1 может использовать
  `execve`/`Bun.spawn` после `realpath` + `sha256` с явно
  задокументированным TOCTOU-окном; `fexecve`/`execveat` — до включения sudo
  в проде.
- **macOS:** v1 — **Linux-only** (systemd, cgroup v2, `SO_PEERCRED`,
  `execveat`/`fexecve`). На macOS `posture.available=false`, sudo-тул не
  предлагается; `clients/basic` продолжает работать для секретов.

---

## 1. Архитектурные инварианты (Variant 4)

1. **Один exclave = один агент = одна admitted mTLS-сессия.** Приватный mTLS-ключ и идентичность остаются у непривилегированного `clients/basic` под UID агента. Повторный MCP-инстанс без клиентского `pool: true` получает `4409 session_conflict` ([packages/tunnel/src/hub.ts:438-442](../../packages/tunnel/src/hub.ts)) — multi-instance вне scope.
2. **Один host-level root-executor (`muzzle-execd`) на компьютер — без сети, без mTLS и без ключей агентов.**
   - Системный сервис: `systemd` на Linux (v1 — Linux-only; macOS `launchd` — отдельный поздний дизайн).
   - Слушает UDS `/run/muzzle/exec.sock` (`0660 root:muzzle-sudo`, каталог `0750 root:muzzle-sudo`), проверяет `SO_PEERCRED` (`uid`/`gid`/`pid`) ядра.
   - На хостах без sudo `clients/basic` продолжает работать как single binary без установки демона.
3. **Авторизация — подписанный Hub'ом one-shot grant**, жёстко привязанный к `(exclaveId, hostId, callerUid, execPath, binarySha256, argv, cwd, runAsUid, runAsGid, timeoutMs, maxOutputBytes, iat, exp)` + одноразовый `jti`.
4. **Локальный root-owned policy — жёсткий потолок (`/etc/muzzle/sudo-policy.json`).** Grant и политика Hub могут только **сужать**, но никогда не расширять локальный потолок. Нечитаемый/отсутствующий policy → fail-closed (`deny-all`).
5. **Отзыв/kill в v1 — best-effort в пределах `grant.exp` (≤ 60 s) и `timeoutMs`.** Hub гарантированно отменяет `pending`-запросы и прекращает выдачу новых грантов мгновенно; уже выданный grant живёт не дольше `exp`, а `EVENT sudo.revoke` доставляется в `clients/basic` (кооперативная отмена/kill в `muzzle-execd`). Прямой узкий control-канал `muzzle-execd → Hub` (Teleport-style для жёсткого remote kill и неподдельного отчёта) — отдельный апгрейд v2, не v1.

### Что меняется по сравнению с ранней версией Variant 4 и старым `5b0672f`

| Аспект                       | Старый `5b0672f` (Option 1)                             | Variant 4 (v2, этот документ)                                                                                                                                                  |
| ---------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Кто держит mTLS              | Root-демон (`clients/basic --daemon`, N на хост)        | Непривилегированный `clients/basic` (как и для секретов)                                                                                                                       |
| Root-часть на хосте          | Сам `clients/basic` под root + `--key-file` + MCP relay | Отдельный один `muzzle-execd` на хост без mTLS и без MCP                                                                                                                       |
| `Attest.posture`             | `euid === 0` самого `clients/basic` (`canElevate`)      | Результат локального `probe` к `muzzle-execd` (`hostId`, `policyHash`, `pinnedGrantKids`, `callerUid`). **Информационно/fail-fast**, не якорь доверия                          |
| Разрешение на запуск         | Бинарное «ok / решение» по mTLS                         | Криптографически подписанный **one-shot grant** + `jti` (даже при серверном `policy = "lease"` каждый запуск получает свой one-shot grant!)                                    |
| Разрешение пути / TOCTOU     | `Bun.spawn([command, ...args])` в `SudoExecTool`        | `prepare` в `muzzle-execd` (`realpath` + `sha256`) до `sudo.request`; перед запуском `open(O_RDONLY\|O_CLOEXEC\|O_NOFOLLOW)` → `fstat` → `sha256(fd)` → `fexecve(fd, ...)`     |
| Политика команд              | Только серверный `sudo_allowed_bins` (basename)         | Серверный allowlist (fail-fast) **∩** локальные root-owned профили `/etc/muzzle/sudo-policy.json` (абсолютный путь + валидация `argv`)                                         |
| `sudoAutoApprove` / `always` | `approve` auto-approved в MVP; `always` включён         | **v1: auto-approve (`always`), но каждый запрос идёт через Hub, пишется в SQLite/`ops_log` и разрешён только при `sudo_enabled=1`.** `approve`/`lease` + step-up — TODO, не v1 |

---

## 2. Сквозной поток выполнения

```text
Agent ──MCP──► clients/basic (agent UID, mTLS) ──UDS (SO_PEERCRED)──► muzzle-execd (root, offline)
                     │                                                       │
                     │ 1. UDS prepare(command, args, cwd) ──────────────────►│ policy ceiling + realpath + sha256 + hostId + callerUid
                     │ ◄── {hostId, callerUid, execPath, binarySha256, cwd} ─┤
                     │                                                       │
                     │ 2. OP sudo.request (mTLS) ──► Hub (SQLite, policy)    │
                     │                                  │                    │
                     │            [v1 auto-approve: Hub signs grant]         │
                     │            [TODO approve: pending → WS → operator]    │
                     │                                  ▼                    │
                     │ ◄── OP sudo.request/status {grant, sig} (v1)          │
                     │     EVENT sudo.revoke / sudo.state — nudge           │
                     │                                                       │
                     │ 3. UDS exec({grant, sig}) ───────────────────────────►│ verify sig, hostId, SO_PEERCRED,
                     │                                                       │ exp, jti replay DB, policy, fstat+sha256(fd),
                     │                                                       │ fexecve in cgroup/PGID + journald audit
                     │ ◄── {exitCode, signal, durationMs, stdout, stderr, outputSha256}
                     │                                                       │
                     │ 4. OP sudo.report ──► Hub (audit row + ops_log)       │
```

> **v1 auto-approve:** шаг «operator REST approve + step-up» не выполняется.
> Hub сразу подписывает one-shot grant и возвращает его в OP-результате
> `sudo.request`. Диаграмма показывает полный будущий flow с `approve`/`lease`.

**Ключевое криптографическое свойство шага 1–2:** если скомпрометированный агент солжёт в `sudo.request` (подменит `hostId`, `callerUid`, `execPath`, `binarySha256` или `argv`), Hub подпишет grant именно с этими значениями — и `muzzle-execd` на шаге 3 отвергнет его по несовпадению с реальным `SO_PEERCRED`, локальным `hostId` или `sha256(fd)` (fail-closed).

**Важно для `clients/basic`:**

- Текущий последовательный `for await` цикл в `clients/basic/src/index.ts:57-65` и плоский 10 s таймаут в `clients/basic/src/api/tcp.ts:22` несовместимы с ожиданием человека.
- `sudo.request` отвечает **мгновенно** (`{ status: "pending", requestId, expiresAt }` или `{ status: "approved", requestId, grant, sig, timeoutMs }`), не занимая `maxInflight` слот.
- Диспетчеризация `tools/call` в `clients/basic/src/index.ts` переводится на конкурентную с поддержкой `notifications/cancelled` (`clients/basic/src/mcp.ts:137, 159-161`), чтобы ожидание одобрения не морозило `secrets.*` и `ping`.
- Поскольку в v2-туннеле `resume: false, eventWindow: 0` (`server/src/features/hub/ports-v2.ts`), `EVENT` — это только **nudge**, а SQLite на Hub — **единственный source of truth**. После переподключения клиент доопрашивает `OP sudo.status { requestId }` и получает тот же подписанный grant, если он ещё не истёк.
- **v1 auto-approve:** `sudo.request` не ждёт человека; Hub сразу подписывает one-shot grant и отдаёт его в OP-результате. `sudo_enabled` и запись в SQLite/`ops_log` обязательны. `sudo.status` нужен для recovery и для будущих `approve`/`lease`.

---

## 3. Подписание гранта, ключи, ротация и привязка

### 3.1. Выбор ключа и алгоритма

- **Отдельный ключ подписи грантов** (не `server-key.pem` из `server/src/core/tls.ts:51-57`):
  - Разделение доменов: TLS-ротация (`docs/cert-rotation.md`) и пересборка бинарей не ломают `muzzle-execd`, а ротация ключа грантов не требует пересборки `clients/basic`.
- **Алгоритм:** `alg: "ed25519" | "ml-dsa-65"` (оба доступны в Bun `node:crypto` без зависимостей, см. `packages/protocol/src/x509.ts:83-85`).
  - **Дефолт для грантов — `ed25519`:** подпись 64 Б, быстрая и компактная. Грант едет в `OpResult` (лимит 128 KiB, `packages/wire/src/messages/ops.ts:24`), а не в `Event` 8 KiB, поэтому `ml-dsa-65` (~3.3 KiB) тоже помещается и остаётся опциональным через `alg`, если оператор требует PQ. Угроза «harvest now, forge later» к подписям с TTL 60 с не применима.
- **Идентификатор ключа:** `kid = sha256(spkiDer).slice(0, 16)` (16 hex-символов). Публичный ключ в фрейме **не передаётся** — только `kid`.

### 3.2. Хранение на Hub и доставка на хост

- **На Hub:** `<dbDir>/sudo-grant-key.pem` (`0600`) + `<dbDir>/sudo-grant-pub.pem` (`0644`), конфигурируемые через `MUZZLE_SUDO_SIGNING_KEY_PATH` / `MUZZLE_SUDO_SIGNING_PUB_PATH`.
  - По аналогии с `ensureServerCertificate` (`server/src/core/tls.ts:125-188`): при отсутствии обоих файлов — однократная автогенерация; при наличии только одного файла или несовпадении SPKI — **жёсткий abort старта** (никакой тихой регенерации, которая молча сломает все хосты).
  - Административный endpoint `GET /api/sudo/signing-keys` (под `requireAdmin`) отдаёт `{ active: { kid, alg, pubPem, spkiSha256 }, staged: … | null, grantKeysJson }`; `grantKeysJson` — готовый фрагмент `/etc/muzzle/grant-keys.json` для копирования в Web UI.
- **На хосте (`muzzle-execd`):**
  - Публичный ключ(и) доставляются **out-of-band оператором под root** в `/etc/muzzle/grant-keys.json` (`0644 root:root`, каталог `/etc/muzzle` `0755 root:root`).
  - **Запрещён** любой TOFU / автоподхват ключа через канал непривилегированного агента.
  - Там же лежит `/etc/muzzle/executor.json` (`0644 root:root`) с неизменяемым `hostId` (генерируется при установке, например `host_<uuid>`, не путать с изменяемым `hostname`) и параметрами UDS/лимитов.

### 3.3. Ротация ключа подписи грантов (zero-downtime, по образцу `docs/cert-rotation.md`)

1. **Stage:** на Hub кладётся второй ключ (`MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH` или CLI-команда); Hub продолжает подписывать `kid_old`.
2. **Distribute:** оператор добавляет `kid_new` в массив `keys` файла `/etc/muzzle/grant-keys.json` на хостах и шлёт `SIGHUP` в `muzzle-execd` (атомарный reload ключей и `sudo-policy.json` без рестарта сервиса).
3. **Gate:** `clients/basic` при `probe` к `muzzle-execd` получает `pinnedGrantKids` и шлёт их в `Attest.posture`. `GET /api/sudo/rotation-status?kid=<kid_new>` показывает `safeToRotate: true`, когда все активные sudo-хосты подтвердили `kid_new`.
4. **Promote:** Hub переключает активный ключ подписи на `kid_new`. Старые гранты истекают за ≤ 60 с.
5. **Cleanup / Emergency revoke:** оператор убирает `kid_old` (или скомпрометированный ключ немедленно) из `/etc/muzzle/grant-keys.json` + `SIGHUP`.

### 3.4. Формат подписи и каноническая привязка к `argv`/`cwd`/`hash`

Чтобы исключить расхождение канонизации между Hub и `muzzle-execd`, подпись ставится по **сырым байтам закодированного payload** (как JWS/PASETO):

```text
envelope     = { payloadB64: base64url(utf8(json)), sigB64: base64url(sig) }
signingInput = "muzzle-sudo-grant-v1\0" || ascii(payloadB64)
```

`muzzle-execd` сначала проверяет `sigB64` над точными полученными байтами `payloadB64` (по `kid` из внешнего заголовка или декодированного payload после лимита размера), и только после валидной подписи доверяет полям JSON:

```json
{
  "v": 1,
  "kid": "a1b2c3d4e5f60708",
  "alg": "ed25519",
  "jti": "0194f0c0-...",
  "requestId": "sr_...",
  "exclaveId": "ex_...",
  "hostId": "host_...",
  "callerUid": 1000,
  "profile": "systemctl-restart",
  "execPath": "/usr/bin/systemctl",
  "binarySha256": "<64 lowercase hex>",
  "argv": ["restart", "--", "nginx.service"],
  "cwd": "/",
  "runAsUid": 0,
  "runAsGid": 0,
  "timeoutMs": 60000,
  "maxOutputBytes": 1048576,
  "iat": 1765450000,
  "exp": 1765450060
}
```

**Порядок проверок в `muzzle-execd` (все обязательны, fail-closed):**

1. Размер конверта ≤ 16 KiB; `kid` найден в `/etc/muzzle/grant-keys.json`; подпись `sigB64` валидна.
2. `v === 1`; `hostId === localConfig.hostId` (исключает перенос гранта на другой хост с тем же pinned pubkey).
3. `callerUid === peerCred.uid` (из `SO_PEERCRED` текущего UDS-соединения; если `peerCred` недоступен — отказ).
4. Временные границы: `iat <= now + 5s`, `now < exp`, `exp - iat <= localConfig.maxGrantTtlSec` (жёсткий локальный потолок 60 s).
5. **Атомарная проверка replay (`jti`):** `INSERT INTO used_jti (jti, exp) VALUES (?, ?)` в персистентную локальную SQLite/файл (`/var/lib/muzzle-execd/jti.db`, `0600 root:root`, WAL + `synchronous=FULL`) **до** `fexecve`. Конфликт `UNIQUE` → `grant_replayed` + запись в `journald`. Записи чистятся только при `exp + 300s < now`, поэтому рестарт `muzzle-execd` не открывает replay-окно.
6. **Локальный потолок политики (`/etc/muzzle/sudo-policy.json`):**
   - `exclaveId` и `callerUid` разрешены локально (если в политике задан список).
   - Профиль найден и `execPath`, каждый элемент `argv` (якорные regex / allowlist аргументов, запрет `--`/`-o`/path traversal вне шаблона), `cwd`, `runAsUid/Gid`, `timeoutMs ≤ profile.maxTimeoutMs`, `maxOutputBytes ≤ profile.maxOutputBytes` полностью укладываются в профиль.
7. **TOCTOU-free проверка бинаря и `cwd`:**
   - `execPath` абсолютный, без `..`, совпадает с `realpath(execPath)`.
   - `fd = open(execPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)`; `fstat(fd)`: обычный файл, `st_uid === 0`, `(st_mode & 0o022) === 0`.
   - `sha256` читается строго из `fd` и сравнивается constant-time с `grant.binarySha256`.
   - `cwd` нормализован (`realpath`), является каталогом, разрешён профилем и не доступен на запись `callerUid`.
   - Исполнение через `fexecve(fd, [execPath, ...argv], cleanEnv)` (Linux) в новой process group + `systemd` transient cgroup scope (при наличии), `stdin=/dev/null`, `umask(0022)`, `close_range`, `timeoutMs` с `SIGTERM → 3s → SIGKILL` всей cgroup/PGID, кап `stdout`/`stderr` с дренированием.

> **v1 fallback до `fexecve`-hardening (TODO):** допускается
> `Bun.spawn(execPath, ...)` после `realpath` + `sha256`. Это оставляет
> TOCTOU-окно; поэтому sudo включается только в узком пилоте (один эксклав,
> ограниченный профиль), а `fexecve`/`execveat` спайк — обязательный шаг до
> расширения.

### 3.5. Поведение при Replay / Expiry / Revoke

- **Replay:** блокируется локальным `used_jti` до `fexecve` (переживает рестарт `muzzle-execd`). На Hub `jti` уникален в `sudo_requests`, повторный `sudo.status` не перевыпускает новый `jti`.
- **Expiry:**
  - _Pending request:_ в v1 `pending` не создаётся (auto-approve). Когда появится `approve`, координатор будет переводить `pending → expired` и слать админам nudge; поздний клик оператора — `409`.
  - _Grant:_ `muzzle-execd` отвергает при `now >= exp` (`grant_expired`); `ExpiryCoordinator` зачищает истёкшие grant-блобы.
- **Revoke:**
  - _До одобрения (`pending`):_ Hub атомарно переводит все `pending` в `revoked`, пушит `EVENT sudo.revoke` — 100% жёсткая гарантия.
  - _После одобрения, до запуска:_ Hub пушит `EVENT sudo.revoke`; честный `clients/basic` инкрементирует `revokeEpoch` и отбрасывает grant. Скомпрометированный агент, уже получивший `{payloadB64, sig}`, может использовать его ровно 1 раз до `exp` (≤ 60 s) — принятое ограничение Variant 4.
  - _Во время исполнения:_ `clients/basic` по `EVENT sudo.revoke { killInFlight: true }` (или по `notifications/cancelled`) шлёт `cancel(jti)` в `muzzle-execd`, который убивает cgroup/PGID. Скомпрометированный агент, проигнорировавший `EVENT`, ограничен `grant.timeoutMs`.

---

## 4. Карта переиспользования из `sudo-ux/pre-merge-pass@5b0672f` vs переписывание под v2

Источник анализа: `/home/hatgor/Projects/AngerHuman/Muzzle-worktrees/sudo-ux-pre-merge-cleanliness-pass` (`5b0672f`) против `main@6ba1e13`.

### Переиспользуем (с точечной адаптацией)

| Компонент в `5b0672f`                                                                  | Что берём                                                                                                      | Что адаптируем под v2 + Variant 4                                                                                                                                                                                                                                |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `server/src/features/sudo/expiry.ts` + `expiry.test.ts`                                | `ExpiryCoordinator`: один `setTimeout.unref()`, `UPDATE ... RETURNING`, H3/H6/H28/H31/H33                      | Заменить `push.pushToExclave(id, v1Frame)` на `ExclaveEventPort.sendEvent(id, Event)` (`sudo.revoke` / `sudo.state`)                                                                                                                                             |
| `server/src/features/sudo/repository.ts`                                               | `decideSudoRequestAtomic` (`expiredNow` guard), `transitionPendingRequests`, prune 30d, `getNextSudoDeadlines` | Добавить колонки `host_id`, `caller_uid`, `profile`, `exec_path`, `binary_sha256`, `jti`, `grant_payload_b64`, `grant_sig_b64`, `grant_expires_at`, `output_sha256`, `stdout_bytes`, `stderr_bytes`, `truncated`; чтение по `(exclave_id, id)` для `sudo.status` |
| `server/src/features/sudo/service.ts`, `validation.ts`, `routes.ts`, `service.test.ts` | Порядок гейта (`posture → enabled → allowlist`), DTO-валидация, 5 REST-маршрутов + `409`                       | Подписание one-shot grant для auto-approve; `approve`/`lease` + step-up — **TODO**; добавить `GET /api/sudo/signing-keys`, `GET /api/sudo/rotation-status`                                                                                                       |
| `server/src/core/db.ts:159-192`                                                        | Колонки `exclaves.sudo_*` + `last_posture_*` и таблица `sudo_requests`                                         | Расширить `sudo_requests` полями grant/`jti`/хэшей + `UNIQUE(jti)`; добавить `migrateExclavesSudoColumns`                                                                                                                                                        |
| `clients/basic/src/daemon/peercred.ts` + `peercred.test.ts`                            | Готовый `bun:ffi` `SO_PEERCRED` (glibc/musl) + `getpeereid` (darwin) + `socketFd`                              | Перенести в новый пакет `clients/execd/` (fail-closed: если `available === false`, `muzzle-execd` отказывается стартовать)                                                                                                                                       |
| Удалённый модуль корреляции (F31)                                                      | Коррелятор решений (H20 pre-reg, H25 parked outcomes)                                                          | Не портирован: удалён как мёртвый в pre-merge cleanup (F31) — в v1 `wait()` никто не вызывает; вернётся вместе с `approve`                                                                                                                                       |
| `clients/basic/src/tools/sudo.ts` + `sudo.test.ts`                                     | Схема MCP-тула `sudo_exec`, валидация, `revokeEpoch` (H1 Race B), кап 1 MiB                                    | **Вырезать `Bun.spawn` и `signalChild`** — заменить на UDS-клиент `muzzle-execd` (`prepare` → Hub → `exec` / `cancel`)                                                                                                                                           |
| `web/src/components/SudoGateSection.tsx` + `.test.tsx`                                 | Переключатель `enabled`, policy/lease/bins, `live.patchSudo` (H29), `busyRef` guard                            | Перенацелить posture badge (`muzzle-execd` + `hostId` + `policyHash`) и unit-сниппет на `muzzle-execd` + `grant-keys.json` + `sudo-policy.json`; в v1 `always` — единственный режим, скрыть `approve`/`lease` и lease-окна                                       |
| `e2e/sudo.e2e.ts`                                                                      | Матрица e2e-сценариев (unprivileged fail-closed, real root exec, deny, expire, revoke, kill)                   | Перевести хелпер `RootDaemon` с `clients/basic --daemon --key-file` на `muzzle-execd` + `grant-keys.json` + `sudo-policy.json`                                                                                                                                   |

### Переписываем с нуля под v2 + Variant 4

| Область                                                                                                                                 | Почему не портируется as-is                                                                                                                                                   | Как делаем в v2                                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Wire / Event слой** (`packages/protocol/src/sudo.ts`, v1-типы `0x08/0x09/0x0a`)                                                       | В `main@6ba1e13` v1-транспорт удалён (`docs/design/muzzle-tunnel.md:307`), работает `@muzzle/wire` + `@muzzle/tunnel`                                                         | Используем `Attest.posture` (`0x03`), `Ready.sudoEnabled` (`0x04`), `Event` (`0x20`) / `EventAck` (`0x21`), `Op` (`0x10`) с `idempotencyKey`                                                                                        |
| **Hub v2 адаптер** (`server/src/features/hub/ports-v2.ts`, `packages/tunnel/src/hub.ts`)                                                | В `5b0672f` вообще не было `ports-v2.ts` / `@muzzle/tunnel`; в `main@6ba1e13` (до Фаз) `sudoEnabled: false`, `onEventAck` не подключён, `sendEvent` отсутствует в `HubServer` | Добавить `HubServer.sendEvent`, `ExclaveEventPort` в `core/ops.ts`, запись `attest.posture` в `onAttest`, проброс `idempotencyKey`/`deadlineMs` в `onOp`, `composeExclaveOps` в `app.ts`                                            |
| **Client v2 channel & `TcpApi`** (`clients/basic/src/channel/assemble.ts`, `api/tcp.ts`, `index.ts`, `mcp.ts`)                          | `5b0672f` сидел на старом `session.ts` с ручным framing; в `main` `assemble.ts:199-261` не пробрасывает `onEvent`, `index.ts:57-65` последовательный                          | Пробросить `onEvent`/`sudoEnabled` в фасад `ExclaveSession`; recovery через `sudo.status` poll после реконнекта; сделать `tools/call` конкурентным + `notifications/cancelled`                                                      |
| **Host executor (`clients/execd/`)**                                                                                                    | Старый `clients/basic/src/daemon/{server,bridge,unit}.ts` и `stack.ts` делали root-демон владельцем mTLS и MCP-relay                                                          | Новый минимальный пакет `clients/execd/`: UDS `probe`/`prepare`/`exec`/`cancel`, `SO_PEERCRED`, проверка подписи Hub, `jti` SQLite, `sudo-policy.json` (профили), `fexecve`/TOCTOU, cgroup/PGID kill, `journald`                    |
| **Admin events & Web Approvals** (`packages/protocol/src/admin.ts`, `web/src/shared/admin-live.tsx`, `web/src/pages/ApprovalsPage.tsx`) | В `5b0672f` не было UI-очереди одобрений (MVP был auto-approved)                                                                                                              | **v1:** `exclave.updated` + `patchSudo` (галка «Allow sudo»), минимальный nudge `sudo.resolved {id, status}` для логов. **TODO:** `ApprovalsPage`, по-токенный рендер `argv`, `binarySha256`, недоверенный `reason`, step-up диалог |
| **Posture & `daemon-unit.ts`**                                                                                                          | В `5b0672f` unit генерировался per-exclave (`muzzle-<name>.service` + `--key-file`)                                                                                           | Переписать `daemon-unit.ts` на один host-wide `muzzle-execd.service` + инструкции для `/etc/muzzle/{executor,grant-keys,sudo-policy}.json`                                                                                          |

---

## 5. Пошаговый план порта под `main@6ba1e13`

### Фаза 0 — Проводка v2 Event-plane, posture и конкурентного MCP (zero-behavior-change)

- **Файлы:**
  - `packages/tunnel/src/hub.ts` — метод `sendEvent(exclaveId, event): boolean` с проверкой фазы `ready`/`draining` (аналогично `drain()` в `:788-795`).
  - `server/src/core/ops.ts` — узкий порт `ExclaveEventPort { sendEvent(...) }` (не нарушает `server/test/architecture.test.ts`), проброс `idempotencyKey`/`deadlineMs` в `Op` payload и `sessionId` в `OpsPeer`.
  - `server/src/features/hub/ports-v2.ts` — поддержать `Event` отправку, `onEventAck` оставить опциональным (в `app.ts` не подключён), сохранять `attest.posture` в `onAttest`, вычислять `Ready.sudoEnabled`.
  - `clients/basic/src/channel/{types,assemble}.ts` — пробросить `onEvent` (неблокирующий обработчик, см. `packages/tunnel/src/exclave.ts:477-484`) и `sudoEnabled()`.
  - `clients/basic/src/{index,mcp}.ts` — конкурентный `tools/call` + реальная отмена по `notifications/cancelled`.
- **Тесты:** `packages/tunnel/src/hub.test.ts`, `server/src/features/hub/ports-v2.test.ts`, `clients/basic/src/mcp.test.ts`, `server/test/architecture.test.ts`.
- **Инвариант выхода:** `sudoEnabled` всё ещё `false`, `bun test` полностью зелёный.

### Фаза 1 — Серверный срез `features/sudo`, подпись грантов, миграция БД

- **Миграция (`server/src/core/db.ts`):**
  - `exclaves`: `sudo_enabled` (default `0`), `sudo_policy` (`'always' | 'approve' | 'lease'`, default `'always'` для v1), `sudo_allowed_bins` (`'[]'`), `sudo_lease_expires_at`, `last_posture_json`, `last_posture_at`.
  - `sudo_requests`: база из `5b0672f` + `host_id`, `caller_uid`, `profile`, `exec_path`, `binary_sha256`, `jti UNIQUE`, `grant_payload_b64`, `grant_sig_b64`, `grant_expires_at`, `stdout_bytes`, `stderr_bytes`, `truncated`, `output_sha256`. Индексы `(exclave_id, created_at DESC)`, `(status, expires_at)`.
- **Файлы:**
  - `packages/protocol/src/sudo.ts` (v2-контракт: `ExclavePosture`, `SudoGrantPayload`, `SudoGrantEnvelope`, `SudoRequestParams/Result`, `SudoStatusParams/Result`, `SudoReportParams`, `SudoRevokeEventPayload`, runtime guards) + `packages/protocol/src/vocabulary.ts` (`"sudo.request"`, `"sudo.status"`, `"sudo.report"` в `OPS_METHOD_NAMES`) + `packages/protocol/src/admin.ts` (admin events) + `packages/protocol/src/daemon-unit.ts` (host-level `muzzle-execd.service`).
  - `server/src/features/sudo/signing.ts` — генерация/загрузка ключевой пары Ed25519/ML-DSA-65 (fail-closed при половине пары), `signGrant(payload)`, `rotationStatus(db, kid)`.
  - `server/src/features/sudo/{types,validation,repository,service,expiry,ops,routes,index}.ts` — порт из `5b0672f` с выдачей signed one-shot grant в auto-approve и `sudo.status` op; pending/lease-код не активируется. `approve`/`lease` + step-up в `routes.ts` — **TODO**.
  - `server/src/app.ts` — `composeExclaveOps(vaultOps, sudoOps)` с единым rate-gate, старт/стоп `ExpiryCoordinator` + prune `sudo_requests`, каскадный отзыв pending в `session-lifecycle.ts:131-140` (`revokeExclave`).
- **Тесты:** `db-migration.test.ts`, `signing.test.ts`, `expiry.test.ts`, `service.test.ts`, `server/test/sudo.test.ts`, `server/test/contract.test.ts` + `contract/sudo-v2.json`, `architecture.test.ts`.

### Фаза 2 — Host root-executor (`clients/execd/`)

- **Новый пакет `clients/execd/`** (добавить в workspaces в `package.json`, отдельный `build.sh` для `bun build --compile` — не смешивать с `POST /api/exclaves/build`):
  - `src/peercred.ts` (порт из `5b0672f`), `src/config.ts` (`/etc/muzzle/executor.json` + `/etc/muzzle/grant-keys.json`, reload по `SIGHUP`), `src/policy.ts` (`/etc/muzzle/sudo-policy.json`: профили команд, якорные regex на `argv`, запрет shell, fail-closed).
  - `src/verify.ts` — проверка подписи `payloadB64`, `hostId`, `callerUid`, `iat/exp/maxGrantTtlSec`, персистентный `jti` store (`/var/lib/muzzle-execd/jti.db`).
  - `src/runner.ts` — v1: `prepare` (`realpath` + `sha256`) и `exec` (`Bun.spawn`/`execve` после проверки; TOCTOU-окно задокументировано), чистый env, `stdin=/dev/null`, `umask(0022)`, cgroup v2 / `systemd-run --scope` или `setsid` PGID, `timeoutMs`, `SIGTERM→3s→SIGKILL`, кап 1 MiB с дренированием, `journald` аудит, `cancel(jti)`. **TODO:** `open(O_RDONLY|O_CLOEXEC|O_NOFOLLOW)` → `fstat` → `sha256(fd)` → `fexecve`/`execveat` hardening.
  - `src/server.ts` — UDS `/run/muzzle/exec.sock` (`0750`/`0660`), NDJSON протокол `probe`/`prepare`/`exec`/`cancel` с `BoundedSocketWriter`.
- **Тесты:** unit-тесты без root (временный UDS + injected `PeerCredReader` + тестовый `runner`): подпись/ротация/неизвестный `kid`, `hostId` mismatch, `callerUid` mismatch, `jti` replay (в т.ч. после рестарта `jti.db`), `exp`/`iat` skew, corrupt policy → deny-all, `apt -o` / path traversal отказ, TOCTOU (`sha256` подмена файла после `prepare`), PGID kill потомков.

### Фаза 3 — Клиентский `SudoExecTool` и `TcpApi` (`clients/basic/`)

- **Файлы:**
  - `clients/basic/src/execd/client.ts` — UDS-клиент к `/run/muzzle/exec.sock` (`probe`, `prepare`, `exec`, `cancel`, опциональный путь через `MUZZLE_EXECD_SOCKET`).
  - `clients/basic/src/exclave/posture.ts` — сборка `Attest.posture` из `execd.probe()` (если сокета нет — `available: false`, без ошибки старта).
  - `clients/basic/src/api/{tcp,index}.ts` — `sudoRequest`, `sudoStatus` (с recovery после реконнекта), `sudoReport`, обработка `EVENT sudo.state`/`sudo.revoke`.
  - `clients/basic/src/tools/sudo.ts` — `SudoExecTool`: `execd.prepare` → `api.sudoRequest` → ожидание решения → `execd.exec({grant, sig})` → `api.sudoReport`; при `revoke` / `notifications/cancelled` → `execd.cancel(jti)`.
- **Тесты:** `clients/basic/src/tools/sudo.test.ts` (mock `execd` + mock `api`: happy path, pending→approve, deny, expire, reconnect + `sudo.status` recovery, revoke mid-flight → `cancel`, Race B `revokeEpoch`).

### Фаза 4 — Web Console (`web/`) — v1 минимальный

- **Файлы:**
  - `web/src/shared/{types,admin-live,routes}.ts`, `web/src/api.ts` — `patchSudo`, событие `exclave.updated` и минимальный `sudo.resolved` для логов; REST-клиент `signing-keys`/`rotation-status`.
  - `web/src/components/SudoGateSection.tsx` — порт из `5b0672f` под `muzzle-execd`: posture badge, **галка «Allow sudo»** (`enabled`), `allowedBins`, сниппеты `muzzle-execd.service` + `grant-keys.json` + `sudo-policy.json`. **Без** policy `approve`/`lease` и lease-окон в v1.
- **Тесты:** `SudoGateSection.test.tsx`, `admin-live.test.tsx`.
- **TODO (не v1):** `ApprovalsPage` + бейдж pending, по-токенный рендер `argv`, `binarySha256`, недоверенный `reason`, step-up диалог, lease UI.

### Фаза 5 — E2E и точка Cutover

- **E2E (`e2e/sudo.e2e.ts`):**
  1. Unprivileged (без `muzzle-execd`): `posture.available=false`, `sudo_exec` → `sudo_unavailable`, `PATCH enabled=true` → `409`.
  2. Real root `muzzle-execd` (пропускается без root в CI, обязательный прогон в Linux VM/контейнере перед релизом):
     - v1 auto-approve flow: `prepare` → `sudo.request` → Hub подписывает one-shot grant в OP-результате → `exec` → `sudo.report` + `journald`; отдельно проверить `sudo_enabled=0` → отказ;
     - **TODO:** `approve`/`lease` + step-up flow (`pending` → operator → `EVENT` → `sudo.status`/grant);
     - `jti` replay (повторная подача того же гранта напрямую в UDS) → `grant_replayed`;
     - TOCTOU (подмена файла между `prepare` и `exec`) → отказ по `sha256`;
     - `SO_PEERCRED` (чужой UID) → отказ;
     - `reconnect + sudo.status` (обрыв после выдачи approved-гранта, восстановление того же grant'а через `sudo.status`; offline-approval — TODO, не v1);
     - `revoke` + `killInFlight` (убийство дерева потомков в PGID/cgroup).
- **Точка Cutover (релиз v1):** завершение Фазы 5 при `sudo_enabled = 0` по умолчанию на всех эксклавах.
  - Все изменения протокола и БД аддитивны — старые бинари продолжают работать без пересборки.
  - Проходят `bun run verify` + root smoke-тест в Linux/systemd.
  - Включение строго по одному пилотному эксклаву с узким профилем (например `systemctl status/restart <unit>`) до расширения на `apt` или добавления v2 control-канала.

---

## 6. Краткое резюме и открытые вопросы

**Резюме:** `clients/basic` остаётся непривилегированным агентом со своим mTLS; на хосте живёт один offline root-исполнитель `muzzle-execd` без mTLS и без ключей агентов; каждое исполнение авторизуется коротким подписанным one-shot grant'ом (`Ed25519`, `jti`, `hostId`, `callerUid`, `execPath`, `binarySha256`, `argv`, `cwd`) поверх жёсткого локального потолка `/etc/muzzle/sudo-policy.json` и локального `execve` (fexecve — TODO/hardening). Из `5b0672f` переиспользуется почти вся серверная доменная логика (`expiry`, `repository`, `service`, `validation`, `routes`), `peercred` и `SudoGateSection`; v2 wire/event слой и host executor переписаны; Web Approvals/`approve`/`lease` — TODO, в v1 только галка «Allow sudo».

### Решения и TODO

**Зафиксировано для v1:**

- Auto-approve (`always`), но каждый запрос идёт через Hub, пишется в SQLite/`ops_log` и разрешён только при `sudo_enabled=1`.
- Grant — в OP-результате `sudo.request` (auto-approve) и `sudo.status` (recovery/будущие approve/lease), не в `Event`.
- Ed25519 по умолчанию; ML-DSA-65 опционально; `Event.maxBody` не трогать.
- macOS — не v1; Linux-only.
- `grant_payload_b64`/`grant_sig_b64` стирать после `sudo.report` и в `ExpiryCoordinator` после `grant_expires_at`.

**TODO / next to be done:**

- [ ] Step-up для `Approve`/`Grant`: свежесть сессии + повторный пароль, позже WebAuthn.
- [ ] `approve` и `lease` + каналы подтверждения (UI, `ApprovalsPage`, step-up).
- [ ] Отдельный Grant-фрейм, если OP-результата/`Event` 8 KiB станет тесно.
- [ ] `fexecve`/`execveat` hardening (спайк выполнен — [`spike-fexecve-result.md`](./spike-fexecve-result.md); Linux: `/proc/self/fd/<N>` → C-shim `execveat(AT_EMPTY_PATH)`).
- [ ] macOS executor (`launchd`, `getpeereid`, PGID, без cgroup/fexecve); Windows не поддерживается.
- [ ] ML-DSA-65: проверить `node:crypto` в Bun и прогнать ротацию.
- [ ] Политика хранения grant-блобов, если понадобится аудит.

---

## 7. Docs prerequisites (audit 2026-12-11)

Три независимых аудита (отчёты удалены из репо — история в git) нашли ~85
расхождений. Для sudo-доков обязательны:

1. **Не ссылаться на `docs/archive/protocol-v1.md`.** Он описывает удалённый v1-wire;
   нормативный источник — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.
   До sudo-доков на `protocol-v1.md` нужен баннер «historical».
2. **Первый абзац sudo-доки — status.** Закрыто: Фазы 0–5 реализованы и
   фаза-доки несут «РЕАЛИЗОВАНО» — `Ready.sudoEnabled` вычисляется из
   `sudo_enabled` + elevating posture, `Attest.posture` сохраняется в
   `onAttest` и питает `sudo.status`/rotation-status; `Event`/`EventAck`
   и `sudo.*` в проводке, а `onEventAck` остаётся опциональным и в `app.ts`
   не подключён.
3. **Ошибки:** `ErrorMessage` имеет обязательный `retryable`; добавить
   `overloaded` и sudo-коды; close-коды брать из
   `packages/wire/src/close.ts:12-24`, а не из старых таблиц.
4. **4409** — `reason="session_conflict"` + `retryAfterMs` (структурное поле),
   не `stale_ms` в тексте.
5. **Лимиты:** wire 512 KiB, `Op` 128 KiB, `Event` 8 KiB; grant — в `OpResult`,
   Event — только nudge.
6. **`Op.deadlineMs`** обязателен на wire, но сервер его не исполняет; дедлайн
   10 с — клиентский. Sudo не должен обещать серверный дедлайн.
7. **`pool:true`/`cwd`** — поведение клиента OpenCode, внешнее; в Muzzle —
   один admitted mTLS на exclave, дубликаты → 4409.
8. **Сначала Phase 0** (event-plane, posture persist, клиентский `onEvent`,
   конкурентный `tools/call`; `onEventAck` опционален); без неё sudo-дока
   описывает половину RPC. План: `docs/design/sudo-phase-0.md`.
