# Sudo Gate v2 — План Фазы 2 (Host Root Executor `clients/execd/`)

> **Status (на базе `main@6ba1e13`):** sudo и `clients/execd/` **не реализованы**. В `main@6ba1e13` `Ready.sudoEnabled` захардкожен в `false` (`server/src/features/hub/ports-v2.ts:324`), `Attest.posture` игнорируется (`:310-318`), `onEventAck` не подключён (`:395`), `Event.build` и `sudo.*` отсутствуют (`packages/protocol/src/vocabulary.ts:45`). Этот документ описывает **план Фазы 2**, которая выполняется **после Фазы 0** (`docs/design/sudo-phase-0.md`) и **Фазы 1** (`docs/design/sudo-phase-1.md`, контракты `@muzzle/protocol/sudo`). Нормативный транспортный контракт — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

**База:** `main@6ba1e13` + Фаза 0 + Фаза 1 (ветка `feat/sudo-gate-v2`).  
**Родительский дизайн:** [`docs/design/sudo-gate.md`](./sudo-gate.md).  
**Границы Фазы 2:** только новый хостовый пакет `clients/execd/` + `packages/protocol/src/daemon-unit.ts` (host-level unit-генератор) + регистрация workspace/coverage. Без изменений в `clients/basic/` (Фаза 3) и `web/` (Фаза 4).

---

## 0. Инварианты безопасности и ограничения v1

1. **Один `muzzle-execd` на Linux-хост — без сети, без mTLS, без ключей агентов.**
   - `muzzle-execd` не открывает ни одного TCP/UDP-сокета; вся связь — только локальный Unix domain socket `/run/muzzle/exec.sock`.
   - Приватные mTLS-ключи эксклавов на хосте остаются у непривилегированных `clients/basic` (один exclave = один агент; дубликаты получают `4409 session_conflict { retryAfterMs }`, close-коды строго из `packages/wire/src/close.ts:12-24`).
2. **Строго Linux-only в v1:** `systemd`, cgroup v2 (с fallback на `setsid` PGID), `SO_PEERCRED`. При запуске на не-Linux (`process.platform !== "linux"`) бинарь немедленно завершается с кодом `1` и сообщением `muzzle-execd supports Linux only in v1`. macOS executor (`launchd`, `getpeereid`) — TODO, не v1.
3. **Fail-closed на каждом уровне:**
   - Нет `SO_PEERCRED` → отказ старта (никогда не откатываться на «только права файла сокета»).
   - Отсутствует или битый `/etc/muzzle/executor.json` или `/etc/muzzle/grant-keys.json` → отказ старта.
   - Отсутствует, битый или доступный на запись не-root `/etc/muzzle/sudo-policy.json` → режим `deny-all` (`policyHash: null`, все `prepare`/`exec` отклоняются с `policy_unavailable`).
   - Локальная политика — **жёсткий потолок**: подписанный Hub'ом grant может только сужать её, никогда не расширять.
4. **v1 auto-approve & TOCTOU caveat:**
   - Поскольку v1 работает в режиме Hub auto-approve (`always`, без человеческого клика на каждый запуск), узкие профили в `/etc/muzzle/sudo-policy.json` — главный предохранитель от эскалации скомпрометированным агентом.
   - В v1 `runner.ts` допускает `Bun.spawn([execPath, ...argv])` после проверки `realpath` + `lstat`/`stat` (`uid === 0`, `(mode & 0o022) === 0`) + `sha256`. Остаточное TOCTOU-окно между `sha256` и `execve` явно документировано (пилот только на одном хосте с узким профилем). Спайк `fexecve`/`execveat(AT_EMPTY_PATH)` выполняется в рамках Фазы 2, но продакшн-hardening отложен в TODO до расширения пилота.

---

## 1. Структура пакета `clients/execd/`, сборка и `systemd`

### 1.1. Workspace и файлы

Добавить `"clients/execd"` в корневой `package.json:8-18` (`workspaces`), `"build:execd": "./clients/execd/build.sh"` в `scripts`, и `"clients/execd/src"` в `PRODUCT_ROOTS` (с `clients/execd/src/index.ts` в `E2E_ONLY`) в `scripts/check-coverage.ts:31-37`.

```text
clients/execd/
├── package.json              # @muzzle/execd, deps: @muzzle/protocol (workspace:*)
├── tsconfig.json             # extends ../../tsconfig.base.json
├── build.sh                  # bun build --compile --no-compile-autoload-dotenv --no-compile-autoload-bunfig
└── src/
    ├── index.ts              # CLI (--config, --keys, --policy, --socket, --print-unit, --check-config), SIGHUP/SIGTERM
    ├── peercred.ts           # Linux SO_PEERCRED via bun:ffi (порт из 5b0672f, fail-closed)
    ├── peercred.test.ts
    ├── config.ts             # загрузка/валидация executor.json + grant-keys.json, проверка прав (root, !0o022)
    ├── config.test.ts
    ├── policy.ts             # загрузка/валидация sudo-policy.json, матчинг профилей + argv regex + policyHash
    ├── policy.test.ts
    ├── jti-store.ts          # SQLite WAL (synchronous=FULL) /var/lib/muzzle-execd/jti.db + prune(exp + 300s)
    ├── jti-store.test.ts
    ├── verify.ts             # проверка конверта {payloadB64, sigB64}: Ed25519/ML-DSA-65, hostId, callerUid, iat/exp, jti, policy
    ├── verify.test.ts
    ├── runner.ts             # prepare (realpath+stat+sha256), exec (clean env, PGID/cgroup, timeout SIGTERM→SIGKILL, 1 MiB cap), cancel(jti)
    ├── runner.test.ts
    ├── audit.ts              # структурированный JSON-аудит в stderr/journald (без значений секретов/полного вывода)
    ├── protocol.ts           # типы и парсер UDS NDJSON (probe/prepare/exec/cancel, лимиты, коды ошибок)
    ├── server.ts             # Bun.listen({ unix }), 0750/0660, SO_PEERCRED, BoundedSocketWriter, per-UID concurrency
    └── server.test.ts
```

Отдельно обновляется `packages/protocol/src/daemon-unit.ts` (порт и переписывание из `5b0672f` под host-level `muzzle-execd.service`, используется в `--print-unit` и в Фазе 4 в Web UI).

### 1.2. Сборка (`clients/execd/build.sh`)

- Собирается **отдельно** от `POST /api/exclaves/build` (артефакт хостовый, не содержит mTLS-ключей или секретов).
- Флаги `bun build --compile --no-compile-autoload-dotenv --no-compile-autoload-bunfig --target=bun-linux-x64` (и `bun-linux-arm64`), без `--env="MUZZLE_EMBED_*"` (вся конфигурация — только из root-owned `/etc/muzzle/`).

### 1.3. `systemd` unit, установка и reload (`SIGHUP`)

```ini
[Unit]
Description=Muzzle Host Root Executor (muzzle-execd)
After=local-fs.target

[Service]
Type=simple
User=root
# Primary group owns RuntimeDirectory: the 0750 directory must be traversable
# by the agent group that also owns the 0660 socket. root still bypasses DAC
# for root-owned /etc/muzzle files.
Group=muzzle-sudo
RuntimeDirectory=muzzle
RuntimeDirectoryMode=0750
StateDirectory=muzzle-execd
StateDirectoryMode=0700
ConfigurationDirectory=muzzle
ConfigurationDirectoryMode=0755
ExecStart=/usr/local/sbin/muzzle-execd \
  --config /etc/muzzle/executor.json \
  --keys /etc/muzzle/grant-keys.json \
  --policy /etc/muzzle/sudo-policy.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
UMask=0027
# Hardening (совместимый с запуском системных утилит вроде systemctl):
PrivateTmp=no
ProtectHome=read-only
RestrictAddressFamilies=AF_UNIX AF_NETLINK
NoNewPrivileges=no

[Install]
WantedBy=multi-user.target
```

- **Установка (ручная, оператор под root — никакого автоинсталлятора из агентского бинаря):**
  1. Создать системную группу `muzzle-sudo` (`groupadd --system muzzle-sudo`) и добавить в неё UID агента (`usermod -aG muzzle-sudo <agent-user>`).
  2. Положить бинарь в `/usr/local/sbin/muzzle-execd` (`0755 root:root`).
  3. Создать `/etc/muzzle/{executor.json,grant-keys.json,sudo-policy.json}` (`0644 root:root`, каталог `0755 root:root`).
  4. Проверить конфиг: `muzzle-execd --check-config` (exit `0` или диагностика).
  5. `systemctl daemon-reload && systemctl enable --now muzzle-execd`.
> **Review fix:** with `Group=root` the `RuntimeDirectory=muzzle` (`0750`) is
> root-only, so an agent in `muzzle-sudo` cannot traverse to the `0660` socket.
> `Group=muzzle-sudo` makes the directory `0750 root:muzzle-sudo`, matching the
> socket. Alternative: `ExecStartPre=chgrp muzzle-sudo /run/muzzle`.

- **Reload (`SIGHUP`):**
  - Атомарно перечитывает `/etc/muzzle/grant-keys.json` и `/etc/muzzle/sudo-policy.json` (изменение `hostId` / `socketPath` в `executor.json` требует restart).
  - Если `grant-keys.json` битый при `SIGHUP` → reload отклоняется с ошибкой в `journald`, старые ключи остаются активными (чтобы опечатка не сломала хост). Если файл удалён → переход в пустой набор ключей (deny-all).
  - Если `sudo-policy.json` битый/удалён/не-root при `SIGHUP` → немедленный переход в `deny-all` (`policyHash = null`) + ошибка в `journald`.
- **Shutdown (`SIGTERM`/`SIGINT`):** перестаёт принимать новые `exec`, шлёт `SIGTERM → 3s → SIGKILL` всем активным PGID/cgroup, закрывает `jti.db`, удаляет `/run/muzzle/exec.sock`.

---

## 2. Конфигурационные файлы `/etc/muzzle/*` (схемы и fail-closed)

Для **всех** файлов в `/etc/muzzle/` `config.ts` / `policy.ts` проверяют `lstat` (не symlink за пределы, обычный файл, `st_uid === 0`, `(st_mode & 0o022) === 0`). Нарушение → fail-closed.

### 2.1. `/etc/muzzle/executor.json` (`0644 root:root`)

```json
{
  "v": 1,
  "hostId": "host_0194f0c0-1111-7222-8333-444455556666",
  "socketPath": "/run/muzzle/exec.sock",
  "socketGroup": "muzzle-sudo",
  "jtiDbPath": "/var/lib/muzzle-execd/jti.db",
  "allowedUids": [1000],
  "maxGrantTtlSec": 60,
  "clockSkewSec": 5,
  "maxConcurrentExecs": 2,
  "maxConcurrentPerUid": 2,
  "defaultTimeoutMs": 60000,
  "maxTimeoutMs": 600000,
  "maxOutputBytes": 1048576,
  "useSystemdScope": true
}
```

- `hostId`: `^[A-Za-z0-9_.-]{8,128}$` — обязателен, генерируется один раз при установке (не привязан к `hostname`).
- `allowedUids`: непустой массив целых `>= 1` (UID `0` в `allowedUids` **запрещён**). Если пуст или отсутствует → отказ старта.
- `maxGrantTtlSec`: жёсткий локальный потолок `5..60` (не позволяет даже скомпрометированному Hub выдать долгоживущий грант).

### 2.2. `/etc/muzzle/grant-keys.json` (`0644 root:root`)

```json
{
  "v": 1,
  "keys": [
    {
      "kid": "a1b2c3d4e5f60708",
      "alg": "ed25519",
      "pubPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  ]
}
```

- При загрузке каждый `pubPem` парсится через `createPublicKey`, проверяется совпадение `asymmetricKeyType === alg` и `sha256(spkiDer).slice(0, 16) === kid`.
- Несовпадение `kid`, неизвестный `alg` или дублирующийся `kid` → ошибка валидации.
- Для 2-шаговой ротации в `keys` лежат 2 элемента `[old, new]`; `probe` возвращает `pinnedGrantKids: ["kid_old", "kid_new"]`.

### 2.3. `/etc/muzzle/sudo-policy.json` (`0644 root:root`)

```json
{
  "v": 1,
  "allowedExclaves": ["ex_a1b2c3d4"],
  "profiles": [
    {
      "name": "systemctl-app",
      "execPath": "/usr/bin/systemctl",
      "argv": [
        { "enum": ["status", "restart", "reload"] },
        { "literal": "--" },
        { "enum": ["my-app.service", "nginx.service"] }
      ],
      "allowedCwd": ["/"],
      "runAsUid": 0,
      "runAsGid": 0,
      "env": { "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0" },
      "maxTimeoutMs": 30000,
      "maxOutputBytes": 262144
    }
  ]
}
```

**Правила матчинга профилей (`policy.ts`):**

- `policyHash = sha256(rawFileBytes)` (64 hex) — возвращается в `probe` и попадает в `Attest.posture`.
- `allowedExclaves`: отсутствие поля = deny-all (ни один exclave не разрешён); если задан — `grant.exclaveId` обязан входить в список; пустой массив `[]` тоже deny-all.
- `profiles`: пустой массив `[]` = **deny-all**.
- В каждом профиле:
  - `execPath`: абсолютный путь без `..`; запрещены интерпретаторы/оболочки (`sh`, `bash`, `dash`, `zsh`, `python*`, `perl`, `ruby`, `node`, `bun`, `env`, `sudo`, `su`, `chroot`, `nsenter`) — встроенный denylist, отключаемый только явным `allowUnsafeInterpreter: true` (не используется в v1).
  - `argv`: массив позиционных правил (`{ literal }`, `{ enum: string[] }`, `{ regex: "^...$" }` с обязательным полным совпадением и запретом `\0`/`\n`/`\r`), опционально `rest?: { regex, maxItems }` для списков (например, имена пакетов). Никакого shell-раскрытия.
  - Запрещены дефолтные wildcard-профили без явных правил `argv` (чтобы нельзя было подсунуть `apt -o APT::Update::Pre-Invoke=...` или `systemctl edit`).
  - `allowedCwd`: непустой массив абсолютных путей (по умолчанию `["/"]`); при проверке путь дополнительно проверяется, что он не доступен на запись `callerUid`.
  - Если в `prepare`/`exec` передан `profile` — матчится строго он; если не передан — ищется первый подходящий профиль по `(execPath, argv, cwd)` и его имя фиксируется в ответе `prepare` → попадает в подписанный grant.

---

## 3. UDS-протокол `/run/muzzle/exec.sock`

- **Транспорт:** Unix domain socket (`SOCK_STREAM`), каталог `/run/muzzle` (`0750 root:<socketGroup>`), сокет `/run/muzzle/exec.sock` (`0660 root:<socketGroup>`).
- **Framing:** NDJSON (UTF-8 JSON + `\n`), `LineSplitter` + `BoundedSocketWriter` (порт из `5b0672f`).
- **Лимиты фреймов и таймауты:**
  - Входящий запрос (client → `execd`): `MAX_UDS_REQUEST_BYTES = 64 * 1024` (64 KiB); превышение → немедленный `err { code: "bad_request", retryable: false }` и закрытие сокета.
  - Исходящий ответ (`execd` → client): `MAX_UDS_RESPONSE_BYTES = 4 MiB` с
    `BoundedSocketWriter(socket, 4 MiB)`; дефолтный writer cap 2 MiB слишком
    мал. Сырые `stdout`/`stderr` могут раздуться при JSON-экранировании, поэтому
    в шаге 2.1 либо base64-кодировать потоки (предпочтительно), либо ограничить
    общий encoded-размер и отдавать `too_large`. Лимит в `ExecdClient` (Фаза 3)
    должен совпадать.
  - Соединение keep-alive с idle-таймаутом 30 s (`EXECD_IDLE_TIMEOUT_MS`):
    idle-таймер не вооружён, пока есть in-flight запрос, — запущенный `exec`
    не обрывается, таймер перевзводится после его завершения. Клиентский
    дедлайн `exec` — `timeoutMs + 15 s` (`EXEC_TIMEOUT_MARGIN_MS` в
    `clients/basic/src/execd/client.ts`: запас на `SIGTERM → 3 s → SIGKILL` и
    доставку фрейма).
  - `SO_PEERCRED` читается сразу в `open` сокета; если `peer.uid` не в `executor.allowedUids` → немедленное закрытие без ответа + запись в `journald`.

### 3.1. Конверт

```json
// Request (client → execd)
{ "id": 1, "op": "probe" | "prepare" | "exec" | "cancel", "params": { ... } }

// Success (execd → client)
{ "id": 1, "ok": true, "result": { ... } }

// Error (execd → client)
{ "id": 1, "ok": false, "code": "...", "message": "...", "retryable": false, "details": { ... } }
```

### 3.2. Операции

1. **`probe`** (params: `{}`) — вызывается `clients/basic` для сборки `Attest.posture`:

   ```json
   {
     "ok": true,
     "result": {
       "available": true,
       "version": "1.0.0",
       "os": "linux",
       "arch": "x64",
       "hostId": "host_...",
       "policyHash": "<64-hex | null>",
       "pinnedGrantKids": ["a1b2c3d4e5f60708"],
       "callerUid": 1000,
       "profiles": ["systemctl-app"]
     }
   }
   ```
2. **`prepare`** (params: `{ command, args?: string[], cwd?: string, profile?: string }`) — read-only pre-flight до `sudo.request` на Hub:
   - Резолвит `command` через фиксированный системный `PATH` (`/usr/sbin:/usr/bin:/sbin:/bin`) → `realpath` → `execPath`.
   - Проверяет `lstat`/`stat` (`regular file`, `st_uid === 0`, `(mode & 0o022) === 0`), считает `binarySha256`.
   - Нормализует `cwd` (по умолчанию `"/"`) через `realpath`, проверяет, что каталог существует и не доступен на запись `callerUid`.
   - Проверяет локальную политику `/etc/muzzle/sudo-policy.json` (fail-fast до похода в Hub!).
   - Возвращает:

     ```json
     {
       "ok": true,
       "result": {
         "hostId": "host_...",
         "callerUid": 1000,
         "profile": "systemctl-app",
         "command": "systemctl",
         "execPath": "/usr/bin/systemctl",
         "binarySha256": "<64-hex>",
         "argv": ["restart", "--", "nginx.service"],
         "cwd": "/",
         "maxTimeoutMs": 30000,
         "maxOutputBytes": 262144
       }
     }
     ```

3. **`exec`** (params: `{ grant: { payloadB64, sigB64 } }`) — верификация и запуск:
   - Прогоняет весь конвейер `verify.ts` + `jti-store.ts` + `policy.ts` + `runner.ts`.
   - Возвращает:

     ```json
     {
       "ok": true,
       "result": {
         "jti": "0194f0c0-...",
         "requestId": "sr_...",
         "exitCode": 0,
         "signal": null,
         "durationMs": 142,
         "stdout": "...",
         "stderr": "",
         "stdoutBytes": 120,
         "stderrBytes": 0,
         "stdoutTruncated": false,
         "stderrTruncated": false,
         "outputSha256": "<64-hex>"
       }
     }
     ```

4. **`cancel`** (params: `{ jti: string, reason?: string }`) — прерывание активного процесса по `jti`:
   - Проверяет, что `inFlight.get(jti)` принадлежит тому же `peer.uid` (чужой UID не может убивать чужие задачи).
   - Инициирует `SIGTERM → 3s → SIGKILL` всей PGID/cgroup.
   - Возвращает `{ "ok": true, "result": { "cancelled": true | false } }`.

### 3.3. Коды ошибок UDS и `retryable`

| `code`                    | Когда                                                                                                 | `retryable` |
| ------------------------- | ----------------------------------------------------------------------------------------------------- | ----------- |
| `bad_request`             | невалидный JSON / схема / размер > 64 KiB                                                             | `false`     |
| `peer_unauthorized`       | `SO_PEERCRED` не в `allowedUids` или `callerUid` не совпал                                            | `false`     |
| `policy_unavailable`      | `sudo-policy.json` отсутствует/битый/плохие права                                                     | `false`     |
| `policy_denied`           | команда, `argv`, `cwd`, `exclaveId` или `timeoutMs` вне профиля                                       | `false`     |
| `binary_not_found`        | бинарь не найден в фиксированном `PATH`                                                               | `false`     |
| `binary_unsafe`           | бинарь не regular file, не `uid=0` или group/world writable                                           | `false`     |
| `binary_changed`          | `sha256` файла при `exec` не совпал с `grant.binarySha256` (TOCTOU)                                   | `false`     |
| `grant_invalid_signature` | неизвестный `kid`, невалидный формат или подпись                                                      | `false`     |
| `grant_host_mismatch`     | `grant.hostId !== executor.hostId`                                                                    | `false`     |
| `grant_expired`           | `now >= exp`, `iat > now + skew` или `exp - iat > maxGrantTtlSec`                                     | `false`     |
| `grant_replayed`          | `jti` уже есть в `/var/lib/muzzle-execd/jti.db`                                                       | `false`     |
| `executor_busy`           | достигнут `maxConcurrentExecs` или `maxConcurrentPerUid`                                              | `true`      |
| `exec_failed`             | системная ошибка спавна (`EACCES`, `ENOENT`, `ENOMEM`)                                                | `false`     |
| `too_large`               | ответ не влезает в `MAX_UDS_RESPONSE_BYTES` (4 MiB); writer отвечает ошибкой, а не молча роняет байты | `false`     |
| `internal_error`          | необработанная ошибка раннера или парсера                                                             | `false`     |

---

## 4. Верификация, `jti`-хранилище и Runner

### 4.1. `verify.ts` + `jti-store.ts`

- Конверт проверяется строго до доверия любым полям:
  1. `Buffer.byteLength(payloadB64) + Buffer.byteLength(sigB64) <= 16_384`.
  2. Декодировать `payloadB64` для извлечения `kid`/`alg`, найти ключ в `grant-keys.json`, проверить `crypto.verify(null, Buffer.concat([Buffer.from("muzzle-sudo-grant-v1\0"), Buffer.from(payloadB64, "ascii")]), publicKey, Buffer.from(sigB64, "base64url"))`.
  3. Проверить `v === 1`, `hostId === config.hostId`, `callerUid === peerCred.uid`, `iat <= now + clockSkewSec`, `now < exp`, `exp - iat <= config.maxGrantTtlSec`.
  4. Проверить профиль в `sudo-policy.json` (`exclaveId`, `execPath`, `argv`, `cwd`, `runAsUid`, `runAsGid`, `timeoutMs`, `maxOutputBytes`).
  5. **Атомарная запись `jti` до запуска:**

     ```sql
     CREATE TABLE IF NOT EXISTS used_jti (
       jti TEXT PRIMARY KEY,
       exp INTEGER NOT NULL,
       used_at INTEGER NOT NULL
     );
     CREATE INDEX IF NOT EXISTS idx_used_jti_exp ON used_jti(exp);
     ```

     `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;` + файл `0600 root:root`.  
     `INSERT INTO used_jti (jti, exp, used_at) VALUES (?, ?, ?)` → `SQLITE_CONSTRAINT_PRIMARYKEY` ⇒ `grant_replayed`.  
     Очистка `DELETE FROM used_jti WHERE exp < now - 300` на старте и раз в 5 минут (`unref()`).

### 4.2. `runner.ts` (v1 execution + `fexecve` spike/TODO)

- **v1 запуск (Linux):**
  1. Повторно проверить `realpath(execPath) === execPath`, `stat(execPath)` (`isFile()`, `uid === 0`, `(mode & 0o022) === 0`), прочитать файл и проверить `timingSafeEqual(sha256(file), grant.binarySha256)` → при расхождении вернуть `binary_changed` (ловит подмену между `prepare` и `exec`).
  2. Собрать чистый `env`: только `{ PATH: "/usr/sbin:/usr/bin:/sbin:/bin", HOME: "/root", LANG: "C.UTF-8", ...profile.env }` — никогда не прокидывать `process.env` демона или переменные агента (`LD_*`, `PYTHONPATH`, `BASH_ENV` и т.п. исключены по построению).
  3. Изоляция дерева процессов:
     - **Приоритет (Linux + systemd):** `systemd-run --quiet --pipe --wait --collect --scope --unit=muzzle-exec-<jti8> --property=KillMode=control-group --working-directory=<cwd> -- <execPath> ...argv` (дает гарантированный cgroup v2 kill всех потомков при `cancel`/`timeout` через `systemctl kill --kill-who=all`!).
     - **Fallback (контейнер без systemd / unit-тесты):** `Bun.spawn([execPath, ...argv], { cwd, env, stdin: "ignore", stdout: "pipe", stderr: "pipe", detached: true })` → `setsid()` новая process group, убийство через `process.kill(-pid, "SIGTERM")` → `3_000 ms` → `process.kill(-pid, "SIGKILL")` (паттерн из `5b0672f/clients/basic/src/tools/sudo.ts:49-62`).
  4. Чтение `stdout`/`stderr`: `readCapped` до `min(grant.maxOutputBytes, profile.maxOutputBytes, 1 MiB)` с **дренированием** остатка потока (не закрывать pipe, чтобы не убить ребёнка `SIGPIPE` — как в `clients/basic/src/tools/inject.ts:118-152`). Считает `outputSha256 = sha256(stdoutBytes || "\0" || stderrBytes)`.
  5. **Локальный аудит (`audit.ts`):** при каждом `exec` (успех/отказ/cancel/timeout) пишет структурированную JSON-строку в `stderr` (подхватывается `journald`): `{ ts, event, hostId, exclaveId, requestId, jti, callerUid, callerPid, profile, execPath, binarySha256, argv, cwd, status, exitCode, signal, durationMs, stdoutBytes, stderrBytes, outputSha256 }`. **Сырой stdout/stderr в `journald` не пишется.**
> **Review notes (важно до кодинга):**
> - `maxOutputBytes` из `prepare` — advisory: грант несёт серверный дефолт
>   (1 MiB), executor применяет `min(grant.maxOutputBytes, profile.maxOutputBytes)`.
>   Если нужен точный профильный потолок в гранте — добавить optional
>   `maxOutputBytes` в `SudoRequestParams` отдельным follow-up к Фазе 1.
> - **Same-UID trap:** `allowedUids` — per-UID, он не различает двух агентов под
>   одним UID. Дизайн исходит из «один exclave = один агент» и считает UID
>   границей доверия; для реальной изоляции агентов нужны разные UID/контейнеры.
> - **Runner spike:** проверить `systemd-run --scope --pipe --wait` с Bun на
>   целевом Linux/systemd; если `--pipe`/`--scope` несовместимы — использовать
>   PGID fallback. Это чекпоинт 2.4, не допущение.
> - **Output exposure:** сырые `stdout`/`stderr` уходят агенту (и дальше в LLM);
>   в journald — только размеры/хеши. Редакция root-вывода — TODO, тот же класс,
>   что `inject_secret` (не containment).

- **Спайк `fexecve`/`execveat` (выполнен в Фазе 2, внедрение — TODO до расширения пилота):**
  - Запись результата — в [`docs/design/spike-fexecve-result.md`](./spike-fexecve-result.md)
    (одноразовый исследовательский скрипт удалён после записи, история — в git):
    проверить на Linux Bun 1.4.5 два варианта: (a) `open(O_RDONLY|O_NOFOLLOW)` + передача FD без `O_CLOEXEC` в `Bun.spawn(["/proc/self/fd/<N>", ...])` vs (b) минимальный C-shim (~40 строк) с `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` + `close_range`. Зафиксировать артефакт спайка, но не блокировать v1-пилот.

---

## 5. Порядок маленьких шагов с зелёными чекпоинтами

- **Шаг 2.1 — Каркас workspace + `peercred.ts` + `daemon-unit.ts`:**
  - Создать `clients/execd/{package.json,tsconfig.json,build.sh}`, добавить в `package.json` (`workspaces`) и `scripts/check-coverage.ts`.
  - Портировать `peercred.ts` + `peercred.test.ts` из `5b0672f` (Linux-only, fail-closed при отсутствии `SO_PEERCRED`).
  - Обновить `packages/protocol/src/daemon-unit.ts` (host-level `muzzle-execd.service` + сниппеты `/etc/muzzle/{executor,grant-keys,sudo-policy}.json`).
  - **Чекпоинт 2.1:** `bun test clients/execd/src/peercred.test.ts packages/protocol && bun run typecheck`.
- **Шаг 2.2 — `config.ts`, `policy.ts`, `jti-store.ts`:**
  - Реализовать загрузку/валидацию `executor.json`, `grant-keys.json`, `sudo-policy.json` (с проверкой владельца/прав, отключаемой только DI-флагом в non-root unit-тестах), вычисление `policyHash`, матчинг профилей и `used_jti` SQLite WAL.
  - **Чекпоинт 2.2:** `bun test clients/execd/src/{config,policy,jti-store}.test.ts`.
- **Шаг 2.3 — `verify.ts`:**
  - Реализовать полный конвейер проверки `{ payloadB64, sigB64 }` (Ed25519 + ML-DSA-65, `hostId`, `callerUid`, `iat`/`exp`/`maxGrantTtlSec`, `jti` replay, policy ceiling).
  - **Чекпоинт 2.3:** `bun test clients/execd/src/verify.test.ts` (тест совмещения с `signGrant` из `server/src/features/sudo/signing.ts`!).
- **Шаг 2.4 — `runner.ts` + `audit.ts`:**
  - Реализовать `prepare`, `exec` (v1 `realpath` + `stat` + `sha256` + `Bun.spawn` / `systemd-run --scope` с PGID fallback, чистый env, timeout `SIGTERM→3s→SIGKILL`, 1 MiB cap с дренированием, `outputSha256`), `cancel(jti)` и `audit.ts`.
  - **Чекпоинт 2.4:** `bun test clients/execd/src/runner.test.ts` (включая подмену файла между `prepare` и `exec` → `binary_changed`, убийство дерева дочерних процессов по `cancel`/timeout, обрезку > 1 MiB без SIGPIPE).
- **Шаг 2.5 — `protocol.ts`, `server.ts`, `index.ts`:**
  - Собрать UDS-сервер (`probe`/`prepare`/`exec`/`cancel`, `0750`/`0660`, `SO_PEERCRED`, per-UID cap, `SIGHUP` reload, `SIGTERM` graceful drain, `--check-config`, `--print-unit`).
  - **Чекпоинт 2.5:** `bun test clients/execd && bun run build:execd && bun run typecheck && bun run check`.
- **Шаг 2.6 — Спайк `fexecve`/`execveat` + root smoke-тест:**
  - Прогнать root-сценарий на Linux (реальный `SO_PEERCRED` чужой UID, реальный `0644 root:root` policy, реальный `systemd-run --scope` kill) и зафиксировать результаты спайка `fexecve` в TODO.
  - **Результат:** [`docs/design/spike-fexecve-result.md`](./spike-fexecve-result.md) — fd+`execveat` дизайн подтверждён (v1 его не включает), `systemd-run --scope` не принимает `--pipe`/`--wait`, kill требует суффикс `.scope`; root smoke (`scripts/smoke-execd-root.sh`) прошёл в PGID и scope режимах.

---

## 6. Тестовая матрица и Acceptance Criteria

**Unit-тесты без root (обязательны в `bun test`):**

- `peercred`: Linux glibc/musl probe, ошибка биндинга → `available: false`, отказ старта fail-closed.
- `config`: невалидный JSON, пустой `allowedUids` / `allowedUids: [0]`, mismatch `kid` vs `pubPem`, `maxGrantTtlSec > 60`.
- `policy`: corrupt JSON → deny-all, `profiles: []` → deny-all, встроенный запрет shell/интерпретаторов, отказ на `apt -o …` и `..` в `cwd`, детерминированный `policyHash`, `SIGHUP` reload (битый `sudo-policy.json` → deny-all; битый `grant-keys.json` → откат на старые ключи).
- `jti-store`: повтор `jti` → `grant_replayed`; закрытие и повторное открытие `jti.db` сохраняет защиту от replay; prune удаляет только `exp < now - 300`.
- `verify`: валидный Ed25519 grant от `server/src/features/sudo/signing.ts`, ротация с 2 ключами, неизвестный `kid`, tamper `payloadB64`, `hostId` mismatch, `callerUid` mismatch, просроченный `exp`, future `iat`, `exp - iat > maxGrantTtlSec`.
- `runner` + `server`: `probe` → `prepare` → `exec` → `cancel`; подмена файла между `prepare` и `exec` → `binary_changed`; PGID/cgroup kill убивает внучатый `sleep`; вывод > 1 MiB обрезается без `SIGPIPE`; `executor_busy` (`retryable: true`) при превышении `maxConcurrentPerUid`; чужой UID в `SO_PEERCRED` отбрасывается.

**Acceptance Criteria Фазы 2:**

1. `bun run build:execd` собирает standalone Linux-бинарь без runtime-зависимостей и без вшитых секретов/ключей.
2. На не-Linux `muzzle-execd` немедленно завершается с кодом `1`.
3. `muzzle-execd` не открывает сетевых сокетов, не хранит ключи агентов и принимает только валидные подписанные one-shot гранты в пределах `/etc/muzzle/sudo-policy.json`.
4. Весь `bun test` + `bun run coverage:check` + `bun run typecheck` + `bun run check` зелёные.
