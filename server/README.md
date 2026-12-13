# Muzzle Server

Один Bun-процесс, три поверхности: HTTP/REST на `API_PORT` (дефолт `8081`), admin WebSocket
`GET /ws/admin` на том же порту и отдельный mTLS TCP-листенер для эксклавов на
`MUZZLE_EXCLAVE_TCP_PORT` (дефолт `8443`, wire v2).

Стек — только Bun: `Bun.serve`, `Bun.listen` (через `@muzzle/tunnel/bun`), `bun:sqlite`,
`Bun.file`, Web Crypto, `node:*`. Runtime-зависимостей нет: в `server/package.json` только
workspace-пакеты `@muzzle/{protocol,tunnel,validator,wire}`. Целевой рантайм — **Bun 1.4.5**
(`.bun-version`, `engines`); `startMuzzleServer` падает на старте, если версия ниже, потому
что mTLS-канал использует ML-DSA.

Quick start (`bun install`, `bun run seed`, `MUZZLE_WEB_PASSWORD=… bun run start`) — в
корневом [`README.md`](../README.md). Здесь внутренности: структура, env, маршруты, протокол,
деплой.

> **Источники истины.** Провод exclave-канала — [`docs/design/muzzle-tunnel.md`](../docs/design/muzzle-tunnel.md)
> и `packages/wire/src/*`; поведение сервера — `server/src/**`. `docs/archive/protocol-v1.md` —
> **historical**: он описывает удалённый v1-wire (`uint32BE | uint8 type`, `welcome 0x01`,
> `op 0x02`, кадр `pins 0x07`) и контрактом больше не является. Живыми в нём остались admin WS
> и часть REST, и то не полностью.

---

## 1. Как запускается

`startMuzzleServer()` в `src/app.ts` — единственный composition root: `loadConfig()` →
`openDatabase()` (WAL, `foreign_keys=ON`, `busy_timeout=5000`, идемпотентные миграции) →
`closeAllOpenSessions(db, "server_restart")` → `ensureServerCertificate()` (пара из
`MUZZLE_TLS_CERT_PATH`/`_KEY_PATH` или self-signed `ml-dsa-65` на 3650 дней) → домен
(`createVaultOpsHandler`, `Hub`, `ExclaveTcpTransport`, `AdminWsTransport`, `BuildQueue(2)`,
`Router` + маршруты фич) → `Bun.serve` (TLS, только если задана пара файлов) →
`exclaveTransport.start()`.

Дальше печатается баннер, запускается pairing-код с ротацией раз в 5 минут, prune `ops_log`
(раз в 5 минут) и фоновый проход по источникам (`MUZZLE_SOURCE_SYNC_MS`). `SIGINT`/`SIGTERM` →
`stop()`: таймеры → `exclaveTransport.shutdown()` (DRAIN 5 с, затем `1001`) → `hub.shutdown()`
(`server_shutdown` строкам сессий, `1001` admin-каналам) → `server.stop(true)` → `db.close()`.

`src/index.ts` — обёртка: баннер (`URL`, `User`, `Password` с пометкой источника, `Database`,
`Artifacts`, `Static`, `Builds: mock|real`) и сигналы; версию Bun проверяет `requireBunVersion`
внутри `startMuzzleServer`. Порт баннера берётся из `server.port`, поэтому эфемерный порт тестов
виден честно.

```bash
bun run start          # bun server/src/index.ts
bun run dev:server     # то же с --watch
bun run seed -- --force
```

---

## 2. Структура `server/src`

```text
server/
├── package.json, fixtures/demo.json   # зависимости @muzzle/*; демо-данные для seed
├── src/
│   ├── index.ts              # entry point: баннер и сигналы
│   ├── app.ts                # composition root: config → db → auth → hub → router → serve
│   ├── seed.ts               # демо-данные; CLI `bun run seed [-- --force]`
│   ├── core/
│   │   ├── config.ts, db.ts        # env → ServerConfig; схема, PRAGMA, миграции
│   │   ├── sudo-state.ts           # SQLite JSON sudo-проекции: corrupt → deny-all shape
│   │   ├── ops.ts                  # transport-neutral порт: OpsPeer, handler, OpOutcome
│   │   ├── tls.ts, cookies.ts      # self-signed сертификаты; port-aware session cookie
│   │   ├── ratelimit.ts, context.ts, text.ts, crypto.ts, errors.ts, validation.ts, ws.ts
│   │   ├── http/                   # body.ts, origin.ts, response.ts, router.ts
│   │   └── providers/              # port, registry, process, http-status, singleflight
│   └── features/
│       ├── auth/, exclaves/        # credential'ы, pairing, лимиты; CRUD, пины, build, rotation
│       ├── secrets/, vault/        # локальные секреты; read-model + ops-хендлер
│       ├── sources/, external/     # внешние источники (drivers/); привязки и presence
│       ├── sessions/, logs/, stats/, health/, static/
│       ├── sudo/                   # gate service/routes, signing, expiry, ops
│       └── hub/                    # service, slot-registry, session-lifecycle, presence
│           ├── ports.ts, ports-v2.ts             # порты домена; мост к @muzzle/tunnel/hub
│           ├── transport-tcp-exclave.ts         # mTLS-листенер и pre-auth caps (wire v2)
│           ├── transport-ws-admin.ts, ws-handler.ts   # /ws/admin и единственный WS-handler
│           ├── admin-bus.ts, admin-requests.ts   # snapshot, события, resync, logs tail
│           └── heartbeat.ts, close.ts, types.ts
└── test/                     # интеграционные тесты; feature-local *.test.ts лежат в src
```

---

## 3. Правило зависимостей

```text
app.ts / index.ts / seed.ts  →  features/*  →  core/
(composition root)              (срезы)        (config, db, http, ws, ops, tls, cookies,
                                                ratelimit, providers, context, text)
```

1. `core/*` не импортирует `features/*` и composition root; фича импортирует другую фичу
   **только** через её `index.ts` (deep-import, в том числе `import type`, запрещён).
2. Внутри фичи слои идут в одну сторону: `routes.ts` → `service.ts` → `repository.ts`; SQL
   знает только `repository.ts`. У `hub` роль `routes.ts` играют транспорт-адаптеры, домен видит
   только порты из `ports.ts`. Публичный API фичи — её `index.ts`.

Правило проверяется тестом, а не компилятором: `server/test/architecture.test.ts` читает AST
через `Bun.Transpiler.scanImports` и валит прогон на deep-import, на `core → feature`, на SQL
вне `repository.ts` и на цикле между фичами.

---

## 4. Конфигурация

Все переменные читает один `loadConfig()` (`core/config.ts`). Пустая строка = «не задано».

| Переменная                                                     | Дефолт                                                  | Что делает                                                           |
| -------------------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------- |
| `API_PORT`                                                     | `8081`                                                  | порт HTTP; значение `0` из env не принимается (fallback `8081`)      |
| `MUZZLE_WEB_USERNAME`                                          | `operator`                                              | имя администратора                                                   |
| `MUZZLE_WEB_PASSWORD`                                          | см. ниже                                                | пароль администратора                                                |
| `MUZZLE_SERVER_PASSWORD`                                       | —                                                       | legacy-алиас `MUZZLE_WEB_PASSWORD`                                   |
| `MUZZLE_DB_PATH`                                               | `./data/muzzle.db`                                      | файл SQLite                                                          |
| `MUZZLE_ARTIFACT_DIR`                                          | `./data/artifacts`                                      | куда складываются собранные бинарники                                |
| `MUZZLE_STATIC_DIR`                                            | `web/dist`                                              | статика SPA; нет каталога — API всё равно работает                   |
| `MUZZLE_BUILD_SCRIPT`                                          | `<repo>/clients/basic/build.sh`                         | скрипт сборки артефакта                                              |
| `MUZZLE_BUILD_MOCK`                                            | off                                                     | `1`/`true`/`yes` — build пишет JSON-манифест вместо бинарника        |
| `MUZZLE_SEED_DEMO`                                             | off                                                     | засеять демо при пустой БД на старте                                 |
| `VAULT_SEED_FILE_PATH`                                         | —                                                       | плоский JSON-сид секретов; импорт только если секретов 0             |
| `MUZZLE_CORS_ORIGIN`                                           | non-prod: `http://localhost:3000,http://localhost:5173` | allowlist origin'ов через запятую; в prod пусто                      |
| `MUZZLE_TLS_CERT_PATH` / `_KEY_PATH`                           | —                                                       | PEM-пара для HTTPS/wss и mTLS-листенера; без неё — self-signed       |
| `MUZZLE_TLS_CERT_ALG` / `_DAYS`                                | `ml-dsa-65` / `3650`                                    | `ed25519` — rollback; срок жизни сгенерированных сертификатов        |
| `MUZZLE_EXCLAVE_CERT_ALG`                                      | `ml-dsa-65`                                             | алгоритм клиентского сертификата эксклава                            |
| `MUZZLE_ROTATION_WINDOW_MS`                                    | `86400000`                                              | окно rotation-gate: не видели дольше — stale                         |
| `MUZZLE_EXCLAVE_TCP_PORT` / `_HOST`                            | `8443` / `0.0.0.0`                                      | mTLS-листенер; порт `0` = эфемерный; legacy `MUZZLE_ENCLAVE_TCP_*`   |
| `MUZZLE_EXCLAVE_MAX_CONNECTIONS` / `_MAX_PER_IP`               | `256` / `128`                                           | pre-auth caps сокетов: глобальный и на IP                            |
| `MUZZLE_SESSION_HEARTBEAT_MS` / `_TIMEOUT_MS`                  | `30000` / `90000`                                       | ping-тик и порог молчания (`4408`); timeout — kernel `deadWindowMs`  |
| `MUZZLE_SESSION_STALE_MS`                                      | `heartbeat × 2`, не меньше `+1`                         | окно «живой, но stale» для 4409/4410 и `retryAfterMs` у 4409         |
| `MUZZLE_OPS_LIMIT` / `_WINDOW_MS`                              | `20` / `10000`                                          | ops на окно на эксклав                                               |
| `MUZZLE_OPS_FRAME_BYTES`                                       | `131072`                                                | клампится к 128 KiB wire-капа в `welcome.limits.maxBody`             |
| `MUZZLE_OPS_MAX_CONCURRENT`                                    | `4`                                                     | `welcome.limits.maxInflight`                                         |
| `MUZZLE_SUDO_SIGNING_{KEY,PUB}_PATH`                           | `<dbDir>/sudo-grant-key.pem` / `sudo-grant-pub.pem`     | Ed25519 grant key pair (`0600`/`0644`); half pair aborts startup     |
| `MUZZLE_SUDO_SIGNING_{KEY,PUB}_NEXT_PATH`                      | —                                                       | staged rotation pair; set both or neither                            |
| `MUZZLE_SUDO_SIGNING_ALG`                                      | `ed25519`                                               | grant signature algorithm (`ed25519`/`ml-dsa-65`)                    |
| `MUZZLE_SUDO_GRANT_TTL_SEC` / `MUZZLE_SUDO_DEFAULT_TIMEOUT_MS` | `60` / `60000`                                          | grant TTL (clamped 5..60) / default command timeout (1 000..600 000) |
| `MUZZLE_SOURCE_SYNC_MS`                                        | `60000`                                                 | период фонового прохода по источникам                                |
| `MUZZLE_SOURCE_MAX_CONCURRENT` / `_TIMEOUT_MS` / `_OUTPUT_CAP` | `4` / `15000` / `4194304`                               | операции на источник, бюджет одной операции, cap вывода субпроцесса  |

Пароль: `MUZZLE_WEB_PASSWORD` (или алиас) → `muzzle` в demo-режиме (`NODE_ENV` не `production`)
→ случайный, напечатанный в баннере вместе с источником.

**Build-time, не `ServerConfig`:** `MUZZLE_EMBED_SERVER_CERTS` — JSON-массив PEM-ов
дополнительных пинов сервера. Читается напрямую в `features/exclaves/build.ts`
(`parseServerCertPins`) и уходит в сборку как есть; невалидный массив даёт warn и одиночный
пин, поэтому опечатка теряет запасной пин, а не ломает сборку.

**Не серверные переменные:** `MUZZLE_URL` читают `scripts/pair.ts` и `web/vite.config.ts` (как
`VITE_API_BASE`), `MUZZLE_PUBLIC_URL` — только pair-скрипт; `MUZZLE_PASSWORD` — третий фолбэк
пароля для него же.

---

## 5. Аутентификация и security

**Credential'ы, в порядке приоритета** (`credentialsFromRequest` в `features/auth/service.ts`,
потребитель — `Auth.identityFromRequest`): cookie сессии → `Authorization: Bearer <token>` →
HTTP Basic для CLI. Basic не создаёт строку сессии, поэтому `GET /api/auth/session` под ним
отдаёт вычисленный `expiresAt`.

**Cookie.** Имя — `muzzle_session`; при `Host` с портом оно суффиксится портом
(`muzzle_session_8081`), чтобы локальные инстансы на одном хосте не конфликтовали (при чтении
принимается и непортовое имя). Атрибуты: `Path=/`, `HttpOnly`, `SameSite=Lax`, `Secure` при
`https`/`X-Forwarded-Proto: https`, TTL 30 дней. В куке — сам bearer token, в базе — его sha256.

**Брутфорс.** Пароль: 8 неудач за 60 с на IP → `429` с `retry-after`, пароль длиннее 512
символов отклоняется без хеширования; тот же per-IP бюджет — на всех admin-маршрутах (`requireAdmin`
и upgrade `/ws/admin`) и на TCP-листенере эксклавов. Pairing-код: 6 цифр, TTL 5 минут,
одноразовый, до 32 живых, 5 неудач за 60 с на IP и 25 за 60 с глобально.

**CSRF.** Защита — не режим cookie, а **Origin-guard** (`core/http/origin.ts`): для
cookie-мутаций (`POST`/`PATCH`/`DELETE` с заголовком `cookie`) origin обязан совпасть с `Host`
или быть в `MUZZLE_CORS_ORIGIN`; запрос без `Origin` считается небраузерным и пропускается, без
cookie — не проверяется вовсе. `SameSite=Lax` (а не `Strict`) сохранён намеренно: `Strict`
отрезал бы cookie при обычном переходе в консоль, а от cross-site POST защищает Origin-guard.

**Identity эксклава — сертификат, не токен.** Клиентский сертификат самоподписанный, его
sha256-fingerprint (нормализованный, без двоеточий) лежит в `exclaves.cert_fingerprint`:
неизвестный → `4401 invalid_certificate`, отозванный → `4403 revoked`. Обратная сторона — в
бинарник вшит пин серверного сертификата (плюс `MUZZLE_EMBED_SERVER_CERTS`), и подмена сервера
даёт `4402`. Строка `exclaves` хранит `token_hash`/`token_prefix`, но по проводу токен не
проверяется: префикс нужен для маски в API (`••••••••<prefix>`) и имени артефакта, а
token-аутентификации в проекте нет.

---

## 6. SQLite

Один файл (`MUZZLE_DB_PATH`), WAL, `foreign_keys=ON`, `busy_timeout=5000`. Таблицы: `secrets`,
`secret_values`, `secret_sources`, `secret_bindings`, `source_kinds`, `exclaves`, `sessions`,
`admin_sessions`, `ops_log`, `sudo_requests`, `schema_meta`; миграции идемпотентны и идут при
открытии БД.

- **`ops_log`** — только сторона запроса: `{ts, exclave_id, session_id, op_id, method, params,
  status, error_code, duration_ms, source_id}`. Результат (а значит и значение секрета) не
  пишется никогда; `params` обрезается до 4 KiB, `method` — до 64 символов. Retention: 30 дней
  и 250 000 строк на эксклав, prune на старте и раз в 5 минут.
- **`sessions`** — по строке на admitted-сессию (`connected_at`, `last_heartbeat_at`,
  `disconnected_at`, `remote_addr`, `close_reason`); presence живёт в памяти и мерджится в
  ответы как `connected`/`activeSessions`/`lastSeenAt`.
- **`admin_sessions`** — хеш токена, пользователь, `expires_at`; просроченные чистятся при
  старте и при создании новой сессии, отдельного таймера нет.

Демо: `bun run seed` (только в пустую БД) или `bun run seed -- --force` (сбрасывает демо-срезы);
`MUZZLE_SEED_DEMO=1` делает то же на старте, `VAULT_SEED_FILE_PATH` импортирует плоский JSON-сид,
если в базе нет ни одного секрета.

---

## 7. REST API

Все маршруты, кроме `/api/health` и публичных шагов auth, требуют admin-credential. Ошибки —
JSON `{ "error": "..." }`, тело — до 1 000 000 байт, ответы несут `cache-control: no-store`.

| Метод и путь                            | Примечание                                                                                                   |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `GET /api/health`                       | `{ok, mock}`; публичный, без auth                                                                            |
| `POST /api/auth/login`                  | `{password}` → `{token, user, expiresAt}`; cookie **не** ставится                                            |
| `POST /api/auth/pair`                   | admin-only; `{code, expires_in}`                                                                             |
| `POST /api/auth/pair/redeem`            | публичный (код = credential); ставит HttpOnly cookie                                                         |
| `POST /api/auth/pair/consume`           | публичный; возвращает bearer token для CLI                                                                   |
| `GET /api/auth/session`                 | `{authenticated, user, expiresAt}`                                                                           |
| `POST /api/auth/logout`                 | удаляет сессию и чистит cookie                                                                               |
| `GET /api/exclaves`                     | список с presence                                                                                            |
| `POST /api/exclaves/build`              | `{name, port, baseUrl, target}` → `201 {exclave, fileName}`; `409` на имя                                    |
| `GET /api/exclaves/rotation-status`     | `?pinsHash=<sha256-hex>`; `{rotationWindowMs, expectPinsHash, safeToRotate, exclaves[]}`                     |
| `GET`/`DELETE /api/exclaves/:id`        | запись; hard delete (строка, артефакт, живой сокет) → `204`                                                  |
| `GET /api/exclaves/:id/download`        | артефакт потоком; после revoke — `410`                                                                       |
| `POST /api/exclaves/:id/revoke`         | `ExclaveRecord`; живая сессия закрывается `4403`                                                             |
| `GET /api/exclaves/:id/sessions`        | история сессий конкретного exclave                                                                           |
| `GET /api/secrets`                      | маскированные записи + provenance (origin, source, freshness, pending…)                                      |
| `POST /api/secrets`                     | `201`; `data` до 256 KiB, `note` до 4 KiB                                                                    |
| `PATCH /api/secrets/:id`                | для bound-секрета `value`/`data`/`type` → `422 value_managed_by_source`                                      |
| `DELETE /api/secrets/:id`               | `204`                                                                                                        |
| `GET /api/sources`                      | `{sources}` + `bindingCount`                                                                                 |
| `POST /api/sources`                     | `201`                                                                                                        |
| `GET /api/sources/kinds`                | `{kinds}` — дескрипторы для формы; единственный драйвер — `vaultwarden`                                      |
| `GET`/`PATCH`/`DELETE /api/sources/:id` | запись, частичное обновление, удаление (`?force=1` — снять привязки)                                         |
| `POST /api/sources/:id/probe`           | проверка соединения/расшифровки; успех дёргает синк                                                          |
| `GET /api/sources/:id/items`            | элементы источника глазами провайдера                                                                        |
| `GET /api/sources/:id/bindings`         | `{bindings}`                                                                                                 |
| `POST /api/sources/:id/sync`            | `{report}`; ручной проход presence                                                                           |
| `GET /api/secrets/:id/binding`          | привязка секрета; `404`, если её нет                                                                         |
| `POST /api/secrets/:id/unbind`          | снять привязку → `{secretId}` (то же — `DELETE /api/bindings/:secretId`)                                     |
| `GET /api/sessions`                     | `exclaveId` (legacy `enclaveId`), `active=true\|false`, `limit` 1..1000 (100)                                |
| `GET /api/logs`                         | `exclaveId`, `method`, `status=ok\|err`, `before` (id-курсор), `limit` 1..1000 (200)                         |
| `GET /api/stats`                        | `{exclaves{total,active,revoked,connected}, secrets{total}, sessions{active,total}}`                         |
| `PATCH /api/exclaves/:id/sudo`          | `{enabled?, allowedBins?, policy?}`; v1 policy only `always`; `409` without elevating posture                |
| `POST /api/exclaves/:id/sudo/revoke`    | `{killInFlight?}` → `{revoked, pushed}`; pushes `Event sudo.revoke`                                          |
| `GET /api/sudo/requests`                | sudo audit history (`exclaveId`, `status`, `before`, `limit` 1..200, `requestId`) → `{requests, nextBefore}` |
| `GET /api/sudo/signing-keys`            | active/staged grant public keys + `/etc/muzzle/grant-keys.json` snippet                                      |
| `GET /api/sudo/rotation-status?kid=`    | rotation gate over `pinnedGrantKids` of enabled exclaves                                                     |

- `before` у `/api/logs` — эксклюзивный id-курсор: ответ содержит только строки с меньшим
  `id`; «есть ли ещё» вызывающий узнаёт, запросив `limit + 1`.
- `before` у `/api/sudo/requests` — непрозрачный base64url-курсор `(created_at, id)`; сервер
  отдаёт его в `nextBefore` на полной странице (`null` — история кончилась), и вызывающий
  возвращает его как `before`, не разбирая содержимое. Невалидный/неканонический курсор —
  `400 {reason:"before"}` (`requestId`-курсоры прошлой версии больше не принимаются).
- `/api/sudo/requests` в режиме списка отдаёт `argsCount` + ограниченный `argsPreview`
  (`MAX_REQUESTS_LIMIT = 200`), а не полный argv (F63); полный `args` — только у detail-чтения
  `?requestId=`, которое отвечает тем же конвертом `{requests, nextBefore}` с одной записью.
- Неизвестный `/api/*` → JSON-`404` (не SPA-fallback),
  чужой метод → `405` + `allow`; `400` — битый запрос, `422` — валидация, `429` — лимит попыток
  с `retry-after`, `413` — слишком большое тело.

---

## 8. Admin WebSocket `/ws/admin`

Живая часть контракта (не путать с удалённым v1-wire). Апгрейд авторизуется теми же
credential'ами: невалидный — HTTP `401`, исчерпанный per-IP бюджет — `429` **до** upgrade. На
`open` канал получает `snapshot` (`{stats, exclaves, sessions до 100}`), дальше сервер пушит
`exclave.created|connected|disconnected|deleted|revoked|updated`,
`session.conflict {exclave, remoteAddr, occurredAt}`, `secret.created|updated|deleted`,
`source.created|updated|deleted|synced`, `sudo.resolved {id, status}` (минимальный nudge),
`logs.entry` (только совпавшим фильтрам). События больше 64 KiB фрейма не отправляются:
`AdminBus.broadcast` логирует и дропает их (F63), а консоль перечитывает состояние по REST.

Запросов ровно три (`features/hub/admin-requests.ts`), deny-by-default: фрейм с неизвестным
`type` молча игнорируется, известный с плохими полями — `admin.error`.

| Запрос                     | Ответ                                                                        |
| -------------------------- | ---------------------------------------------------------------------------- |
| `{"type":"resync"}`        | новый `snapshot`; чаще одного раза в секунду → `admin.error rate_limited`    |
| `{"type":"logs.watch", …}` | ответа нет; фильтр `{exclaveId?, method?, status?}` заменяет прежний целиком |
| `{"type":"logs.unwatch"}`  | ответа нет; tail выключается                                                 |

`reqId` (строка 1..64 или неотрицательное целое) эхоится в `snapshot` и `admin.error`;
`admin.error` = `{type, for, code: "bad_request"|"rate_limited", message, reqId?}`, сокет при
этом не закрывается.

Границы: входящий фрейм до 64 KiB (`maxPayloadLength`), больше — `1009`; неудачная запись
(`send` вернул `false`) — честный `close(1001, "send_failed")`, иначе клиент остался бы в
«live» с потерянными событиями. Сервер шлёт `ping` каждые `MUZZLE_SESSION_HEARTBEAT_MS`, а
канал, молчащий дольше `MUZZLE_SESSION_TIMEOUT_MS`, получает `4408 heartbeat_timeout`;
app-`pong` — `{type:"pong", ts, serverTime}`. Строк в ответах нет by design: пагинация — REST.

---

## 9. Exclave-канал (wire v2)

**Транспорт и кадр.** Нормативное описание — [`docs/design/muzzle-tunnel.md`](../docs/design/muzzle-tunnel.md)
и `packages/wire/src/*`; ниже — то, что делает сервер. Отдельный TCP+TLS листенер
(`transport-tcp-exclave.ts` поверх `@muzzle/tunnel/bun`): клиентский сертификат обязателен,
проверка цепочки выключена (сертификаты самоподписанные), identity — fingerprint из
`resolvePeer` (§5), pre-auth caps срабатывают на `open`, до TLS handshake. Кадр — 10-байтовый
заголовок `MZ2\0 | 0x02 | type | bodyLen` (big-endian) плюс тело UTF-8 JSON в каждом кадре.
Глобальный cap тела — 512 KiB; per-type: `Op`/`OpResult` — 128 KiB, `Error` — 16 KiB,
`Event` — 8 KiB, `EventAck` — 1 KiB, `bye.reason` — 1024 байта. Превышение → `1009`, а не `1002`.

**Handshake** `hello → welcome → attest → ready`:

- `welcome`: `version`, `sessionId`, `serverNonce`, `heartbeatMs`, `ackEvery: 1`,
  `trustEpoch: 0`, `resume: false`, `limits{maxBody, maxInflight, opsPerWindow, windowMs,
  sendWindowBytes: 0, eventWindow: 0}`, `capabilities`, `serverTime`. Лимиты — из `MUZZLE_OPS_*`,
  `maxBody` клампится к 128 KiB; `resume`/`sendWindowBytes`/`eventWindow` зарезервированы и
  всегда нулевые — resume-семантики нет.
- `attest.pins` — fingerprint'ы серверных пинов, вшитых в бинарник; сервер хеширует их в
  `exclaves.last_pins_hash` (опора rotation-gate). `attest.posture` сохраняется в
  `exclaves.last_posture_json`/`last_posture_at` (кап 8 KiB; пустой `{}` не затирает прошлую
  позу) и питает `Ready.sudoEnabled`.
- `ready`: `capabilities`, `sudoEnabled` (вычисляется из `sudo_enabled` + elevating posture;
  false по умолчанию), `expiresAt` (+1 час), `trustEpoch: 0`. `enroll`/`renew` сервер не
  обслуживает: неизвестный сертификат — это `4401`, а не enroll.

**Слот.** Один admitted-туннель на exclave (`slot-registry.ts`). Второе подключение при живом
слоте (молчание меньше `MUZZLE_SESSION_STALE_MS`) — `4409 session_conflict` со структурным
`retryAfterMs = sessionStaleMs`; инцидент считается и уходит админам как `session.conflict`.
Stale-слот вытесняется: старый закрывается `4410 superseded`, новый принимается. Текст причины
— просто `session_conflict`, окно в тексте не кодируется.

**Ops.** `capabilities` — шесть методов: `secrets.list {limit?, offset?}`, `secrets.get
{key, field?}`, `secrets.inject {key, envVar, command, args?, field?}`, `sudo.request`,
`sudo.status`, `sudo.report`. Sudo возвращает подписанный one-shot grant в `OpResult`
(`sudo.request`/`sudo.status`; никогда в `Event`). Rate-gate на эксклав
(`MUZZLE_OPS_LIMIT` / `MUZZLE_OPS_WINDOW_MS`) срабатывает до валидации params, затем диспетчер.
Ответы: `opResult {opId, result, durationMs}` и `error {opId, code, message, retryable,
details?}` (`opId: null`, если в запросе не было валидного id). Коды: `unknown_op`,
`bad_request`, `not_found`, `mode_forbidden`, `bin_not_allowed`, `secret_pending`, `busy`,
`rate_limited`, `server_error`, `sudo_unavailable`, `sudo_disabled`, `sudo_expired`,
`upstream_unavailable`, `upstream_auth`, `upstream_timeout`, `upstream_rate_limited`;
`retryable` сервер ставит `busy`, `rate_limited`, `server_error` и `upstream_*`, кроме
`upstream_auth`. `details.reason` у sudo уточняет отказ (`no_posture`, `unsupported_os`,
`disabled`, `request_id_conflict`, `not_approved`, `already_reported`, …). Сверх реестра ядро туннеля само шлёт `error
{code:"draining"|"overloaded", retryable:true}` — OP в drain-фазе или при полной очереди op.
Каждый op пишется строкой в `ops_log` (запросная сторона, без результата).

**`Op.deadlineMs` обязателен на проводе, но сервер его не исполняет**: поле не доходит до
обработчика, дедлайн 10 с держит клиент (`clients/basic/src/api/tcp.ts`).

**Close-коды** (`packages/wire/src/close.ts` — единственный источник; `1006` по проводу не
ходит): `1000` — штатное закрытие (после DRAIN пир видит `drained`, в строке —
`server_shutdown`); `1001` — `server_shutdown`/`server_restart`, на admin WS ещё `send_failed`;
`1002` — битый кадр (`bad_frame`, `bad_version`, `bad_schema`, `unknown_type`); `1009` —
`too_large` или переполнение inbound-очереди; `1011` — `session_failed`; `4401` — **invalid
certificate** (не токен); `4402` — untrusted server (клиентская сторона); `4403` — отозван;
`4408` — handshake или heartbeat timeout; `4409` — session_conflict (+ `retryAfterMs`);
`4410` — superseded более новым подключением.

**Не реализовано:** только `enroll`/`renew` — это поверхность пакета, а не поведение сервера
(неизвестный сертификат всегда `4401`). Event-plane и sudo реализованы: `Event`/`EventAck`
ходят в `ready`/`draining`; `onEventAck` остаётся опциональным и в `app.ts` не подключён;
`sudo.*` — три метода (`sudo.request`/`sudo.status`/`sudo.report`) в общем реестре.

**Shutdown.** Перед закрытием листенера каждому admitted-туннелю уходит `DRAIN` с дедлайном
5 с; после `DRAIN_ACK` и опустошения in-flight пир закрывается `1000 drained`, не успевшие —
hard close.

---

## 10. Сборка эксклава

`POST /api/exclaves/build` принимает `{name, port, baseUrl, target}`: имя — 2–32 символа, первый
символ буква/цифра, дальше буквы, цифры, `-`, `_`; `port` обязателен (подставляется в `baseUrl`);
`baseUrl` — `http(s)` без credentials, пути, query и hash; `target` — один из пяти
(`bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`, `bun-darwin-x64`, `bun-windows-x64`).

Сервер выдаёт `exclaveId`, self-signed клиентский сертификат (`MUZZLE_EXCLAVE_CERT_ALG`,
`MUZZLE_TLS_CERT_DAYS`), `token_hash`/`token_prefix` и имя файла `muzzle-<name>-<prefix>[.exe]`;
сборка идёт через `BuildQueue(2)` — не больше двух процессов одновременно.

Скрипт (`MUZZLE_BUILD_SCRIPT`) запускается как `sh <script>` с env `BUN_BIN`, `OUTFILE`,
`BUILD_TARGET`, `MUZZLE_EMBED_BASE_URL`, `MUZZLE_EMBED_EXCLAVE_TCP_PORT`,
`MUZZLE_EMBED_CLIENT_CERT`, `MUZZLE_EMBED_CLIENT_KEY`, `MUZZLE_EMBED_SERVER_CERT` плюс
унаследованное окружение, из которого вычищены `MUZZLE_WEB_PASSWORD`, `MUZZLE_SERVER_PASSWORD`,
`MUZZLE_TLS_KEY_PATH`, все `MUZZLE_SOURCE_*` и credential'ы источников;
`MUZZLE_EMBED_SERVER_CERTS` проходит через это env и валидируется перед сборкой.

`MUZZLE_BUILD_MOCK=1` пишет вместо бинарника JSON-манифест (`mock: true`, те же runtime-факты:
`baseUrl`, порт канала, клиентские cert/key, серверный пин). Токена нет ни в манифесте, ни в
реальном бинарнике: идентичность даёт сертификат. Артефакт лежит в `MUZZLE_ARTIFACT_DIR`;
`download` отдаёт его целиком (`Content-Disposition`), `revoke` закрывает живой сокет и
превращает скачивание в `410`, `DELETE` удаляет строку и файл.

---

## 11. Статика и CORS

Всё, что не `/api/*` и не `/ws*`, отдаёт `features/static`: файл из `MUZZLE_STATIC_DIR`, а если
такого нет — `index.html` (SPA-fallback). `index.html` идёт с `no-cache`, остальное —
`public, max-age=3600`; путь нормализуется и проверяется на выход из корня (`..`, NUL,
`resolve`-префикс), не-GET/HEAD → `405`. Без каталога API работает, статика отвечает JSON-`404`.

CORS: при `Origin` из `MUZZLE_CORS_ORIGIN` ответ получает `access-control-allow-origin`,
`allow-credentials: true`, `vary: Origin`, `expose-headers: Content-Disposition, X-Request-Id`,
preflight — `204` с `max-age 600`. Прокси для dev-консоли не нужен: Vite ходит на сервер
напрямую, origin API задаётся `VITE_API_BASE` (из `MUZZLE_URL`).

---

## 12. Docker и деплой

`Dockerfile` — multi-stage на `oven/bun:1.4.5`: стадия `web` собирает SPA и отдаёт `web/dist` в
рантайм, рантайм ставит только production-deps и копирует `server/src`, `clients/basic`,
`packages/{protocol,validator,wire,tunnel}`. Env образа: `NODE_ENV=production`, `API_PORT=8081`,
`MUZZLE_EXCLAVE_TCP_PORT=8443`, `MUZZLE_DB_PATH=/app/data/muzzle.db`,
`MUZZLE_ARTIFACT_DIR=/app/data/artifacts`, `MUZZLE_STATIC_DIR=/app/web/dist`; `EXPOSE 8081 8443`.

`docker-compose.yml` требует `MUZZLE_WEB_PASSWORD` (`${MUZZLE_WEB_PASSWORD:?…}` — без него
compose падает на подстановке, это лучше случайного пароля только в логе контейнера) и монтирует
`./data:/app/data`. Опциональный сид включается так:

```bash
cp secrets.example.json secrets.json      # иначе Docker создаст каталог на этом пути
# затем раскомментируйте VAULT_SEED_FILE_PATH и mount в docker-compose.yml
MUZZLE_WEB_PASSWORD=change-me docker compose up --build
```

Смонтированный несуществующий файл Docker создаёт как **каталог**: импорт упадёт с warning —
сервер стартует, но шумно. HTTPS наружу — reverse proxy или `MUZZLE_TLS_CERT_PATH`/`_KEY_PATH`.

---

## 13. Тесты и проверки

Workspace'ов десять, у каждого есть `typecheck`: `server`, `clients/basic`, `clients/execd`,
`scripts`, `e2e`, `web`, `packages/{protocol,tunnel,wire,validator}`.

```bash
bun test                # unit + integration (server/test + src/features/*/*.test.ts + client/execd)
bun run test:coverage   # то же с coverage/lcov.info
bun run coverage:check  # манифест по файлам
bun run bench:server    # внешний контрактный бенч: 30 проверок
bun run test:e2e        # скомпилированный бинарник ↔ отдельный серверный процесс
bun run verify          # check → typecheck → coverage → bench → e2e
```

- **Интеграционные тесты** поднимают сервер на случайном порту с временной БД
  (`useTestServer` в `server/test/helpers.ts`): auth и лимиты, secrets, exclaves
  build/download/revoke, `/api/logs`, sources, admin WS, mTLS (`4401`/`4403`/`4409`, пины, PQC),
  миграции, статика, архитектурные границы.
- **Coverage-манифест** (`scripts/check-coverage.ts`): каждый файл под `server/src`,
  `clients/basic/src`, `clients/execd/src`, `packages/protocol/src`, `packages/validator/src`
  обязан иметь `SF`-запись в `lcov.info`; исключения — `clients/basic/src/index.ts` (живёт
  только в e2e) и `packages/validator/src/types.ts` (типы стираются). Проценты advisory,
  порога нет.
- **Contract matrix** (`server/test/contract.test.ts` + `contract/ops-v1.json`): у каждого
  advertised метода есть вектор, а каждый код реестра либо покрыт вектором, либо явно отнесён к
  отдельному fault-тесту (`DEDICATED`); meta-тесты валят прогон на любом рассинхроне.
- **Bench** (`scripts/contract-bench.ts`) — 30 проверок через публичный HTTP/WS: auth и лимиты,
  secrets CRUD, build/download/revoke, `4401`/`4409`, admin snapshot, статистика, SPA-fallback,
  рестарт-реконсиляция, ops по v2-wire. **E2E** — binary-набор 15 с на тест / 60 с на setup,
  sudo-набор 30 с на тест / 90 с на setup; `KEEP=1` оставляет временную директорию (в ней
  живой токен) для разбора.

---

## 14. Ограничения и исторические заметки

- Локальные значения секретов лежат в SQLite **открытым текстом** (`secret_values.data`), без
  шифрования at rest. Один процесс на файл БД: presence и admin-каналы в памяти, при старте все
  открытые строки `sessions` закрываются как `server_restart`.
- Credential-лимит (8/60 с на IP) — про подбор пароля, а не общий throttling. Симлинки внутри
  `MUZZLE_STATIC_DIR` не проверяются на выход за корень; build-скрипт считается доверенным
  (credential'ы вычищаются, песочницы нет); артефакт скачивается целиком, без Range; `API_PORT=0`
  из env невалиден (`8081`), эфемерный порт — только программный override (тесты).
- **Историческое:** `docs/archive/protocol-v1.md` описывает удалённый v1-wire; текущий
  контракт — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*` (+ `close.ts`).
