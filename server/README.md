# Muzzle Server — чистый Bun, без runtime-зависимостей

Сервер Muzzle Web UI и WebSocket-хаба, реализованный только на встроенных
возможностях Bun: `Bun.serve`, `Bun.file`, `Bun.write`, `bun:sqlite`, Web Crypto
и стандартном JavaScript. В `server/package.json` нет ни одной runtime-зависимости.
Проверено на Bun 1.4.4.

Это baseline-вариант для сравнения с NestJS и Hono: весь роутинг, парсинг cookie,
валидация, CORS, статика и WebSocket-протокол написаны руками.

> Старый MCP-контракт (`POST /build`, `GET /_temp/secret*`) удалён. Клиентский
> протокол будет проектироваться отдельно; сейчас хаб только учитывает
> подключения, heartbeat и историю сессий.

---

## 1. Архитектура

```text
┌──────────────────────────────┐
│ React UI (web/dist)          │
│ fetch('/api/*', credentials) │
└──────────────┬───────────────┘
               │ HTTP + cookie muzzle_session
               ▼
┌─────────────────────────────────────────────────────────────┐
│ Bun.serve                                                    │
│                                                              │
│  fetch(req, server)                                          │
│    ├─ OPTIONS ──────────────► CORS preflight                 │
│    ├─ /api/* ───────────────► Router (ручной match)          │
│    │                           ├─ Auth (cookie/Basic)        │
│    │                           ├─ services/clients.ts        │
│    │                           ├─ services/secrets.ts        │
│    │                           ├─ services/sessions.ts       │
│    │                           ├─ services/build.ts          │
│    │                           └─ services/stats.ts          │
│    ├─ /ws ──────────────────► server.upgrade() ──► Hub       │
│    └─ всё остальное ────────► static / SPA fallback          │
│                                                              │
│  bun:sqlite (WAL, foreign_keys, busy_timeout)                │
│    secrets, clients, sessions, admin_sessions                │
└─────────────────────────────────────────────────────────────┘
               ▲
               │ WebSocket /ws?role=client|admin
               │
┌──────────────┴───────────────┐
│ Muzzle client / admin UI     │
└──────────────────────────────┘
```

### Поток HTTP-запроса

1. `Router.handle()` разбирает `URL` и метод.
2. Для защищённых маршрутов `Auth.sessionFromRequest()` проверяет cookie
   `muzzle_session` или HTTP Basic.
3. Валидация тела и полей выполняется вручную в `services/validation.ts`.
4. Сервис читает/пишет SQLite синхронно через `bun:sqlite`.
5. Ответ сериализуется в JSON, ошибки всегда имеют вид `{ "error": "..." }`.
6. Все API-ответы получают `cache-control: no-store`; для разрешённого Origin
   добавляются CORS-заголовки с `Access-Control-Allow-Credentials: true`.

### Поток WebSocket

1. `GET /ws?role=...` приходит в обычный `fetch`.
2. Для client проверяется SHA-256 токена по `clients.token_hash` и
   `revoked_at IS NULL`. Невалидный токен всё равно апгрейдится, после чего
   сокет закрывается кодом `4401`.
3. Для admin проверяется cookie, `?auth_token=<base64(user:password)>` или
   HTTP Basic. Невалидный admin получает HTTP `401` до апгрейда.
4. `Hub` создаёт строку в `sessions`, отправляет `welcome`/`snapshot` и
   рассылает события админам.
5. Heartbeat: сервер шлёт WS ping-фреймы каждые
   `MUZZLE_SESSION_HEARTBEAT_MS`; клиент отвечает pong. Sweeper раз в
   `min(15 s, timeout / 3)` закрывает молчащие сокеты кодом `4408`.

---

## 2. Структура

```text
server/
├── package.json              # dependencies: {}
├── tsconfig.json
├── README.md
├── src/
│   ├── index.ts              # bootstrap, Bun.serve, banner, signals
│   ├── config.ts             # env -> ServerConfig
│   ├── db.ts                 # schema, PRAGMA, reconcileOpenSessions
│   ├── auth.ts               # cookie/Basic, admin_sessions, rate limit
│   ├── crypto.ts             # SHA-256, random hex/base64url, constant time
│   ├── errors.ts             # HttpError
│   ├── types.ts              # контракт UI
│   ├── ws.ts                 # Hub: sockets, heartbeat, snapshot, broadcast
│   ├── seed.ts               # demo seed + CLI
│   ├── http/
│   │   ├── router.ts         # ручной роутинг и все endpoint'ы
│   │   ├── body.ts           # JSON body, IP, path helpers
│   │   ├── response.ts       # json/error/CORS/preflight
│   │   └── static.ts         # безопасное разрешение файлов + SPA fallback
│   └── services/
│       ├── clients.ts        # clients CRUD, токены, артефакты
│       ├── secrets.ts        # secrets CRUD, маскирование, импорт
│       ├── sessions.ts       # история сессий, heartbeat, reconcile
│       ├── stats.ts          # агрегаты для /api/stats и snapshot
│       ├── build.ts          # mock/real build + очередь на 2
│       └── validation.ts     # ручная валидация входных данных
└── test/
    ├── helpers.ts
    ├── auth.test.ts
    ├── secrets.test.ts
    ├── clients.test.ts
    ├── ws.test.ts
    └── static.test.ts
```

---

## 3. Конфигурация

Все переменные читаются один раз при старте. Значения по умолчанию указаны в
скобках.

| Переменная                                                           | Назначение                                                                                    |
| -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `API_PORT` (`8081`)                                                  | HTTP-порт.                                                                                    |
| `MUZZLE_WEB_PASSWORD`                                                | Пароль администратора. Алиас: `MUZZLE_SERVER_PASSWORD`.                                       |
| `MUZZLE_WEB_USERNAME` (`operator`)                                   | Имя пользователя в сессии.                                                                    |
| `NODE_ENV`                                                           | Если не `production` и пароль не задан — демо-пароль `muzzle`.                                |
| `MUZZLE_DB_PATH` (`./data/muzzle.db`)                                | Файл SQLite. `:memory:` поддерживается.                                                       |
| `MUZZLE_ARTIFACT_DIR` (`./data/artifacts`)                           | Собранные артефакты клиентов.                                                                 |
| `MUZZLE_BUILD_SCRIPT` (`<repo>/clients/basic/build.sh`)              | Скрипт реальной сборки.                                                                       |
| `MUZZLE_BUILD_MOCK` (`0`)                                            | `1`/`true`/`yes` — писать JSON-манифест вместо компиляции.                                    |
| `MUZZLE_STATIC_DIR` (`web/dist`)                                     | Если директория существует, раздаётся SPA.                                                    |
| `MUZZLE_CORS_ORIGIN` (`http://localhost:3000,http://localhost:5173`) | Список Origin через запятую.                                                                  |
| `MUZZLE_SESSION_HEARTBEAT_MS` (`30000`)                              | Интервал WS ping.                                                                             |
| `MUZZLE_SESSION_TIMEOUT_MS` (`90000`)                                | Таймаут молчания сокета.                                                                      |
| `VAULT_SEED_FILE_PATH`                                               | Необязательный плоский JSON `{ "key": "value" }`; импортируется, только если `secrets` пуста. |
| `MUZZLE_SEED_DEMO` (`0`)                                             | `1` — автоматически засеять пустую БД демо-данными.                                           |

Пример стартового вывода:

```text
┌────────────────────────────────────────────────┐
│ Muzzle Server  http://localhost:8081           │
│ User:          operator                        │
│ Password:      muzzle (demo mode — set MUZZLE_WEB_PASSWORD) │
│ Database:      ./data/muzzle.db                │
│ Artifacts:     ./data/artifacts                │
│ Static:        web/dist                        │
│ Builds:        real                            │
└────────────────────────────────────────────────┘
```

Токены и значения секретов в лог не выводятся. Если пароль сгенерирован в
production, он печатается один раз при старте — сохраните его.

---

## 4. Аутентификация

### Админская сессия

- `POST /api/auth/login` с `{ "password": "..." }`.
- При успехе создаётся opaque-токен (32 случайных байта, base64url), в
  `admin_sessions` пишется только его SHA-256.
- Cookie: `muzzle_session=<token>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200`.
  `Secure` добавляется, если запрос пришёл по HTTPS или с
  `x-forwarded-proto: https`.
- TTL — 12 часов. Сессии переживают рестарт сервера.
- Неверный пароль — `401 {"error":"Incorrect password."}`.
- Пустой/отсутствующий пароль — `400`.
- Битый JSON — `400 {"error":"Expected a JSON request body."}`.
- Больше 8 неудачных попыток с одного IP за 60 секунд — `429` с `Retry-After`.
- Пароль сравнивается constant-time: обе строки хешируются SHA-256, затем
  побайтовый XOR без раннего выхода.

Демо-режим:

- `NODE_ENV !== "production"` и нет `MUZZLE_WEB_PASSWORD` → пароль `muzzle`.
- `NODE_ENV=production` и нет пароля → генерируется случайный пароль и
  печатается в стартовом боксе.

HTTP Basic (`Authorization: Basic base64("<username>:<password>")`) принимается
на всех API-маршрутах и на admin WebSocket. Basic не создаёт строку в
`admin_sessions`; `GET /api/auth/session` в этом случае возвращает
`expiresAt = сейчас + 12 ч`.

`POST /api/auth/logout` удаляет хеш сессии из БД и ставит cookie с `Max-Age=0`.

### Токены клиентов

- Генерируются при сборке: `ag_live_` + 24 случайных байта в hex.
- В БД хранятся только `token_hash` (SHA-256 hex) и `token_prefix` (последние
  8 символов).
- API возвращает маску `"••••••••" + token_prefix`; сырой токен не попадает ни
  в ответы, ни в логи.
- Сырой токен передаётся только скрипту сборки через env `TOKEN` (или пишется
  в mock-манифест артефакта).

### WebSocket auth

- Client: `GET /ws?role=client&token=<raw>` или
  `Authorization: Bearer <raw>`.
- Admin: cookie `muzzle_session`, `?auth_token=<base64("user:password")>` или
  HTTP Basic.
- Невалидный/отозванный client → close `4401`, reason `invalid_token`.
- Невалидный admin → HTTP `401` до апгрейда.

---

## 5. SQLite

При открытии БД выполняется:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

Схема создаётся идемпотентно (`CREATE TABLE IF NOT EXISTS`):

- `secrets` — `id`, `key` (UNIQUE), `value`, `plain`, `inject`, `rest`,
  `allowed_domains` (JSON-массив), `allowed_bins` (JSON-массив), timestamps.
- `clients` — `id`, `name` (UNIQUE COLLATE NOCASE), `token_hash` (UNIQUE),
  `token_prefix`, `base_url`, `target`, `artifact_path`, `artifact_size`,
  `downloads`, `created_at`, `revoked_at`.
- `sessions` — история подключений: `client_id` (FK → clients, ON DELETE
  CASCADE), `connected_at`, `disconnected_at`, `last_heartbeat_at`,
  `remote_addr`, `user_agent`, `close_reason`.
- `admin_sessions` — только `token_hash`, имя, роль, `created_at`, `expires_at`.

Индексы: `idx_sessions_client`, частичный `idx_sessions_open`,
`idx_admin_sessions_expiry`.

### Согласование после рестарта

Перед началом приёма трафика:

```sql
UPDATE sessions
SET disconnected_at = ?, close_reason = 'server_restart'
WHERE disconnected_at IS NULL;
```

Поэтому история не теряется: после падения/рестарта «висящие» сессии
закрываются с причиной `server_restart`. Новое подключение всегда создаёт новую
строку; старые строки не переиспользуются.

При корректной остановке (`SIGINT`/`SIGTERM`) все открытые сессии получают
`close_reason = 'server_shutdown'`, сокеты закрываются кодом `1001`.

### Seed

```bash
bun run seed          # демо-данные, только если БД пуста
bun run seed -- --force  # очистить secrets/clients/sessions и засеять заново
```

Демо-набор: 6 секретов, 4 клиента (один revoked), 3 сессии (одна открытая).
Повторный запуск без `--force` завершается ошибкой и ничего не меняет.
`MUZZLE_SEED_DEMO=1` автоматически засевает пустую БД при старте.

`VAULT_SEED_FILE_PATH` импортирует старый плоский формат `{ "key": "value" }`,
только если таблица `secrets` пуста. Импортированные секреты получают
`plain=0, inject=1, rest=1`.

---

## 6. REST API

Все ответы — JSON, кроме скачивания файла и статики. Ошибки всегда
`{ "error": "<string>" }`. API-ответы имеют `cache-control: no-store`.

| Метод  | Путь                                         | Auth          | Ответ / поведение                        |
| ------ | -------------------------------------------- | ------------- | ---------------------------------------- |
| GET    | `/api/health`                                | public        | `{ "ok": true, "mock": false }`          |
| POST   | `/api/auth/login`                            | public        | `{ user, expiresAt }` + cookie           |
| GET    | `/api/auth/session`                          | session/Basic | `{ authenticated, user, expiresAt }`     |
| POST   | `/api/auth/logout`                           | session/Basic | `{ "ok": true }`, cookie очищается       |
| GET    | `/api/clients`                               | admin         | `ClientRecord[]`                         |
| POST   | `/api/clients/build`                         | admin         | `201 { client, fileName }`               |
| GET    | `/api/clients/:id/download`                  | admin         | файл, `Content-Disposition: attachment`  |
| DELETE | `/api/clients/:id`                           | admin         | `204`, клиент отозван                    |
| POST   | `/api/clients/:id/revoke`                    | admin         | `200 ClientRecord`                       |
| GET    | `/api/clients/:id/sessions`                  | admin         | `SessionRecord[]`, новые сверху          |
| GET    | `/api/sessions?clientId=&active=true&limit=` | admin         | `SessionRecord[]`, по умолчанию 100      |
| GET    | `/api/secrets`                               | admin         | `SecretRecord[]`                         |
| POST   | `/api/secrets`                               | admin         | `201 SecretRecord`, дубликат → `409`     |
| PATCH  | `/api/secrets/:id`                           | admin         | частичное обновление, `200 SecretRecord` |
| DELETE | `/api/secrets/:id`                           | admin         | `204`                                    |
| GET    | `/api/stats`                                 | admin         | агрегаты                                 |
| GET    | `/`, статика                                 | public        | `MUZZLE_STATIC_DIR` + SPA fallback       |

`ClientRecord` содержит дополнительные поля `connected`, `activeSessions`,
`lastSeenAt`; они вычисляются по живым сокетам и истории heartbeat.

### Примеры

```bash
# health
curl -s http://localhost:8081/api/health

# login
curl -s -c cookies.txt -H 'content-type: application/json' \
  -d '{"password":"muzzle"}' http://localhost:8081/api/auth/login

# session
curl -s -b cookies.txt http://localhost:8081/api/auth/session

# build (mock)
curl -s -b cookies.txt -H 'content-type: application/json' \
  -d '{"name":"hermes-anime","baseUrl":"http://192.168.1.100","port":8081,"target":"bun-linux-x64"}' \
  http://localhost:8081/api/clients/build

# download
curl -s -b cookies.txt -OJ http://localhost:8081/api/clients/cl_xxx/download

# secrets
curl -s -b cookies.txt http://localhost:8081/api/secrets
curl -s -b cookies.txt -H 'content-type: application/json' \
  -d '{"key":"emby_key","value":"secret","modes":{"plain":false,"inject":false,"rest":true},"allowedDomains":["192.168.1.50:8096"]}' \
  http://localhost:8081/api/secrets

# stats
curl -s -b cookies.txt http://localhost:8081/api/stats
```

### Валидация

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, уникально без учёта регистра.
- `baseUrl`: `http`/`https`, без path/query/hash/credentials; порт берётся из
  поля `port` (1–65535), итог нормализуется в origin.
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`.
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, уникален.
- `value`: непустая строка, максимум 64 KiB.
- `allowedDomains`/`allowedBins`: массивы непустых строк, максимум 32 элемента
  по 255 символов.
- Ошибки валидации — `422` с конкретным сообщением; дубликаты — `409`.

### Маскирование

`maskedValue` строится так:

- есть `=` → часть до `=` сохраняется, остальное маскируется
  (`bb_session=••••••••`);
- известный префикс (`sk-proj-`, `sk-`, `ghp_`, `xoxb-`, `eyJ...`) сохраняется,
  остальное маскируется;
- иначе `••••••••` + последние 4 символа.

Полное значение не возвращается из `GET /api/secrets` никогда.

---

## 7. WebSocket-протокол

Один endpoint: `GET /ws?role=client|admin`.

### Client

После успешной аутентификации создаётся строка `sessions` и отправляется:

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "clientId": "cl_...",
  "serverTime": "2026-11-23T19:00:00.000Z",
  "heartbeatIntervalMs": 30000
}
```

Клиент может присылать:

```json
{ "type": "ping", "ts": 1730000000000 }
```

Ответ:

```json
{ "type": "pong", "ts": 1730000000000, "serverTime": "2026-11-23T19:00:01.000Z" }
```

Любое сообщение/pong обновляет `last_heartbeat_at`. Несколько сессий одного
клиента разрешены: `connected=true`, если есть хотя бы одна, `activeSessions` —
их количество, `lastSeenAt` — последний heartbeat.

Сервер также шлёт WS ping-фреймы. Если за `MUZZLE_SESSION_TIMEOUT_MS` не было
ни pong, ни сообщения — close `4408 heartbeat_timeout`.

### Admin

Сразу после подключения приходит snapshot:

```json
{
  "type": "snapshot",
  "stats": {
    "clients": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
    "secrets": { "total": 6 },
    "sessions": { "active": 1, "total": 3 }
  },
  "clients": [],
  "sessions": []
}
```

События:

```json
{ "type": "client.connected", "client": {}, "session": {} }
{ "type": "client.disconnected", "client": {}, "session": {} }
{ "type": "client.revoked", "client": {} }
{ "type": "secret.created", "secret": {} }
{ "type": "secret.updated", "secret": {} }
{ "type": "secret.deleted", "secret": {} }
```

Admin тоже может отправлять `{ "type": "ping", "ts": 1 }` и получать `pong`.

### Close codes

| Код    | Причина                           | Когда                                |
| ------ | --------------------------------- | ------------------------------------ |
| `4401` | `invalid_token`                   | Невалидный/отозванный токен клиента. |
| `4403` | `revoked`                         | Клиент отозван через API.            |
| `4408` | `heartbeat_timeout`               | Нет pong/сообщений дольше таймаута.  |
| `1001` | `server_shutdown`                 | Корректная остановка сервера.        |
| `1011` | `session_failed`/`client_missing` | Внутренняя ошибка создания сессии.   |

При закрытии клиентского сокета пишутся `disconnected_at` и `close_reason`
(`client_closed`, `error`, `heartbeat_timeout`, `revoked`, `server_shutdown`).
При аварийном рестарте — `server_restart`.

---

## 8. Сборка клиентов

- Артефакт: `muzzle-<name>-<tokenPrefix>`; для `bun-windows-x64` добавляется
  `.exe`.
- Реальный режим (по умолчанию) запускает `sh <MUZZLE_BUILD_SCRIPT>` с env:
  `BUN_BIN`, `BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`.
- `MUZZLE_BUILD_MOCK=1` пишет JSON-манифест с `mock: true`, `client`,
  `runtime.baseUrl`, `runtime.token`, `runtime.tokenEmbedded`.
- Одновременно выполняется не более 2 сборок; остальные ждут в очереди.
- При ошибке сборки: `502`, хвост stderr (токен и пароль вырезаны), частичный
  файл удаляется, строка клиента не создаётся.
- Сырой токен не попадает в `ClientRecord`, API-ответы и логи.

---

## 9. Статика и CORS

- Если `MUZZLE_STATIC_DIR` существует, файлы раздаются из неё.
- Неизвестные не-API и не-`/ws` GET/HEAD отдают `index.html` (SPA routing).
- `/api/*` никогда не уходит в SPA fallback: неизвестный API-путь — JSON `404`.
- Защита от path traversal: декодирование пути, запрет `..`, проверка, что
  итоговый файл лежит внутри корня.
- CORS: если `Origin` входит в `MUZZLE_CORS_ORIGIN`, echo Origin,
  `Access-Control-Allow-Credentials: true`, разрешены
  `Authorization`, `Content-Type`, `x-request-id`, экспонируется
  `Content-Disposition`, OPTIONS обрабатывается до auth.
- UI использует `credentials: "same-origin"`, поэтому основной вариант
  развёртывания — сервер раздаёт `web/dist` с того же origin. В dev-режиме
  Vite-прокси должен перенаправлять `/api` и `/ws` на сервер.

---

## 10. Запуск

```bash
# из корня репозитория
bun install
bun run start                 # bun server/src/index.ts
bun run dev:server            # с --watch

# демо-данные
bun run seed
bun run seed -- --force

# тесты и проверки
bun test
bun run typecheck
bun run check
```

Переменные для локального запуска:

```bash
API_PORT=8081 \
MUZZLE_DB_PATH=./data/muzzle.db \
MUZZLE_ARTIFACT_DIR=./data/artifacts \
MUZZLE_WEB_PASSWORD=change-me \
bun server/src/index.ts
```

Сборка UI (в отдельном worktree/каталоге `web/`):

```bash
cd web
bun install
bun run build        # результат обычно в web/dist
```

Затем сервер раздаст `web/dist` (или укажите `MUZZLE_STATIC_DIR`).

### Компиляция в один бинарник

```bash
bun build --compile server/src/index.ts --outfile /tmp/muzzle-server
/tmp/muzzle-server
```

`bun:sqlite`, `Bun.serve`, `Bun.file` и Web Crypto входят в runtime Bun, поэтому
отдельных зависимостей нет. Для запуска бинарника вне репозитория задайте
`MUZZLE_BUILD_SCRIPT`, `MUZZLE_STATIC_DIR`, `MUZZLE_DB_PATH` и
`MUZZLE_ARTIFACT_DIR` абсолютными путями.

### Docker

```bash
docker compose up --build
```

`docker-compose.yml` монтирует `./data` для БД/артефактов и опциональный
`secrets.json` для `VAULT_SEED_FILE_PATH`.

---

## 11. Тесты

`bun test` запускает и серверные, и существующие тесты `clients/basic`.
Серверные сценарии (`server/test`):

1. Публичный `/api/health`.
2. Login: неверный пароль, cookie, session, logout, Basic, malformed JSON.
3. Rate limit: 8 неудач → 401, 9-я → 429 + `Retry-After`.
4. Secrets: массив, create/list/patch/delete, 409, 422, отсутствие утечки value.
5. Clients: mock build, массив, download + `Content-Disposition`, downloads,
   revoke → 410, DELETE, валидация, stats.
6. Client WS: welcome, ping/pong, несколько сессий, 4401, Bearer, история,
   `active=true`, idle → 4408 `heartbeat_timeout`, revoke → 4403.
7. Admin WS: snapshot, ping/pong, `client.connected`, `client.disconnected`,
   `client.revoked`, `secret.created`, cookie auth, 401 до апгрейда.
8. Рестарт: открытая сессия → `server_restart`; graceful shutdown → `server_shutdown`; admin-сессия переживает рестарт.
9. Статика/SPA, path traversal, JSON 404 для `/api/nope`, CORS preflight.
10. Конфигурация (demo/env/alias/generated/overrides) и demo-seed
    (идемпотентность, `--force`, хеши токенов).

Тесты используют временную БД/директорию и случайный порт (`port: 0`), серверы
останавливаются через `stop(true)`, БД закрывается.

---

## 12. Tradeoffs этого варианта

### Что было легко

- `Bun.serve` даёт HTTP и WebSocket в одном объекте; `server.upgrade()` и
  `websocket` handler покрывают весь хаб без `ws`.
- `bun:sqlite` синхронный: сервисы получаются простыми функциями, без
  connection pool и async-обёрток.
- `Bun.file`/`Bun.write` закрывают статику, скачивание артефактов и mock-сборку.
- Web Crypto (`crypto.subtle.digest`, `getRandomValues`) достаточен для
  SHA-256, токенов и constant-time сравнения.
- `bun build --compile` собирает сервер в один бинарник без node_modules.

### Что было сложнее

- Ручной роутинг: нужно аккуратно разбирать сегменты, методы, query и
  возвращать `405`/`404`, не пропуская auth.
- Cookie/Basic/CORS/static — всё вручную; легко ошибиться в `Secure`,
  `SameSite`, `Max-Age`, `Vary: Origin`, path traversal.
- WebSocket state machine: несколько сессий на клиента, presence, heartbeat,
  close reasons, реконсиляция при рестарте, корректная остановка.
- Валидация и маскирование секретов без схемы/ORM: каждое поле проверяется
  вручную.
- Ошибки SQLite (UNIQUE) приходится распознавать по тексту сообщения.

### Bun compatibility notes

- `Bun.serve` принимает `fetch(req, server)` и `websocket`; `server.upgrade`
  должен вызываться до возврата из `fetch`.
- `server.requestIP(req)` возвращает IPv6-mapped адрес (`::ffff:127.0.0.1`).
- `bun:sqlite` `Database` синхронный; `db.transaction(fn)` откатывает изменения
  при исключении.
- `Bun.file(path).exists()` и `.size` — async/sync соответственно; для проверки
  директории/файла в статике используется `statSync`.
- `import.meta.main` работает и в исходнике, и в `bun build --compile`.
- `server.stop(true)` закрывает активные соединения; после него БД закрывается.

---

## 13. Известные ограничения

- Нет шифрования секретов at rest: значения лежат в SQLite открытым текстом.
- Клиентский протокол (MCP/JSON-RPC поверх WS) ещё не реализован; хаб только
  учитывает соединения и heartbeat.
- Rate limit есть только на login. Остальные API-маршруты не ограничены.
- Presence и admin-сокеты хранятся в памяти процесса. История — в SQLite, но
  живые подключения не переживают рестарт (это ожидаемо).
- Один процесс на БД. WAL включён, но несколько инстансов сервера не
  поддерживаются: реконсиляция при старте закроет чужие открытые сессии.
- Нет CSRF-токена; защита строится на `SameSite=Strict` и same-origin
  развёртывании. Basic-пароль передаётся по сети — используйте HTTPS/reverse
  proxy.
- Нет TLS внутри `Bun.serve`; предполагается reverse proxy.
- Нет периодической очистки просроченных `admin_sessions` — только при старте и
  логине.
- Нет audit log чтения секретов (это следующий этап).
- Демо-seed создаёт одну открытую сессию для красоты статистики; реального
  сокета за ней нет, после рестарта она станет `server_restart`.
- Скачивание артефакта — целиком, без Range/resume.
- Build-скрипт считается доверенным и не изолируется (sandbox отсутствует).
- Симлинки внутри `MUZZLE_STATIC_DIR` не проверяются на выход за корень.
- `API_PORT=0` через env трактуется как невалидный и заменяется на 8081; тесты
  используют программный override `port: 0`.

---

## 14. Отличия от общей спецификации

Контракт API/WS/схемы соблюдён. Небольшие уточнения:

- `GET /api/auth/session` при Basic-аутентификации возвращает вычисленный
  `expiresAt` (сейчас + 12 ч), потому что Basic не создаёт строку сессии.
- Добавлены `active=false` и `limit` у `GET /api/sessions` (сверх требования).
- `DELETE /api/clients/:id` идемпотентен: повторный вызов для уже отозванного
  клиента возвращает `204`.
- `POST /api/clients/:id/revoke` возвращает `ClientRecord`; `DELETE` — `204`.
- `close_reason` может принимать значение `server_shutdown` (корректная
  остановка) в дополнение к перечисленным в спецификации.
- Mock-артефакт содержит сырой токен в `runtime.token` — это требование
  mock-сборки; в API-ответах токена нет.
- Лимит JSON-тела — 1 MiB (защита от мусора), значения секретов — 64 KiB.
- `MUZZLE_BUILD_MOCK` принимает `1`, `true`, `yes` (без учёта регистра).
