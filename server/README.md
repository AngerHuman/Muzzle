# Muzzle Server — чистый Bun, без runtime-зависимостей

Сервер Muzzle Web UI и WebSocket-хаба, реализованный только на встроенных
возможностях Bun: `Bun.serve`, `Bun.file`, `Bun.write`, `bun:sqlite`, Web Crypto
и стандартном JavaScript. В `server/package.json` нет ни одной runtime-зависимости.
Проверено на Bun 1.4.4.

Это вариант с **feature-sliced / vertical slices** организацией для сравнения с
NestJS и Hono: весь роутинг, парсинг cookie, валидация, CORS, статика и
WebSocket-протокол написаны руками, а код разложен по вертикальным срезам
`features/*` поверх общего `core/`.

> Старый MCP-контракт (`POST /build`, `GET /_temp/secret*`) удалён. Протокол
> энклава будет проектироваться отдельно; сейчас хаб только учитывает
> подключения, heartbeat и историю сессий.

---

## Инварианты домена

Зафиксировано 2026-11-23 как продуктовое решение (security):

1. **Бинарь = хост.** Выданный бинарник живёт ровно на одном хосте. Копирование
   бинарника на второй хост — не поддерживаемый сценарий, а нарушение, которое
   сервер обязан **обнаружить**, а не молча потерпеть.
2. **У бинаря может быть только одна активная сессия.** Не более одного живого
   соединения на энклаву в каждый момент времени. История сессий
   (реконнекты) — не ограничена, но одновременно активна ровно одна.
3. **Identity два, не три:** токен — credential выдачи (навсегда, до revoke);
   `sessionId` — одно соединение. Отдельного identity «инсталляция» (`env_id`)
   нет — инсталляция и есть выдача. Бинарь на двух хостах = один токен, и это
   конфликт, а не «две инсталляции».
4. **Энфорсмент — на сервере, не на честности агента.** Попытка второго
   подключения при живой сессии закрывается (политика конфликта: reject /
   takeover по staleness), считается и рассылается админам как инцидент.

Энфорсится на сервере: одна активная сессия на энклаву — reject `4409` /
stale-aware takeover `4410` (см. «Конфликт сессий» в §8).

---

## 1. Архитектура

```text
┌──────────────────────────────┐
│ React UI (web/dist)          │
│ fetch('/api/*', credentials) │
└──────────────┬───────────────┘
               │ HTTP + cookie muzzle_session
               ▼
┌──────────────────────────────────────────────────────────────┐
│ Bun.serve (server/src/app.ts)                                 │
│                                                               │
│  fetch(req, server)                                           │
│    ├─ OPTIONS ──────────────► CORS preflight                  │
│    ├─ /api/* ───────────────► Router (feature route tables)   │
│    │                           ├─ features/health             │
│    │                           ├─ features/auth               │
│    │                           ├─ features/enclaves            │
│    │                           ├─ features/secrets            │
│    │                           ├─ features/sessions           │
│    │                           └─ features/stats              │
│    ├─ /ws/enclave|admin ───► features/hub ──► server.upgrade  │
│    └─ всё остальное ────────► features/static / SPA fallback   │
│                                                               │
│  core/ (config, db, http, ws, crypto, errors)                 │
│  bun:sqlite (WAL, foreign_keys, busy_timeout)                 │
│    secrets, enclaves, sessions, admin_sessions               │
└──────────────────────────────────────────────────────────────┘
               ▲
               │ WebSocket /ws/enclave · /ws/admin
               │
┌──────────────┴───────────────┐
│ Muzzle enclave / admin UI    │
└──────────────────────────────┘
```

### Поток HTTP-запроса

1. `app.ts` разбирает `URL` и метод, обрабатывает `OPTIONS`,
   `/ws/enclave`/`/ws/admin`, `/api/*` и статику.
2. Роутер (`core/http/router.ts`) выбирает маршрут из таблиц, которые
   зарегистрировали фичи. Статический сегмент приоритетнее параметра; если путь
   совпал, а метод нет — `405` с `Allow`.
3. Для защищённых маршрутов `requireAdmin()` из `features/auth` проверяет cookie
   `muzzle_session` или HTTP Basic.
4. Валидация тела и полей выполняется в `validation.ts` соответствующей фичи.
5. Сервис фичи читает/пишет SQLite синхронно через `bun:sqlite` (SQL живёт в
   `repository.ts`, а у sessions — прямо в `service.ts`).
6. Ответ сериализуется в JSON, ошибки всегда имеют вид `{ "error": "..." }`.
7. Все API-ответы получают `cache-control: no-store`; для разрешённого Origin
   добавляются CORS-заголовки с `Access-Control-Allow-Credentials: true`.

### Поток WebSocket

1. `GET /ws/enclave` или `GET /ws/admin` приходит в обычный `fetch`; `app.ts`
   передаёт его в соответствующий транспорт фичи `hub`
   (`transport-ws-enclave.ts` / `transport-ws-admin.ts`). Любой другой путь
   `/ws*` — HTTP `400 {"error":"Unknown WebSocket path."}` до апгрейда.
2. Для `/ws/enclave` сначала проверяется per-IP credential-лимит (см. §5),
   затем `Authorization: Bearer <token>`: SHA-256 по `enclaves.token_hash` и
   `revoked_at IS NULL`. Невалидный токен всё равно апгрейдится, после чего
   сокет закрывается кодом `4401`.
3. Для `/ws/admin` проверяется тот же лимит, затем cookie `muzzle_session` или
   HTTP Basic. Невалидный admin получает HTTP `401` до апгрейда.
4. `features/hub/service.ts` проверяет единственный слот сессии энклава
   (конфликт/takeover, см. §8), создаёт строку в `sessions`, отправляет
   `welcome`/`snapshot` и рассылает события админам.
5. Heartbeat: сервер шлёт WS ping-фреймы каждые
   `MUZZLE_SESSION_HEARTBEAT_MS`; энклава отвечает pong. Sweeper раз в
   `min(15 s, timeout / 3)` закрывает молчащие сокеты кодом `4408`.

### Контекст запроса (AsyncLocalStorage)

`core/context.ts` — это request-scoped пропсы, а не service locator:

- **HTTP:** `app.ts` создаёт `AppContext { requestId }` и запускает весь
  конвейер guard → route → service внутри `withAppContext`; `catch` — внутри
  того же store, поэтому и 500-е получают тот же id. Response-хелперы ставят
  заголовок `x-request-id` (экспонирован через CORS вместе с
  `Content-Disposition`). Сервер всегда генерирует свой id и **не доверяет**
  входящему `x-request-id`; если когда-нибудь примем id от доверенного прокси —
  только со строгой валидацией (`^[A-Za-z0-9_-]{8,64}$`) и как отдельный
  correlation-id. Access-лог пишет одну строку на запрос (кроме
  `/api/health`, который поллят пробы) с `req=<uuid>`.
- **Identity — явно, не в контексте:** `requireAdmin` возвращает
  `AdminIdentity`, и хендлеры используют возвращаемое значение. Контекст
  намеренно не мутируется: в нём только `requestId` и socket-пропсы.
- **WS:** контекст сокета кладётся в `ws.data.ctx` при upgrade
  (`enclaveId`/`sessionId`); его `requestId` — id upgrade-запроса, то есть id
  соединения. В Bun store, созданный вокруг `server.upgrade()`, **не
  протекает** в `message`/`close`/`pong` (проверено на Bun 1.4.4; `enterWith`
  в `open` тоже не помогает — каждое WS-событие отдельная задача). Поэтому
  `ws-handler.ts` (единственный `Bun.WebSocketHandler` хаба) ре-энтерит
  каждое событие через `withSocketContext(ws, ...)`.
  Поля `enclaveId`/`sessionId` в `AppContext` зарезервированы под будущий
  клиентский протокол поверх WS; per-message `eventId` появится вместе с ним.
- **Чего в контексте нет:** долгоживущие зависимости (`db`, `hub`,
  `buildQueue`) передаются явно через composition root; ссылки на `Request`
  или сокеты в контекст не кладутся — только строки, чтобы не держать
  GC-корни.

---

## 2. Структура

```text
server/
├── package.json              # dependencies: {}
├── tsconfig.json
├── README.md
├── src/
│   ├── app.ts                # composition root: db, auth, hub, feature routers, Bun.serve
│   ├── index.ts              # entry point, banner, SIGINT/SIGTERM
│   ├── seed.ts               # demo seed + CLI
│   ├── core/                 # общая инфраструктура, не знает про фичи
│   │   ├── config.ts         # env -> ServerConfig
│   │   ├── crypto.ts         # SHA-256, random hex/base64url, constant time
│   │   ├── db.ts             # schema, PRAGMA, открытие БД
│   │   ├── errors.ts         # HttpError
│   │   ├── validation.ts     # общие примитивы валидации
│   │   ├── ws.ts             # WS transport helpers
│   │   └── http/
│   │       ├── body.ts       # JSON body, IP, path helpers
│   │       ├── response.ts   # json/error/CORS/preflight/errorResponse
│   │       └── router.ts     # method-aware route table, decodeParam
│   └── features/
│       ├── auth/             # cookie/Basic, admin_sessions, rate limit
│       │   ├── index.ts      # публичный API фичи
│       │   ├── routes.ts     # /api/auth/*
│       │   ├── service.ts    # Auth, cookie helpers, requireAdmin
│       │   ├── repository.ts # admin_sessions SQL
│       │   └── types.ts
│       ├── enclaves/         # enclaves CRUD, токены, артефакты, build queue
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   ├── service.ts
│       │   ├── repository.ts
│       │   ├── build.ts
│       │   ├── validation.ts
│       │   └── types.ts
│       ├── secrets/          # secrets CRUD, маскирование, импорт, ops v1
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   ├── ops.ts        # WS ops v1: конверт, диспетчер, rate window
│       │   ├── service.ts
│       │   ├── repository.ts
│       │   ├── validation.ts
│       │   └── types.ts
│       ├── sessions/         # история сессий, heartbeat, reconcile
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   ├── service.ts    # SQL истории сессий живёт здесь
│       │   └── types.ts
│       ├── hub/              # WS-домен + адаптеры: presence, snapshot, broadcast
│       │   ├── index.ts
│       │   ├── ports.ts      # порты: домен хаба не знает Bun-сокетов
│       │   ├── service.ts    # Hub: слот, сессии, события (домен)
│       │   ├── transport-ws-enclave.ts  # /ws/enclave: Bearer auth + WS-механика
│       │   ├── transport-ws-admin.ts    # /ws/admin: cookie/Basic + WS-механика
│       │   ├── types.ts
│       │   └── ws-handler.ts # единственный Bun.WebSocketHandler (role fan-out)
│       ├── health/           # GET /api/health
│       │   ├── index.ts
│       │   └── routes.ts
│       ├── static/           # статика + SPA fallback
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   └── service.ts
│       └── stats/            # агрегаты для /api/stats и snapshot
│           ├── index.ts
│           ├── routes.ts
│           ├── service.ts
│           └── types.ts
└── test/
    ├── helpers.ts
    ├── architecture.test.ts
    ├── auth.test.ts
    ├── secrets.test.ts
    ├── enclaves.test.ts
    ├── ws.test.ts
    ├── ops-hardening.test.ts
    ├── static.test.ts
    ├── config.test.ts
    └── seed.test.ts
```

Feature-local unit-тесты лежат рядом с кодом:
`server/src/features/*/*.test.ts`.

---

## 3. Организация кода

Сервер нарезан на **вертикальные срезы (features)**. Каждая фича владеет своим
HTTP-маршрутом, сервисом, SQL-репозиторием и типами; общая инфраструктура
вынесена в `core/`. `app.ts` — единственное место, которое знает все фичи
одновременно.

### Правило зависимостей

```text
                    app.ts / index.ts / seed.ts
                    (composition root)
                         │  регистрирует и связывает
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
  features/auth    features/enclaves   features/...
        │                │
        │  только через features/<name>/index.ts
        └────────┬───────┘
                 ▼
               core/  (config, db, http, ws, crypto, errors)
```

Точное правило:

1. `core/*` **не импортирует** `features/*`, `app.ts`, `index.ts`, `seed.ts`.
   Core смотрит только внутрь себя (плюс `bun:*`, `node:*`).
2. Файл из `features/<A>/` может импортировать другую фичу **только** через
   `features/<B>/index.ts` (`../<B>` или `../<B>/index.ts`). Deep-import
   `../<B>/service`, `../<B>/types` запрещён — в том числе type-only.
3. Фичи **не импортируют** composition root (`app.ts`, `index.ts`, `seed.ts`).
   Зависимость всегда направлена от composition к фичам и от фич к core.
4. Внутри фичи слои идут в одну сторону: `routes.ts` → `service.ts` →
   `repository.ts`. `repository.ts` знает SQL и `Database`, `service.ts` —
   доменную логику, `routes.ts` — HTTP, auth, валидацию и события. У `hub`
   роль `routes.ts` играют транспорт-адаптеры (`transport-ws-*.ts`,
   `ws-handler.ts`): WS-механика, auth и close-коды живут в них, а домен в
   `service.ts` видит только порты из `ports.ts` и не знает Bun-сокетов.
5. Публичный API фичи — только `index.ts`. Если функция нужна снаружи, она
   экспортируется оттуда; всё остальное считается внутренним.

Правило проверяется тестом, а не компилятором: TypeScript не умеет запрещать
импорт по пути. Поэтому `server/test/architecture.test.ts` сканирует все `.ts`
в `server/src`, извлекает относительные импорты и падает на нарушениях.

### Куда добавлять изменения

| Задача                      | Где менять                                                                                                                                                                                                                       |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Новый HTTP endpoint         | `features/<name>/routes.ts` (зарегистрировать маршрут), при необходимости `service.ts`/`repository.ts`/`types.ts`, затем тест. Новая предметная область — новая папка `features/<name>/` с `index.ts` и регистрацией в `app.ts`. |
| Новое WS-сообщение          | `features/hub/service.ts` (ветка в `message()`), `features/hub/types.ts`, README с протоколом и тест в `server/test/ws.test.ts`. Если сообщение относится к другой фиче — вызывать её публичный API из `index.ts`.               |
| Новая политика секретов     | `features/secrets/validation.ts` (правила входа) и `features/secrets/service.ts` (маскирование, режимы, импорт). `repository.ts` меняется только если нужна новая колонка/запрос.                                                |
| Новый storage adapter       | `core/db.ts` (открытие/схема) и `repository.ts` соответствующей фичи. Сервисы и маршруты не должны знать про SQL; при замене SQLite меняются только репозитории и `core/db.ts`.                                                  |
| Новая общая HTTP/WS-утилита | `core/http/*` или `core/ws.ts`, если она не знает про предметную область. Если знает — она остаётся в соответствующей фиче.                                                                                                      |
| Новая фича                  | Папка `features/<name>/` с `index.ts`, `routes.ts`, `service.ts`, `repository.ts`, `types.ts`; регистрация в `app.ts`; архитектурный тест подхватит её автоматически.                                                            |

### Что эта организация делает простым

- **Discoverability.** Всё про auth лежит в `features/auth`, всё про энклавы —
  в `features/enclaves`. Не нужно прыгать между старыми `services/`,
  `http/router.ts` и `types.ts`.
- **Локальные изменения.** Новый endpoint обычно трогает 2–3 файла одной фичи
  плюс тест. Канареечный `GET /api/enclaves/:id` — ровно такой случай.
- **Unit-тесты без сервера.** `service.ts` и `validation.ts` можно тестировать
  с `:memory:` БД и обычными объектами, не поднимая `Bun.serve`.
- **Удаление/замена фичи.** Удалили папку и регистрацию в `app.ts` — остальные
  фичи не знают о внутренностях.
- **Явные зависимости.** Если фиче нужен hub или sessions, это видно по
  импорту из `index.ts`, а не по глобальному `Router`.

### Что эта организация делает дорогим

- **Cross-cutting изменения.** Auth guard, формат ошибок, CORS, presence и
  общие типы проходят через несколько фич. Изменение контракта `EnclaveRecord`
  задевает enclaves, hub, stats и тесты.
- **Широкие публичные API.** `stats` и `hub` читают данные из enclaves,
  secrets и sessions; их `index.ts` становятся мини-шлюзами. Легко начать
  экспортировать «на всякий случай» слишком много.
- **Дублирование.** Похожие route-паттерны, проверки и SQL могут разъехаться
  между фичами. Общие примитивы нужно сознательно поднимать в `core`.
- **Транзакции между фичами.** Если операция должна атомарно менять две
  предметные области, вертикальный срез мешает: придётся либо вводить
  координатор в `app.ts`, либо признать, что это одна фича.
- **Границы только в тесте.** Компилятор не поймает deep-import; нужен
  `architecture.test.ts` в CI. Он же не ловит циклы сам по себе — циклы
  приходится держать в голове (например, enclaves не должен импортировать hub,
  поэтому hub передаётся в routes через узкий интерфейс `EnclaveRuntime`).

---

## 4. Конфигурация

Все переменные читаются один раз при старте. Значения по умолчанию указаны в
скобках.

| Переменная                                                           | Назначение                                                                                                                                           |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `API_PORT` (`8081`)                                                  | HTTP-порт.                                                                                                                                           |
| `MUZZLE_WEB_PASSWORD`                                                | Пароль администратора. Алиас: `MUZZLE_SERVER_PASSWORD`.                                                                                              |
| `MUZZLE_WEB_USERNAME` (`operator`)                                   | Имя пользователя в сессии.                                                                                                                           |
| `NODE_ENV`                                                           | Если не `production` и пароль не задан — демо-пароль `muzzle`.                                                                                       |
| `MUZZLE_DB_PATH` (`./data/muzzle.db`)                                | Файл SQLite. `:memory:` поддерживается.                                                                                                              |
| `MUZZLE_ARTIFACT_DIR` (`./data/artifacts`)                           | Собранные артефакты энклав.                                                                                                                          |
| `MUZZLE_BUILD_SCRIPT` (`<repo>/clients/basic/build.sh`)              | Скрипт реальной сборки.                                                                                                                              |
| `MUZZLE_BUILD_MOCK` (`0`)                                            | `1`/`true`/`yes` — писать JSON-манифест вместо компиляции.                                                                                           |
| `MUZZLE_STATIC_DIR` (`web/dist`)                                     | Если директория существует, раздаётся SPA.                                                                                                           |
| `MUZZLE_CORS_ORIGIN` (`http://localhost:3000,http://localhost:5173`) | Список Origin через запятую.                                                                                                                         |
| `MUZZLE_SESSION_HEARTBEAT_MS` (`30000`)                              | Интервал WS ping.                                                                                                                                    |
| `MUZZLE_SESSION_TIMEOUT_MS` (`90000`)                                | Таймаут молчания сокета.                                                                                                                             |
| `MUZZLE_SESSION_STALE_MS` (`60000`)                                  | Живой сокет без активности дольше этого — stale и может быть вытеснен. По умолчанию `2 × MUZZLE_SESSION_HEARTBEAT_MS`, но не меньше `heartbeat + 1`. |
| `MUZZLE_OPS_LIMIT` (`20`)                                            | Ops-сообщений на энклав в скользящем окне.                                                                                                           |
| `MUZZLE_OPS_WINDOW_MS` (`10000`)                                     | Длина окна rate-limit'а ops.                                                                                                                         |
| `MUZZLE_OPS_FRAME_BYTES` (`131072`)                                  | Cap сырого WS-фрейма энклава; больше — `err bad_request/too_large`.                                                                                  |
| `MUZZLE_OPS_MAX_CONCURRENT` (`4`)                                    | In-flight cap на соединение; рекламируется в `welcome.limits.maxConcurrentOps`.                                                                      |
| `VAULT_SEED_FILE_PATH`                                               | Необязательный плоский JSON `{ "key": "value" }`; импортируется, только если `secrets` пуста.                                                        |
| `MUZZLE_SEED_DEMO` (`0`)                                             | `1` — автоматически засеять пустую БД демо-данными.                                                                                                  |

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

## 5. Аутентификация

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
  Бюджет credential-уровня и общий для всех мест, где проверяется пароль:
  login, HTTP Basic на любом админ-маршруте (`requireAdmin`) и оба
  WS-upgrade'а. Успешный вход в login очищает счётчик; остальные места не
  очищают ничего — окно протухает само.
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

### Токены энклав

- Генерируются при сборке: `ag_live_` + 24 случайных байта в hex.
- Префиксы `cl_` (id энклавы) и `ag_live_` (токен) — **замороженный формат
  данных** (решение владельца): они вшиты в уже выданные бинарники и
  mock-манифесты, переименовывать их нельзя.
- В БД хранятся только `token_hash` (SHA-256 hex) и `token_prefix` (последние
  8 символов).
- API возвращает маску `"••••••••" + token_prefix`; сырой токен не попадает ни
  в ответы, ни в логи.
- Сырой токен передаётся только скрипту сборки через env `TOKEN` (или пишется
  в mock-манифест артефакта).

### WebSocket auth

- Enclave: `GET /ws/enclave` с `Authorization: Bearer <raw>` — **только**
  Bearer. Query-передача токена удалена (заодно исчез баг, из-за которого
  невалидный query перекрывал валидный Bearer).
- Admin: `GET /ws/admin` с same-origin cookie `muzzle_session` (браузерный
  путь) или HTTP Basic (CLI/инструменты). `?auth_token=<base64(...)>` удалён:
  base64-пароль больше не путешествует в URL и логах прокси.
- Оба upgrade'а сначала проверяют общий per-IP credential-лимит (8/60 с):
  при исчерпании — HTTP `429` с `retry-after` до какой-либо работы с
  токеном/паролем; каждая неудачная попытка записывается в счётчик.
- Невалидный/отозванный enclave → upgrade + close `4401`, reason
  `invalid_token`.
- Невалидный admin → HTTP `401` до апгрейда.
- **Асимметрия «admin 401 до апгрейда» vs «enclave 4401 после» —
  намеренная.** Интерактивный браузер читает HTTP-статусы, поэтому админу
  отказ приходит как обычный `401`. Автономный бинарник живёт на close-кодах
  — это его единственный диагностический канал: `4401` значит «токен
  терминально плох, не ретраить», `1006` — «рвануло соединение, реконнектись».
  Поэтому enclave-токен проверяется до апгрейда, но отказ отдаётся уже
  закрытием сокета, а не HTTP-статусом.

---

## 6. SQLite

При открытии БД выполняется:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

Схема создаётся идемпотентно (`CREATE TABLE IF NOT EXISTS`):

- `secrets` — `id`, `key` (UNIQUE), `value`, `plain`, `inject`, `rest`,
  `allowed_domains` (JSON-массив), `allowed_bins` (JSON-массив), timestamps.
- `enclaves` — `id`, `name` (UNIQUE COLLATE NOCASE), `token_hash` (UNIQUE),
  `token_prefix`, `base_url`, `target`, `artifact_path`, `artifact_size`,
  `downloads`, `conflict_count`, `last_conflict_at`, `created_at`, `revoked_at`.
- `sessions` — история подключений: `enclave_id` (FK → enclaves, ON DELETE
  CASCADE), `connected_at`, `disconnected_at`, `last_heartbeat_at`,
  `remote_addr`, `user_agent`, `close_reason`.
- `admin_sessions` — только `token_hash`, имя, роль, `created_at`, `expires_at`.

Индексы: `idx_sessions_enclave`, частичный `idx_sessions_open`,
`idx_admin_sessions_expiry`.

> **Старые dev-БД.** До релиза миграции не пишутся: таблица `clients`
> переименована в `enclaves`, `sessions.client_id` — в `sessions.enclave_id`,
> добавлены колонки `enclaves.conflict_count`/`enclaves.last_conflict_at`.
> Файл `data/muzzle.db` от прошлых запусков нужно просто удалить (`data/` в
> `.gitignore`) — сервер создаст новую схему сам.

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
bun run seed -- --force  # очистить secrets/enclaves/sessions и засеять заново
```

Демо-набор: 6 секретов, 4 энклава (один revoked), 3 сессии (одна открытая).
Повторный запуск без `--force` завершается ошибкой и ничего не меняет.
`MUZZLE_SEED_DEMO=1` автоматически засевает пустую БД при старте.

`VAULT_SEED_FILE_PATH` импортирует старый плоский формат `{ "key": "value" }`,
только если таблица `secrets` пуста. Импортированные секреты получают
`plain=0, inject=1, rest=1`.

---

## 7. REST API

Все ответы — JSON, кроме скачивания файла и статики. Ошибки всегда
`{ "error": "<string>" }`. API-ответы имеют `cache-control: no-store`.

| Метод  | Путь                                          | Auth          | Ответ / поведение                        |
| ------ | --------------------------------------------- | ------------- | ---------------------------------------- |
| GET    | `/api/health`                                 | public        | `{ "ok": true, "mock": false }`          |
| POST   | `/api/auth/login`                             | public        | `{ user, expiresAt }` + cookie           |
| GET    | `/api/auth/session`                           | session/Basic | `{ authenticated, user, expiresAt }`     |
| POST   | `/api/auth/logout`                            | session/Basic | `{ "ok": true }`, cookie очищается       |
| GET    | `/api/enclaves`                               | admin         | `EnclaveRecord[]`                        |
| GET    | `/api/enclaves/:id`                           | admin         | `EnclaveRecord`, отсутствует → `404`     |
| POST   | `/api/enclaves/build`                         | admin         | `201 { enclave, fileName }`              |
| GET    | `/api/enclaves/:id/download`                  | admin         | файл, `Content-Disposition: attachment`  |
| DELETE | `/api/enclaves/:id`                           | admin         | `204`, энклав отозван                    |
| POST   | `/api/enclaves/:id/revoke`                    | admin         | `200 EnclaveRecord`                      |
| GET    | `/api/enclaves/:id/sessions`                  | admin         | `SessionRecord[]`, новые сверху          |
| GET    | `/api/sessions?enclaveId=&active=true&limit=` | admin         | `SessionRecord[]`, по умолчанию 100      |
| GET    | `/api/secrets`                                | admin         | `SecretRecord[]`                         |
| POST   | `/api/secrets`                                | admin         | `201 SecretRecord`, дубликат → `409`     |
| PATCH  | `/api/secrets/:id`                            | admin         | частичное обновление, `200 SecretRecord` |
| DELETE | `/api/secrets/:id`                            | admin         | `204`                                    |
| GET    | `/api/stats`                                  | admin         | агрегаты                                 |
| GET    | `/`, статика                                  | public        | `MUZZLE_STATIC_DIR` + SPA fallback       |

`EnclaveRecord` содержит дополнительные поля `connected`, `activeSessions`
(всегда `0` или `1` — одна активная сессия на энклаву), `lastSeenAt`,
`conflictCount` и `lastConflictAt`; presence-поля вычисляются по живым сокетам,
heartbeat — по истории, счётчики конфликтов хранятся в `enclaves`.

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
  http://localhost:8081/api/enclaves/build

# download
curl -s -b cookies.txt -OJ http://localhost:8081/api/enclaves/cl_xxx/download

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

## 8. WebSocket-протокол

> **Заморожено: протокол v1.** Пути (`/ws/enclave`, `/ws/admin`), методы auth
> (Bearer для enclave; same-origin cookie или Basic для admin) и таблица
> close-кодов ниже — контракт v1, зафиксированный до выпуска первого
> бинарника энклава. Одноразовые connect-тикеты (замена Bearer для сред,
> где заголовки недоступны) — в повестке проектирования MCP-протокола: это
> browser-compat слот, а **не** возврат query-токена.

Два endpoint'а: `GET /ws/enclave` и `GET /ws/admin`. Прочие пути `/ws*` —
HTTP `400 {"error":"Unknown WebSocket path."}`.

### Enclave

После успешной аутентификации создаётся строка `sessions` и отправляется:

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "enclaveId": "cl_...",
  "serverTime": "2026-11-23T19:00:00.000Z",
  "heartbeatIntervalMs": 30000
}
```

Энклав может присылать:

```json
{ "type": "ping", "ts": 1730000000000 }
```

Ответ:

```json
{ "type": "pong", "ts": 1730000000000, "serverTime": "2026-11-23T19:00:01.000Z" }
```

Любое сообщение/pong обновляет `last_heartbeat_at`. Активная сессия у энклава
**ровно одна** (см. ниже «Конфликт сессий»): `connected=true`, если слот занят,
`activeSessions` — всегда `0` или `1`, `lastSeenAt` — последний heartbeat.
История прошлых сессий (реконнекты) не ограничена.

Сервер также шлёт WS ping-фреймы. Если за `MUZZLE_SESSION_TIMEOUT_MS` не было
ни pong, ни сообщения — close `4408 heartbeat_timeout`.

Клиентская сторона контракта реализована в `clients/basic`: `src/enclave/session.ts`
(connect с Bearer, welcome → ready, app-ping, close-код политика) и `src/api/ws.ts`
(`WsApi`: один op-фрейм → один ответ по `opId`, дедлайн 10 s, без кэша значений).

Close-код политика клиента: `4401`/`4403` — терминально (токен невалиден/отозван);
`4409` — слот занят другим хостом: одиночный конфликт ретраится после
`limits.sessionStaleMs + 500..750 ms` джиттера (а не с обычным backoff), три
конфликта подряд — терминально («this binary is a duplicate»); остальные коды
(`4408`/`1001`/`1006`/`1011`/…) — реконнект с backoff. Malformed welcome (плохой
`sessionId`/`heartbeatIntervalMs`) закрывает сокет `1002 bad_welcome`, после чего
close-handler планирует новый handshake.

Причина close `4409` несёт окно stale явно:
`session_conflict;stale_ms=<MUZZLE_SESSION_STALE_MS>`. Это аддитивно к v1:
клиент, отклонённый до первого `welcome`, ещё не получал `limits` и иначе не
мог бы узнать операторское окно, кроме захардкоженного дефолта 60 s. Клиент
парсит `stale_ms` (целое `1..86_400_000`) и использует его для задержки
ретрая; после `welcome` значение из `limits.sessionStaleMs` снова
авторитетно. Отсутствующий/битый `stale_ms` — фолбэк на advertised limits, затем
на дефолт; терминальное поведение не меняется.

### Ops v1 (секреты поверх WS)

Аддитивное расширение замороженного welcome. `welcome` теперь несёт
`protocolVersion` (int, сравнение `>=`), `limits` и `capabilities`; строка
`heartbeatIntervalMs` и остальные поля не изменились.

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "enclaveId": "cl_...",
  "serverTime": "2026-11-23T19:00:00.000Z",
  "heartbeatIntervalMs": 30000,
  "protocolVersion": 1,
  "limits": {
    "maxOpFrameBytes": 131072,
    "maxConcurrentOps": 4,
    "opsPerWindow": 20,
    "windowMs": 10000,
    "sessionStaleMs": 60000
  },
  "capabilities": ["secrets.list", "secrets.get", "secrets.inject"]
}
```

`sessionStaleMs` — то же окно, что `MUZZLE_SESSION_STALE_MS`; сервер гарантирует
пол `≥ heartbeatIntervalMs + 1`, иначе живой пир мог бы быть вытеснен между
ping'ами.

Клиент поставляет **статический** каталог инструментов (`get_plain_secret`,
`list_secrets`, `inject_secret`) и проверяет `capabilities` на каждом вызове.
`tools/list` от `capabilities` не перестраивается: MCP-клиенты кешируют список, а
на старте сессия может быть ещё не готова — пустой список сломал бы запуск.
Отсутствие `protocolVersion` = сервер до-ops-v1 (инструменты отвечают «server has
no secrets protocol»). M3 добавит `"secrets.rest"` в welcome и новый клиентский
путь; старые бинари этот метод не содержат и на вызов получат
`server does not support secrets.rest` от per-call capabilities-гейта.

#### Конверт

Ровно один запрос = ровно один ответ; стримов и батчей нет.

```json
// enclave → server
{ "type": "op", "opId": 1, "method": "secrets.get", "params": { "key": "emby_key" } }

// server → enclave (успех)
{ "type": "ok", "opId": 1, "result": { "value": "…" } }

// server → enclave (отказ)
{ "type": "err", "opId": 1, "code": "mode_forbidden",
  "message": "Secret mode is disabled for this key.",
  "details": { "reason": "mode", "mode": "plain" } }
```

- `opId` — целое `1..2^31-1`, выделяет отправитель, уникально в пределах
  соединения; сервер echoing verbatim, клиент игнорирует неизвестные opId.
- Не-JSON — молча игнорируется. Неизвестный `type` — тоже (deny-by-default).
- Ops **никогда не закрывают сокет**: закрытия идут только по таблице close-кодов.
- Неизвестный код ошибки клиент обязан отрендерить verbatim (`muzzle: <code>: <message>`)
  и не бранчить на нём — реестр расширяется аддитивно.
- Невалидный конверт (`opId`/`method`/`params`) → `err bad_request` без `details`.
  Фрейм больше `MUZZLE_OPS_FRAME_BYTES` → `err bad_request` с
  `details {reason:"too_large", maxBytes}` ещё до `JSON.parse`; текст ошибки в
  обоих случаях — один словарный (`Malformed operation request.`).
- Rate window: 20 ops / 10 s per `enclaveId` (скользящее окно). **Любой** op-фрейм,
  валидный или нет, расходует окно: malformed-фреймы тоже заряжаются. Превышение →
  `err rate_limited` + `details {retryAfterMs}`; отказ окно не продлевает.
- In-flight cap: 4 на соединение (`MUZZLE_OPS_MAX_CONCURRENT`), рекламируется в
  `welcome.limits`. В M2 ops синхронные, поэтому `busy` в реестре зарезервирован
  под M3 async `secrets.rest` и в M2 не выдаётся.
- Клиент зеркалит `limits`: cap на размер op-фрейма и на конкурентные ops
  проверяются локально до отправки. `err` с `opId: null` — протокольный сбой:
  клиент немедленно роняет все pending ops. Отсутствующий `code` рендерится как
  `malformed_response`, никогда как реальный серверный код.

#### Каталог методов M2

| Метод            | params                       | result                                                        | Гейт                        |
| ---------------- | ---------------------------- | ------------------------------------------------------------- | --------------------------- |
| `secrets.list`   | `{}`                         | `{secrets:[{key,modes:{plain,inject,rest}}],total,truncated}` | нет                         |
| `secrets.get`    | `{key}`                      | `{value}`                                                     | `plain=1`                   |
| `secrets.inject` | `{key,envVar,command,args?}` | `{value}`                                                     | `inject=1` + `allowed_bins` |

- `secrets.list` не содержит `value`, `maskedValue`, `id`, `allowedDomains`,
  `allowedBins`, `updatedAt` — только `{key, modes}`. SQL-проекция вообще не
  выбирает колонку `value`. Список ограничен 512 записями (`MAX_LIST_ENTRIES`,
  сортировка по `key`); `total` — реальное число строк, `truncated = total > 512`.
- Сервер-gated точек выдачи значения ровно две: `secrets.get` (`plain=1`) и
  `secrets.inject` (`inject=1` + `allowed_bins`). Обе проходят через одну
  `revealSecret`; `secrets.list` значение не отдаёт.
- `secrets.inject` отпускает значение только после проверки `command` против
  `allowed_bins`. Пустой скоуп = allow-all; при непустом списке `command` с `/`
  отвергается (`bin_not_allowed`), а имя бинаря сравнивается с `basename(command)`.
  Бинарь спавнит ребёнка с `{PATH, HOME, [envVar]: value}` и не прокидывает
  gateway-окружение (`TOKEN`, `BASE_URL`).
- Валидация: `key` — `/^[A-Za-z0-9_.-]{1,128}$/` (trim, как в REST),
  `envVar` — `/^[A-Za-z_][A-Za-z0-9_]{0,255}$/`, `command` — 1..1024 символов,
  `args` — массив строк (≤128 элементов, каждая ≤1024). Нарушение → `bad_request`.
  Практический потолок задаёт 128 KiB frame cap: эти лимиты отсекают только
  патологические payload'ы, которые ещё в него влезают.
- Неизвестный метод (включая `secrets.rest` в M2) → `unknown_op`.

#### Реестр ошибок (заморожен)

| Код               | Когда                                                | `details`                                |
| ----------------- | ---------------------------------------------------- | ---------------------------------------- |
| `unknown_op`      | метод не из каталога                                 | —                                        |
| `bad_request`     | схема params/конверта невалидна                      | —                                        |
| `bad_request`     | фрейм больше `MUZZLE_OPS_FRAME_BYTES`                | `{reason:"too_large",maxBytes}`          |
| `not_found`       | ключа нет                                            | —                                        |
| `mode_forbidden`  | режим выключен для ключа                             | `{reason:"mode",mode:"plain"\|"inject"}` |
| `bin_not_allowed` | `command` не в `allowed_bins`                        | `{reason:"scope",scope:"bins",command}`  |
| `busy`            | зарезервирован под M3 async `secrets.rest`; в M2 нет | —                                        |
| `rate_limited`    | окно исчерпано                                       | `{retryAfterMs}`                         |
| `server_error`    | внутренняя ошибка                                    | —                                        |
| `server_error`    | `allowed_bins` нечитаем (fail-closed)                | `{reason:"scope_corrupt",scope:"bins"}`  |

Тонкие причины M3 (`MODE_PLAIN_OFF`, `DOMAIN_NOT_ALLOWED`, `UPSTREAM_TIMEOUT`)
добавляются новыми кодами, не дробя `mode_forbidden`.

#### Скоупы

| Режим    | Кому значение          | Где проверка                              | Пустой скоуп                          |
| -------- | ---------------------- | ----------------------------------------- | ------------------------------------- |
| `plain`  | агенту (opt-in)        | сервер, `secrets.get`                     | —                                     |
| `inject` | только env ребёнка     | сервер: `inject=1` + `allowed_bins`       | `[]` = allow-all (seed-совместимость) |
| `rest`   | никому на хосте агента | сервер: `rest=1` + `allowed_domains` (M3) | `[]` = deny-all (SSRF)                |

Асимметрия намеренная: `inject` сохраняет существующую локальную способность,
`rest` дарит серверу новую сетевую. `[]` у inject — allow-all, потому что так
ведут себя seed-импортированные секреты; UI обязан показывать «bins: any».
`rest`-only секрет инертен: `get`/`inject` отвечают `mode_forbidden`, значение
не выдаётся никаким путём.

Новые секреты создаются с режимами `{plain:false, inject:true, rest:true}` и
пустыми скоупами: такой секрет сразу инжектируем в **любой** бинарь. `plain`
включается только явно. Нечитаемый `allowed_bins` (не пустая строка/пустой
JSON-массив и не JSON-массив строк) — fail-closed: `server_error` с
`reason:"scope_corrupt"`, значение не отпускается.

#### Inject — это не containment

`inject` сохраняет прежнюю локальную способность, а не создаёт песочницу.
Значение пересекает провод и попадает в env дочернего процесса: бинарь (а значит,
и агент, который его запускает) может его прочитать. `allowed_bins` фильтрует
**имя файла**, а не поведение: при непустом списке `command` с `/` отвергается,
так что обойти список подменой пути нельзя, но `sh -c` из списка остаётся
code-exec с секретом в env. Редакция `stdout`/`stderr` — best-effort против
случайной эхо-утечки; кодирование (base64, hex, разбиение) её обходит. Настоящий
containment появится с серверным `rest` (M3), где значение вообще не покидает
сервер.

#### `secrets.rest` — M3, спека заморожена (кода в M2 нет)

Метод уже отсутствует в `capabilities`, поэтому M2-сервер отвечает на него
`unknown_op`. M3 реализует серверный прокси против этой схемы:

| Поле             | Тип                     | Правило                                                                                      |
| ---------------- | ----------------------- | -------------------------------------------------------------------------------------------- |
| `params.key`     | string                  | `^[A-Za-z0-9_.-]{1,128}$`                                                                    |
| `params.method`  | string?                 | `GET` по умолчанию; `GET/POST/PUT/PATCH/DELETE/HEAD`                                         |
| `params.url`     | string                  | абсолютный `http(s)`; после подстановки `{{SECRET}}` хост обязан входить в `allowed_domains` |
| `params.headers` | object?                 | значения могут содержать `{{SECRET}}`; `Host`/`Content-Length` не переопределяются           |
| `params.body`    | string?                 | ≤64 KiB, может содержать `{{SECRET}}`                                                        |
| result           | `{status,headers,body}` | upstream-ответ после редакции секрета; body ≤1 MiB                                           |

Инварианты M3: `rest=1` + домен-матчинг (пустой `allowed_domains` = deny-all),
`redirect: "manual"` (3xx не преследуются), резолв и подключение к одному
адресу (DNS-pin против rebinding), редакция секрета из ответа до truncation,
капы размеров; upstream-ошибки — аддитивные коды (`upstream_timeout` и т. п.).
Поток остаётся «один op → один `ok`/`err`» (async внутри сервера; in-flight
cap становится нагрузочным). Клиентский путь появится вместе с M3-методом:
бинари, в которых его нет, получат отказ per-call capabilities-гейта.

#### Кэш значений запрещён

Каждый tool call тянет свежее значение через op; бинарь не кэширует секреты
между вызовами. Push-инвалидация (`secret.changed`) появится в M3+; до неё
единственный способ получить новое значение — новый op.

### Конфликт сессий (single active session)

Инвариант «бинарь = хост» энфорсится на upgrade: при подключении к
`/ws/enclave` после проверки токена сервер ищет живой сокет этого энклава.

1. **Живого сокета нет** → подключение проходит штатно (`welcome`, новая строка
   `sessions`). Если при этом нашлась открытая строка `sessions` без сокета за
   ней (остаток после рестарта, которого не закрыл reconcile, или демо-seed) —
   она закрывается с `close_reason = 'server_restart'`.
2. **Живой сокет есть и fresh** (была активность за последние
   `MUZZLE_SESSION_STALE_MS`) → новичок **отклоняется**:
   - upgrade проходит, затем close `4409 session_conflict;stale_ms=<n>`
     (`<n>` — текущий `MUZZLE_SESSION_STALE_MS`, аддитивно к v1: новичок без
     `welcome` иначе не знает операторское окно);
   - `enclaves.conflict_count + 1`, `enclaves.last_conflict_at = now`
     (инцидент «бинарь скопировали на второй хост»);
   - админам рассылается `{ "type": "session.conflict", "enclave": EnclaveRecord,
     "remoteAddr": <адрес новичка или null>, "occurredAt": <ISO> }`;
   - в лог пишется warning с id энклава и адресом новичка (токен — никогда);
   - существующая сессия не трогается и продолжает работать.
3. **Живой сокет есть, но stale** (молчит дольше
   `MUZZLE_SESSION_STALE_MS`) → **takeover**:
   - старый сокет закрывается `4410 superseded`, его строка `sessions`
     закрывается с `close_reason = 'superseded'`, админам приходит
     `enclave.disconnected` с этой причиной;
   - новичок подключается штатно (`welcome`, новая строка `sessions`).

Takeover — это реконнект «после обрыва», он **не** считается конфликтом и
`conflict_count` не увеличивает. `MUZZLE_SESSION_STALE_MS` по умолчанию вдвое
больше интервала heartbeat (60 с при дефолтах), поэтому живой по сути энклав
никогда не вытесняется.

### Admin

Сразу после подключения приходит snapshot:

```json
{
  "type": "snapshot",
  "stats": {
    "enclaves": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
    "secrets": { "total": 6 },
    "sessions": { "active": 1, "total": 3 }
  },
  "enclaves": [],
  "sessions": []
}
```

События:

```json
{ "type": "enclave.connected", "enclave": {}, "session": {} }
{ "type": "enclave.disconnected", "enclave": {}, "session": {} }
{ "type": "enclave.revoked", "enclave": {} }
{ "type": "session.conflict", "enclave": {}, "remoteAddr": "…", "occurredAt": "…" }
{ "type": "secret.created", "secret": {} }
{ "type": "secret.updated", "secret": {} }
{ "type": "secret.deleted", "secret": {} }
```

Admin тоже может отправлять `{ "type": "ping", "ts": 1 }` и получать `pong`.

### Close codes

| Код    | Причина                            | Когда                                          |
| ------ | ---------------------------------- | ---------------------------------------------- |
| `4401` | `invalid_token`                    | Невалидный/отозванный токен энклава.           |
| `4403` | `revoked`                          | Энклав отозван через API.                      |
| `4408` | `heartbeat_timeout`                | Нет pong/сообщений дольше таймаута.            |
| `4409` | `session_conflict;stale_ms=<n>`    | Новичок отклонён: у энклава есть fresh-сессия. |
| `4410` | `superseded`                       | Старый сокет вытеснен (stale-aware takeover).  |
| `1001` | `server_shutdown`                  | Корректная остановка сервера.                  |
| `1011` | `session_failed`/`enclave_missing` | Внутренняя ошибка создания сессии.             |

При закрытии сокета энклава пишутся `disconnected_at` и `close_reason`
(`enclave_closed`, `error`, `heartbeat_timeout`, `revoked`, `superseded`,
`server_shutdown`). При аварийном рестарте — `server_restart`.

---

## 9. Сборка энклав

- Артефакт: `muzzle-<name>-<tokenPrefix>`; для `bun-windows-x64` добавляется
  `.exe`.
- Реальный режим (по умолчанию) запускает `sh <MUZZLE_BUILD_SCRIPT>` с env:
  `BUN_BIN`, `BASE_URL`, `TOKEN`, `OUTFILE`, `BUILD_TARGET`.
- `MUZZLE_BUILD_MOCK=1` пишет JSON-манифест с `mock: true`, `enclave`,
  `runtime.baseUrl`, `runtime.token`, `runtime.tokenEmbedded`.
- Одновременно выполняется не более 2 сборок; остальные ждут в очереди.
- При ошибке сборки: `502`, хвост stderr (токен и пароль вырезаны), частичный
  файл удаляется, строка энклава не создаётся.
- Сырой токен не попадает в `EnclaveRecord`, API-ответы и логи.

---

## 10. Статика и CORS

- Если `MUZZLE_STATIC_DIR` существует, файлы раздаются из неё.
- Неизвестные не-API и не-`/ws` GET/HEAD отдают `index.html` (SPA routing);
  пути `/ws*` без валидного endpoint — JSON `400`, не SPA.
  `/api/*` никогда не уходит в SPA fallback: неизвестный API-путь — JSON `404`.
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

## 11. Запуск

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
bun run bench:server    # внешний контрактный бенчмарк: 22 проверки
```

Переменные для локального запуска:

```bash
API_PORT=8081 \
MUZZLE_DB_PATH=./data/muzzle.db \
MUZZLE_ARTIFACT_DIR=./data/artifacts \
MUZZLE_WEB_PASSWORD=change-me \
bun server/src/index.ts
```

UI живёт в параллельном worktree (`web/`) и в этот сервер не входит. Собранный
бандл нужно положить в `MUZZLE_STATIC_DIR` — сервер раздаст его с того же
origin (SPA fallback). `MUZZLE_STATIC_DIR=/app/web/dist` в Dockerfile —
заглушка до решения по стратегии сборки UI.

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

## 12. Тесты

`bun test` запускает интеграционные сценарии (`server/test`), feature-local
unit-тесты (`src/features/*/*.test.ts`) и тесты `clients/basic`. Тесты поднимают
сервер на случайном порту с временной БД (`useTestServer` в `helpers.ts`) и
останавливают его через `stop(true)`.

| Файл                            | Гарантия                                                                               |
| ------------------------------- | -------------------------------------------------------------------------------------- |
| `auth.test.ts`                  | cookie/Basic-сессии, logout, rate limit `429` (login и admin-маршруты), валидация тела |
| `enclaves.test.ts`              | build/download/revoke, маскировка токена, `404/409/422`, `405` + `Allow`               |
| `secrets.test.ts`               | lifecycle секретов, `409/422`, отсутствие утечки value, `405` + `Allow`                |
| `ws.test.ts`                    | welcome/ping-pong, `4401/4403/4408/4409/4410`, admin-события, рестарт                  |
| `ops-hardening.test.ts`         | rate gate до валидации, fail-closed `allowed_bins`, `scope_corrupt`, trim-паритет      |
| `ops-rate-limit.test.ts`        | окно не продлевается отказом, истекает, per-enclave изоляция                           |
| `ops-request-forms.test.ts`     | битые `key`/`envVar`, inject `not_found`, точная граница `maxOpFrameBytes`             |
| `secrets-list-cap.test.ts`      | `secrets.list` 512/513: cap, honest total/truncated, сортировка                        |
| `ws-upgrade-rate-limit.test.ts` | WS upgrade `429` для enclave Bearer и admin Basic после 8 отказов                      |
| `contract.test.ts`              | исполняемая ops-v1 матрица из JSON-векторов + completeness meta-тесты                  |
| `static.test.ts`                | SPA fallback, статика, path traversal, CORS, JSON `404`                                |
| `context.test.ts`               | request-scoped `x-request-id` (ALS) для API и ошибок                                   |
| `config.test.ts`                | env/alias/demo/generated пароли, overrides                                             |
| `seed.test.ts`                  | идемпотентность seed, `--force`, хеши токенов                                          |
| `architecture.test.ts`          | границы feature-sliced импортов (deep-import, core→feature и т.д.)                     |

Внешний контракт дополнительно закреплён бенчем `bun run bench:server`
(22 проверки через публичный HTTP/WS, включая рестарт-реконсиляцию и
per-IP credential-лимит).

### Testing gates

```bash
bun test                # unit + integration (server + client)
bun run test:coverage   # the same run, writing coverage/lcov.info
bun run coverage:check  # file-presence manifest (no percentage threshold)
bun run test:e2e        # compiled binary vs a separate server process (30 s budget)
bun run verify          # check + typecheck + coverage gate + bench + e2e
```

- **Coverage manifest** (`scripts/check-coverage.ts`): every file under
  `server/src/**` и `clients/basic/src/**` обязан иметь `SF`-запись в
  `coverage/lcov.info`. Это ловит мёртвый/непокрытый код по имени файла, а не по
  числу. Единственное исключение — `clients/basic/src/index.ts`: он исполняется
  только как запущенный бинарник (e2e) и не инструментируется `bun test`.
  Проценты (product/server/client, weighted) печатаются как **advisory**;
  глобального или per-file threshold нет.
- **Contract matrix** (`server/test/contract.test.ts` +
  `server/test/contract/ops-v1.json`): независимые JSON-векторы на каждый
  advertised method и каждый замороженный код ошибки. Meta-тесты не дают
  матрице сгнить: capability без вектора, вектор с необъявленным методом или
  потерянный код реестра валят прогон. Явные DEDICATED-исключения: `busy`
  (M3 async rest) и `server_error` (dedicated fault tests).
- **E2E A** (`e2e/binary.e2e.ts`, `bun run test:e2e`): настоящий скомпилированный
  клиент (через `POST /api/enclaves/build`) в отдельном процессе против
  отдельного серверного процесса с реальными SQLite/WS/build. Покрывает вшитый
  токен и handshake, `list`/`get`/`inject`, policy-отказы и oversize, revoke,
  duplicate `4409` и reconnect после SIGTERM. Бюджет: 30 s wall, 15 s на тест;
  `KEEP=1` оставляет temp-директорию с живым токеном для диагностики — её
  нельзя выкладывать.

---

## 13. Bun compatibility notes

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

## 14. Известные ограничения

- Нет шифрования секретов at rest: значения лежат в SQLite открытым текстом.
- Протокол энклава (ops v1) реализован: `secrets.list` / `secrets.get` /
  `secrets.inject` поверх WS, серверный enforcement режимов и `allowed_bins`.
  Хаб маршрутизирует op-фреймы в `EnclaveOpsHandler` и сам сокет не закрывает.
  `secrets.rest` — M3 (спека заморожена в §8).
- Credential rate limit (8/60 с на IP) покрывает login, HTTP Basic на
  админ-маршрутах и оба WS-upgrade'а, но это не общий request-throttling:
  прочие запросы по объёму не ограничены.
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
  сокета за ней нет — при первом реальном подключении этого энклава (или после
  рестарта) она закроется с `close_reason = 'server_restart'`.
- Скачивание артефакта — целиком, без Range/resume.
- Build-скрипт считается доверенным и не изолируется (sandbox отсутствует).
- Симлинки внутри `MUZZLE_STATIC_DIR` не проверяются на выход за корень.
- `API_PORT=0` через env трактуется как невалидный и заменяется на 8081; тесты
  используют программный override `port: 0`.

---

## 15. Отличия от общей спецификации

Контракт API/WS/схемы соблюдён. Небольшие уточнения:

- `GET /api/auth/session` при Basic-аутентификации возвращает вычисленный
  `expiresAt` (сейчас + 12 ч), потому что Basic не создаёт строку сессии.
- Добавлены `active=false` и `limit` у `GET /api/sessions` (сверх требования).
- `DELETE /api/enclaves/:id` идемпотентен: повторный вызов для уже отозванного
  энклава возвращает `204`.
- `POST /api/enclaves/:id/revoke` возвращает `EnclaveRecord`; `DELETE` — `204`.
- `close_reason` может принимать значение `server_shutdown` (корректная
  остановка) в дополнение к перечисленным в спецификации.
- Mock-артефакт содержит сырой токен в `runtime.token` — это требование
  mock-сборки; в API-ответах токена нет.
- Лимит JSON-тела — 1 MiB (защита от мусора), значения секретов — 64 KiB.
- `MUZZLE_BUILD_MOCK` принимает `1`, `true`, `yes` (без учёта регистра).
