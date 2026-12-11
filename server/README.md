# Muzzle Server — чистый Bun, без runtime-зависимостей

Сервер Muzzle Web UI и WebSocket-хаба, реализованный только на встроенных
возможностях Bun: `Bun.serve`, `Bun.file`, `Bun.write`, `bun:sqlite`, Web Crypto
и стандартном JavaScript. В `server/package.json` нет ни одной runtime-зависимости.
Целевой рантайм — Bun 1.4.5 (см. `../.bun-version`); CI гоняет тесты на этой версии.

Это вариант с **feature-sliced / vertical slices** организацией для сравнения с
NestJS и Hono: весь роутинг, парсинг cookie, валидация, CORS, статика и
WebSocket-протокол написаны руками, а код разложен по вертикальным срезам
`features/*` поверх общего `core/`.

> Старый MCP-контракт (`POST /build`, `GET /_temp/secret*`) удалён. Действующий
> контракт эксклава — Ops v1 поверх mTLS TCP (`muzzle-tcp-v1`); он заморожен в `docs/protocol-v1.md`.
> Хаб учитывает подключения, heartbeat и историю сессий, а также маршрутизирует
> `op`-фреймы в `features/secrets/ops.ts`.

---

## Инварианты домена

Зафиксировано 2026-11-23 как продуктовое решение (security):

1. **Бинарь = хост.** Выданный бинарник живёт ровно на одном хосте. Копирование
   бинарника на второй хост — не поддерживаемый сценарий, а нарушение, которое
   сервер обязан **обнаружить**, а не молча потерпеть.
2. **У бинаря может быть только одна активная сессия.** Не более одного живого
   соединения на эксклаву в каждый момент времени. История сессий
   (реконнекты) — не ограничена, но одновременно активна ровно одна.
3. **Identity два, не три:** токен — credential выдачи (навсегда, до revoke);
   `sessionId` — одно соединение. Отдельного identity «инсталляция» (`env_id`)
   нет — инсталляция и есть выдача. Бинарь на двух хостах = один токен, и это
   конфликт, а не «две инсталляции».
4. **Энфорсмент — на сервере, не на честности агента.** Попытка второго
   подключения при живой сессии закрывается (политика конфликта: reject /
   takeover по staleness), считается и рассылается админам как инцидент.

Энфорсится на сервере: одна активная сессия на эксклаву — reject `4409` /
stale-aware takeover `4410` (см. `docs/protocol-v1.md`, «Конфликт сессий»).

---

## 1. Архитектура

```text
┌──────────────────────────────┐
│ React UI (web/dist)          │
│ fetch('/api/*', credentials) │
└──────────────┬───────────────┘
               │ HttpOnly session-cookie (ставит POST /api/auth/pair/redeem)
               ▼
┌──────────────────────────────────────────────────────────────┐
│ Bun.serve (server/src/app.ts)                                 │
│                                                               │
│  fetch(req, server)                                           │
│    ├─ OPTIONS ──────────────► CORS preflight                  │
│    ├─ /api/* ───────────────► Router (feature route tables)   │
│    │                           cookie/Bearer/Basic, Origin-   │
│    │                           guard для cookie-мутаций:      │
│    │                           ├─ features/health             │
│    │                           ├─ features/auth               │
│    │                           ├─ features/exclaves            │
│    │                           ├─ features/secrets            │
│    │                           ├─ features/sessions           │
│    │                           └─ features/stats              │
│    ├─ /ws/admin ───────────► features/hub ──► server.upgrade  │
│    └─ всё остальное ────────► features/static / SPA fallback   │
│                                                               │
│  core/ (config, db, http, ws, tls, crypto, errors)            │
│  bun:sqlite (WAL, foreign_keys, busy_timeout)                 │
│    secrets, exclaves, sessions, admin_sessions               │
└──────────────────────────────────────────────────────────────┘
               ▲                              ▲
               │ WebSocket /ws/admin          │ TCP+TLS (mTLS) :8443
               │                              │ muzzle-tcp-v1
┌──────────────┴───────────────┐ ┌────────────┴───────────────┐
│ Muzzle admin UI              │ │ Muzzle exclave binary      │
└──────────────────────────────┘ └────────────────────────────┘
```

### Поток HTTP-запроса

1. `app.ts` разбирает `URL` и метод, обрабатывает `OPTIONS`,
   `/ws/admin`, `/api/*` и статику (`/ws/exclave` — заглушка 400, см. ниже).
2. Роутер (`core/http/router.ts`) выбирает маршрут из таблиц, которые
   зарегистрировали фичи. Статический сегмент приоритетнее параметра; если путь
   совпал, а метод нет — `405` с `Allow`.
3. Для защищённых маршрутов `requireAdmin()` из `features/auth` проверяет
   `Authorization: Bearer <token>` или HTTP Basic.
4. Валидация тела и полей выполняется в `validation.ts` соответствующей фичи.
5. Сервис фичи читает/пишет SQLite синхронно через `bun:sqlite`; SQL живёт в
   `repository.ts` соответствующей фичи, `service.ts` и `routes.ts` его не
   содержат.
6. Ответ сериализуется в JSON, ошибки всегда имеют вид `{ "error": "..." }`.
7. Все API-ответы получают `cache-control: no-store`; для разрешённого Origin
   добавляются CORS-заголовки с `Access-Control-Allow-Credentials: true`.

### Поток WebSocket (admin) и TCP (exclave)

1. `GET /ws/admin` приходит в обычный `fetch`; `app.ts` передаёт его в
   `transport-ws-admin.ts`. Любой другой путь `/ws*` — HTTP `400` до апгрейда;
   `/ws/exclave` отвечает `400` (канал эксклава — на TCP-порту).
2. Exclave: отдельный TCP+TLS слушатель (`MUZZLE_EXCLAVE_TCP_PORT`, дефолт
   `8443`) — `transport-tcp-exclave.ts`. В `open` после TLS handshake: per-IP
   лимит, затем fingerprint peer-сертификата (`getPeerX509Certificate().fingerprint256`)
   ищется в `exclaves.cert_fingerprint`; нет/отозван → bye `4401`/`4403`.
   Далее бинарные фреймы `uint32BE len | uint8 type | JSON`
   (`packages/protocol/src/frame.ts`).
3. Для `/ws/admin` проверяется тот же per-IP лимит, затем cookie `muzzle_session`
   (браузерный путь из pairing-кода), `Authorization: Bearer <session token>`
   или HTTP Basic. Невалидный admin получает HTTP `401` до апгрейда.
4. `features/hub/service.ts` проверяет единственный слот сессии эксклава
   (конфликт/takeover, см. `docs/protocol-v1.md`), создаёт строку в `sessions`, отправляет
   `welcome`/`snapshot` и рассылает события админам.
5. Heartbeat: сервер шлёт ping-фреймы каждые
   `MUZZLE_SESSION_HEARTBEAT_MS`; эксклава отвечает pong. Sweeper раз в
   `min(15 s, timeout / 3)` закрывает молчащие сокеты bye `4408`.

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
  (`exclaveId`/`sessionId`); его `requestId` — id upgrade-запроса, то есть id
  соединения. В Bun store, созданный вокруг `server.upgrade()`, **не
  протекает** в `message`/`close`/`pong` (проверено на Bun 1.4.5; `enterWith`
  в `open` тоже не помогает — каждое WS-событие отдельная задача). Поэтому
  `ws-handler.ts` (единственный `Bun.WebSocketHandler` хаба) ре-энтерит
  каждое событие через `withSocketContext(ws, ...)`.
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
│   │   ├── cookies.ts        # парсинг/сериализация HttpOnly session-cookie
│   │   ├── crypto.ts         # SHA-256, random hex/base64url, constant time
│   │   ├── db.ts             # schema, PRAGMA, открытие БД
│   │   ├── errors.ts         # HttpError
│   │   ├── ops.ts            # transport-neutral Ops v1 port (OpsPeer, descriptor)
│   │   ├── validation.ts     # общие примитивы валидации
│   │   ├── ws.ts             # WS transport helpers
│   │   └── http/
│   │       ├── body.ts       # JSON body, IP, path helpers
│   │       ├── response.ts   # json/error/CORS/preflight/errorResponse
│   │       └── router.ts     # method-aware route table, decodeParam
│   └── features/
│       ├── auth/             # cookie/Bearer/Basic, pairing, admin_sessions, rate limit
│       │   ├── index.ts      # публичный API фичи
│       │   ├── pairing.ts    # одноразовые 6-значные коды + лимиты на подбор
│       │   ├── routes.ts     # /api/auth/* (pair/redeem/consume)
│       │   ├── service.ts    # Auth, credential parsing (cookie/Bearer/Basic), requireAdmin
│       │   ├── repository.ts # admin_sessions SQL
│       │   └── types.ts
│       ├── exclaves/         # exclaves CRUD, токены, артефакты, build queue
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
│       │   ├── service.ts    # бизнес-логика, без SQL
│       │   ├── repository.ts # SQL истории сессий
│       │   └── types.ts
│       ├── hub/              # WS-домен + адаптеры: presence, snapshot, broadcast
│       │   ├── index.ts
│       │   ├── ports.ts      # порты: домен хаба не знает Bun-сокетов
│       │   ├── service.ts    # Hub: слот, сессии, события (домен)
│       │   ├── transport-tcp-exclave.ts # TCP+TLS :8443: mTLS + бинарные фреймы
│       │   ├── transport-ws-admin.ts    # /ws/admin: cookie/Bearer/Basic + WS-механика
│       │   ├── types.ts
│       │   └── ws-handler.ts # единственный Bun.WebSocketHandler (role fan-out)
│       ├── logs/             # ops_log: история ops (30 дней / до 250k строк на эксклав), GET /api/logs
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   ├── service.ts    # разбор query (status/limit) + кламп
│       │   └── repository.ts # SQL ops_log, cap для params, prune (30d + 250k строк/эксклав)
│       ├── health/           # GET /api/health
│       │   ├── index.ts
│       │   └── routes.ts
│       ├── static/           # статика + SPA fallback
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   └── service.ts
│       ├── stats/            # агрегаты для /api/stats и snapshot
│       │   ├── index.ts
│       │   ├── routes.ts
│       │   ├── service.ts
│       │   └── types.ts
└── test/
    ├── helpers.ts
    ├── architecture.test.ts
    ├── auth.test.ts
    ├── secrets.test.ts
    ├── exclaves.test.ts
    ├── ws.test.ts
    ├── ops-hardening.test.ts
    ├── ops-rate-limit.test.ts
    ├── ws-upgrade-rate-limit.test.ts
    ├── contract.test.ts        # исполняемая Ops v1 матрица
    ├── coverage-manifest.test.ts
    ├── static.test.ts
    ├── web.test.ts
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
  features/auth    features/exclaves   features/...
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
импорт по пути. `server/test/architecture.test.ts` читает реальный AST через
`Bun.Transpiler.scanImports` (плюс второй проход для type-only импортов),
проверяет границы фич, слои `routes → service → repository`, SQL-границу и
циклы между фичами.

### Куда добавлять изменения

| Задача                      | Где менять                                                                                                                                                                                                                       |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Новый HTTP endpoint         | `features/<name>/routes.ts` (зарегистрировать маршрут), при необходимости `service.ts`/`repository.ts`/`types.ts`, затем тест. Новая предметная область — новая папка `features/<name>/` с `index.ts` и регистрацией в `app.ts`. |
| Новое WS-сообщение          | `features/hub/service.ts` (ветка в `message()`), `features/hub/types.ts`, `docs/protocol-v1.md` и тест в `server/test/ws.test.ts`. Если сообщение относится к другой фиче — вызывать её публичный API из `index.ts`.             |
| Новая политика секретов     | `features/secrets/validation.ts` (правила входа) и `features/secrets/service.ts` (маскирование, режимы, импорт). `repository.ts` меняется только если нужна новая колонка/запрос.                                                |
| Новый storage adapter       | `core/db.ts` (открытие/схема) и `repository.ts` соответствующей фичи. Сервисы и маршруты не должны знать про SQL; при замене SQLite меняются только репозитории и `core/db.ts`.                                                  |
| Новая общая HTTP/WS-утилита | `core/http/*` или `core/ws.ts`, если она не знает про предметную область. Если знает — она остаётся в соответствующей фиче.                                                                                                      |
| Новая фича                  | Папка `features/<name>/` с `index.ts`, `routes.ts`, `service.ts`, `repository.ts`, `types.ts`; регистрация в `app.ts`; архитектурный тест подхватит её автоматически.                                                            |

### Что эта организация делает простым

- **Discoverability.** Всё про auth лежит в `features/auth`, всё про эксклавы —
  в `features/exclaves`. Не нужно прыгать между старыми `services/`,
  `http/router.ts` и `types.ts`.
- **Локальные изменения.** Новый endpoint обычно трогает 2–3 файла одной фичи
  плюс тест. Канареечный `GET /api/exclaves/:id` — ровно такой случай.
- **Unit-тесты без сервера.** `service.ts` и `validation.ts` можно тестировать
  с `:memory:` БД и обычными объектами, не поднимая `Bun.serve`.
- **Удаление/замена фичи.** Удалили папку и регистрацию в `app.ts` — остальные
  фичи не знают о внутренностях.
- **Явные зависимости.** Если фиче нужен hub или sessions, это видно по
  импорту из `index.ts`, а не по глобальному `Router`.

### Что эта организация делает дорогим

- **Cross-cutting изменения.** Auth guard, формат ошибок, CORS, presence и
  общие типы проходят через несколько фич. Изменение контракта `ExclaveRecord`
  задевает exclaves, hub, stats и тесты.
- **Широкие публичные API.** `stats` и `hub` читают данные из exclaves,
  secrets и sessions; их `index.ts` становятся мини-шлюзами. Легко начать
  экспортировать «на всякий случай» слишком много.
- **Дублирование.** Похожие route-паттерны, проверки и SQL могут разъехаться
  между фичами. Общие примитивы нужно сознательно поднимать в `core`.
- **Транзакции между фичами.** Если операция должна атомарно менять две
  предметные области, вертикальный срез мешает: придётся либо вводить
  координатор в `app.ts`, либо признать, что это одна фича.
- **Границы только в тесте.** Компилятор не поймает deep-import; нужен
  `architecture.test.ts` в CI. Он проверяет deep-import, слои
  `routes → service → repository`, SQL-границу и циклы между фичами. Цикл,
  который нельзя разорвать, всё равно требует дизайна: например, `exclaves`
  не должен импортировать `hub`, поэтому hub передаётся в routes через узкий
  интерфейс `ExclaveRuntime`.

---

## 4. Конфигурация

Все переменные читаются один раз при старте. Значения по умолчанию указаны в
скобках.

| Переменная                                                           | Назначение                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `API_PORT` (`8081`)                                                  | HTTP-порт (REST, `/ws/admin`, статика).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_EXCLAVE_TCP_PORT` (`8443`)                                   | TCP+TLS порт канала эксклава (`muzzle-tcp-v1`, mTLS). `0` — эфемерный (тесты).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_EXCLAVE_TCP_HOST` (`0.0.0.0`)                                | Bind-хост TCP-слушателя эксклава.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MUZZLE_EXCLAVE_MAX_CONNECTIONS` (`256`)                             | Глобальный cap на одновременно открытые TCP-сокеты эксклава. Считаются сокеты ПОСЛЕ завершённого TLS handshake (каждый такой handshake уже стоил серверу ML-DSA-подпись ~7-10 КБ) — cap закрывает промежуток между handshake и admit(). Незавершённые handshake он НЕ видит и от slowloris НЕ защищает. Отказ — `terminate()` без bye, плюс счётчик отказов и throttled `console.warn` с именем env.                                                                                                                                                            |
| `MUZZLE_EXCLAVE_MAX_PER_IP` (`128`)                                  | Per-IP cap на открытые сокеты. Все эксклавы за одним NAT/прокси имеют один `remoteAddress`, поэтому дефолт 128 покрывает целый флот за одним egress-IP; глобальный cap (`MUZZLE_EXCLAVE_MAX_CONNECTIONS`, 256) продолжает ограничивать весь листенер. Поднимайте выше, только если один IP легитимно держит больше 128 одновременных сессий.                                                                                                                                                                                                                    |
| `MUZZLE_ROTATION_WINDOW_MS` (`86400000`)                             | Rotation gate: эксклав, не подключавшийся дольше этого окна (дефолт 24 ч), считается stale и держит `safeToRotate` в false на `GET /api/exclaves/rotation-status`.                                                                                                                                                                                                                                                                                                                                                                                              |
| `MUZZLE_TLS_CERT_PATH` / `MUZZLE_TLS_KEY_PATH`                       | PEM-сертификат/ключ для HTTPS/WSS на HTTP-порту. Если не заданы — HTTPS/WSS выключены, self-signed сертификат генерируется рядом с БД (`server-cert.pem`/`server-key.pem`) и обслуживает только TCP-порт эксклава. Неразбираемый cert/key прерывает старт с именем файла; задан только один из двух — тоже ошибка, а не тихая генерация (частичная пара сменила бы fingerprint); cert и key сверяются по SPKI, не-пара прерывает старт с именами обоих файлов. Дрейф алгоритма на диске — one-shot `console.warn` (удалите файлы рядом с БД для перегенерации). |
| `MUZZLE_TLS_CERT_ALG` (`ml-dsa-65`)                                  | Алгоритм self-signed сертификата сервера: `ml-dsa-65` (дефолт, PQC) или `ed25519` (откат). Неизвестное значение — `console.warn` с fallback. Bun 1.4.5: обе стороны передают явный `sigalgs` с `mldsa65`, иначе старые Ed25519-бинарники к ML-DSA-65 серверу не подключатся. Не влияет на wire v1.                                                                                                                                                                                                                                                              |
| `MUZZLE_TLS_CERT_DAYS` (`3650`)                                      | Срок self-signed сертификатов (дни) — и серверного, и клиентских. Validity по RFC 5280: UTCTime до 2049, GeneralizedTime после. Клиент `notAfter` пина не проверяет (идентичность — fingerprint256).                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_EXCLAVE_CERT_ALG` (`ml-dsa-65`)                              | Алгоритм клиентского сертификата эксклава: `ml-dsa-65` (дефолт) или `ed25519`. В БД — только fingerprint256.                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MUZZLE_WEB_PASSWORD`                                                | Пароль администратора. Алиас: `MUZZLE_SERVER_PASSWORD`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_WEB_USERNAME` (`operator`)                                   | Имя пользователя в сессии.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `NODE_ENV`                                                           | Если не `production` и пароль не задан — демо-пароль `muzzle`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MUZZLE_DB_PATH` (`./data/muzzle.db`)                                | Файл SQLite. `:memory:` поддерживается.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_ARTIFACT_DIR` (`./data/artifacts`)                           | Собранные артефакты эксклав.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MUZZLE_BUILD_SCRIPT` (`<repo>/clients/basic/build.sh`)              | Скрипт реальной сборки.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `MUZZLE_BUILD_MOCK` (`0`)                                            | `1`/`true`/`yes` — писать JSON-манифест вместо компиляции.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_STATIC_DIR` (`web/dist`)                                     | Если директория существует, раздаётся SPA.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `MUZZLE_CORS_ORIGIN` (`http://localhost:3000,http://localhost:5173`) | Список Origin через запятую.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MUZZLE_SESSION_HEARTBEAT_MS` (`30000`)                              | Интервал ping-фреймов (TCP-канал эксклава и admin WS).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `MUZZLE_SESSION_TIMEOUT_MS` (`90000`)                                | Таймаут молчания сокета.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `MUZZLE_SESSION_STALE_MS` (`60000`)                                  | Живой сокет без активности дольше этого — stale и может быть вытеснен. По умолчанию `2 × MUZZLE_SESSION_HEARTBEAT_MS`, но не меньше `heartbeat + 1`.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `MUZZLE_OPS_LIMIT` (`20`)                                            | Ops-сообщений на эксклав в скользящем окне.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `MUZZLE_OPS_WINDOW_MS` (`10000`)                                     | Длина окна rate-limit'а ops.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MUZZLE_OPS_FRAME_BYTES` (`131072`)                                  | Рекламируемый клиенту cap полезной нагрузки `Op` и лимит vault-пагинации. Проводной cap `Op` — 128 KiB (`OP_FRAME_MAX_BYTES` в `@muzzle/wire`): структурный предел всегда 128 KiB, значения выше клампятся в `welcome.limits.maxBody` (единоразовый `console.warn`), значения ниже рекламируются как есть. Inbound-очередь kernel'а — `max(8 MiB, 3 × этот cap)`.                                                                                                                                                                                                      |
| `MUZZLE_OPS_MAX_CONCURRENT` (`4`)                                    | In-flight cap на соединение; рекламируется в `welcome.limits.maxConcurrentOps`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `VAULT_SEED_FILE_PATH`                                               | Необязательный плоский JSON `{ "key": "value" }`; импортируется, только если `secrets` пуста.                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `MUZZLE_SEED_DEMO` (`0`)                                             | `1` — автоматически засеять пустую БД демо-данными.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |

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

- `POST /api/auth/login` с `{ "password": "..." }` возвращает
  `{ token, user, expiresAt }`. Куку сервер **не ставит**: транспорт — дело
  вызывающего клиента.
- Opaque-токен (32 случайных байта, base64url); в `admin_sessions` пишется
  только его SHA-256.
- Дальше токен ходит как `Authorization: Bearer <token>`. Веб-консоль входит
  по 6-значному pairing-коду: `POST /api/auth/pair/redeem` обменивает код на
  сессию и ставит cookie в `HttpOnly`; CLI и мобильный клиент шлют Bearer
  напрямую (код обменивают через `POST /api/auth/pair/consume`).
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

`POST /api/auth/logout` с любым credential (cookie, Bearer, Basic) удаляет хеш
сессии из БД и возвращает `set-cookie` с `Max-Age=0`, чтобы браузер сбросил
куку, выданную `/api/auth/pair/redeem`.

### Pairing-коды (вход в веб-консоль)

Браузер не вводит пароль: единственный вход — одноразовый 6-значный код
(как в Zeroclaw), который оператор читает из баннера сервера и вводит вручную
на странице `/login`.

- При старте сервера в лог печатается баннер
  `pairing code: 123 456 — open http://localhost:<port>/login and enter it
  (valid 5 min, single use)`; код ротируется по истечении TTL **или сразу
  после успешного погашения** (старый отзывается, печатается новый — в логе
  никогда не висит уже потраченный код). Ручная ротация — `bun run pair`.
- `POST /api/auth/pair` (только админ: Bearer или Basic) возвращает
  `{ code, expires_in: 300 }` — тот же 6-значный код. Коды живут в памяти и
  умирают вместе с процессом; в БД не пишутся. Одновременно хранится не больше
  32 кодов, старые вытесняются.
- `bun run pair` (в корне репо) отправляет Basic-запрос и печатает код
  (`123 456`) и адрес `<origin>/login`. Пароль берётся из `MUZZLE_PASSWORD`,
  адрес — из `MUZZLE_URL` (по умолчанию `http://localhost:8081`), публичный
  origin можно переопределить через `MUZZLE_PUBLIC_URL`.
- `POST /api/auth/pair/redeem` с `{ code }` — браузерный обмен: при успехе
  ставит HttpOnly-cookie (`core/cookies.ts`) и возвращает
  `{ ok, user, expiresAt }`; фронт берёт identity прямо из этого ответа.
- `POST /api/auth/pair/consume` с `{ code }` — тот же обмен для не-браузерных
  клиентов: возвращает `{ token, user, expiresAt }` и ничего не кукает.
- Код одноразовый; повторный обмен — `401`. Ввод принимается как `123456`,
  `123 456` или `123-456`.
- Защита подбора (код всего 10⁶ вариантов): 5 неудачных попыток с одного IP за
  60 секунд → `429` с `Retry-After`; после 25 неудач со всех IP **в скользящем
  окне 60 секунд** — глобальная блокировка на 60 секунд, поглощающая всплеск
  (после бана счётчик стартует с нуля, поэтому одна опечатка в минуту не банит
  вечно). Успешный обмен очищает **только пер-IP** бюджет: глобальное окно
  намеренно не сбрасывается — успех оператора не должен выдавать идущему
  брутфорсу свежие 25 попыток посреди окна.
  Лимиты **отдельны** от общего
  credential-бюджета `requireAdmin`, иначе спам кодов заблокировал бы выдачу
  новых кодов. POST с `Origin`, которого нет ни у хоста, ни в
  `MUZZLE_CORS_ORIGIN` (туда по дефолту в dev входит Vite на `:5173`) →
  `403` (login CSRF), код при этом не тратится. Ввод длиннее 32 символов или с
  символами кроме цифр/пробелов/дефисов отклоняется до сканирования.

### Токены эксклав

- Генерируются при сборке: `ex_live_` + 24 случайных байта в hex.
- Префиксы `ex_` (id эксклавы) и `ex_live_` (токен) — **замороженный формат
  данных** (решение владельца): они вшиты в уже выданные бинарники и
  mock-манифесты, переименовывать их нельзя.
- В БД хранятся только `token_hash` (SHA-256 hex), `token_prefix` (последние
  8 символов) и `cert_fingerprint` (sha256 сертификата клиента эксклава).
- API возвращает маску `"••••••••" + token_prefix`; сырой токен и приватный
  ключ сертификата не попадают ни в ответы, ни в логи.
- Client-сертификат (`clientCert`/`clientKey`) и pin серверного сертификата
  передаются только скрипту сборки через env `MUZZLE_EMBED_*` (или пишутся
  в mock-манифест артефакта).

### Auth каналов

- Exclave: mTLS на TCP-порту — сервер проверяет fingerprint клиентского
  сертификата по `exclaves.cert_fingerprint`; клиент пинит серверный
  сертификат по fingerprint. Неизвестный/отозванный сертификат → bye
  `4401`/`4403`.
- Admin: `GET /ws/admin` с same-origin cookie `muzzle_session` (браузерный
  путь из pairing-кода), `Authorization: Bearer <session token>` или
  HTTP Basic (CLI/инструменты).
- Exclave TCP и admin upgrade сначала проверяют per-IP credential-лимит
  (8/60 с): при исчерпании admin получает HTTP `429` с `retry-after`, а
  exclave-соединение закрывается на уровне open без bye; каждая неудачная
  попытка записывается в счётчик.
- Невалидный admin → HTTP `401` до апгрейда.
- **Асимметрия «admin 401 до апгрейда» vs «exclave 4401 после» —
  намеренная.** Интерактивный браузер читает HTTP-статусы, поэтому админу
  отказ приходит как обычный `401`. Автономный бинарник живёт на close-кодах
  — это его единственный диагностический канал: `4401` значит «токен
  терминально плох, не ретраить», `1006` — «рвануло соединение, реконнектись».
  Поэтому exclave-токен проверяется до апгрейда, но отказ отдаётся уже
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

- `secrets` — `id`, `key` (UNIQUE), `type` (`text|login|card|note`),
  `data` (JSON-блоб типизированного payload'а — единственный источник истины;
  legacy-колонка `value` дропнута миграцией), `plain`, `inject`, `rest`,
  `allowed_domains` (JSON-массив), `allowed_bins` (JSON-массив), timestamps.
- `exclaves` — `id`, `name` (UNIQUE COLLATE NOCASE), `token_hash` (UNIQUE),
  `token_prefix`, `base_url`, `target`, `artifact_path`, `artifact_size`,
  `downloads`, `conflict_count`, `last_conflict_at`, `created_at`, `revoked_at`.
- `sessions` — история подключений: `exclave_id` (FK → exclaves, ON DELETE
  CASCADE), `connected_at`, `disconnected_at`, `last_heartbeat_at`,
  `remote_addr`, `user_agent`, `close_reason`.
- `admin_sessions` — только `token_hash`, имя, роль, `created_at`, `expires_at`.
- `ops_log` — история ops-запросов (только запросная сторона, без значений секретов):
  `id` (AUTOINCREMENT), `ts` (время приёма), `exclave_id`, `session_id`, `op_id`
  (как прислал агент), `method` (обрезается до 64 символов), `params` (текст в том
  виде, как прислал агент, любая JSON-форма, не более 4 КиБ **байт**),
  `params_truncated`, `status` (`ok|err`), `error_code`, `duration_ms`. Foreign key на
  `exclaves` намеренно нет — запись об ops переживает удаление эксклава (имя тогда
  читается как «deleted exclave»); `seed --force` чистит таблицу явно. Хранятся
  данные за последние 30 дней и не более 250 000 строк на эксклав (~1 ГБ при
  максимальном размере `params` в 4 КиБ, ~100 МБ при типичных 250 Б; при
  непрерывном потоке 20 ops/10 s = 172 800 ops/сутки потолок строк удержит ~1.45
  дня независимо от размера `params`, 30 дней помещаются при нагрузке до ~8 300
  ops/сутки на эксклав). Чистка (`pruneOpLogs`) запускается на
  старте сервера и по таймеру раз в 5 минут: сначала удаляются строки старше 30 дней
  (`ts < cutoff`), затем для эксклавов сверх капа удаляются старейшие строки по
  rowid (`id <= MAX(id) - 250000`). Таблица этой фичи нерелизная: база со старой
  формой просто пересоздаётся (`migrateOpsLogTable`).

Индексы: `idx_sessions_exclave`, частичный `idx_sessions_open`,
`idx_admin_sessions_expiry`, `idx_ops_log_ts`, `idx_ops_log_exclave_id`.

> **Перед апгрейдом** остановите сервер и скопируйте `data/muzzle.db` вместе
> с `-wal`/`-shm` (или `sqlite3 data/muzzle.db ".backup backup.db"`). Миграция
> exclave-имён транзакционная и идемпотентная; если после отката на старый
> бинарь в файле остались обе таблицы (`enclaves` и `exclaves`), сервер
> откажется стартовать с инструкцией — удалите устаревшую пустую таблицу
> вручную. Старые env-имена `MUZZLE_ENCLAVE_TCP_HOST`/`_PORT` ещё читаются с
> предупреждением, но в конфигурации их стоит заменить на `MUZZLE_EXCLAVE_*`.
>
> **Старые dev-БД.** Миграция типизированных секретов добавляет колонки
> `secrets.type`/`secrets.data`, заливает legacy-строки из `value` в `data` и
> **дропает колонку `value`** — даунгрейд сервера ниже этой миграции на
> мигрированной БД не поддерживается (старый бинарник выбирает `value`).
> Переименование `enclaves` → `exclaves` (и `sessions.enclave_id` →
> `exclave_id`) покрыто миграцией в `openDatabase`. Более раннее
> переименование `clients` → `enclaves` миграцией не покрыто: такой файл
> `data/muzzle.db` нужно просто удалить (`data/` в `.gitignore`) — сервер
> создаст новую схему сам.
>
> **Legacy-префиксы.** До переименования enclave → exclave id генерировались
> как `cl_…`, а токены как `ag_live_…`; теперь — `ex_…` и `ex_live_…`.
> Старые префиксы остаются валидными (они зашиты в CN сертификатов
> существующих эксклав), но новые выпуски используют `ex_`/`ex_live_`.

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
bun run seed -- --force  # очистить secrets/exclaves/sessions и засеять заново
```

Демо-набор: 6 секретов, 4 эксклава (один revoked), 3 сессии (одна открытая).
Повторный запуск без `--force` завершается ошибкой и ничего не меняет.
`MUZZLE_SEED_DEMO=1` автоматически засевает пустую БД при старте.

`VAULT_SEED_FILE_PATH` импортирует старый плоский формат `{ "key": "value" }`,
только если таблица `secrets` пуста. Импортированные секреты получают
`plain=0, inject=1, rest=1`.

---

## 7. REST API

Все ответы — JSON, кроме скачивания файла и статики. Ошибки всегда
`{ "error": "<string>" }`. API-ответы имеют `cache-control: no-store`.

| Метод  | Путь                                          | Auth         | Ответ / поведение                                                                                                                   |
| ------ | --------------------------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| GET    | `/api/health`                                 | public       | `{ "ok": true, "mock": false }`                                                                                                     |
| POST   | `/api/auth/login`                             | public       | `{ token, user, expiresAt }`                                                                                                        |
| POST   | `/api/auth/pair`                              | Bearer/Basic | `{ code, expires_in }` — 6-значный код                                                                                              |
| POST   | `/api/auth/pair/redeem`                       | public       | cookie + `{ ok, user, expiresAt }` по коду                                                                                          |
| POST   | `/api/auth/pair/consume`                      | public       | `{ token, user, expiresAt }` по коду                                                                                                |
| GET    | `/api/auth/session`                           | Bearer/Basic | `{ authenticated, user, expiresAt }`                                                                                                |
| POST   | `/api/auth/logout`                            | Bearer/Basic | `{ "ok": true }`, сессия отозвана                                                                                                   |
| GET    | `/api/exclaves`                               | admin        | `ExclaveRecord[]`                                                                                                                   |
| GET    | `/api/exclaves/:id`                           | admin        | `ExclaveRecord`, отсутствует → `404`                                                                                                |
| POST   | `/api/exclaves/build`                         | admin        | `201 { exclave, fileName }`                                                                                                         |
| GET    | `/api/exclaves/:id/download`                  | admin        | файл, `Content-Disposition: attachment`                                                                                             |
| DELETE | `/api/exclaves/:id`                           | admin        | `204`, эксклав отозван                                                                                                              |
| POST   | `/api/exclaves/:id/revoke`                    | admin        | `200 ExclaveRecord`                                                                                                                 |
| GET    | `/api/exclaves/:id/sessions`                  | admin        | `SessionRecord[]`, новые сверху                                                                                                     |
| GET    | `/api/sessions?exclaveId=&active=true&limit=` | admin        | `SessionRecord[]`, по умолчанию 100                                                                                                 |
| GET    | `/api/secrets`                                | admin        | `SecretRecord[]`                                                                                                                    |
| POST   | `/api/secrets`                                | admin        | `201 SecretRecord`, дубликат → `409`                                                                                                |
| PATCH  | `/api/secrets/:id`                            | admin        | частичное обновление, `200 SecretRecord`                                                                                            |
| DELETE | `/api/secrets/:id`                            | admin        | `204`                                                                                                                               |
| GET    | `/api/stats`                                  | admin        | агрегаты                                                                                                                            |
| GET    | `/api/logs?exclaveId=&method=&status=&limit=` | admin        | `OpLogRecord[]`, история ops (новые сверху, limit по умолчанию 200, max 1000; неизвестный `status` / не-десятичный `limit` → `400`) |
| GET    | `/`, статика                                  | public       | `MUZZLE_STATIC_DIR` + SPA fallback                                                                                                  |

`ExclaveRecord` содержит дополнительные поля `connected`, `activeSessions`
(всегда `0` или `1` — одна активная сессия на эксклаву), `lastSeenAt`,
`conflictCount` и `lastConflictAt`; presence-поля вычисляются по живым сокетам,
heartbeat — по истории, счётчики конфликтов хранятся в `exclaves`.

### Примеры

```bash
# health
curl -s http://localhost:8081/api/health

# login -> {"token": "...", ...}; keep the token for the calls below
TOKEN=$(curl -s -H 'content-type: application/json' \
  -d '{"password":"muzzle"}' http://localhost:8081/api/auth/login | jq -r .token)

# session
curl -s -H "authorization: Bearer $TOKEN" http://localhost:8081/api/auth/session

# build (mock)
curl -s -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"hermes-anime","baseUrl":"http://192.168.1.100","port":8081,"target":"bun-linux-x64"}' \
  http://localhost:8081/api/exclaves/build

# download
curl -s -H "authorization: Bearer $TOKEN" -OJ http://localhost:8081/api/exclaves/ex_xxx/download

# secrets
curl -s -H "authorization: Bearer $TOKEN" http://localhost:8081/api/secrets
curl -s -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"key":"emby_key","value":"secret","modes":{"plain":false,"inject":false,"rest":true},"allowedDomains":["192.168.1.50:8096"]}' \
  http://localhost:8081/api/secrets

# stats
curl -s -H "authorization: Bearer $TOKEN" http://localhost:8081/api/stats
```

### Валидация

- `name`: `/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/`, уникально без учёта регистра.
- `baseUrl`: `http`/`https`, без path/query/hash/credentials; порт берётся из
  поля `port` (1–65535), итог нормализуется в origin.
- `target`: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-arm64`,
  `bun-darwin-x64`, `bun-windows-x64`.
- `key`: `/^[A-Za-z0-9_.-]{1,128}$/`, уникален.
- `value`: непустая строка, максимум 64 KiB — шорткат одно-полейных
  `text`/`note`; для `login`/`card` — `422` (используйте `data`).
- `type`: `text|login|card|note` (дефолт `text`); `data` — структурный
  payload типа, целиком ≤ 256 KiB: login требует `password`, card — `number`;
  login несёт опциональные `username`/`totp` и `uris` (≤ 16 записей, каждая
  ≤ 2048 байт, `match` из `default|host|startsWith|exact|regex|never`).
- `data` в PATCH мержится: поле присутствует — заменить, отсутствует —
  не трогать, `null` — удалить (удаление обязательного поля → `422`).
- `allowedDomains`/`allowedBins`: массивы непустых строк, максимум 32 элемента
  по 255 символов.
- `note`: опциональная **не-секретная** аннотация (например, адрес хоста, к
  которому относится ключ), до 4 KiB, триммится; в PATCH `null` очищает.
  Хранится вне `data` в plaintext, видна в REST-записи и агентам в
  `secrets.list`.
- Ошибки валидации — `422` с конкретным сообщением; дубликаты — `409`.

### Маскирование

Чувствительные поля `maskedFields` (см. `SENSITIVE_FIELDS` в
`features/secrets/service.ts`: `value` у text/note, `password`/`totp` у login,
`number`/`code` у card) маскируются так:

- есть `=` → часть до `=` сохраняется, остальное маскируется
  (`bb_session=••••••••`);
- известный префикс (`sk-proj-`, `sk-`, `ghp_`, `xoxb-`, `eyJ...`) сохраняется,
  остальное маскируется;
- иначе `••••••••` + последние 4 символа.

Остальные поля (`username`, `brand`, URIs…) отдаются verbatim. Полное значение
не возвращается из `GET /api/secrets` никогда.

---

## 8. WebSocket-протокол

Контракт v1 вынесен в отдельный документ:
[`docs/protocol-v1.md`](../docs/protocol-v1.md). Там TCP+TLS порт эксклава
(`muzzle-tcp-v1`: mTLS, бинарный фрейминг, bye-коды), `/ws/admin`, auth
(cookie / Basic), `welcome`, Ops v1, конфликт сессий, admin-события и
таблица close-кодов.

Серверная реализация — `features/hub/*` (транспорты, слот, presence) и
`features/secrets/ops.ts` (Ops v1); клиентская — `clients/basic/src/exclave/`
и `clients/basic/src/api/tcp.ts`.

---

## 9. Сборка эксклав

- Артефакт: `muzzle-<name>-<tokenPrefix>`; для `bun-windows-x64` добавляется
  `.exe`.
- Реальный режим (по умолчанию) запускает `sh <MUZZLE_BUILD_SCRIPT>` с env:
  `BUN_BIN`, `OUTFILE`, `BUILD_TARGET`, `MUZZLE_EMBED_BASE_URL`,
  `MUZZLE_EMBED_EXCLAVE_TCP_PORT`, `MUZZLE_EMBED_CLIENT_CERT`,
  `MUZZLE_EMBED_CLIENT_KEY`, `MUZZLE_EMBED_SERVER_CERT`.
  Если у сервера задан `MUZZLE_EMBED_SERVER_CERTS` (JSON-массив PEM, напр.
  `["<current>","<next>"]` на время ротации), он пробрасывается как есть —
  бинарник принимает любой пин по fingerprint256 (multi-pin). Пины склеиваются
  в `ca` переводом строки (иначе `Invalid CA`); невалидный список —
  `console.warn` с причиной (не JSON / не массив / пуст / элемент N не разбирается
  как X.509, а не просто содержит заголовок PEM), бинарь остаётся на одиночном пине.
- `MUZZLE_BUILD_MOCK=1` пишет JSON-манифест с `mock: true`, `exclave`,
  `runtime.baseUrl`, `runtime.exclaveTcpPort`, `runtime.clientCert`,
  `runtime.clientKey`, `runtime.serverCert`, `runtime.protocol: "muzzle-tcp-v1"`
  (плюс `runtime.serverCerts`, если задан `MUZZLE_EMBED_SERVER_CERTS`).
- Одновременно выполняется не более 2 сборок; остальные ждут в очереди.
- При ошибке сборки: `502`, хвост stderr (приватный ключ и пароль вырезаны),
  частичный файл удаляется, строка эксклава не создаётся.
- Приватный ключ клиента не попадает в `ExclaveRecord`, API-ответы и логи.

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

| Файл                             | Гарантия                                                                                          |
| -------------------------------- | ------------------------------------------------------------------------------------------------- |
| `auth.test.ts`                   | cookie/Basic-сессии, logout, rate limit `429` (login и admin-маршруты), валидация тела            |
| `exclaves.test.ts`               | build/download/revoke, маскировка токена, `404/409/422`, `405` + `Allow`                          |
| `secrets.test.ts`                | lifecycle секретов, `409/422`, отсутствие утечки value, `405` + `Allow`                           |
| `ws.test.ts`                     | welcome/ping-pong, `4401/4403/4408/4409/4410`, admin-события, рестарт                             |
| `ops-hardening.test.ts`          | rate gate до валидации, fail-closed `allowed_bins`, `scope_corrupt`, trim-паритет                 |
| `ops-rate-limit.test.ts`         | окно не продлевается отказом, истекает, per-exclave изоляция                                      |
| `ops-request-forms.test.ts`      | битые `key`/`envVar`, inject `not_found`, точная граница `maxOpFrameBytes`                        |
| `secrets-list-cap.test.ts`       | `secrets.list` 512/513: cap, honest total/truncated, сортировка                                   |
| `exclave-tcp-rate-limit.test.ts` | TCP-порт эксклава: 8 фейлов сертификата → IP заблокирован; admin WS upgrade `429` после 8 отказов |
| `tcp-mtls.test.ts`               | mTLS handshake, rogue/revoked cert → `4401`/`4403`, бинарные фреймы, 4409, pin → 4402             |
| `contract.test.ts`               | исполняемая ops-v1 матрица из JSON-векторов + completeness meta-тесты                             |
| `static.test.ts`                 | SPA fallback, статика, path traversal, CORS, JSON `404`                                           |
| `context.test.ts`                | request-scoped `x-request-id` (ALS) для API и ошибок                                              |
| `config.test.ts`                 | env/alias/demo/generated пароли, overrides                                                        |
| `seed.test.ts`                   | идемпотентность seed, `--force`, хеши токенов                                                     |
| `architecture.test.ts`           | границы feature-sliced импортов (deep-import, core→feature и т.д.)                                |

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
  эксклав (артефакт через `POST /api/exclaves/build`) в отдельном процессе против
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
- Протокол эксклава (ops v1) реализован: `secrets.list` / `secrets.get` /
  `secrets.inject` поверх TCP-канала эксклава, серверный enforcement режимов и `allowed_bins`.
  Хаб маршрутизирует op-фреймы в `ExclaveOpsHandler` и сам сокет не закрывает.
  `secrets.rest` — M3 (спека заморожена в `docs/protocol-v1.md`).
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
  сокета за ней нет — при первом реальном подключении этого эксклава (или после
  рестарта) она закроется с `close_reason = 'server_restart'`.
- Скачивание артефакта — целиком, без Range/resume.
- Build-скрипт считается доверенным и не изолируется (sandbox отсутствует).
- Симлинки внутри `MUZZLE_STATIC_DIR` не проверяются на выход за корень.
- `API_PORT=0` через env трактуется как невалидный и заменяется на 8081; тесты
  используют программный override `port: 0`.

---

## 15. Уточнения реализации

Контракт из [`docs/protocol-v1.md`](../docs/protocol-v1.md) соблюдён. Небольшие
уточнения сверх него:

- `GET /api/auth/session` при Basic-аутентификации возвращает вычисленный
  `expiresAt` (сейчас + 12 ч), потому что Basic не создаёт строку сессии.
- Добавлены `active=false` и `limit` у `GET /api/sessions` (сверх требования).
- `DELETE /api/exclaves/:id` идемпотентен: повторный вызов для уже отозванного
  эксклава возвращает `204`.
- `POST /api/exclaves/:id/revoke` возвращает `ExclaveRecord`; `DELETE` — `204`.
- `close_reason` может принимать значение `server_shutdown` (корректная
  остановка) в дополнение к перечисленным в спецификации.
- Mock-артефакт содержит сырой токен в `runtime.token` — это требование
  mock-сборки; в API-ответах токена нет.
- Лимит JSON-тела — 1 MiB (защита от мусора), значения секретов — 64 KiB.
- `MUZZLE_BUILD_MOCK` принимает `1`, `true`, `yes` (без учёта регистра).
