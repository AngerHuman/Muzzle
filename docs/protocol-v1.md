# Muzzle Protocol v1 — HTTP API, admin WebSocket, exclave TCP channel

> **Shared contract.** `server/`, `clients/*` and `e2e/` implement this
> document. Server-side implementation lives in `server/src/features/hub/` and
> `server/src/features/secrets/ops.ts`.

> **Заморожено: протокол v1.** Пути (`/ws/admin`), методы auth (same-origin
> cookie или Basic для admin) и таблица close-кодов ниже — контракт v1.
> Exclave-канал — выделенный TCP+TLS порт (`muzzle-tcp-v1`), см. ниже.

> **Переименование exclave (breaking для admin-клиентов).** Admin-события
> `enclave.*` стали `exclave.*`, ключ snapshot `enclaves` — `exclaves`.
> Замороженные пути, auth и close-коды не менялись; welcome эксклава только
> получил `exclaveId` (старые бинарники это поле не читают и продолжают
> работать). `?enclaveId=` остаётся deprecated-алиасом для `?exclaveId=`.

Два transport'а: `GET /ws/admin` (WebSocket, HTTP-порт `:8081`) и TCP+TLS порт
эксклава `MUZZLE_EXCLAVE_TCP_PORT` (дефолт `8443`). Прочие пути `/ws*` на
HTTP-порту — `400 {"error":"Unknown WebSocket path."}`; `/ws/exclave` отвечает
`400` — канал эксклава живёт на TCP-порту.

## Exclave — mTLS TCP channel (`muzzle-tcp-v1`)

Прямое TCP-соединение между эксклавом и сервером (VPS с белым IP, проброс порта
или общая VPN-сеть) + **mutual TLS** + бинарный length-prefixed протокол.
Никаких L7-прокси на пути: транспортный TLS здесь не ломается, а прикладное
E2EE поверх WS не нужно (сервер сам хранит секреты, так что «E2EE от сервера»
не давало выигрыша в threat model).

1. **Сертификаты (Zero CA, pin по fingerprint):**
   - Сервер: self-signed Ed25519 сертификат из `MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`;
     если не задан — генерируется через `openssl` при старте (dev), fingerprint
     логируется. Тот же сертификат обслуживает и HTTPS/WSS на HTTP-порту.
   - Клиент (эксклав): self-signed Ed25519 сертификат с `CN=<exclaveId>`,
     генерируется при `POST /api/exclaves/build`. В SQLite (`exclaves.cert_fingerprint`)
     сохраняется **только sha256-fingerprint** сертификата; `clientCert`/`clientKey`
     и `serverCert` (pin) вшиваются в бинарник через `--env="MUZZLE_EMBED_*"`
     (без засветки в `ps aux`, с отключённым автоподхватом `.env`/`bunfig.toml`).
2. **TLS handshake = взаимная аутентификация (до `admit()`):**
   - Сервер слушает TCP-порт с `requestCert: true, rejectUnauthorized: false` и в `open`
     ищет `getPeerX509Certificate().fingerprint256` в `exclaves.cert_fingerprint`.
     Нет сертификата / нет в БД → bye `4401 invalid_certificate`; `revoked_at` → bye `4403 revoked`.
     Оба случая пишутся в per-IP rate limit; после 8 фейлов/60 с IP отклоняется
     на уровне open (без bye).
   - Клиент передаёт `ca = <вшитый serverCert>` и дополнительно сверяет
     fingerprint peer-сертификата с вшитым (Bun 1.4.x не всегда отклоняет чужой
     CA сам). Несовпадение → клиент уходит в терминальный `4402 untrusted_server`
     без ретраев и без отправки данных.
   - Идентичность сервера **name-agnostic**: это вшитый сертификат (fingerprint),
     а не hostname — бинарник работает по любому адресу, который маршрутизируется
     к серверу (DNS-имя, MagicDNS, голый IP). `rejectUnauthorized` на клиенте
     выключен сознательно: на Linux Bun в этом режиме требует совпадения
     dial-имени с SAN сертификата (чего самоподписанный dev-серт не обещает) и
     молча рвёт handshake. Пин строже chain+hostname-проверки, так что доверие
     не ослабляется. Тупиковые сетевые ситуации ловит watchdog (`welcomeTimeoutMs`,
     дефолт 15 с): нет первых байтов от сервера — внятная строка в лог и ретрай.
   - **Только после** успешного handshake сервер вызывает `admit()` (создаёт
     строку `sessions` или отвечает `4409`/`4410`).
3. **Бинарный фрейминг поверх TLS:**
   - Каждый фрейм: `uint32BE bodyLen | uint8 type | body`, где `body` — UTF-8 JSON,
     `bodyLen = 1 + jsonBytes`. Типы: `welcome 0x01`, `op 0x02`, `ok 0x03`,
     `err 0x04`, `ping 0x05`, `pong 0x06`, `bye 0x7F`.
   - Сервер закрывает соединение фреймом `bye {"code":4409,"reason":"session_conflict;stale_ms=<n>"}`
     и `end()`; клиент читает code/reason из bye, иначе видит `1006`.
   - Cap на размер фрейма: `max(512 KiB, 3 × MUZZLE_OPS_FRAME_BYTES)`; больше →
     bye `1009 frame_too_large`. Внутренний JSON больше `MUZZLE_OPS_FRAME_BYTES` →
     `err bad_request` с `details {reason:"too_large", maxBytes}`. Не-JSON фрейм
     молча игнорируется (deny-by-default).

После успешной mTLS-аутентификации создаётся строка `sessions` и первым фреймом (`welcome`) отправляется:

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "exclaveId": "ex_...",
  "serverTime": "2026-11-23T19:00:00.000Z",
  "heartbeatIntervalMs": 30000
}
```

Эксклав может присылать:

```json
{ "type": "ping", "ts": 1730000000000 }
```

Ответ:

```json
{ "type": "pong", "ts": 1730000000000, "serverTime": "2026-11-23T19:00:01.000Z" }
```

Любое сообщение/pong обновляет `last_heartbeat_at`. Активная сессия у эксклава
**ровно одна** (см. ниже «Конфликт сессий»): `connected=true`, если слот занят,
`activeSessions` — всегда `0` или `1`, `lastSeenAt` — последний heartbeat.
История прошлых сессий (реконнекты) не ограничена.

Сервер шлёт app-level ping-фреймы по `heartbeatIntervalMs`. Если за
`MUZZLE_SESSION_TIMEOUT_MS` не было ни pong, ни сообщения — bye `4408 heartbeat_timeout`.

Клиентская сторона контракта реализована в `clients/basic`: `src/exclave/session.ts`
(TLS connect с вшитым client cert + pin server cert по fingerprint, welcome → ready,
app-ping, bye/close-код политика) и `src/api/tcp.ts`
(`TcpApi`: один op-фрейм → один ответ по `opId`, дедлайн 10 s, без кэша значений).

Close-код политика клиента: `4401`/`4402`/`4403` — терминально (сертификат
невалиден/отозван, сервер не прошёл pin); `4409` — слот занят другим хостом:
одиночный конфликт ретраится после `limits.sessionStaleMs + 500..750 ms`
джиттера (а не с обычным backoff), три конфликта подряд — терминально
(«this binary is a duplicate»); остальные коды (`4408`/`1001`/`1006`/`1011`/…) —
реконнект с backoff. Malformed welcome (плохой `sessionId`/`heartbeatIntervalMs`)
закрывает сокет `1002 bad_welcome`, после чего close-handler планирует новый connect.

Причина close `4409` несёт окно stale явно:
`session_conflict;stale_ms=<MUZZLE_SESSION_STALE_MS>`. Это аддитивно к v1:
клиент, отклонённый до первого `welcome`, ещё не получал `limits` и иначе не
мог бы узнать операторское окно, кроме захардкоженного дефолта 60 s. Клиент
парсит `stale_ms` (целое `1..86_400_000`) и использует его для задержки
ретрая; после `welcome` значение из `limits.sessionStaleMs` снова
авторитетно. Отсутствующий/битый `stale_ms` — фолбэк на advertised limits, затем
на дефолт; терминальное поведение не меняется.

## Ops v1 (секреты поверх exclave TCP-канала)

Аддитивное расширение замороженного welcome. `welcome` теперь несёт
`protocolVersion` (int, сравнение `>=`), `limits` и `capabilities`; строка
`heartbeatIntervalMs` и остальные поля не изменились.

**История ops (`ops_log`).** Каждый `op`-фрейм, дошедший до диспетча, сервер
дописывает в таблицу `ops_log` — только запросную сторону: `exclave_id`, `session_id`,
`op_id` (как прислал агент), `method`, `params`, исход (`ok`/`err` + `error_code`)
и `duration_ms`. `result` со значением секрета не сохраняется никогда. `params`
сохраняются как текст, который прислал агент (любая JSON-форма: скаляр или массив
тоже пишутся, иначе строка `bad_request` остаётся без доказательств), с обрезкой до
4 КиБ **байт** на вставке; `method` обрезается до 64 символов по той же причине — оба
поля контролирует агент. Признак обрезки — отдельная колонка `params_truncated`, а не
ключ внутри тела. Для `secrets.inject` в `params` остаются `command`/`args` агента
(пути, имена хостов, имена файлов), так что лог показывает, с чем вызывали агента;
значения секретов из `result` туда не попадают. Кадр сверх лимита размера
(`too_large`) и кадр, не являющийся JSON, до диспетча не доходят, поэтому в лог не
попадают.

Хранятся записи за 30 дней, но не более 250 000 строк на эксклав (~1 ГБ при
максимальных `params` в 4 КиБ). Админ читает их через
`GET /api/logs?exclaveId=&method=&status=&limit=` (новые сверху, limit по умолчанию
200, max 1000; неизвестный `status` или не-десятичный `limit` — `400`) — см. вкладку
Logs в веб-UI.

```json
{
  "type": "welcome",
  "sessionId": "uuid",
  "exclaveId": "ex_...",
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

Клиент поставляет **статический** каталог инструментов (`get_plain_secret` и
`inject_secret` принимают опциональный `field` для типизированных секреток,
`list_secrets` показывает type и fields-маркеры присутствия) и проверяет
`capabilities` на каждом вызове.
`tools/list` от `capabilities` не перестраивается: MCP-клиенты кешируют список, а
на старте сессия может быть ещё не готова — пустой список сломал бы запуск.
Отсутствие `protocolVersion` = сервер до-ops-v1 (инструменты отвечают «server has
no secrets protocol»). M3 добавит `"secrets.rest"` в welcome и новый клиентский
путь; старые бинари этот метод не содержат и на вызов получат
`server does not support secrets.rest` от per-call capabilities-гейта.

### Конверт

Ровно один запрос = ровно один ответ; стримов и батчей нет.

```json
// exclave → server
{ "type": "op", "opId": 1, "method": "secrets.get", "params": { "key": "emby_key" } }

// server → exclave (успех)
{ "type": "ok", "opId": 1, "result": { "value": "…" } }

// server → exclave (отказ)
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
- Rate window: 20 ops / 10 s per `exclaveId` (скользящее окно). **Любой** op-фрейм,
  валидный или нет, расходует окно: malformed-фреймы тоже заряжаются. Превышение →
  `err rate_limited` + `details {retryAfterMs}`; отказ окно не продлевает.
- In-flight cap: 4 на соединение (`MUZZLE_OPS_MAX_CONCURRENT`), рекламируется в
  `welcome.limits`. В M2 ops синхронные, поэтому `busy` в реестре зарезервирован
  под M3 async `secrets.rest` и в M2 не выдаётся.
- Клиент зеркалит `limits`: cap на размер op-фрейма и на конкурентные ops
  проверяются локально до отправки. `err` с `opId: null` — протокольный сбой:
  клиент немедленно роняет все pending ops. Отсутствующий `code` рендерится как
  `malformed_response`, никогда как реальный серверный код.

### Каталог методов M2

| Метод            | params                              | result                                                            | Гейт                        |
| ---------------- | ----------------------------------- | ----------------------------------------------------------------- | --------------------------- |
| `secrets.list`   | `{limit?,offset?}`                  | `{secrets:[{key,type,modes,fields,note?,uris?}],total,truncated}` | нет                         |
| `secrets.get`    | `{key,field?}`                      | `{value}`                                                         | `plain=1`                   |
| `secrets.inject` | `{key,envVar,command,args?,field?}` | `{value}`                                                         | `inject=1` + `allowed_bins` |

- `secrets.list` не содержит `value`, `maskedValue`, `id`, `allowedDomains`,
  `allowedBins`, `updatedAt` и никогда не раскрывает ни содержимого, ни
  размеров. Запись — `{key, type, modes, fields}` плюс опциональный
  `note` (не-секретная аннотация вроде адреса хоста: хранится вне `data`,
  уходит агенту verbatim и виден в REST-записи) и опциональный
  `uris: [{uri, match}]` у login-записей. URI — не секрет, но агентам уходит
  **урезанная форма** `scheme://host[:port]/path`: query, fragment и userinfo
  (`user:pass@`, `?api_key=…`) не покидают сервер — полный URI хранится в
  хранилище и виден только оператору в REST-консоли. `match` — стратегия
  из набора `default|host|startsWith|exact|regex|never`, как UriMatchType в
  Bitwarden. `fields` — карта присутствия строковых полей типа: непустое
  поле — `"<REDACTED>"`, отсутствующее или пустое — `"EMPTY"`; длины и
  содержимое не раскрываются никогда (`uris` — не строковое поле, оно видно
  verbatim рядом, поэтому в `fields` не входит). SQL-проекция не выбирает
  `value`/`data` как текст: в SQLite считаются только флаги непустоты
  (`json_each`), так что plaintext не может утечь в ops-ответ по построению.
  Список ограничен 512 записями (`MAX_LIST_ENTRIES`, сортировка по `key`);
  `total` — реальное число строк. Опциональные
  `limit` (1..512, дефолт 512) и `offset` (≥ 0, сортировка по `key`) дают
  пагинацию для больших хранилищ; `truncated = осталось ещё строк за этой
  страницей (offset + выдано < total) ИЛИ страница обрезана байтовым
  бюджетом` (сервер держит страницу в пределах `maxOpFrameBytes`, не доходя
  до клиентского wire-капа). Строка с нечитаемым
  или типо-несовместимым `data`-блобом не роняет список: она помечается
  `corrupt: true` (поля — все `EMPTY`), а `secrets.get`/`secrets.inject` на ней
  отвечают `server_error` c `{reason:"data_corrupt"}` — без фолбэков.
- Сервер-gated точек выдачи значения ровно две: `secrets.get` (`plain=1`) и
  `secrets.inject` (`inject=1` + `allowed_bins`). Обе проходят через одну
  `revealSecret`; `secrets.list` значение не отдаёт.
- `secrets.inject` передаёт `args` процессу **напрямую, без shell**: `$VAR`
  в аргументах не раскрывается и уйдёт в программу литеральной строкой.
  Для curl 8.x есть штатная замена — `--variable %EMBY_TOKEN
  --expand-header "X-Emby-Token: {{EMBY_TOKEN}}"`: `--variable` читает
  переменную окружения, `--expand-header` подставляет её внутри curl. Адрес
  хоста для таких вызовов удобно держать в `note` записи (видно в
  `secrets.list`), а не искать сканом сети.
- У типизированных секреток (REST-поля `type`/`data`: `login`, `card`,
  `note`, `text`) `secrets.get` и `secrets.inject` принимают опциональный
  `field` (`/^[A-Za-z0-9_.-]{1,64}$/`). Понятия «главного» поля нет:
  одно-полейные `text`/`note` без `field` отдают своё единственное поле
  `value`; мульти-полейные `login`/`card` **требуют** явный `field` — без
  него `bad_request` с `details:{reason:"field_required",type}`. Имена полей
  агент видит в `secrets.list` (`fields`). Неизвестное поле — `bad_request`
  с `details:{reason:"field",field}`. Старый сервер без поддержки `field`
  параметр просто игнорирует и отдаёт значение как для text — оператор
  обязан пересобрать эксклавы до типизации секретов (ADR-11 в CHANGELOG).
- REST PATCH-семантика `data`: поле присутствует — заменяется; отсутствует —
  хранится как было; **`null` — явно удаляется**, но только внутри одного
  типа: при смене `type` payload заменяется целиком, наследования нет, и
  `null` отклоняется (`422`). Удаление обязательного поля типа — тоже `422`
  whole-payload-валидацией; `null` в create → `422` — удалять нечего. URIs
  особого случая не имеют: `[]` и `null` равнозначны.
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

### Матчинг login-URI (замороженная спека, потребителя пока нет)

Стратегии `match` — метаданные: в M2 их не исполняет ни сервер, ни клиент.
Спека фиксируется сейчас, чтобы будущий потребитель (автозаполнение,
M3-прокси) реализовал все одинаково. Матчинг работает **на сервере** и
сравнивает **полные** URI (кроме userinfo — см. ниже); урезанная форма в
`secrets.list` — только витрина для агента.

Общая нормализация для всех стратегий:

- userinfo (`user:pass@`) всегда срезается **до** сравнения — креды не
  участвуют в матче;
- схема и host сравниваются без учёта регистра, path — с учётом;
- порт: явный порт в записи требует совпадения порта candidate; запись без
  порта матчит любой порт;
- частичные суффиксы никогда не матчятся: `evilexample.com` не матчит
  `example.com`, `app.example.com` не матчит `example.com`. BaseDomain через
  PSL сознательно не завозится — единственное расхождение с Bitwarden.

| `match`      | Правило                                                                                                   |
| ------------ | --------------------------------------------------------------------------------------------------------- |
| `host`       | host записи равен host candidate (схема отброшена, порт по правилу выше)                                  |
| `default`    | сегодня — синоним `host`; зарезервирован под baseDomain-семантику Bitwarden (PSL) в будущем               |
| `startsWith` | нормализованный candidate (`scheme://host[:port]/path`) начинается с нормализованной записи               |
| `exact`      | полное равенство нормализованных URI, включая query (fragment игнорируется)                               |
| `regex`      | JS-регулярка из записи применяется к нормализованному candidate; невалидная — матчит ничего (fail-closed) |
| `never`      | никогда не матчит (явное исключение из кандидатов)                                                        |

URI-записи **не обязаны** быть валидными URL (это операторские метаданные) —
отсюда деградация без парсера. Потребитель, желающий валидировать или
компилировать регулярки при записи, делает это поверх спеки; рантайм-контракт
один: fail-closed.

### Реестр ошибок (заморожен)

| Код               | Когда                                                | `details`                                                   |
| ----------------- | ---------------------------------------------------- | ----------------------------------------------------------- |
| `unknown_op`      | метод не из каталога                                 | —                                                           |
| `bad_request`     | схема params/конверта невалидна                      | —                                                           |
| `bad_request`     | фрейм больше `MUZZLE_OPS_FRAME_BYTES`                | `{reason:"too_large",maxBytes}`                             |
| `bad_request`     | метод есть, но params невалидны для типа секрета     | `{reason:"field",field}` / `{reason:"field_required",type}` |
| `not_found`       | ключа нет                                            | —                                                           |
| `mode_forbidden`  | режим выключен для ключа                             | `{reason:"mode",mode:"plain"\|"inject"}`                    |
| `bin_not_allowed` | `command` не в `allowed_bins`                        | `{reason:"scope",scope:"bins",command}`                     |
| `busy`            | зарезервирован под M3 async `secrets.rest`; в M2 нет | —                                                           |
| `rate_limited`    | окно исчерпано                                       | `{retryAfterMs}`                                            |
| `server_error`    | внутренняя ошибка                                    | —                                                           |
| `server_error`    | `allowed_bins` нечитаем (fail-closed)                | `{reason:"scope_corrupt",scope:"bins"}`                     |
| `server_error`    | `data` нечитаем или не совпадает с `type` строки     | `{reason:"data_corrupt"}`                                   |

Тонкие причины M3 (`MODE_PLAIN_OFF`, `DOMAIN_NOT_ALLOWED`, `UPSTREAM_TIMEOUT`)
добавляются новыми кодами, не дробя `mode_forbidden`.

### Скоупы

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

### Inject — это не containment

`inject` сохраняет прежнюю локальную способность, а не создаёт песочницу.
Значение пересекает провод и попадает в env дочернего процесса: бинарь (а значит,
и агент, который его запускает) может его прочитать. `allowed_bins` фильтрует
**имя файла**, а не поведение: при непустом списке `command` с `/` отвергается,
так что обойти список подменой пути нельзя, но `sh -c` из списка остаётся
code-exec с секретом в env. Редакция `stdout`/`stderr` — best-effort против
случайной эхо-утечки; кодирование (base64, hex, разбиение) её обходит. Настоящий
containment появится с серверным `rest` (M3), где значение вообще не покидает
сервер.

### `secrets.rest` — M3, спека заморожена (кода в M2 нет)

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

### Кэш значений запрещён

Каждый tool call тянет свежее значение через op; бинарь не кэширует секреты
между вызовами. Push-инвалидация (`secret.changed`) появится в M3+; до неё
единственный способ получить новое значение — новый op.

## Конфликт сессий (single active session)

Инвариант «бинарь = хост» энфорсится при открытии TCP-соединения: после
mTLS handshake (сертификат валиден) сервер ищет живой сокет этого эксклава.

1. **Живого сокета нет** → подключение проходит штатно (`welcome`, новая строка
   `sessions`). Если при этом нашлась открытая строка `sessions` без сокета за
   ней (остаток после рестарта, которого не закрыл reconcile, или демо-seed) —
   она закрывается с `close_reason = 'server_restart'`.
2. **Живой сокет есть и fresh** (была активность за последние
   `MUZZLE_SESSION_STALE_MS`) → новичок **отклоняется**:
   - handshake проходит, затем bye `4409 session_conflict;stale_ms=<n>`
     (`<n>` — текущий `MUZZLE_SESSION_STALE_MS`, аддитивно к v1: новичок без
     `welcome` иначе не знает операторское окно);
   - `exclaves.conflict_count + 1`, `exclaves.last_conflict_at = now`
     (инцидент «бинарь скопировали на второй хост»);
   - админам рассылается `{ "type": "session.conflict", "exclave": ExclaveRecord,
     "remoteAddr": <адрес новичка или null>, "occurredAt": <ISO> }`;
   - в лог пишется warning с id эксклава и адресом новичка (токен — никогда);
   - существующая сессия не трогается и продолжает работать.
3. **Живой сокет есть, но stale** (молчит дольше
   `MUZZLE_SESSION_STALE_MS`) → **takeover**:
   - старый сокет закрывается `4410 superseded`, его строка `sessions`
     закрывается с `close_reason = 'superseded'`, админам приходит
     `exclave.disconnected` с этой причиной;
   - новичок подключается штатно (`welcome`, новая строка `sessions`).

Takeover — это реконнект «после обрыва», он **не** считается конфликтом и
`conflict_count` не увеличивает. `MUZZLE_SESSION_STALE_MS` по умолчанию вдвое
больше интервала heartbeat (60 с при дефолтах), поэтому живой по сути эксклав
никогда не вытесняется.

## Admin

Сразу после подключения приходит snapshot:

```json
{
  "type": "snapshot",
  "stats": {
    "exclaves": { "total": 4, "active": 3, "revoked": 1, "connected": 1 },
    "secrets": { "total": 6 },
    "sessions": { "active": 1, "total": 3 }
  },
  "exclaves": [],
  "sessions": []
}
```

События:

```json
{ "type": "exclave.created", "exclave": {} }
{ "type": "exclave.connected", "exclave": {}, "session": {} }
{ "type": "exclave.disconnected", "exclave": {}, "session": {} }
{ "type": "exclave.revoked", "exclave": {} }
{ "type": "exclave.deleted", "exclaveId": "ex_..." }
{ "type": "session.conflict", "exclave": {}, "remoteAddr": "…", "occurredAt": "…" }
{ "type": "secret.created", "secret": {} }
{ "type": "secret.updated", "secret": {} }
{ "type": "secret.deleted", "secret": {} }
```

`exclave.created` — билд вставил строку (additive к v1: старые клиенты игнорируют
неизвестные типы). `exclave.deleted` — hard delete завершился; в событии только id
(после удаления строки нечего достоверно отправить), имя страница знает из своей копии.
Hard delete больше **не** шлёт `exclave.revoked` — раньше это было событием-ложью
(`revoked` с `status: "active"`); soft revoke не изменился. При evict слот
публикации освобождается сразу: реконнект бинара в окне «выселили, но строку ещё
не удалили» входит чисто, без 4409 и durable-конфликта против обречённого эксклава.

Механика канала: inbound-кадры ограничены 64 KiB (переразмер → закрытие 1009);
неудачная запись в канал закрывает его (`1001 send_failed`), а не «забывает»
открытым — иначе keepalive продолжил бы отвечать пингам по мёртвой подписке
и клиент терял бы события, оставаясь `live`.

### Admin requests (additive к v1)

Канал двусторонний, но поверх frozen-пути ездят только эти пять запрос-фреймов
(плюс неизменный `ping`). Всё остальное — deny-by-default: неизвестный `type`
молча игнорируется, без error-фрейма и без расхода rate-окна.

```json
{ "type": "resync" }
{ "type": "sessions.get", "exclaveId": "ex_1a2b3c4d" }
{ "type": "logs.subscribe", "exclaveId": "ex_…|null", "status": "ok|err|null", "limit": 200 }
{ "type": "logs.more", "before": 4211, "limit": 200 }
{ "type": "logs.unsubscribe" }
```

Ответы: `resync` → тот же `snapshot`-фрейм, что и при subscribe (один тип, один
путь обработки); `sessions.get` →

```json
{ "type": "sessions.snapshot", "exclaveId": "ex_1a2b3c4d", "sessions": [] }
```

`sessions` — тот же `SessionRecord[]`, что `GET /api/exclaves/:id/sessions`
(новые сверху, limit 100 — транспорты согласованы).

### Log tail (additive к v1)

`logs.subscribe` регистрирует хвост операционного журнала на канале и сразу
отвечает страницей; новые записи приходят событиями; `logs.more` листает
историю назад; `logs.unsubscribe` снимает подписку молча (без ack — тишина
и есть ответ).

```json
{ "type": "logs.subscribe", "exclaveId": "ex_…", "status": "err", "limit": 200 }
{ "type": "logs.page", "filter": { "exclaveId": "ex_…", "status": "err" }, "before": null, "entries": [], "oldestId": null, "hasMore": false }
{ "type": "logs.entry", "entry": {} }
```

`logs.page.filter` — эхо подписки, под которой собрана страница: клиент,
сменивший фильтр, по нему отвергает запоздалые страницы старого фильтра
(вместе с их курсором) — иначе чужие строки и чужая пагинация встанут под
новый лейбл. `logs.page.before` — эхо запросного курсора: `null` — базовая
страница свежей подписки (клиент **заменяет** свою таблицу: слияние базовой
страницы со старыми строками оставило бы молчаливую дыру там, где за время
реконнекта накопились новые оперы, и пагинация её уже не закрыла бы);
число — старая страница из `logs.more` (сливается по id).
`logs.page.entries` — те же `OpLogRecord[]`, что `GET /api/logs` (новые сверху);
`oldestId` — id самой старой строки страницы, курсор для `logs.more`
(эксклюзивный: `before` исключает границу, страницы не дублируют строку);
`hasMore` считается через `limit + 1`, не через COUNT. `logs.entry.entry` —
та же запись сразу после INSERT: страница с открытой подпиской видит оп
в том же порядке, в каком он попал в SQLite.

Поле `filter` — `exclaveId`/`status` (`null`/`""` = «все»); `limit` — целое
`1..500` (default 200), без коэрции. Одна подписка на канал: повторный
`logs.subscribe` заменяет фильтр и limit целиком, старая страница при этом не
перечитывается ошибочно — ответ приходит только на принятый запрос.
`logs.more` без активной подписки → `admin.error` `bad_request` («requires an
active logs subscription»), не пустая страница: это ошибка программирования
клиента, а не «журнал пуст».

Гонка страница/стрим закрыта порядком внутри одного синхронного обработчика:
`logs.subscribe` сначала регистрирует подписку, потом читает страницу — между
чтением и отправкой в тот же канал не вклинится ни один оп, страница служит
бесшовным baseline для последующих `logs.entry`. Потерянные в окне реконнекта
записи восстанавливает новый `logs.subscribe` (новая страница).

Ошибки — фрейм `admin.error`, сокет не закрывается:

```json
{ "type": "admin.error", "for": "sessions.get", "code": "not_found",
  "message": "Exclave not found.", "exclaveId": "ex_1a2b3c4d" }
```

`code` ∈ `bad_request | not_found | rate_limited`; `for` — тип запроса, на который
отвечают; `exclaveId` эхом, если запрос его нёс (строка ≤ 128; эхо есть и на
`rate_limited`/`bad_request`, когда id был — клиент роутит ошибку по нему; отказ
без эха означает «отказано до любого lookup»). `not_found` — WS-эквивалент REST
404: «этого эксклава нет» не притворяется «сессий не было».
Если состояние канала испарилось (ранняя отправка упала и канал был выселен),
**распознанный** запрос трактуется как новый subscribe: сервер перевзводит
состояние канала (с baseline-`snapshot`) и тут же отвечает на сам запрос —
«никто не ответил» не вешает клиента до реконнекта. Неизвестный `type` канал
не перевзводит (deny-by-default). Для `resync` baseline и есть ответ: дубль
snapshot на провод не едет.

Валидация (deny-by-default, ничего не коэрциится): `sessions.get.exclaveId` —
строка `1..128`, иначе `bad_request`. Rate window: **20 распознанных запросов / 10 с**
на канал (зеркалит ops-окно); валидные и невалидные распознанные запросы окно
расходуют, `ping` и неизвестные типы — нет. Превышение → `admin.error`
`rate_limited`, фрейм отброшен.

Порядок и гонки: на одном сокете все кадры (snapshot-ответы, события, pong)
уходят через один `send` в той же сборке событий, что и породившее их изменение;
Bun доставляет кадры сокета по порядку — последовательность фреймов полностью
упорядочена и согласна с порядком мутаций сервера. `resync` читает SQLite и шлёт
snapshot синхронно, поэтому событие не может вклиниться между чтением и отправкой:
событие либо уже в snapshot, либо новее него. События, потерянные в окне
реконнекта, приняты как есть: следующий snapshot их лечит. `epoch`/`seq` нет до поры
(нет второго сервера и resumable-стрима). Ответы на последовательные `sessions.get`
приходят в порядке запроса (хендлер синхронный) — «last reply wins» по `exclaveId`
без request id; если хендлер станет асинхронным, request id добавить первым.

---

## Close codes

| Код    | Причина                         | Когда                                                                               |
| ------ | ------------------------------- | ----------------------------------------------------------------------------------- |
| `4401` | `invalid_certificate`           | Нет client-сертификата или fingerprint не в БД; также после per-IP rate limit.      |
| `4402` | `untrusted_server`              | Клиент не прошёл pin server-сертификата (возможный MITM); терминально, без ретраев. |
| `4403` | `revoked`                       | Эксклав отозван через API.                                                          |
| `4408` | `heartbeat_timeout`             | Нет pong/сообщений дольше таймаута.                                                 |
| `4409` | `session_conflict;stale_ms=<n>` | Новичок отклонён: у эксклава есть fresh-сессия.                                     |
| `4410` | `superseded`                    | Старый сокет вытеснен (stale-aware takeover).                                       |
| `1001` | `server_shutdown`               | Корректная остановка сервера.                                                       |
| `1002` | `bad_welcome` (клиент→сервер)   | Malformed welcome: клиент закрывает сам себя.                                       |
| `1009` | `frame_too_large`               | Фрейм больше wire-cap.                                                              |
| `1011` | `session_failed`                | Внутренняя ошибка создания сессии.                                                  |

При закрытии сокета эксклава пишутся `disconnected_at` и `close_reason`
(`exclave_closed`, `error`, `heartbeat_timeout`, `revoked`, `superseded`,
`server_shutdown`). При аварийном рестарте — `server_restart`.

---
