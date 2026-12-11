# Muzzle Protocol v1 — HISTORICAL (v1 wire removed)

> **HISTORICAL — do not use as the current contract.**
> The `muzzle-tcp-v1` exclave wire described here is gone. The live contract is
> [`docs/design/muzzle-tunnel.md`](../design/muzzle-tunnel.md) +
> `packages/wire/src/*`. The admin WebSocket and REST/logs sections are still
> partly relevant; see `server/README.md` for the current surface.
> Kept only for history.

## Muzzle Protocol v1 — HTTP API, admin WebSocket, exclave TCP channel

> **Original contract text (historical).** `server/`, `clients/*` and `e2e/`
> implemented this document at the time. The server-side implementation lived in
> `server/src/features/hub/` and `server/src/features/secrets/ops.ts` (the latter
> path no longer exists; the handler moved to `server/src/features/vault/ops.ts`).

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
   - Сервер: self-signed сертификат из `MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`;
     если не задан — генерируется in-process при старте (dev) рядом с БД
     (`server-cert.pem`/`server-key.pem`), fingerprint логируется. Авто-сгенерированный
     сертификат обслуживает **только TCP-порт эксклава**; HTTPS/WSS на HTTP-порту —
     лишь при явном `MUZZLE_TLS_CERT_PATH`/`KEY_PATH`.
   - **Алгоритм сертификатов — транспортный параметр** (на формат фреймов он не влияет;
     сам wire-контракт расширен аддитивно фреймом `pins 0x07`, см. ниже).
     По умолчанию серверный и клиентские сертификаты — **ML-DSA-65** (PQC, RFC 9881;
     `MUZZLE_TLS_CERT_ALG`/`MUZZLE_EXCLAVE_CERT_ALG`, срок — `MUZZLE_TLS_CERT_DAYS`); `ed25519` —
     откат. **Breaking:** старые Ed25519-бинарники без `sigalgs` к ML-DSA-65 серверу не подключатся;
     на Bun 1.4.5 обе стороны передают явный `sigalgs` со списком `mldsa65`. Multi-pin
     `MUZZLE_EMBED_SERVER_CERTS` (любой fingerprint256; склейка в `ca` переводом строки, иначе
     `Invalid CA`; невалидный список — `console.warn` + одиночный пин). Неизвестный env-алгоритм и
     дрейф на диске — `console.warn`; неразбираемые cert/key рвут старт, как и заданный
     только один из пары; cert и key сверяются по SPKI; validity — по RFC 5280,
     `subjectAltName` non-critical при непустом subject (§4.2.1.6).
   - Клиент (эксклав): self-signed ML-DSA-65 (дефолт) или Ed25519 сертификат с `CN=<exclaveId>`,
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
     `err 0x04`, `ping 0x05`, `pong 0x06`, `pins 0x07`, `bye 0x7F`.
     Контракт расширен **аддитивно**: `pins 0x07` — единственный новый тип, все
     остальные фреймы и close-коды не менялись. Старые серверы молча игнорируют
     неизвестный тип фрейма, старые клиенты `pins` не шлют — обратная совместимость
     сохраняется в обе стороны.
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

Сразу после каждого `welcome` клиент (начиная с этой версии) шлёт
attestation вшитого набора пинов сервера — `pinsHash` = sha256 от
отсортированных по возрастанию normalized fingerprints всех
вшитых сертификатов, по одному на строку (`pinsHashOfCerts` в
`@muzzle/protocol/x509`):

```json
{ "type": "pins", "pinsHash": "<64 hex chars>" }
```

Сервер записывает его в `exclaves.last_pins_hash` вместе с
`last_seen_at` и использует в rotation gate
(`GET /api/exclaves/rotation-status?pinsHash=…`, см.
`docs/cert-rotation.md`). Старые серверы просто игнорируют незнакомый
тип (deny-by-default), старым клиентам не шлётся ничего — фрейм
аддитивный и не ломает совместимость в окно ротации.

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
`GET /api/logs?exclaveId=&method=&status=&before=&limit=` (новые сверху; `before` —
эксклюзивный курсор по `ops_log.id`; limit по умолчанию 200, max 1000; неизвестный
`status`, не-десятичный `limit` или плохой `before` — `400`). «Есть ли ещё» клиент
узнаёт, запросив `limit + 1`, а не отдельным COUNT — см. вкладку Logs в веб-UI.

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

| Метод            | params                              | result                                                                                                                                                                                                                  | Гейт                        |
| ---------------- | ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| `secrets.list`   | `{limit?,offset?}`                  | `{secrets:[{key,type,modes,fields,origin,freshness,note?,uris?,source?,externalRef?,sourceEnabled?,decryptable?,pending?,pendingReason?,providerItemType?,missing?,missingSince?,externalDeletedAt?}],total,truncated}` | нет                         |
| `secrets.get`    | `{key,field?}`                      | `{value}`                                                                                                                                                                                                               | `plain=1`                   |
| `secrets.inject` | `{key,envVar,command,args?,field?}` | `{value}`                                                                                                                                                                                                               | `inject=1` + `allowed_bins` |

- **Провенанс (аддитивно, M-A).** Каждая запись несёт `origin`:
  `"local"` для нашего ключа, `"external"` для ключа, которым владеет источник.
  `freshness` есть у обеих веток — `{mode:"local"}` у
  локальной записи, `{mode:"cache", syncedAt}` у внешней (значение отдаёт
  локальная копия источника, и возраст виден агенту). У внешней записи также
  приходят `source` (имя источника), `externalRef`, `sourceEnabled`,
  `decryptable` и `externalDeletedAt`, когда объект лежит в корзине upstream.
  `fields` для неё строится из `presence_json` (синк метаданных), а не из
  `data`: пустой блоб — штатное состояние указателя, не повреждение.
- **Pending/missing у внешних записей (аддитивно).** `pending` — выведенный, а
  не хранимый флаг: импортированный предмет нельзя выдать, потому что
  метаданных недостаточно. `pendingReason` уточняет: `not_decryptable`
  (источник или сам предмет сейчас не читается), `unknown_type` (тип
  провайдера вне словаря Muzzle; сам тип приходит в `providerItemType`) или
  `empty_fields` (ни одного непустого поля). Попытка `secrets.get`/`secrets.inject`
  по pending-записи закрывается до какого-либо вызова провайдера: причины
  `unknown_type` и `empty_fields` — ошибкой `secret_pending`, причина
  `not_decryptable` — ошибкой `upstream_auth` (см. таблицу кодов ниже).
  `missing` — источник перестал сообщать предмет; момент первого
  отсутствия приходит в `missingSince`. Политика (modes, скоупы, ключ, note)
  сохраняется, строки не удаляются; следующий синк, который снова приносит
  метаданные, снимает оба флага автоматически.
- - `secrets.list` не содержит `value`, `maskedValue`, `id`, `allowedDomains`,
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

| Код                     | Когда                                                                                        | `details`                                                   |
| ----------------------- | -------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `unknown_op`            | метод не из каталога                                                                         | —                                                           |
| `bad_request`           | схема params/конверта невалидна                                                              | —                                                           |
| `bad_request`           | фрейм больше `MUZZLE_OPS_FRAME_BYTES`                                                        | `{reason:"too_large",maxBytes}`                             |
| `bad_request`           | метод есть, но params невалидны для типа секрета                                             | `{reason:"field",field}` / `{reason:"field_required",type}` |
| `not_found`             | ключа нет                                                                                    | —                                                           |
| `not_found`             | предмет удалён/потерян upstream (`reason:"upstream_deleted"`/`upstream_missing`)             | `{reason,sourceId}`                                         |
| `mode_forbidden`        | режим выключен для ключа                                                                     | `{reason:"mode",mode:"plain"\|"inject"}`                    |
| `bin_not_allowed`       | `command` не в `allowed_bins`                                                                | `{reason:"scope",scope:"bins",command}`                     |
| `busy`                  | зарезервирован под M3 async `secrets.rest`; в M2 нет                                         | —                                                           |
| `rate_limited`          | окно исчерпано                                                                               | `{retryAfterMs}`                                            |
| `server_error`          | внутренняя ошибка                                                                            | —                                                           |
| `server_error`          | `allowed_bins` нечитаем (fail-closed)                                                        | `{reason:"scope_corrupt",scope:"bins"}`                     |
| `server_error`          | `data` нечитаем или не совпадает с `type` строки                                             | `{reason:"data_corrupt"}`                                   |
| `upstream_unavailable`  | источник не отвечает (сеть, 5xx, выключен); `reason:"disabled"` — источник выключен локально | `{reason,sourceId?,provider?}`                              |
| `upstream_auth`         | источник не аутентифицирован: `reason:"locked"` (замок) или `reason:"not_decryptable"`       | `{reason,sourceId?,provider?}`                              |
| `secret_pending`        | импортированный предмет ждёт метаданных от источника (`unknown_type`/`empty_fields`)         | `{reason,sourceId?,providerType?}`                          |
| `upstream_timeout`      | источник не ответил за бюджет вызова                                                         | `{reason,sourceId?,provider?}`                              |
| `upstream_rate_limited` | источник сам ограничил частоту (429)                                                         | `{reason,sourceId?,provider?}`                              |
| `rate_limited`          | наша собственная очередь к источнику переполнена (`reason:"inflight"`)                       | `{reason:"inflight",sourceId?}`                             |

`upstream_*` — аддитивные коды M-A: значение принадлежит другому хранилищу и оно
не ответило. `details.provider` — диагностика драйвера, уже вычищенная от
credential; значение в ней не появляется никогда. Запись аудита для такого
релиза несёт `sourceId` (`ops_log.source_id`), поэтому по логу видно, какая
система отдала значение, без разбора `params`.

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

Канал двусторонний, но поверх frozen-пути ездят только три запрос-фрейма (плюс
неизменный `ping`). Чтения — страницы журнала, история сессий — это REST: у него
своя валидация, пагинация и лимиты, и он работает даже при мёртвом сокете. Сокет
несёт только то, что нужно живому фиду: свежий baseline и фильтр хвоста. Всё
остальное — deny-by-default: неизвестный `type` молча игнорируется, без
error-фрейма.

```json
{ "type": "resync", "reqId": "refresh-1" }
{ "type": "logs.watch", "exclaveId": "ex_…|null", "method": "secrets.get|null", "status": "ok|err|null", "reqId": 7 }
{ "type": "logs.unwatch" }
```

`reqId` (необязательный; строка 1..64 или неотрицательное целое) — корреляция:
ответ на `resync` — тот же `snapshot`-фрейм, что и при подключении, с эхом
`reqId`; `admin.error` тоже эхо. Малформед `reqId` — `bad_request` без эха.
`snapshot` без `reqId` — baseline, который хаб шлёт сам при подключении.

`resync` — «дай свежий пол»: перечитывает SQLite и шлёт `snapshot` (один тип, один
путь обработки). Это чтение БД, поэтому не чаще одного раза в секунду на канал;
чаще — `admin.error` `rate_limited` с `reqId` (Refresh-спиннер не зависает).
`logs.watch` — fire-and-forget: регистрирует фильтр, ничего не отвечает и
заменяет предыдущий фильтр целиком. `logs.unwatch` — снимает подписку молча
(тишина и есть ответ).

### Log tail (additive к v1)

История читается REST-ом (см. `GET /api/logs` выше), страница и хвост
склеиваются по id: id иммутабельны и монотонны, поэтому дубликат — та же строка,
а не новая версия.

Хвост на сокете: `logs.watch` регистрирует фильтр на канале, и каждый новый оп,
подходящий под фильтр, приходит событием:

```json
{ "type": "logs.entry", "entry": { "id": 4211, "…": "тот же OpLogRecord" } }
```

`entry` — та же запись, что отдаёт REST (с `exclaveName` из join), сразу после
INSERT. Если клиент отправляет `logs.watch` до REST-чтения первой страницы, то
между ними нет дыры: всё, что попало в БД до чтения, есть в странице, всё, что
после, придёт событием. Окно между отправкой watch и регистрацией его на сервере
— миллисекунды; перечитывание первой страницы при возврате фида закрывает и его.

Поля фильтра — `exclaveId`/`method`/`status` (`null`/`""` = «все»), одна подписка на
канал, без коэрции. Отказ — `admin.error` `bad_request` (с `reqId`), принятый
фильтр при этом не меняется.

После реконнекта клиент перечитывает первую страницу и **заменяет** ею таблицу
(сохраняя только строки хвоста новее страницы): слияние свежей страницы со
старыми строками оставило бы молчаливую дыру, которую пагинация уже не закрыла
бы. Явный Refresh оператора, наоборот, сливает страницу с уже загруженной
историей — разрывов в живом фиде нет.

Ошибки — фрейм `admin.error`, сокет не закрывается:

```json
{
  "type": "admin.error",
  "for": "logs.watch",
  "code": "bad_request",
  "message": "logs.watch status must be \"ok\" or \"err\".",
  "reqId": 7
}
```

`code` ∈ `bad_request | rate_limited`; `for` — тип запроса, на который отвечают;
`reqId` — эхо, если он был. `not_found` в WS больше нет: «этого эксклава нет» —
это REST `404`, и диалог показывает его текст.

Если состояние канала испарилось (ранняя отправка упала и канал был выселен),
распознанный запрос перевзводит канал: `snapshot` уходит с эхом `reqId` (для
`resync` он и есть ответ — дубля нет), остальные запросы применяются к
перевзведённому состоянию. Неизвестный `type` канал не перевзводит.

Порядок и гонки: все кадры одного сокета уходят через один `send` в той же
сборке событий, что и породившее их изменение, и Bun доставляет их по порядку;
`resync` читает SQLite синхронно, поэтому событие либо уже в snapshot, либо
новее него. `logs.entry` рождается в том же синхронном обработчике, что и INSERT,
поэтому порядок событий совпадает с порядком строк в БД. Потерянные за время
реконнекта записи лечит перечитанная первая страница; `epoch`/`seq` не нужны,
пока нет второго сервера и resumable-стрима.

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
