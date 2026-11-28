# CHANGELOG

## Unreleased — ui logs (`feat/ui-logs`)

- Server: новый feature `logs` — таблица `ops_log` (ring buffer, последние 1000
  записей). Каждый `op`-фрейм на TCP-канале пишется в hub через `runOpLogged`:
  только запросная сторона (`exclave_id`, `session_id`, `method`, `params`,
  `status`, `error_code`, `duration_ms`) — значения секретов не логируются.
  REST `GET /api/logs?exclaveId=&method=&status=&limit=` (admin, новые сверху).
- Web: новая вкладка Logs (`/logs`) — таблица ops-запросов (время, эксклав,
  метод, params в раскрывающейся ячейке, результат, длительность), фильтры по
  эксклаву/методу/статусу, авто-опрос каждые 5 с.
- Тесты: `server/src/features/logs/logs.test.ts` (repository + capture),
  `server/test/ops-log.test.ts` (end-to-end: реальный mTLS TCP op → запись →
  `GET /api/logs`), `web/src/pages/LogsPage.test.tsx`.

## Unreleased — codebase diet (`fixes/codebase-diet`)

- Общий workspace `@muzzle/protocol` (`frame`, `x509`): сервер, exclave-клиент,
  e2e и bench больше не держат копии.
- Демо-данные seed вынесены в `server/fixtures/demo.json`.
- Web-консоль: общий `DialogShell`, data-driven иконки, первые unit-тесты
  (happy-dom + `bun test`).
- `clients/basic`: политика close-кодов одной таблицей.
- Docker: runtime-стадия копирует `packages/protocol` и `server/fixtures`
  (иначе образ собирался, но не стартовал); добавлен smoke-workflow, который
  поднимает контейнер и проверяет `/api/health` и сборку артефакта.

## Unreleased — exclave naming (`fixes/exclave-naming`)

BREAKING: `enclave` переименован в `exclave` во всём: таблица `exclaves`,
`sessions.exclave_id`, REST `/api/exclaves/*`, env `MUZZLE_EXCLAVE_TCP_PORT` /
`MUZZLE_EMBED_EXCLAVE_TCP_PORT`, поле welcome `exclaveId`, события
`exclave.*`, web-страница `/exclaves` («Exclaves» вместо «Clients"),
артефакт `muzzle-exclave`.

Что именно ломается: admin REST/WS — имена событий `enclave.*` →
`exclave.*` и ключ snapshot `enclaves` → `exclaves`. Собранные ранее
бинарники эксклавов продолжают работать: welcome только добавляет
`exclaveId`, а клиент это поле не читает; пересобирать их не нужно.
Параметр `/api/sessions?enclaveId=` принимается как deprecated-алиас.

- Миграция в `openDatabase` переименовывает `enclaves` → `exclaves` и
  `sessions.enclave_id` → `exclave_id` на месте, одной транзакцией; шаги
  идемпотентны, прерванный запуск не оставляет полумигрированную БД. Если в
  файле уже есть обе таблицы (откат на старый бинарь после миграции), сервер
  отказывается стартовать с инструкцией по восстановлению.
- Старые env-имена `MUZZLE_ENCLAVE_TCP_PORT` / `MUZZLE_ENCLAVE_TCP_HOST`
  ещё читаются с предупреждением; используйте `MUZZLE_EXCLAVE_*`.
- Префиксы новых id/токенов: `ex_…` и `ex_live_…`. Legacy `cl_…`/`ag_live_…`
  остаются валидными (зашиты в CN сертификатов) и задокументированы в глоссарии.
- Глоссарий терминов — в README («Terminology»); док-дрейф почищен
  (`api/ws.ts` → `api/tcp.ts`); устаревший MVP-бриф `muzzle_mvp.md` удалён.

## Unreleased — agents QoL (`fixes/agents-qol`)

- У секрета появилось не-секретное поле `note` (plaintext, до 4 KiB): удобно
  держать там адрес хоста — `http://192.0.2.10:8096`. Работает на create/PATCH
  REST (`null` в PATCH чистит), видно в REST-записи, в `secrets.list` агентам и
  в web-диалоге. Миграция добавляет колонку `note` к существующим БД.
- Описание `get_plain_secret`/`inject_secret` и `docs/protocol-v1.md` теперь
  содержат рецепт curl для inject-режима: args идут процессу напрямую без
  shell, поэтому `$VAR` не раскрывается — используйте
  `curl --variable %EMBY_TOKEN --expand-header "X-Emby-Token: {{EMBY_TOKEN}}"`.

## Unreleased — typed secrets (`secret-types`)

Типизированные секреты как в Vaultwarden: `text`/`login`/`card`/`note`
с структурным payload'ом `data`, login-URI со стратегиями матча (в т.ч. `host`)
и опциональным `field` в `secrets.get`/`secrets.inject`.

### Исправления после ревью

- `stripUriForAgents` обрезает query/fragment **до** разбора authority/path:
  раньше `?`/`#` до первого `/` (или без path вовсе) уходили в `secrets.list`
  агентам вместе с токенами. Теперь агент видит ровно `scheme://host[:port]/path`.
- REST `maskedFields` маскирует sensitive-поле любого типа значения
  (hand-edited блоб с нестроковым `password` не показывается verbatim).
- PATCH: `value` и `data` взаимоисключаемы (как на create); `uris[].match: null`
  отклоняется вместо молчаливого `default`.
- Миграция бэкфиллит и пустые legacy-`value` (`{"type":"text","value":""}`),
  такие строки не деградируют в corrupt после `DROP COLUMN value`.
- Байтовый бюджет страницы помечает `truncated` и для одиночной oversized-записи.

### Принятые решения (ADR)

**ADR-7. `secrets.list` раскрывает присутствие полей маркерами, а не размерами.**

- _Дано:_ типизация добавила в list per-field метаданные; черновик отдавал
  длины в байтах (`valueBytes`, `fields: {поле: байты}`). Ревью показало: (а)
  раскрытие длины секрета — лишняя поверхность атаки (length analysis) без
  пользы для агента; (б) подстрочный bench-инвариант «в list нет `"value"`»
  стал ложноположительным из-за легитимного ключа `fields.value`.
- _Решение:_ `fields` — карта присутствия строковых полей: непустое —
  `"<REDACTED>"`, пустое/отсутствующее — `"EMPTY"`. `valueBytes` удаляется из
  wire-формы; `uris` в `fields` не входит — массив виден verbatim рядом.
  Контрактный bench проверяет whitelist маркеров вместо подстроки — строго
  сильнее прежней проверки.
- _Следствие:_ SQL-проекция считает только флаги непустоты; размер ответа
  больше не зависит от длин значений; неизвестные ключи hand-edited блоба
  отфильтровываются (в `fields` попадают только известные поля типа).

**ADR-8. Legacy-колонка `secrets.value` дропается: `data` — единственный источник истины.**

- _Дано:_ типизация оставила `value` как «зеркало primary-поля», поддерживаемое
  всеми писателями. Ревью показало цену двух источников истины: инвариант
  зеркала приходилось поддерживать каждому писателю (`seedDemo` уже писал мимо),
  tamper-строки делали метаданные лживыми, а семантика `value`+`data` в PATCH
  требовала документировать произвольную прецеденцию.
- _Решение:_ колонка `value` удаляется (миграция: ADD `type`/`data` → backfill
  text-строк из `value` → `DROP COLUMN value`). REST-параметр `value` остаётся
  шорткатом «записать в primary-поле» на уровне API, не схемы (позднее ADR-11
  сузил его до одно-полейных text/note). Протокол v1 не
  меняется: `secrets.get` по-прежнему отвечает `{value}` (синтезируется из
  блоба).
- _Следствие:_ даунгрейд сервера ниже этой миграции на мигрированной БД не
  поддерживается (проект до релиза — принятo); «каждый писатель пишет валидный
  `data`» (включая `seedDemo`); corrupt-`data` обрабатывается явно (ADR-9).

**ADR-9. Corrupt-`data` — явный fail-closed, без фолбэков на `value`.**

- _Дано:_ `json_each` по нечитаемому блобу ронял весь `secrets.list` в
  `server_error` (SQL кидал раньше JS-leniency), а reveal для corrupt/`{}`
  блоба login/card отвечал `field_not_found` вместо обещанного фолбэка на
  `value`-колонку.
- _Решение:_ фолбэков нет. SQL-проекция guarded через `json_valid()` +
  `json_extract(data,'$.type') = type` — corrupt-строка помечается
  `corrupt: true` (поля — все `EMPTY`) и не роняет список; reveal на corrupt-
  строке отвечает новым вариантом `data_corrupt`, отображаемым в ops как
  `server_error {reason:"data_corrupt"}` (по образцу `scope_corrupt`).
- _Следствие:_ одна испорченная строка больше не выключает `secrets.list`
  целиком; контрактная матрица расширяет коррупцию на колонку `data`.

**ADR-10. `secrets.list` пагинируется (`limit`/`offset`) + байтовый бюджет страницы.**

- _Дано:_ 512-записный cap считался для крошечных entry `{key,modes}` (~80 Б);
  типизация с verbatim-URI сделала worst-case ответ (512 × 16 × 2 KiB ≈ 16 MiB)
  больше клиентского wire-капа 512 KiB — «лишний» список рвал TCP-сессию
  (`1009`), нарушая замороженный инвариант «ops не закрывают сокет».
- _Решение:_ опциональные `limit` (1..512, дефолт 512) и `offset` (≥ 0) —
  аддитивно к v1, сортировка по `key` стабильна; сервер дополнительно держит
  байтовый бюджет страницы (`maxOpFrameBytes` − 1 KiB на envelope) как
  страховку от hand-crafted хранилищ. `truncated` честен в обе стороны:
  и по строкам, и по бюджету. Невалидные paging-параметры — `bad_request`,
  не клампинг.
- _Следствие:_ MCP-тул `list_secrets` получает опциональные `limit`/`offset`;
  агент.page'ает большие хранилища, не рискуя сессией.

**ADR-11. Понятия «главного» поля нет; тип `identity` удалён.**

- _Дано:_ черновик типизации ввёл primary-поле (`password` для login,
  `number` для card, `username` для identity): его отдаёт `secrets.get` без
  `field`, его зеркалил `maskedValue`, на него маппился REST-шорткат `value`.
  Ревью показало: (а) первичный дефолт — источник тихо-неверных значений
  (новый клиент + старый сервер отдаёт пароль вместо username); (б) identity —
  не секреты (имя/телефон/адрес), в сценариях шлюза не нужны, а сложности
  добавили больше всех (18 полей, отдельный реестр, primary-край); (в) UI не
  может создать identity вовсе (рассинхрон реестров полей, blocker B2).
- _Решение:_ primary-поле удаляется всюду. `secrets.get`/`secrets.inject`:
  одно-полейные `text`/`note` без `field` отдают `value`; мульти-полейные
  `login`/`card` требуют явный `field` — иначе `bad_request`
  `{reason:"field_required",type}`. REST-шорткат `value` валидируется как
  `{value}` — работает только для text/note. `maskedValue` удаляется из
  REST-записи (маски живут в `maskedFields`); UI рендерит сабтайтл из полей.
  Тип `identity` удалён из сервера, клиента и UI; существующие такие строки
  помечаются `corrupt: true`.
- _Следствие:_ агент всегда называет, какое поле хочет — zero-exposure
  дисциплина «явное лучше неявного»; согласование «новый клиент + старый
  сервер» остаётся задокументированным риском (оператор пересобирает энклавы).

**ADR-12. REST PATCH `data`: `null` = удалить поле.**

- _Дано:_ правило «присутствует — заменить, отсутствует — не трогать» не имело
  представления для удаления: сервер валидирует поля как непустые строки, так
  что стёртое в консоли видимое поле (username, TOTP, brand) молча
  «восстанавливалось» при сохранении — UI показывал успех, ничего не меняя.
- _Решение:_ `data: {"поле": null}` в PATCH удаляет поле из payload'а
  (мердж выкидывает его, целостность сторожит whole-payload-валидация:
  удаление обязательного поля типа — 422). В create `null` — 422 (удалять
  нечего). Секретные (непоказываемые) поля остаются на «пустой ввод = не
  менять». URIs: `[]` и `null` равнозначны.
- _Следствие:_ консоль шлёт `null` для видимых полей, которые были показаны и
  стёрты (снапшот префилла в диалоге); плейсхолдер таких полей —
  «erase to delete».

**ADR-13. Login-URI в `secrets.list` — урезанные (`scheme://host[:port]/path`).**

- _Дано:_ URI шли агентам verbatim. URI — карта инфраструктуры (внутренние
  хосты, админки) и иногда содержат креды (`user:pass@`, токены в query),
  а `secrets.list` в M2 глобален: любой держатель валидного сертификата
  энклава видит весь каталог. Польза verbatim-URI для агента мала: матчинг
  по стратегиям ещё не реализован нигде.
- _Решение:_ двухуровневая модель. В хранилище — полный URI (ввёл оператор,
  REST-консоль показывает verbatim, будущий матчинг получит полную форму);
  ops-проекция отдаёт `scheme://host[:port]/path` — query/fragment/userinfo
  срезаются детерминированным разбором без URL-парсера (странные строки
  деградируют предсказуемо).
- _Следствие:_ модель доверия M2 в доках: держатель сертификата энклава видит
  каталог ключей; креды в URI — на совести оператора, агенту они не видны.

**ADR-14. Семантика `match`-стратегий зафиксирована до появления потребителя.**

- _Дано:_ enum `default|host|startsWith|exact|regex|never` уехал в контракт
  как инертные метаданные (матчинг не реализован нигде). Ревью: к моменту
  появления потребителя семантику надо зафиксировать — иначе каждый реализует
  свою (классические ловушки: PSL-суффиксы `evilexample.com` vs `example.com`,
  порт, регистр, userinfo).
- _Решение:_ спека в protocol-v1.md: общая нормализация (срез userinfo до
  сравнения, регистр схема/host без учёта, path с учётом, порт — явный в
  записи = обязан совпасть, без порта = любой), частичные суффиксы никогда не
  матчатся, PSL/baseDomain сознательно не завозится. `default` — синоним
  `host`, зарезервирован под baseDomain-семантику. Матчинг — серверный, на
  полных URI (кроме userinfo); урезанная форма в list — витрина.
- _Следствие:_ потребителя пока нет; расхождение с Bitwarden ровно одно
  (baseDomain) и задокументировано.

## Unreleased — pairing link replaced by a six-digit pairing code

Вход в веб-консоль больше не по одноразовой ссылке `/auth/connect/:code`, а по
6-значному коду (как в Zeroclaw), который оператор вводит вручную на `/login`.

- При старте сервера в лог печатается баннер `pairing code: 123 456 …`;
  код ротируется каждые 5 минут или сразу после успешного погашения (старый
  отзывается). Ручная ротация — `bun run pair`, теперь печатает код вместо
  ссылки.
- `POST /api/auth/pair` возвращает 6-значный код; новый публичный
  `POST /api/auth/pair/redeem` для браузера ставит HttpOnly-cookie;
  `POST /api/auth/pair/consume` как раньше возвращает Bearer-токен CLI.
- Защита подбора: 5 неудач с одного IP за 60 с → `429`; 25 неудач в
  скользящем окне 60 с со всех IP → глобальная блокировка на 60 с (бан
  поглощает всплеск — после него счётчик с нуля); успех сбрасывает только
  пер-IP бюджет, глобальное окно намеренно не трогает. `Origin` вне хоста
  и `MUZZLE_CORS_ORIGIN` → `403`.
  Бюджеты отделены от credential-лимита `requireAdmin`.
- Удалены `GET /auth/connect/:code` и `auth/pairing-link.ts` (защита от
  link-preview больше не нужна — ссылки нет).

## Unreleased — enclave channel over direct TCP + mTLS (`muzzle-tcp-v1`)

Замена прикладного E2EE (`muzzle-e2ee-v1` поверх WebSocket, коммит `0992802`)
на выделенный TCP-порт с mutual TLS и бинарным length-prefixed протоколом.

### Принятые решения (ADR)

**ADR-1. Сетевой путь между enclave и сервером — прямое TCP-соединение, прокси/Tunnel не рассматриваются.**

- _Дано:_ enclave-бинарник и сервер имеют прямой доступ друг к другу (VPS с белым IP, проброс порта или общая VPN-сеть). Cloudflare Tunnel/L7-прокси из рассмотрения исключены.
- _Причины:_ (а) L7-прокси видит и может резать WS-трафик, не умеет клиентские сертификаты и не проксирует произвольный TCP — из-за этого проект вообще пришёл к hand-rolled E2EE; (б) при прямом соединении задачу «шифрование канала + mutual auth» решает стандартный TLS-стек вместо ~900 строк собственной крипты.
- _Следствие:_ muzzle-e2ee-v1 (hand-rolled STS, HKDF, AES-GCM envelope, Ed25519 pinning) удаляется.

**ADR-2. Enclave-канал переезжает с `/ws/enclave` (WS на HTTP-порту `:8081`) на отдельный TCP+TLS порт (`MUZZLE_ENCLAVE_TCP_PORT`, дефолт `8443`).**

- _Причины:_ разделение плоскостей — браузерный web UI и admin-WS остаются на `:8081` (их может обслуживать обычный HTTP-прокси), enclave получает dedicated порт, где включается `requestCert` без конфликта с браузером; поверх TCP — собственный бинарный протокол без HTTP/WS-артефактов (нет upgrade, нет маскирования фреймов клиентом, нет чужих idle-таймаутов).
- _Следствие:_ `/ws/enclave` удаляется из WS-handler'а; admin-WS (`/ws/admin`) не трогаем.

**ADR-3. Mutual auth делается на уровне TLS (mTLS), а не прикладными подписями.**

- Сервер: self-signed Ed25519 сертификат (`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`; если не задан — генерируется через `openssl` при старте для dev, fingerprint логируется).
- Клиент (enclave): self-signed Ed25519 сертификат с `CN=<enclaveId>`, генерируется при `POST /api/enclaves/build` через `openssl`, вшивается в бинарник вместе с приватным ключом. Сервер проверяет `getPeerX509Certificate().fingerprint256` по `enclaves.cert_fingerprint` (sha256 DER, нормализованный hex) и статус `revoked_at` — отзыв мгновенный, без CRL/OCSP.
- Клиент пинит серверный сертификат: server cert вшивается в бинарник и передаётся как `ca` в `Bun.connect({tls})` — MITM/подмена CA невозможна без пересборки.
- _Причина:_ стандартная, аудированная криптография (TLS 1.3 stack Bun/OpenSSL) вместо ручного Noise-подобного протокола; отзыв — решением в БД, а не инфраструктурой PKI.

**ADR-4. Бинарный framing поверх TCP: `uint32BE len | uint8 type | payload`, payload — UTF-8 JSON.**

- Типы фреймов: `welcome 0x01`, `op 0x02`, `ok 0x03`, `err 0x04`, `ping 0x05`, `pong 0x06`, `bye 0x7F` (`{code, reason}` — close-коды те же: 4401/4403/4408/4409/4410/1002/1009/1011).
- _Причины:_ доменные сообщения (JSON) и вся hub-логика (admit/conflict/supersede, heartbeat, ops) не меняются — меняется только transport-адаптер; бинарный заголовок дешевле текстового WS и не зависит от HTTP-парсеров. Cap на размер фрейма сохраняется (`MUZZLE_OPS_FRAME_BYTES` + wire-cap).
- _Следствие:_ клиентская политика reconnect/backoff и таблица close-кодов сохраняется, `4402` (недоверенный сервер) теперь выражается как TLS handshake failure с pin'ом — терминальный.

**ADR-5. Сервер хранит секреты сам, поэтому E2EE «от сервера» не давал выигрыша в threat model.**

- Muzzle — это шлюз над хранилищем секретов (SQLite/`secrets.json`): сервер по определению знает значения. E2EE поверх WS защищал только от посредников на пути (прокси, логи), а при прямом TCP эту роль исполняет TLS. App-level шифрование поверх TLS — двойная работа без выигрыша, не делаем.

**ADR-6. Зависимости и сборка.**

- Генерация self-signed Ed25519 X.509 — **in-process** (`core/x509.ts`, чистый DER-encoder + `node:crypto`): без зависимости от `openssl` CLI (на macOS `/usr/bin/openssl` — LibreSSL без Ed25519; в slim-образах openssl может отсутствовать вовсе). Ноль npm-зависимостей сохраняется.
- Рантайм: сервер падает при старте с внятной ошибкой на Bun < 1.4.5 (`requireBunVersion` в `app.ts`) — на 1.4.0–1.4.4 `Bun.listen({tls})` молча не поднимает TLS.
- Docker: `EXPOSE 8081 8443`, compose пробрасывает `8443:8443`.
- Клиент: pin-mismatch определяется флагом `pinMismatch` (а не текстом ошибки) и рвёт сокет через `terminate()` (SO_LINGER=0), чтобы чужой сервер не успел подложить bye; на входящий серверный `ping` клиент отвечает `pong`; rate-limit на сервере завершает сокет через `terminate()`.
- `clients/basic/build.sh`: `--env="MUZZLE_EMBED_*"` вшивает `CLIENT_CERT`, `CLIENT_KEY`, `SERVER_CERT` (pin), `ENCLAVE_TCP_PORT`, `BASE_URL`; автоподхват `.env`/`bunfig.toml` отключён, как и раньше.
- Ротация server cert = пересборка клиентских бинарников (как было с pin'ом Ed25519 ключа в v1); client cert per enclave отзывается через `revoked_at` без пересборки.

**Замечание по рантайму:** `Bun.listen({ tls })` с peer-сертификатами работает
начиная с Bun 1.4.5 (на 1.4.0 TLS на TCP-слушателе молча не включался, а
`getPeerX509Certificate()` возвращал `undefined`). Проект пинит 1.4.5 в
`.bun-version`, а сервер дополнительно валидирует `Bun.version` при старте.
Клиент сверяет fingerprint peer-сертификата с вшитым pin в `open`,
потому что `ca`-валидация в Bun 1.4.x не всегда отклоняет чужой сертификат.

### Что удаляется

- `server/src/core/channel.ts`, `clients/basic/src/enclave/channel.ts` (hand-rolled STS/HKDF/AEAD), таблица `server_identity`, столбец `enclaves.public_key` (заменяется на `cert_fingerprint`), E2EE-handshake в `transport-ws-enclave.ts`, тесты `enclave-e2ee.test.ts`/`channel.test.ts`.

### Что сохраняется

- Доменная семантика hub: одна активная сессия на enclave, `4409 conflict` / `4410 supersede`, kill-switch по revoke (`4403`), heartbeat/stale, лимиты фреймов, WS-контракт для admin и web UI, REST API.
