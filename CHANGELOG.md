# CHANGELOG

## Unreleased — typed secrets (`secret-types`)

Типизированные секреты как в Vaultwarden: `text`/`login`/`card`/`identity`/`note`
с структурным payload'ом `data`, login-URI со стратегиями матча (в т.ч. `host`)
и опциональным `field` в `secrets.get`/`secrets.inject`.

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
  шорткатом «записать в primary-поле» на уровне API, не схемы. Протокол v1 не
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
  сбрасывает счётчик); `Origin` вне хоста и `MUZZLE_CORS_ORIGIN` → `403`.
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
