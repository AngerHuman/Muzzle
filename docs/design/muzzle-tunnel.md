# @muzzle/tunnel — дизайн shared-транспортного kernel'а «эксклав ↔ hub»

Step 0: дизайн-документ и публичные типы (`packages/tunnel`). Step 0.1 зафиксировал границы варианта **B-lite**: kernel остаётся чистым per-connection транспортом, а сессия и listener/hub выносятся в два отдельных entrypoint'а. Step 0.2 переименовал entrypoint'ы в доменные имена: **`/exclave`** (клиентская сторона) и **`/hub`** (серверная сторона exclave-канала). **Step 0.3 делает туннель симметричным**: один тип `Tunnel` на обе стороны, операции — типы сообщений, роль знает хост. «Hub» здесь — только hub-side exclave TCP-канала; admin WS фронта — забота хоста и этому пакету неизвестен. Домен подключается через порты. Рантайм-логики здесь нет — codec появился на Step 1 (`@muzzle/wire`), ядро и хосты — Step 3–4, Bun-адаптеры — Step 5a (plain TCP) и 5b (TLS/pinning).

## Вердикт

Вводим `@muzzle/tunnel` как kernel одного соединения: framing, atomic write, keepalive, close-policy. Kernel не знает ни домена (identity, сессии, hub), ни рантайма (Bun, SQLite, admin-bus), ни exclaveId, ни reconnect, ни слотов, **ни того, на какой стороне он работает**.

### Главный инвариант: одна форма для обеих сторон

**Один `Tunnel`, обе стороны идентичны, как WebSocket. Операции — это типы сообщений, а не методы. Роль — у хоста, не у туннеля.**

Из этого следуют три жёстких правила:

1. **Нет `role` и нет двух фабрик.** `Tunnel` не имеет поля `role`, нет `ExclaveTunnel`/`HubTunnel`, нет `createExclaveTunnel`/`createHubTunnel`. Есть один `createTunnel(options)`, одинаковый для обеих сторон.
2. **Нет `sendOp`/`sendResult`/`sendEvent`/`sendDrainAck`.** Наружу торчит один `send(message: WireMessage)`: `op`, `result`, `error`, `event`, `eventAck`, `drain`, `drainAck`, `enroll`, `renew`, `certNext`, `hello`, `welcome`, `attest`, `ready` — всё это сообщения одного union-типа. Kernel не разбирает их семантику: он их кодирует, кадрирует и доставляет.
3. **Протокольной фазы в туннеле нет.** `TunnelState` — только транспортное состояние (`idle`/`open`/`closing`/`closed`). Фазы `handshaking`/`ready`/`draining` (`ProtocolPhase`), порядок `hello → welcome → attest → ready` и inline-проверка допустимых сообщений по фазе живут в хостах: `ExclaveSession` (инициатор handshake) и `HubServer` (ответчик + admit).

Практический выигрыш: kernel нельзя «перепутать стороной», одна реализация и один набор тестов на framing/keepalive/close, а любая доменная асимметрия видна там, где ей место — в двух хостах.

Поверх kernel'а — два независимых entrypoint'а, каждый со своим хостом:

- **`@muzzle/tunnel/exclave`** — `createExclaveSession(...)`. Эксклав-сессия владеет dial, TLS pin, `connectGen`, reconnect/backoff и auto-renew, создаёт **новый** `Tunnel` на каждую попытку соединения, запускает `for await (const msg of tunnel.listen())` и диспатчит сообщения в типизированные хендлеры. Bun не знает: dial идёт через порт `ExclaveDialer`.
- **`@muzzle/tunnel/hub`** — `createHubServer(...)`. Hub-side exclave listener владеет `listen` (через порт `HubListener`), mTLS-auth (через `HubAuthPort`), реестром `Map<ExclaveId, Tunnel>`, slot arbitration (≤1 admitted на exclave) и hub-уведомлениями (через `HubNotifyPort`); на каждый accept создаёт `Tunnel`, читает его через `for await` и диспатчит сообщения в порты. **Обслуживает ТОЛЬКО exclave TCP-канал** — admin WS остаётся в хосте (`server/features/hub/transport-ws-admin.ts`); `HubNotifyPort` лишь уведомляет hub. Bun/SQLite/admin-bus не знает: всё внешнее — порты.

Bun-адаптеры (`@muzzle/tunnel/bun`) — Step 5a (plain TCP) и Step 5b (TLS/pinning). На Step 0 объявлены только порты.

### Пять инвариантов

1. **Atomic frame write или terminate.** Кадр уходит в сокет целиком или соединение terminated. Частичная запись (partial write) никогда не смешивается со следующим кадром: недописанный буфер живёт отдельно от очереди целых кадров.
2. **Слои: codec → kernel → hosts.** Codec (`@muzzle/wire`, Step 1) отвечает только за encode/decode сообщений; kernel — за доставку, keepalive и close одного соединения; хосты (`ExclaveSession`, `HubServer`) — за фазу протокола, семантику сообщений и рантайм поверх портов.
3. **Zero-state на rejected handshake.** Отклонённый handshake не оставляет никакого состояния: ни сессионных записей, ни writer'ов, ни таймеров. Unknown/revoked сертификат или неудачный attest не создают сессию и не вытесняют живой слот — отказ происходит до `admit()`.
4. **Единая таблица close-кодов.** Все close-коды — из одного типа `TunnelCloseCode` (RFC 6455: 1000–1011, 4000–4999 за нами: 4401–4410); 1006 — локальный и по проводу не ходит.
5. **Graceful FIN поверх backlog.** `close()` ставит BYE-кадр в очередь после текущего недописанного буфера и всех стоящих кадров, затем FIN дожидается drain'а backlog'а — FIN никогда не обгоняет последний кадр. По истечении `closeTimeoutMs` — hard terminate.

## Boundaries & ownership

| Сущность         | Где                       | Создаёт                | Владеет                                                                               | Сколько                            | Отвечает                          |
| ---------------- | ------------------------- | ---------------------- | ------------------------------------------------------------------------------------- | ---------------------------------- | --------------------------------- |
| `Tunnel`         | `@muzzle/tunnel` (kernel) | `createTunnel`         | framing, atomic write, keepalive, close-policy; **одинаков с обеих сторон**           | одноразовый: ровно одно соединение | байты одного сокета               |
| `ExclaveSession` | `@muzzle/tunnel/exclave`  | `createExclaveSession` | dial, TLS pin, `connectGen`, reconnect/backoff, auto-renew, **фаза + handshake**      | 1 на процесс эксклава              | логическая сессия «эксклав ↔ hub» |
| `HubServer`      | `@muzzle/tunnel/hub`      | `createHubServer`      | `listen`, auth/admit, `Map<ExclaveId, Tunnel>`, slot arbitration, **фаза + dispatch** | 1 на hub                           | все входящие exclave-туннели      |

Мультипликативность (как была — симметрия её не меняет):

- **exclave:** 0..1 одновременных `Tunnel` на сессию и неограниченное число за время жизни — по одному на попытку; поколение попытки — `connectGen` (растёт на каждой попытке и передаётся в колбэки).
- **hub:** N одновременных `Tunnel`, но не более одного **admitted** на `exclaveId`. Второй живой туннель разрешается политикой `slotPolicy`: `"evict-old"` закрывает старый `4410 superseded` и принимает новый, `"reject-new"` закрывает новый `4409 session_conflict` (с `retryAfterMs`).
- **kernel:** всегда 1:1 с сокетом. Ни один kernel-тип не хранит `exclaveId`, не считает поколения, не планирует таймеры реконнекта и не знает о фазах протокола.

Границы в одну строку:

- kernel **никогда** не делает dial, listen, reconnect и slot arbitration, не читает identity и не фильтрует сообщения по типу или фазе;
- хосты **никогда** не трогают байты: только `hooks`, `start()`, `send(message)`, `listen()`, `close()`.

## Что в kernel, что в хостах

| Обязанность                                                            | Где                                                              |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------- |
| framing, encode/decode сообщения                                       | kernel (поверх `@muzzle/wire`)                                   |
| atomic write: partial-write, backlog, BYE поверх backlog               | kernel                                                           |
| keepalive: ping/pong (`ack`/`window` — reserved), `deadWindowMs`       | kernel — **наружу не торчит**                                    |
| таймауты `closeTimeoutMs` / `deadWindowMs`                             | kernel                                                           |
| таймаут `handshakeTimeoutMs`                                           | **хост** (kernel не знает фазу)                                  |
| транспортное состояние `idle/open/closing/closed`                      | kernel                                                           |
| фаза протокола `handshaking/ready/draining`                            | **хост**                                                         |
| порядок `hello → welcome → attest → ready`                             | **хост** (`ExclaveSession` инициирует, `HubServer` отвечает)     |
| проверка сообщений по фазе                                             | **хост**, inline по `ProtocolPhase` (нормативная матрица — ниже) |
| диспатч сообщений в операции/события/порты                             | **хост**                                                         |
| dial / TLS pin / connectGen / reconnect / auto-renew                   | exclave host                                                     |
| listen / fingerprint→exclaveId / auth / slot arbitration / уведомления | hub host                                                         |

Kernel гарантирует ровно три вещи: **framing**, **atomic write** и **keepalive/close**. Всё, что говорит о смысле сообщения, — в хостах.

## Wire-контракт v2 (kernel view)

Полный реестр и схемы тел — `@muzzle/wire` (Step 1); нормативная матрица фаз и направлений — ниже в этом документе (отдельной TS-таблицы в коде нет). Здесь только то, что ядро обязано знать, чтобы фреймить и не путать плоскости.

**Нормативный источник контракта — этот документ и `packages/wire/src/*`.** `docs/archive/protocol-v1.md` — **historical**: он описывает удалённый v1-wire (`uint32BE | uint8 type`, `welcome 0x01`, `op 0x02`, кадр `pins 0x07`) и как контракт транспорта не действует; живыми в нём остались только admin WS и REST-разделы. Ссылаться на него при описании exclave-канала нельзя.

Фиксированный хедер — 10 байт, big-endian, в **каждом** кадре:

| offset | size | field   | value                                                 |
| ------ | ---- | ------- | ----------------------------------------------------- |
| 0      | 4    | magic   | `4D 5A 32 00` («MZ2\0»)                               |
| 4      | 1    | version | `0x02`                                                |
| 5      | 1    | type    | реестр ниже                                           |
| 6      | 4    | bodyLen | ≤ 512 KiB глобально и ≤ per-type `maxBody` из реестра |
| 10     | N    | body    | UTF-8 JSON                                            |

- **`bodyLen` проверяется до чтения и аллокации тела** — сначала по глобальному капу, затем по per-type `maxBody`. Превышение — `too_large` → 1009, а не `1002`: семантика «слишком большое» отличается от «битое».
- **Нет `seq` и `flags`.** TCP+TLS уже дают порядок, целостность и отсутствие дублей; magic в каждом кадре ловит десинк. `seq` был фундаментом ACK/WINDOW/resume, `flags` — носителем `ackRequested`/`compression`/`heartbeat`; все эти функции вырезаны, и поля остались бы мёртвыми. Вместе с ними убраны трекер, `bad_seq` и тесты на wrap.
- **`corr` в хедере нет.** `opId`/`eventId` живут в теле: ядро не разбирает семантику сообщений, и корреляция остаётся в одном месте — без риска рассинхрона «хедер vs тело».
- **20-байтовая раскладка из ветки `feat/channel-v2` отброшена.** v2 никогда не был в поле (на `main` только v1), поэтому контракт v2 определяется этим пакетом; `magic`/`version` остаются прежними.

Одно 8-битное пространство типов, две плоскости:

| диапазон    | сообщения                                                    | кто обрабатывает |
| ----------- | ------------------------------------------------------------ | ---------------- |
| `0x01–0x04` | `hello`, `welcome`, `attest`, `ready`                        | хост             |
| `0x10–0x12` | `op`, `result`, `error`                                      | хост             |
| `0x20–0x21` | `event`, `eventAck`                                          | хост             |
| `0x30–0x31` | `ping`, `pong`                                               | **ядро**         |
| `0x32–0x33` | `ack`, `window` — **reserved**, в v2 не реализуются          | —                |
| `0x40–0x41` | `drain`, `drainAck`                                          | хост             |
| `0x50–0x53` | `enroll`, `enrollResult`, `renew`, `certNext`                | хост             |
| `0x54`      | `rotate` — **reserved**, в v2 не реализуется                 | —                |
| `0x7F`      | `bye`                                                        | **ядро**         |
| `0x80–0xFF` | optional/experimental: неизвестный тип пропускается по длине | —                |

`0x00–0x7F` — critical: неизвестный тип → `unknown_type` → 1002.

- **Тело** обязательно для всех известных типов: нулевое тело → `bad_frame` (дефолтов у схем нет). Reserved-иды (`ack`/`window`/`rotate`) не имеют entry и приходят как unknown; unknown-типы из диапазона `0x80+` пропускаются по длине, не парсятся.
- **Kernel-plane тела** — тот же UTF-8 JSON: `ping {ts}`, `pong {ts, echo}`, `bye {code, reason, retryAfterMs?}`. `pong.ts` — собственные часы ответившего, `pong.echo` — `ts` пинга, на который отвечают: по нему отправитель сопоставляет ответ и может посчитать RTT по своим часам. Ядро парсит `bye` жёстко: `code` — из `WireCloseCode` (таблица валидных на проводе кодов живёт в `@muzzle/wire`; `TunnelCloseCode = WireCloseCode | 1006` определён в `types.ts`, и 1006 по проводу не ходит), `reason` — ≤ 1024 байт UTF-8, `retryAfterMs` — необязательное неотрицательное u32.
- **Маппинг ошибок в close-коды:** `bad_frame`, `bad_version`, `bad_schema`, `unknown_type` → **1002**; `too_large` → **1009**; переполнение inbound-очереди → **1009** (`inbound_overflow`).

### Модель сообщений (`@muzzle/wire`)

Все 18 классов сообщений наследуются от `WireMessageBase` и служат **единственным источником истины** для схемы, дискриминанта и метаданных реестра (`@WireMessage` + `messageFor` выводят `type`, `name`, `maxBody`, `validate` и `ctor` прямо из класса):

- **Конструирование через `WireMessageBase.build`:** `static build<T extends WireMessageBase>(this: new () => T, fields: MessageFields<T>): T` выполняет `Object.assign(new this(), fields)`, где `MessageFields<T> = Omit<T, "type">`. Никаких позиционных аргументов, конструкторов с параметрами или ручных списков полей — все обязательные, опциональные и вложенные поля выводятся из самого класса.
- **Литеральный `type`:** каждый класс объявляет `readonly type = MESSAGE_TYPE.X` без аннотации (без widening), что сохраняет narrowing union'а.
- **Симметрия с `decodeFrame`:** `decodeFrame` возвращает **инстансы классов** (`Object.assign(new entry.ctor(), value, { type: entry.type })`), симметрично `build`. `encodeWireMessage` проверяет лимит тела (`entry.maxBody`), но не гоняет полную schema-валидацию: поля уже типизированы, а `BYE.reason` ядро усекает до 1024 байт UTF-8 перед отправкой.

Примеры создания сообщений:

```ts
Hello.build({
  min: 1,
  max: 1,
  tenant,
  agentId,
  instanceId,
  bootId,
  nonce,
  resume: null,
  capabilities: [],
  clientTime,
});
Welcome.build({
  version: 1,
  sessionId,
  serverNonce,
  heartbeatMs,
  ackEvery,
  trustEpoch,
  resume: false,
  limits: { maxBody, maxInflight, opsPerWindow, windowMs, sendWindowBytes, eventWindow },
  capabilities: [],
  serverTime,
});
ErrorMessage.build({ opId: null, code: "auth_failed", message: "denied", retryable: false });
EventAck.build({ eventId: 42 });
```

`Hello.min`/`Hello.max` и `Welcome.version` — версия **ops-протокола**, а не wire. Клиент объявляет `min: 1, max: 1` (`clients/basic/src/channel/assemble.ts:47-49`, использование — `:178-179`), hub отвечает `version: 1` (`server/src/features/hub/ports-v2.ts:289`, значение — `EXCLAVE_PROTOCOL_VERSION = 1` в `server/src/features/vault/ops.ts:34`). `0x02` из хедера — версия **wire-формата** (`PROTOCOL_VERSION = 2`, `packages/wire/src/version.ts`): header, реестр типов и codec. Версии независимы: ops-версия едет в теле `Hello`/`Welcome`, wire-версия — в байте 4 хедера, и её смена ломает разбор кадра целиком. Не читай `0x02` как «ops v2».

### Нормативная матрица фаз и направлений (15 domain-сообщений)

Отдельная TS-таблица фаз (`phases.ts` / `phases.test.ts`) удалена: TS-таблица не является кросс-языковой спецификацией для будущих эксклавов на Go/Rust/Python. Нормативной спецификацией служит таблица ниже (заготовка для будущей language-agnostic JSON state machine, когда появятся другие языки). `ProtocolPhase` (`"handshaking" | "ready" | "draining"`) остаётся host-owned типом состояния соединения; enforcement — inline в хостах.

| `type`                   | `direction`   |    `handshaking`     | `ready` |     `draining`     |
| ------------------------ | ------------- | :------------------: | :-----: | :----------------: |
| `HELLO` (`0x01`)         | exclave → hub |        allow         |    —    |         —          |
| `WELCOME` (`0x02`)       | hub → exclave |        allow         |    —    |         —          |
| `ATTEST` (`0x03`)        | exclave → hub |        allow         |    —    |         —          |
| `READY` (`0x04`)         | hub → exclave |        allow         |    —    |         —          |
| `ENROLL` (`0x50`)        | exclave → hub |        allow         |    —    |         —          |
| `ENROLL_RESULT` (`0x51`) | hub → exclave |        allow         |    —    |         —          |
| `OP` (`0x10`)            | exclave → hub |          —           |  allow  | allow (tolerance*) |
| `RESULT` (`0x11`)        | hub → exclave |          —           |  allow  |       allow        |
| `ERROR` (`0x12`)         | hub → exclave | allow (`opId: null`) |  allow  |       allow        |
| `EVENT` (`0x20`)         | hub → exclave |          —           |  allow  |       allow        |
| `EVENT_ACK` (`0x21`)     | exclave → hub |          —           |  allow  |       allow        |
| `DRAIN` (`0x40`)         | hub → exclave |          —           |  allow  |       allow        |
| `DRAIN_ACK` (`0x41`)     | exclave → hub |          —           |    —    |       allow        |
| `RENEW` (`0x52`)         | exclave → hub |          —           |  allow  | allow (tolerance*) |
| `CERT_NEXT` (`0x53`)     | hub → exclave |          —           |  allow  |       allow        |

Примечания:

- **`DRAIN_ACK`** допустим **только в `draining`**; приход в `ready` — нарушение протокола (`1002`).
- **`OP` и `RENEW` в `draining` (tolerance\*):** допустимы на проводе из-за TCP-гонки с `DRAIN`; hub не закрывает соединение `1002`, а отвечает retryable `ERROR { code: "draining", retryable: true }`.
- **`ERROR`** допустим во всех фазах (`opId: null` в `handshaking` несёт причину отказа до `BYE`).
- **`EVENT`, `EVENT_ACK`, `RESULT`, `DRAIN`, `CERT_NEXT`** допустимы в `ready` и `draining`; **`ENROLL`, `ENROLL_RESULT`** — только в `handshaking`.
- **Kernel-plane (`PING`, `PONG`, `BYE`)** обрабатываются ядром до очереди и в матрицу не входят; **reserved (`ACK`, `WINDOW`, `ROTATE`)** отклоняются ядром как `unknown_type` (`1002`), а `0x80–0xFF` пропускаются по длине.

## Четыре entrypoint'а (B-lite)

| Entrypoint               | Файл             | Что отдаёт                                                                                                                         |
| ------------------------ | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `@muzzle/tunnel`         | `src/index.ts`   | типы и рантайм ядра (`createTunnel`, `Tunnel`, `WireMessage`, `TunnelHandle`, `TunnelCloseCode`, …)                                |
| `@muzzle/tunnel/exclave` | `src/exclave.ts` | `createExclaveSession`, `ExclaveSession`, `ExclaveSessionOptions`, `ExclaveDialer`, `ReconnectPolicy`                              |
| `@muzzle/tunnel/hub`     | `src/hub.ts`     | `createHubServer`, `HubServer`, `HubListener`, `HubAuthPort`, `HubOpsPort`, `HubNotifyPort`                                        |
| `@muzzle/tunnel/bun`     | `src/bun.ts`     | `createBunDialer`, `createBunListener`, `BunListener` — единственное место, знающее `Bun.connect`/`Bun.listen`; TLS/mTLS и pinning |

Root не импортирует Node/Bun и не тянет ни один хост: сборка клиента и сервера зависит только от того entrypoint'а, который ей нужен.

`@muzzle/tunnel/bun` реализует оба транспортных порта поверх plain TCP (Step 5a) и TLS/mTLS (Step 5b). Адаптер обязан буферизовать входящие байты до `attach(hooks)` (с верхним лимитом): `open`/`data` в Bun срабатывают раньше, чем хост построил `Tunnel`. `write` возвращает число принятых байт (Bun пишет частично), остаток копит kernel'ный writer и ждёт `drain`. Для TLS listener публикует `AcceptedSocket` из события `handshake`, а не `open`: только там доступен сертификат клиента. При включённой проверке (`rejectUnauthorized !== false`) любой `authorizationError`, включая «success + error» от Bun, — отказ; при `rejectUnauthorized: false` (ветка ENROLL с ещё неизвестным сертификатом) peer отдаётся хабу, и `resolvePeer` решает. Dialer принимает `pins` (sha256 hex) и `spkiPins` (RFC 7469); mismatch терминирует сокет и бросает `ExclavePinError`, который сессия превращает в `4402`.

`@muzzle/tunnel/hub` обслуживает **только** exclave TCP-канал: listener, auth/admit, слоты и hub-уведомления. Admin WS фронта живёт в хосте (`server/features/hub/transport-ws-admin.ts`) и не входит в этот пакет; `HubNotifyPort` — лишь уведомления hub (`onAdmitted`/`onEvicted`/`onClosed`), не admin-bus.

Ядро реализовано на Step 3: `index.ts` реэкспортирует и типы, и рантайм, `createTunnel` — обычная функция. Форма API не изменилась.

### Порты

| Порт            | Объявлен в  | Кто реализует               | Что скрывает                                                      |
| --------------- | ----------- | --------------------------- | ----------------------------------------------------------------- |
| `ExclaveDialer` | `./exclave` | `./bun` (Step 5a/5b), тесты | TCP connect, TLS, pin сертификата hub'а                           |
| `HubListener`   | `./hub`     | `./bun` (Step 5a/5b)        | accept, владение сокетом, mTLS-хендшейк                           |
| `HubAuthPort`   | `./hub`     | auth/hub-модули хоста       | fingerprint → `exclaveId`, решения `hello`/`attest`, enroll/renew |
| `HubOpsPort`    | `./hub`     | hub/ops                     | обработка `op`, ack событий, drain-ack                            |
| `HubNotifyPort` | `./hub`     | hub хоста                   | уведомления hub: `admitted` / `evicted` / `closed` (НЕ admin WS)  |

Каждый порт — единственная точка, где хост касается внешнего мира: заменить Bun на тестовый in-memory транспорт можно, не меняя ни kernel, ни хостовую логику.

## Публичный API

Сигнатуры здесь не дублируются — они живут в коде:

- **Ядро** — [`types.ts`](../../packages/tunnel/src/types.ts) и [`tunnel.ts`](../../packages/tunnel/src/tunnel.ts): `createTunnel`, `Tunnel`, `TunnelOptions`, `TunnelHandle`, `ByteSocket`, `SocketHooks`, `TunnelCloseCode`, `TunnelCloseInfo`, `TunnelState`.
- **Exclave-хост** — [`exclave.ts`](../../packages/tunnel/src/exclave.ts): `createExclaveSession`, `ExclaveSession` (включая `phase`), порты `ExclaveDialer` и `ReconnectPolicy`, `ExclavePinError`, `DEFAULT_RECONNECT_POLICY`.
- **Hub-хост** — [`hub.ts`](../../packages/tunnel/src/hub.ts): `createHubServer`, `HubServer` (включая `drain`), порты `HubListener`, `HubAuthPort`, `HubOpsPort`, `HubNotifyPort`.

Решения по форме API — только то, чего не видно из типов:

- **Наружу — шесть членов API:** `send`, `listen`, `state`, `close` — рабочие; `start` и `closed` — вспомогательные. Метода на операцию протокола нет: операция — тип сообщения, роль — у хоста.
- **У хостов ровно один протокольный метод — `HubServer.drain()`.** Остальное (включая `hello`/`welcome`/`attest`/`ready`, `renew`, ack'и) хост отправляет через `send` или автоматически внутри handshake/dispatch. `drain` существует потому, что только hub владеет фазой и таймером дедлайна.
- **Транспортный шов симметричен.** `HubListener` отдаёт `AcceptedSocket { socket, attach }`, `ExclaveDialer.dial(signal)` возвращает `ConnectedSocket { socket, attach }`. Хост создаёт `Tunnel`, вызывает `attach(hooks)` и только потом `tunnel.start()`; адаптер обязан не доставлять входящие байты до `attach` (буферизовать). Никакого relay в сессии нет.
- **`send(message)`, а не набор методов.** Отправитель — хост — знает, какое сообщение шлёт; kernel не должен иметь по методу на каждую операцию протокола. У exclave-хоста тип сужен до `ExclaveOutboundMessage` (направление проверяется компилятором, без runtime `isOutboundAllowed`), а runtime-гейт в `ExclaveSession.send()` — `state === "connected"`. `send` возвращает `boolean`, потому что «сокет уже мёртв / переполнен backlog» — единственное, что kernel может сообщить отправителю синхронно.
- **`listen()` — async iterator, а не колбэк.** Один потребитель, `for await`, естественное завершение при close, отсутствие `onMessage`-регистрации и гонки «данные пришли раньше, чем подписались». Второй одновременный потребитель — ошибка программиста.
- **Close-инфо — через `closed: Promise<TunnelCloseInfo>`.** Кто хочет узнать код и причину — ждёт промис; кто не хочет — не подписывается. Раньше это был `AbortSignal`, который нёс только «закрыто», без кода.
- **`state` — только транспорт.** Ни `handshaking`, ни `ready`, ни `draining` в ядре нет. Хост, которому нужна фаза, хранит её у себя.
- **`close()` с `opts.hard` вместо отдельного `hardClose`.** Один метод, два режима: `hard: true` — terminate без ожидания backlog и peer.

## Симметрия: что же различается

| Область                                                           | Где живёт                                                      |
| ----------------------------------------------------------------- | -------------------------------------------------------------- |
| codec / framing / atomic write / keepalive / close-policy         | shared (kernel), **идентично обеим сторонам**                  |
| `send` / `listen` / `state` / `close`                             | shared (kernel), **идентично обеим сторонам**                  |
| фаза протокола и inline-проверка сообщений                        | хосты                                                          |
| порядок handshake (кто инициирует, кто отвечает)                  | хосты                                                          |
| диспатч сообщений в операции/события/порты                        | хосты                                                          |
| dial / TLS pin / connectGen / reconnect / auto-renew              | exclave host (`@muzzle/tunnel/exclave`)                        |
| listen / fingerprint→exclaveId / auth / slot arbitration / notify | hub host (`@muzzle/tunnel/hub`)                                |
| TCP/TLS accept, mTLS-хендшейк, Telegram-адаптеры домена           | порты (`@muzzle/tunnel/bun` — Step 5a/5b)                      |
| admin WS фронта                                                   | хост (`server/features/hub/transport-ws-admin.ts`), вне пакета |

## Lifecycle (kernel, одно соединение)

```
idle → open → closing → closed
        │        │
        └────────┴── 1002 / 1009 / timeout ──→ closed (hard terminate)
```

`idle` — сокет установлен, `hooks` привязаны, `start()` ещё не позван; `open` — kernel запущен, байты ходят в обе стороны; `closing` — BYE ушёл или получен (graceful) либо начат terminate; `closed` — терминальный. `closed`-промис резолвится ровно один раз — на переходе в `closed`, вместе с ним фиксируется `TunnelCloseInfo`.

`start()` существует ради устранения гонки старта: фабрика не отправляет ни одного байта и не заводит таймеров, пока хост не привязал `hooks` к сокету. Туннель одноразовый — после `closed` он не переиспользуется: новая попытка соединения — новый `Tunnel` (на exclave это делает сессия, на hub — accept).

### Inbound async iterator

- **Single consumer.** `listen()` возвращает поток ровно на одного читателя; второй одновременный потребитель — ошибка программиста.
- **Завершение.** Итерация заканчивается, когда туннель уходит в `closed` — не бросая исключение на нормальное закрытие; код и причина доступны через `closed`.
- **Bounded queue — инвариант.** Входящий буфер ограничен **kernel-опцией** `TunnelOptions.inboundQueueBytes` (дефолт ~8 MiB). Лимиты из `welcome` сюда не доходят: ядро не парсит `welcome`, и `maxInflight` — политика хоста, а не размер буфера. Медленный потребитель не должен раздувать память: заполнение очереди сверх лимита — `close(1009, "inbound_overflow", { hard: true })`.
- **`welcome.limits.maxBody` рекламируется честно.** Body cap у `Op`/`OpResult` на проводе — 128 KiB (`OP_FRAME_MAX_BYTES` в `@muzzle/wire`): codec не примет больше, независимо от любого заявленного лимита. Серверный хост поэтому клампит `MUZZLE_OPS_FRAME_BYTES` до проводного капa в welcome (единоразовый `console.warn` при создании портов); значения ниже капa рекламируются клиенту как есть.
- **Риск, который принимаем.** Хост, который забудет читать `listen()`, получит 1009 через один dead-window вместо неограниченного роста памяти. Это осознанный обмен: ясный отказ вместо OOM. На Step 6 тест обязан покрывать этот путь.

## Dispatch policy (hosts)

Ядро отдаёт сообщения по одному и не решает за хоста, сколько обработчиков может идти одновременно. Политика должна быть выбрана явно:

- **`op` — очередь + отдельный dispatcher под `maxInflight`** (из `welcome.limits`). Read loop не ждёт слота: он кладёт `op` в очередь и продолжает читать, поэтому `eventAck`/`drainAck`/`renew` не стоят за тяжёлым обработчиком. Очередь ограничена `maxQueuedOps` (default `max(16, maxInflight × 4)`); переполнение — retryable `error { code: "overloaded" }`, а не рост памяти. Ответы коррелируются по `opId`; порядок ответов не гарантируется.
- **`eventAck`, `drain`, `drainAck` — инлайн.** Это дешёвые обновления состояния; они не должны стоять в очереди за тяжёлым `op` (для sudo `event.revoke` обязан срабатывать сразу).
- **`bye`, `ping`, `pong` — ядро, до очереди.** Keepalive и закрытие не блокируются доменом никогда.

Почему не `await handleOp` в цикле: это даёт head-of-line blocking внутри одного туннеля — тяжёлый запрос задерживает следующие `op` и события того же эксклава. Spawn + лимит убирает HOL, сохраняя ограничение на конкурентность и память. Флот при этом не блокируется в любом случае: у каждого туннеля свой цикл, и медленный эксклав влияет только на себя.

## Exclave session lifecycle

```
idle → connecting → connected → backoff → connecting → …
         │             │           │
         └─────────────┴───────────┴──→ stopped  (stop(), policy → null)
```

- `connecting` — сессия вызвала `dialer.dial`; `connectGen` уже увеличен, `currentTunnel` ещё `null`.
- `connected` — handshake дошёл до `ready`; фаер `onConnected(tunnel, ready, gen)`; запускается auto-renew, если `shouldRenew(ready)`.
- `backoff` — туннель закрылся; `onDisconnected(info, gen)`, затем `reconnect.nextDelayMs(attempt, info)`. `null` — реконнект запрещён, переход в `stopped`.
- `stopped` — сессия больше не поднимается; `stop()` идемпотентен.
- Терминальность `4401`/`4402`/`4403` решает **политика**, а не сессия: `DEFAULT_RECONNECT_POLICY` возвращает на них `null`, но хост может, например, переподключиться после смены pin'а. Политики нет — реконнекта нет.
- `4409 session_conflict` несёт `retryAfterMs` структурно в `BYE`; v1-парсинга `stale_ms` из текста причины на клиенте больше нет.
- Плановый `BYE` от сервера (`1001`) честно переводит сессию в `backoff`, а все pending ops reject'ятся — маскировки через `deferredRetry`/`gracefulPeer` нет.
- Cleanup выполняется после того, как read loop дочитал очередь: финальный `error`/`enrollResult` доходит до handler'а **до** `onDisconnected`, и попытки не накладываются друг на друга.
- auto-renew живёт внутри одной попытки: `send(renew)` на текущем туннеле, `onCertNext` сохраняет следующий сертификат, новое соединение не открывается. Default-задержка — половина остатка до `ready.expiresAt` (верхняя граница — 32-битный таймер), один renew на попытку.

## Hub slot arbitration

1. `listener.listen(onAccepted)` → `accepted.attach(hooks)`;
2. `auth.resolvePeer(peer)` → `exclaveId`; отказ — close до создания туннеля (zero-state). `exclaveId: null` означает «сертификат ещё неизвестен»: такое соединение обслуживает только `ENROLL` (при наличии `onEnroll`), иначе terminate до `createTunnel`;
3. `createTunnel({ socket, … })` → `tunnel.start()` → цикл `for await` на туннеле → `auth.onHello(exclaveId, hello, tunnel)` / `auth.onAttest`: `onHello` получает `tunnel` и генерирует `sessionId` один раз — этот же `sessionId` уходит в `WELCOME`, пишется в строку `sessions` и используется в `op_logs`;
4. `admit()`: если для `exclaveId` нет живого туннеля — запись в `tunnels`, `notify.onAdmitted`; если есть — `slotPolicy`:
   - `"evict-old"` — старый `close(4410, "superseded")`, `notify.onEvicted(old, new)`, новый admitted;
   - `"reject-new"` — новый `close(4409, …)` с `retryAfterMs`, живой туннель не трогается.
5. **Presence / liveness:** kernel `ping`/`pong` по-прежнему наружу не торчат; v2-адаптер на heartbeat-тике обновляет `sessions.last_heartbeat_at` (и in-memory presence) по активности туннеля без app-level `op`; `exclaves.last_seen_at` пишется на `resolvePeer`/`onAttest`, а API мерджит in-memory присутствие.
6. `tunnel.closed` резолвится — удаление из `tunnels` (только если это всё ещё admitted-туннель этого exclave) и `notify.onClosed`. Отклонённый handshake до `admit()` не попадает ни в `tunnels`, ни в eviction, ни в уведомления.
7. **Graceful shutdown / `drain(exclaveId, …)`:** транспорт шлёт `DRAIN` (переводя туннель в `draining`), ждёт закрытия туннелей или истечения 5s deadline, и затем вызывает `close(1001, "server_shutdown")`. После `DRAIN_ACK` туннель закрывается `1000 "drained"` только когда его собственные `inflight` и очередь op пусты; пир видит `1000 "drained"`, но в строке сессии `closeReasonFor` фиксирует `server_shutdown`. Если ack не пришёл до `deadlineMs` — hard close.

## Adoption plan (Step 6 завершён)

**Cutover без dual-mode:** v1-транспорт удалён полностью — нет feature-флага и второго порта; деплой — один атомарный cutover server + clients. `contract-bench` говорит на нативном v2.

**Удалено / поглощено kernel'ом:**

- `@muzzle/protocol/frame`, `clients/basic/src/channel/{socket,heartbeat,wire,state}.ts` — заменены на `@muzzle/wire` + `@muzzle/tunnel`;
- `clients/basic/src/channel/heartbeat.ts` и ручной `FrameParser` — keepalive и framing в kernel (`deadWindowMs`); серверный `heartbeat.ts` остаётся для admin WS и stale-sweep, exclave-таймер теперь kernel;
- `BoundedSocketWriter` — atomic write + graceful FIN в writer'е kernel'а.

**Остаётся доменом:**

- identity (сертификаты, пины, fingerprint), close-reason семантика домена, reconnect/backoff, session state, фаза протокола, hub-модули хоста, admin WS (`server/features/hub/transport-ws-admin.ts`).

**Заменено хостами (и YAGNI-упрощения фасада):**

- `clients/basic/src/channel/assemble.ts` → сборка `createExclaveSession` + `createBunDialer`; клиентский фасад не экспонирует `onEvent`/`onDrain` (в `@muzzle/tunnel/exclave` они остаются как библиотечная поверхность), не читает `opsPerWindow`/`windowMs` и не имеет `hasSecretsProtocol`;
- `server/src/features/hub/transport-tcp-exclave.ts` + `ports-v2.ts` → `createHubServer` (`createBunListener` + `HubAuthPort` + `HubOpsPort` + `HubNotifyPort`);
- `enroll`/`renew`/`EVENT` в `@muzzle/tunnel` и placeholder-поля в `@muzzle/wire` сохранены как библиотечная поверхность под будущие фичи (sudo, онлайн-ротация).

## Sudo hooks (wire-only, сервером не реализованы)

**Статус на `main@6ba1e13`: это reserve на проводе и в дизайне, а не работающая функциональность.** Kernel и хосты держат точки расширения, но сервер их не исполняет — раздел читается как перечень заготовок, а не как описание фичи.

- `attest.posture` — поле в `Attest` (`packages/wire/src/messages/handshake.ts:170-171`); hub его не читает: `onAttest` разбирает только `attest.pins` (`server/src/features/hub/ports-v2.ts:310-318`).
- `ready.sudoEnabled` — поле в `Ready` (`packages/wire/src/messages/handshake.ts:188-189`), но hub всегда шлёт `false` (`server/src/features/hub/ports-v2.ts:324`).
- `event sudo.decision` / `event sudo.revoke` + `eventAck` — `send({ type: "event", … })` / `send({ type: "eventAck", … })` (exclave — `onEvent`, hub — `HubOpsPort.onEventAck`). Но `onEventAck` в сервере не подключён (`server/src/features/hub/ports-v2.ts:395`, «intentionally absent»), `Event.build` в `server/src` не вызывается вовсе — hub не умеет отправить ни одного event-сообщения; клиентский фасад тоже не экспонирует `onEvent` (handlers в `clients/basic/src/channel/assemble.ts:199` — только `onStateChange`/`onWelcome`/`onReady`/`onDisconnected`/`onResult`/`onOpError`).
- `op sudo.request` / `op sudo.report` — таких методов нет: `OPS_METHOD_NAMES` — только `secrets.list`/`secrets.get`/`secrets.inject` (`packages/protocol/src/vocabulary.ts:45`).

**План, а не реализация:** `docs/design/sudo-gate.md` — дизайн-план sudo (event-plane, posture, grant в `OpResult`), он не описывает текущее состояние кода. Ни одна строка выше не означает, что сервер уже это умеет.

## Prior art

- hashicorp/yamux, xtaci/smux — shared kernel + роли, мультиплексирование поверх одного stream;
- snapview/tungstenite-rs — shared kernel с `Role`, close semantics поверх WebSocket;
- uNetworking/uWebSockets, websockets/ws — одна форма соединения на обе стороны, backpressure и close-vs-terminate (graceful FIN нельзя рвать partial write);
- grpc-go `Transport` vs `ClientConn`/`Server`, tonic `transport` vs `channel`/`server` — именно B-lite: одно соединение в ядре, реконнект и accept — в хостах;
- Go `net/http` `Conn` vs `Server`, ws `WebSocket` vs `WebSocketServer` — per-connection core и listener/hub как разные слои;
- tokio::io::duplex, Go `net.Pipe` — DI byte-socket, на чём строится тестовый in-memory socket;
- Web Streams `ReadableStream` (single consumer, backpressure, закрытие) — образец для `listen()` как async iterator с bounded queue;
- RFC 6455 (коды 4000–4999 для приложений, 1009 для переполнения); RFC 4253 (seq в SSH нужен для MAC — у нас эту роль выполняет TLS).

## Пять обязательных правок

**(a) Таймауты: kernel и хост.** `closeTimeoutMs` (дефолт 3–5s) и `deadWindowMs` — таймауты kernel'а (`TunnelTimingOptions`), он их и режет; там же `heartbeatMs` и `inboundQueueBytes` (kernel-опции), которые оба хоста пробрасывают в `createTunnel`. Серверный транспорт пробрасывает `deadWindowMs = sessionTimeoutMs` (`MUZZLE_SESSION_TIMEOUT_MS`), чтобы kernel не резал молчащий туннель своим 45s дефолтом; pre-TLS handshake на стороне listener'а ограничен `preTlsTimeoutMs` (дефолт 10s, `@muzzle/tunnel/bun`). `handshakeTimeoutMs` (дефолт 5–10s) — **host-owned** и покрывает **всю попытку**, включая dial: kernel не знает фазу `ready`, поэтому дедлайн держит хост (`ExclaveSession`, `HubServer`) и по истечении сам зовёт `tunnel.close(...)`; сессия дополнительно abort'ит висящий dial и не принимает его поздний результат.

**(b) Partial-write инвариант.** Текущий недописанный буфер хранится отдельно от очереди целых кадров. `close()` ставит BYE **после** текущего недописанного кадра (и может отменять ещё не начатые app-кадры из очереди), затем FIN дожидается drain'а backlog'а. BYE никогда не вклинивается внутрь частично записанного кадра.

**(c) Control-кадр поверх backlog.** Если в backlog нет места под BYE, ядро не ждёт `closeTimeoutMs`, а немедленно terminates: обещание «BYE уйдёт» не должно превращаться в пятисекундное зависание.

**(d) Фазы и inline-enforcement — в хостах, не в туннеле.** `ProtocolPhase` (`handshaking` / `ready` / `draining`) — host-owned тип состояния соединения (переносится в `types.ts`); отдельной TS-таблицы фаз нет. Каждый хост проверяет фазу inline в своём `switch`: каждый `case` проверяет допустимую фазу, нарушение или `default` закрывает соединение `1002` силами хоста, а порядок handshake остаётся на флагах хоста (`handshakeStep`/`welcomeSent`/`enrollOnly`). Нормативная матрица сообщений живёт в этом документе. `@muzzle/wire` и kernel остаются phase-blind (kernel по-прежнему отклоняет битые кадры кодом `1002`, не судя о смысле сообщения).

**(e) Тестовый in-memory ByteSocket.** Должен доставлять данные **асинхронно** (через microtask/queue, а не синхронно внутри `write`) и иметь настраиваемый `maxWindowBytes` (сколько байт может принять буфер; сверх того `write` возвращает partial/false). Фиксируем это в дизайне и типах сейчас, реализация — на шаге тестов.
