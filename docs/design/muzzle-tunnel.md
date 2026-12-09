# @muzzle/tunnel — дизайн shared-транспортного kernel'а «эксклав ↔ hub»

Step 0: дизайн-документ и публичные типы (`packages/tunnel`). Step 0.1 зафиксировал границы варианта **B-lite**: kernel остаётся чистым per-connection транспортом, а сессия и listener/hub выносятся в два отдельных entrypoint'а. Step 0.2 переименовал entrypoint'ы в доменные имена: **`/exclave`** (клиентская сторона) и **`/hub`** (серверная сторона exclave-канала). **Step 0.3 делает туннель симметричным**: один тип `Tunnel` на обе стороны, операции — типы сообщений, роль знает хост. «Hub» здесь — только hub-side exclave TCP-канала; admin WS фронта — забота хоста и этому пакету неизвестен. Домен подключается через порты. Рантайм-логики здесь нет — codec появился на Step 1 (`@muzzle/wire`), ядро и хосты — Step 3–4, Bun-адаптеры — Step 5.

## Вердикт

Вводим `@muzzle/tunnel` как kernel одного соединения: framing, atomic write, keepalive, close-policy. Kernel не знает ни домена (identity, сессии, hub), ни рантайма (Bun, SQLite, admin-bus), ни exclaveId, ни reconnect, ни слотов, **ни того, на какой стороне он работает**.

### Главный инвариант: одна форма для обеих сторон

**Один `Tunnel`, обе стороны идентичны, как WebSocket. Операции — это типы сообщений, а не методы. Роль — у хоста, не у туннеля.**

Из этого следуют три жёстких правила:

1. **Нет `role` и нет двух фабрик.** `Tunnel` не имеет поля `role`, нет `ExclaveTunnel`/`HubTunnel`, нет `createExclaveTunnel`/`createHubTunnel`. Есть один `createTunnel(options)`, одинаковый для обеих сторон.
2. **Нет `sendOp`/`sendResult`/`sendEvent`/`sendDrainAck`.** Наружу торчит один `send(message: WireMessage)`: `op`, `result`, `error`, `event`, `eventAck`, `drain`, `drainAck`, `enroll`, `renew`, `certNext`, `hello`, `welcome`, `attest`, `ready` — всё это сообщения одного union-типа. Kernel не разбирает их семантику: он их кодирует, кадрирует и доставляет.
3. **Протокольной фазы в туннеле нет.** `TunnelState` — только транспортное состояние (`idle`/`open`/`closing`/`closed`). Фазы `handshaking`/`ready`/`draining`, порядок `hello → welcome → attest → ready` и whitelist допустимых сообщений по фазе живут в хостах: `ExclaveSession` (инициатор handshake) и `HubServer` (ответчик + admit).

Практический выигрыш: kernel нельзя «перепутать стороной», одна реализация и один набор тестов на framing/keepalive/close, а любая доменная асимметрия видна там, где ей место — в двух хостах.

Поверх kernel'а — два независимых entrypoint'а, каждый со своим хостом:

- **`@muzzle/tunnel/exclave`** — `createExclaveSession(...)`. Эксклав-сессия владеет dial, TLS pin, `connectGen`, reconnect/backoff и auto-renew, создаёт **новый** `Tunnel` на каждую попытку соединения, запускает `for await (const msg of tunnel.listen())` и диспатчит сообщения в типизированные хендлеры. Bun не знает: dial идёт через порт `ExclaveDialer`.
- **`@muzzle/tunnel/hub`** — `createHubServer(...)`. Hub-side exclave listener владеет `listen` (через порт `HubListener`), mTLS-auth (через `HubAuthPort`), реестром `Map<ExclaveId, Tunnel>`, slot arbitration (≤1 admitted на exclave) и hub-уведомлениями (через `HubNotifyPort`); на каждый accept создаёт `Tunnel`, читает его через `for await` и диспатчит сообщения в порты. **Обслуживает ТОЛЬКО exclave TCP-канал** — admin WS остаётся в хосте (`server/features/hub/transport-ws-admin.ts`); `HubNotifyPort` лишь уведомляет hub. Bun/SQLite/admin-bus не знает: всё внешнее — порты.

Bun-адаптеры (`@muzzle/tunnel/bun`) — Step 5. На Step 0 объявлены только порты.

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

| Обязанность                                                            | Где                                                          |
| ---------------------------------------------------------------------- | ------------------------------------------------------------ |
| framing, encode/decode сообщения                                       | kernel (поверх `@muzzle/wire`)                               |
| atomic write: partial-write, backlog, BYE поверх backlog               | kernel                                                       |
| keepalive: ping/pong (`ack`/`window` — reserved), `deadWindowMs`       | kernel — **наружу не торчит**                                |
| таймауты `closeTimeoutMs` / `deadWindowMs`                             | kernel                                                       |
| таймаут `handshakeTimeoutMs`                                           | **хост** (kernel не знает фазу)                              |
| транспортное состояние `idle/open/closing/closed`                      | kernel                                                       |
| фаза протокола `handshaking/ready/draining`                            | **хост**                                                     |
| порядок `hello → welcome → attest → ready`                             | **хост** (`ExclaveSession` инициирует, `HubServer` отвечает) |
| whitelist сообщений по фазе                                            | **хост**, таблицы — в `@muzzle/wire` (Step 2)                |
| диспатч сообщений в операции/события/порты                             | **хост**                                                     |
| dial / TLS pin / connectGen / reconnect / auto-renew                   | exclave host                                                 |
| listen / fingerprint→exclaveId / auth / slot arbitration / уведомления | hub host                                                     |

Kernel гарантирует ровно три вещи: **framing**, **atomic write** и **keepalive/close**. Всё, что говорит о смысле сообщения, — в хостах.

## Wire-контракт v2 (kernel view)

Полный реестр и схемы тел — `@muzzle/wire` (Step 1); фазовые таблицы — Step 2. Здесь только то, что ядро обязано знать, чтобы фреймить и не путать плоскости.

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

- **Пустое тело** легально только для `ping`/`pong` (дефолты) и для reserved `ack`/`window`, если их когда-нибудь включат. `bye` требует `{code, reason}`, у domain-сообщений тело обязательно.
- **Kernel-plane тела** — тот же UTF-8 JSON: `ping {ts}`, `pong {ts, echo?}`, `bye {code, reason, retryAfterMs?}`. Ядро парсит `bye` жёстко: `code` — из `WireCloseCode` (таблица валидных на проводе кодов живёт в `@muzzle/wire`; `TunnelCloseCode = WireCloseCode | 1006` появляется на Step 3, и 1006 по проводу не ходит), `reason` — ≤ 1024 байт UTF-8, `retryAfterMs` — необязательное неотрицательное u32.
- **Маппинг ошибок в close-коды:** `bad_frame`, `bad_version`, `bad_schema`, `unknown_type` → **1002**; `too_large`, `slow_consumer` → **1009**; переполнение inbound-очереди → **1009** (`inbound_overflow`).

## Три entrypoint'а (B-lite)

| Entrypoint               | Файл             | Что отдаёт                                                                                            |
| ------------------------ | ---------------- | ----------------------------------------------------------------------------------------------------- |
| `@muzzle/tunnel`         | `src/index.ts`   | типы и рантайм ядра (`createTunnel`, `Tunnel`, `WireMessage`, `TunnelHandle`, `TunnelCloseCode`, …)   |
| `@muzzle/tunnel/exclave` | `src/exclave.ts` | `createExclaveSession`, `ExclaveSession`, `ExclaveSessionOptions`, `ExclaveDialer`, `ReconnectPolicy` |
| `@muzzle/tunnel/hub`     | `src/hub.ts`     | `createHubServer`, `HubServer`, `HubListener`, `HubAuthPort`, `HubOpsPort`, `HubNotifyPort`           |

Root не импортирует Node/Bun и не тянет ни один хост: сборка клиента и сервера зависит только от того entrypoint'а, который ей нужен.

`@muzzle/tunnel/hub` обслуживает **только** exclave TCP-канал: listener, auth/admit, слоты и hub-уведомления. Admin WS фронта живёт в хосте (`server/features/hub/transport-ws-admin.ts`) и не входит в этот пакет; `HubNotifyPort` — лишь уведомления hub (`onAdmitted`/`onEvicted`/`onClosed`), не admin-bus.

Ядро реализовано на Step 3: `index.ts` реэкспортирует и типы, и рантайм, `createTunnel` — обычная функция. Форма API не изменилась.

### Порты

| Порт            | Объявлен в  | Кто реализует                     | Что скрывает                                                      |
| --------------- | ----------- | --------------------------------- | ----------------------------------------------------------------- |
| `ExclaveDialer` | `./exclave` | Bun-адаптер (Step 5), тесты       | TCP connect, TLS, pin сертификата hub'а                           |
| `HubListener`   | `./hub`     | Bun-адаптер `Bun.listen` (Step 5) | accept, владение сокетом, mTLS-хендшейк                           |
| `HubAuthPort`   | `./hub`     | auth/hub-модули хоста             | fingerprint → `exclaveId`, решения `hello`/`attest`, enroll/renew |
| `HubOpsPort`    | `./hub`     | hub/ops                           | обработка `op`, ack событий, drain-ack                            |
| `HubNotifyPort` | `./hub`     | hub хоста                         | уведомления hub: `admitted` / `evicted` / `closed` (НЕ admin WS)  |

Каждый порт — единственная точка, где хост касается внешнего мира: заменить Bun на тестовый in-memory транспорт можно, не меняя ни kernel, ни хостовую логику.

## Публичный API

Полные сигнатуры — в `packages/tunnel/src/types.ts`, `tunnel.ts`, `exclave.ts`, `hub.ts`.

### Kernel — `@muzzle/tunnel`

Наружу — пять членов. `send`, `listen`, `state`, `close` — рабочие; `start` и `closed` — вспомогательные.

```ts
interface ByteSocket {
  write(chunk: Uint8Array): number | boolean;
  end(): void;
  terminate(): void;
}
interface SocketHooks {
  onData(chunk: Uint8Array): void;
  onDrain(): void;
  onClose(hadError: boolean): void;
  onError(err: Error): void;
}

type TunnelCloseCode =
  | 1000
  | 1001
  | 1002
  | 1006
  | 1009
  | 1011
  | 4401
  | 4402
  | 4403
  | 4408
  | 4409
  | 4410;

// только транспорт: фазы протокола здесь нет
type TunnelState = "idle" | "open" | "closing" | "closed";

interface Tunnel {
  readonly state: TunnelState;
  /** Резолвится ровно один раз, на терминальном переходе в "closed". */
  readonly closed: Promise<TunnelCloseInfo>;
  /** Запускает kernel — после того, как хост привязал `hooks` к сокету. */
  start(): void;
  /** Кодирует одно сообщение и пишет его атомарно; false — сокета нет или переполнен backlog. */
  send(message: WireMessage): boolean;
  /** Single-consumer поток декодированных сообщений; завершается при закрытии туннеля. */
  listen(): AsyncIterable<WireMessage>;
  /** По умолчанию graceful (BYE + FIN после backlog); `opts.hard` — немедленный terminate. */
  close(
    code: TunnelCloseCode,
    reason: string,
    opts?: { hard?: boolean; retryAfterMs?: number },
  ): void;
}

interface TunnelOptions extends TunnelTimingOptions {
  socket: ByteSocket;
  writer?: WriterOptions;
  /** Интервал ping; kernel-owned, не из `welcome`. Дефолт 15s. */
  heartbeatMs?: number;
  /** Кап входящей очереди; kernel-owned, не из `welcome`. Дефолт ~8 MiB. */
  inboundQueueBytes?: number;
}
interface TunnelTimingOptions {
  closeTimeoutMs?: number;
  deadWindowMs?: number;
}

/** Фабрика возвращает хендл: сначала `attach(hooks)`, затем `tunnel.start()`. */
interface TunnelHandle {
  readonly tunnel: Tunnel;
  readonly hooks: SocketHooks;
}
declare function createTunnel(options: TunnelOptions): TunnelHandle;
```

Решения по форме API:

- **`send(message)`, а не набор методов.** Отправитель — хост — знает, какое сообщение шлёт; kernel не должен иметь по методу на каждую операцию протокола. `send` возвращает `boolean`, потому что «сокет уже мёртв / переполнен backlog» — единственное, что kernel может сообщить отправителю синхронно.
- **`listen()` — async iterator, а не колбэк.** Один потребитель, `for await`, естественное завершение при close, отсутствие `onMessage`-регистрации и гонки «данные пришли раньше, чем подписались». Второй одновременный потребитель — ошибка программиста.
- **Close-инфо — через `closed: Promise<TunnelCloseInfo>`.** Кто хочет узнать код и причину — ждёт промис; кто не хочет — не подписывается. Раньше это был `AbortSignal`, который нёс только «закрыто», без кода.
- **`state` — только транспорт.** Ни `handshaking`, ни `ready`, ни `draining` в ядре нет. Хост, которому нужна фаза, хранит её у себя.
- **`close()` с `opts.hard` вместо отдельного `hardClose`.** Один метод, два режима: `hard: true` — terminate без ожидания backlog и peer.

### Exclave session — `@muzzle/tunnel/exclave`

```ts
interface ExclaveDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
}
interface ReconnectPolicy {
  /** ms до следующей попытки, либо null — реконнект запрещён (например, 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

interface ExclaveSession {
  readonly state: "idle" | "connecting" | "connected" | "backoff" | "stopped";
  readonly connectGen: number;
  readonly currentTunnel: Tunnel | null;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  /** Шлёт одно сообщение на текущем туннеле; false — живого туннеля нет. */
  send(message: WireMessage): boolean;
}
declare function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession;
```

`ExclaveSessionOptions` несёт `dialer`, `buildHello`, `buildAttest(welcome)`, опциональные `enroll`, `reconnect`, `autoRenew` (`shouldRenew(ready)` / `buildRenew` / `onCertNext`), `handshakeTimeoutMs` (host-owned) + таймауты ядра (`TunnelTimingOptions`: `closeTimeoutMs`, `deadWindowMs`), `writer` и `handlers`. Хендлеры — `onStateChange`, `onWelcome(welcome, gen)`, `onReady(ready, gen)`, `onConnected(tunnel, ready, gen)`, `onDisconnected(info, gen)`, `onResult`, `onOpError`, `onEvent`, `onDrain`, `onEnrollResult`; `gen` — `connectGen` на момент события, чтобы хост мог отбросить события устаревшей попытки.

`ExclaveSession` — инициатор handshake и владелец фазы на клиентской стороне. Порядок попытки: `dialer.dial(hooks, signal)` → сокет установлен → `createTunnel({ socket, … })` → `attach(handle.hooks)` → `tunnel.start()` → `send(hello)` → пришёл `welcome` → `onWelcome` → `send(buildAttest(welcome))` → пришёл `ready` → `onReady`, `onConnected`, при `shouldRenew(ready)` включается auto-renew. Сообщение вне ожидаемой фазы — закрытие с 1002 силами сессии, не kernel'а.

Имя `ExclaveSession` намеренно совпадает с фасадом `clients/basic/src/exclave/session.ts` — на adoption хост будет ре-экспортировать этот тип оттуда.

### Hub — `@muzzle/tunnel/hub`

Обслуживает **только** exclave TCP-канал; admin WS фронта остаётся в хосте (`server/features/hub/transport-ws-admin.ts`).

```ts
type ExclaveId = string;
interface PeerIdentity {
  fingerprint: string;
  remoteAddress?: string;
}
interface AcceptedSocket {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}
interface HubListener {
  listen(onAccepted: (accepted: AcceptedSocket) => void): Promise<{ close(): Promise<void> }>;
}

interface HubServer {
  readonly tunnels: ReadonlyMap<ExclaveId, Tunnel>;
  getTunnel(exclaveId: ExclaveId): Tunnel | undefined;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}
declare function createHubServer(options: HubServerOptions): HubServer;
```

`HubServerOptions`: `listener`, `auth: HubAuthPort`, `ops: HubOpsPort`, опциональные `notify: HubNotifyPort`, `slotPolicy` (`"evict-old"` по умолчанию | `"reject-new"`), `handshakeTimeoutMs` (host-owned) + таймауты ядра (`TunnelTimingOptions`), `writer`. `HubAuthPort` — `resolvePeer`, `onHello`, `onAttest` и опциональные `onEnroll` / `onRenew`; решения асинхронные по контракту (auth и admit могут ходить в БД или по сети). `HubOpsPort` — `onOp(exclaveId, tunnel, op)`, опциональные `onEventAck` / `onDrainAck`; `HubNotifyPort` — опциональные `onAdmitted` / `onEvicted` / `onClosed` (уведомления hub, не admin WS).

`HubServer` — ответчик handshake и владелец фазы на серверной стороне: `hello` → `auth.onHello` → `send(welcome)` (или отказ), `attest` → `auth.onAttest` → `admit()` → `send(ready)`. На каждый принятый туннель — свой цикл `for await (const msg of tunnel.listen())`, диспатч по типу сообщения в порты.

Wire-сообщения (`HelloMessage`, `WelcomeMessage`, `AttestMessage`, `ReadyMessage`, `OpMessage`, `ResultMessage`, `ErrorMessage`, `EventMessage`, `EventAckMessage`, `DrainMessage`, `DrainAckMessage`, `EnrollMessage`, `EnrollResultMessage`, `RenewMessage`, `CertNextMessage`) на Step 0 объявлены локальными placeholder-типами в `types.ts` с пометкой `// step 3: replace with the real type from @muzzle/wire` и собраны в union `WireMessage`; дискриминант — поле `type`, он же `WireMessageType` для whitelist'ов хостов. Реальные типы уже живут в `@muzzle/wire` (Step 1); `types.ts` переключится на них в Step 3, когда kernel начнёт зависеть от кодека.

## Симметрия: что же различается

| Область                                                           | Где живёт                                                      |
| ----------------------------------------------------------------- | -------------------------------------------------------------- |
| codec / framing / atomic write / keepalive / close-policy         | shared (kernel), **идентично обеим сторонам**                  |
| `send` / `listen` / `state` / `close`                             | shared (kernel), **идентично обеим сторонам**                  |
| фаза протокола и whitelist сообщений                              | хосты                                                          |
| порядок handshake (кто инициирует, кто отвечает)                  | хосты                                                          |
| диспатч сообщений в операции/события/порты                        | хосты                                                          |
| dial / TLS pin / connectGen / reconnect / auto-renew              | exclave host (`@muzzle/tunnel/exclave`)                        |
| listen / fingerprint→exclaveId / auth / slot arbitration / notify | hub host (`@muzzle/tunnel/hub`)                                |
| TCP/TLS accept, mTLS-хендшейк, Telegram-адаптеры домена           | порты (Bun-адаптеры — Step 5)                                  |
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
- **Bounded queue — инвариант.** Входящий буфер ограничен **kernel-опцией** `TunnelOptions.inboundQueueBytes` (дефолт ~8 MiB). `TunnelLimits` из `welcome` сюда не доходит: ядро не парсит `welcome`, и `maxInflight` — политика хоста, а не размер буфера. Медленный потребитель не должен раздувать память: заполнение очереди сверх лимита — `close(1009, "inbound_overflow", { hard: true })`.
- **Риск, который принимаем.** Хост, который забудет читать `listen()`, получит 1009 через один dead-window вместо неограниченного роста памяти. Это осознанный обмен: ясный отказ вместо OOM. На Step 6 тест обязан покрывать этот путь.

## Dispatch policy (hosts)

Ядро отдаёт сообщения по одному и не решает за хоста, сколько обработчиков может идти одновременно. Политика должна быть выбрана явно:

- **`op` — spawn без await, с учётом в `maxInflight`** (из `welcome.limits`). При достижении лимита цикл ждёт завершения одного обработчика, прежде чем взять следующее сообщение. Ответы коррелируются по `opId`; порядок ответов не гарантируется.
- **`eventAck`, `drain`, `drainAck` — инлайн.** Это дешёвые обновления состояния; они не должны стоять в очереди за тяжёлым `op` (для sudo `event.revoke` обязан срабатывать сразу).
- **`bye`, `ping`, `pong` — ядро, до очереди.** Keepalive и закрытие не блокируются доменом никогда.

Почему не `await handleOp` в цикле: это даёт head-of-line blocking внутри одного туннеля — тяжёлый запрос задерживает следующие `op` и события того же эксклава. Spawn + лимит убирает HOL, сохраняя ограничение на конкурентность и память. Флот при этом не блокируется в любом случае: у каждого туннеля свой цикл, и медленный эксклав влияет только на себя.

## Exclave session lifecycle

```
idle → connecting → connected → backoff → connecting → …
         │             │           │
         └─────────────┴───────────┴──→ stopped  (stop(), 4401/4402/4403, policy → null)
```

- `connecting` — сессия вызвала `dialer.dial`; `connectGen` уже увеличен, `currentTunnel` ещё `null`.
- `connected` — handshake дошёл до `ready`; фаер `onConnected(tunnel, ready, gen)`; запускается auto-renew, если `shouldRenew(ready)`.
- `backoff` — туннель закрылся; `onDisconnected(info, gen)`, затем `reconnect.nextDelayMs(attempt, info)`. `null` (например, `4401`/`4403`) — реконнект запрещён, переход в `stopped`.
- `stopped` — сессия больше не поднимается; `stop()` идемпотентен.
- auto-renew живёт внутри одной попытки: `send(renew)` на текущем туннеле, `onCertNext` сохраняет следующий сертификат, новое соединение не открывается.

## Hub slot arbitration

1. `listener.listen(onAccepted)` → `accepted.attach(hooks)`;
2. `auth.resolvePeer(peer)` → `exclaveId`; отказ — close до создания туннеля (zero-state);
3. `createTunnel({ socket, … })` → `tunnel.start()` → цикл `for await` на туннеле → `auth.onHello` / `auth.onAttest`;
4. `admit()`: если для `exclaveId` нет живого туннеля — запись в `tunnels`, `notify.onAdmitted`; если есть — `slotPolicy`:
   - `"evict-old"` — старый `close(4410, "superseded")`, `notify.onEvicted(old, new)`, новый admitted;
   - `"reject-new"` — новый `close(4409, …)`, живой туннель не трогается.
5. `tunnel.closed` резолвится — удаление из `tunnels` (только если это всё ещё admitted-туннель этого exclave) и `notify.onClosed`. Отклонённый handshake до `admit()` не попадает ни в `tunnels`, ни в eviction.

## Adoption plan

**Поглощается kernel'ом** (исчезает как отдельный код):

- `clients/basic/src/channel/wire.ts` — ручная запись кадров через writer, `endSocket`/`drainSocket` с отложенным FIN → atomic write + graceful FIN kernel'а;
- `clients/basic/src/channel/heartbeat.ts` и `server/src/features/hub/heartbeat.ts` — app-level ping-таймеры → keepalive kernel'а (`deadWindowMs`), наружу не торчит;
- `BoundedSocketWriter` (инлайнен в `clients/basic/src/channel/socket.ts` после P1) — очередь/backlog/partial-write → writer kernel'а;
- ручной разбор кадров (`FrameParser` в `transport-tcp-exclave.ts` и аналоги) → codec + framing kernel'а.

**Остаётся доменом** (не трогаем):

- identity (сертификаты, пины, fingerprint), close-reason семантика домена, reconnect/backoff, session state, фаза протокола, hub-модули хоста, admin WS (`server/features/hub/transport-ws-admin.ts`).

**Заменяется хостами:**

- `clients/basic/src/channel/socket.ts` → `createExclaveSession` (dial/pin/connectGen/reconnect/auto-renew/handshake) + `createTunnel` на попытку; `dial` идёт через `ExclaveDialer`; фасад `clients/basic/src/exclave/session.ts` ре-экспортирует тип `ExclaveSession`;
- `clients/basic/src/channel/assemble.ts` → сборка сессии из `ExclaveSession` + доменных модулей;
- `server/src/features/hub/transport-tcp-exclave.ts` → `createHubServer` (`HubListener` + `HubAuthPort` + slot arbitration в хосте); fingerprint→exclaveId и хранение сессий остаются в домене;
- Bun-адаптеры (`Bun.listen`, `Bun.connect`) — Step 5; до этого тесты используют in-memory `ByteSocket` напрямую.

## Sudo hooks (зарезервированы)

Kernel и хосты резервируют точки расширения для sudo-функциональности, реализация позже. Симметрия ничего здесь не меняет: всё это сообщения, а не отдельные методы.

- `attest.posture` — поле в `AttestMessage`, куда клиент вкладывает posture exclave'а;
- `ready.sudoEnabled` — флаг в `ReadyMessage` от hub'а;
- `event sudo.decision` / `event sudo.revoke` + `eventAck` — события и их подтверждение через `send({ type: "event", … })` / `send({ type: "eventAck", … })` (exclave — `onEvent`, hub — `HubOpsPort.onEventAck`);
- `op sudo.request` / `op sudo.report` — операции через `send({ type: "op", … })` / `HubOpsPort.onOp`.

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

**(a) Таймауты: kernel и хост.** `closeTimeoutMs` (дефолт 3–5s) и `deadWindowMs` — таймауты kernel'а (`TunnelTimingOptions`), он их и режет. `handshakeTimeoutMs` (дефолт 5–10s) — **host-owned**: kernel не знает фазу `ready`, поэтому дедлайн handshake держит хост (`ExclaveSession`, `HubServer`) и по истечении сам зовёт `tunnel.close(...)`.

**(b) Partial-write инвариант.** Текущий недописанный буфер хранится отдельно от очереди целых кадров. `close()` ставит BYE **после** текущего недописанного кадра (и может отменять ещё не начатые app-кадры из очереди), затем FIN дожидается drain'а backlog'а. BYE никогда не вклинивается внутрь частично записанного кадра.

**(c) Control-кадр поверх backlog.** Если в backlog нет места под BYE, ядро не ждёт `closeTimeoutMs`, а немедленно terminates: обещание «BYE уйдёт» не должно превращаться в пятисекундное зависание.

**(d) Whitelist — в хостах, не в туннеле.** Каждый хост держит свою таблицу допустимых типов сообщений по фазе (`WireMessageType`); сообщение вне таблицы закрывает соединение 1002 силами хоста. Kernel по-прежнему отклоняет битые кадры (1002), но не судит о смысле сообщения.

**(e) Тестовый in-memory ByteSocket.** Должен доставлять данные **асинхронно** (через microtask/queue, а не синхронно внутри `write`) и иметь настраиваемый `maxWindowBytes` (сколько байт может принять буфер; сверх того `write` возвращает partial/false). Фиксируем это в дизайне и типах сейчас, реализация — на шаге тестов.
