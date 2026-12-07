# @muzzle/tunnel — дизайн shared-транспортного kernel'а «эксклав ↔ сервер»

Step 0: дизайн-документ и публичные типы (`packages/tunnel`). Step 0.1 фиксирует границы варианта **B-lite**: kernel остаётся чистым per-connection транспортом, а сессия и listener/hub выносятся в два отдельных entrypoint'а (`/client`, `/server`), домен подключается через порты. Рантайм-логики здесь нет — codec и реализация появятся на Step 2–5, Bun-адаптеры — на Step 3.

## Вердикт

Вводим `@muzzle/tunnel` как kernel одного соединения: framing, atomic write, seq/corr, keepalive, handshake state machine, close-policy. Kernel не знает ни домена (identity, сессии, hub), ни рантайма (Bun, SQLite, admin-bus), ни exclaveId, ни reconnect, ни слотов.

Поверх kernel'а — два независимых entrypoint'а, каждый со своим хостом:

- **`@muzzle/tunnel/client`** — `createClientSession(...)`. Клиентская сессия владеет dial, TLS pin, `connectGen`, reconnect/backoff и auto-renew и создаёт **новый** `ClientTunnel` на каждую попытку соединения. Bun не знает: dial идёт через порт `ClientDialer`.
- **`@muzzle/tunnel/server`** — `createTunnelServer(...)`. Server Listener/Hub владеет `listen` (через порт `ServerListener`), mTLS-auth (через `ServerAuthPort`), реестром `Map<ExclaveId, ServerTunnel>`, slot arbitration (≤1 admitted на exclave) и admin-bus (через `ServerAdminPort`), создаёт `ServerTunnel` на accept. Bun/SQLite/admin-bus не знает: всё внешнее — порты.

Bun-адаптеры (`@muzzle/tunnel/bun`) — Step 3. На Step 0 объявлены только порты.

### Пять инвариантов

1. **Atomic frame write или terminate.** Кадр уходит в сокет целиком или соединение terminated. Частичная запись (partial write) никогда не смешивается с следующим кадром: недописанный буфер живёт отдельно от очереди целых кадров (см. правку (b)).
2. **Слои: codec → kernel → hosts.** Codec (Step 2, `@muzzle/protocol/wire`) отвечает только за encode/decode кадров; kernel — за доставку, seq, keepalive, close одного соединения; хосты (`ClientSession`, `TunnelServer`) — за доменную семантику и рантайм поверх портов.
3. **Zero-state на rejected handshake.** Отклонённый handshake не оставляет никакого состояния: ни сессионных записей, ни writer'ов, ни таймеров. Unknown/revoked сертификат или неудачный attest не создают сессию и не вытесняют живой слот — отказ происходит до `admit()`.
4. **Единая таблица close-кодов и строгий seq.** Все close-коды — из одного типа `TunnelCloseCode` (RFC 6455: 1000–1011, 4000–4999 за нами: 4401–4410). Inbound seq строгий: `(seq + 1) >>> 0` на отправке, любой пропуск/регрессия/дубликат на приёме → 1002 + hardClose.
5. **Graceful FIN поверх backlog.** `close()` ставит CLOSE-кадр в очередь после текущего недописанного буфера и всех стоящих кадров, затем FIN дожидается drain'а backlog'а — FIN никогда не обгоняет последний кадр. По истечении `closeTimeoutMs` — hardClose.

## Boundaries & ownership

| Сущность        | Где                        | Создаёт                                             | Владеет                                                                                     | Сколько                                            | Отвечает                             |
| --------------- | -------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------- | ------------------------------------ |
| `Tunnel`        | `@muzzle/tunnel` (kernel)  | фабрика `createClientTunnel` / `createServerTunnel` | framing, atomic write, seq/corr, keepalive, фазы handshake, close-policy                    | одноразовый: ровно одно соединение, без реконнекта | байты одного сокета                  |
| `ClientSession` | `@muzzle/tunnel/client`    | `createClientSession`                               | dial, TLS pin, `connectGen`, reconnect/backoff, auto-renew                                  | 1 на процесс эксклава                              | логическая сессия «эксклав ↔ сервер» |
| `ClientTunnel`  | kernel, создаётся сессией  | `createClientTunnel` на каждую попытку              | — (см. `Tunnel`)                                                                            | 0..1 конкурентно, N за время жизни сессии          | текущая попытка соединения           |
| `TunnelServer`  | `@muzzle/tunnel/server`    | `createTunnelServer`                                | `listen`, auth/admit (через порты), `Map<ExclaveId, ServerTunnel>`, slot arbitration, admin | 1 на сервер                                        | все входящие туннели                 |
| `ServerTunnel`  | kernel, создаётся сервером | `createServerTunnel` на каждый accept               | — (см. `Tunnel`)                                                                            | N конкурентно, ≤1 admitted на `exclaveId`          | одно принятое соединение             |

Мультипликативность:

- **client:** 0..1 одновременных `ClientTunnel` на сессию и неограниченное число за время жизни — по одному на попытку; поколение попытки — `connectGen` (растёт на каждой попытке и передаётся в колбэки).
- **server:** N одновременных `ServerTunnel`, но не более одного **admitted** на `exclaveId`. Второй живой туннель разрешается политикой `slotPolicy`: `"evict-old"` закрывает старый `4410 superseded` и принимает новый, `"reject-new"` закрывает новый `4409 session_conflict` (с `retryAfterMs`).
- **kernel:** всегда 1:1 с сокетом. Ни один kernel-тип не хранит `exclaveId`, не считает поколения и не планирует таймеры реконнекта.

Границы в одну строку:

- kernel **никогда** не делает dial, listen, reconnect и slot arbitration и не читает identity;
- хосты **никогда** не трогают байты: только `hooks`, `start()`, `send*()`, `close()`.

## Три entrypoint'а (B-lite)

| Entrypoint              | Файл            | Что отдаёт                                                                                                   |
| ----------------------- | --------------- | ------------------------------------------------------------------------------------------------------------ |
| `@muzzle/tunnel`        | `src/index.ts`  | type-only ре-экспорт kernel-типов (`Tunnel`, `TunnelHandle`, `TunnelCloseCode`, `ByteSocket`, …)             |
| `@muzzle/tunnel/client` | `src/client.ts` | `createClientSession`, `ClientSession`, `ClientSessionOptions`, `ClientDialer`, `ReconnectPolicy`            |
| `@muzzle/tunnel/server` | `src/server.ts` | `createTunnelServer`, `TunnelServer`, `ServerListener`, `ServerAuthPort`, `ServerOpsPort`, `ServerAdminPort` |

Root не импортирует Node/Bun и не тянет ни один хост: сборка клиента и сервера зависит только от того entrypoint'а, который ей нужен.

На Step 0 root остаётся type-only (`export type *`): `createClientTunnel`/`createServerTunnel` объявлены амбиентно и ре-экспортируются как типы. Когда на Step 2 появится рантайм, `index.ts` переключится на `export *` и фабрики станут обычными значениями; форма API от этого не меняется.

### Порты

| Порт              | Объявлен в | Кто реализует                     | Что скрывает                                                      |
| ----------------- | ---------- | --------------------------------- | ----------------------------------------------------------------- |
| `ClientDialer`    | `./client` | Bun-адаптер (Step 3), тесты       | TCP connect, TLS, pin сертификата сервера                         |
| `ServerListener`  | `./server` | Bun-адаптер `Bun.listen` (Step 3) | accept, владение сокетом, mTLS-хендшейк                           |
| `ServerAuthPort`  | `./server` | auth/hub-модули сервера           | fingerprint → `exclaveId`, решения `Hello`/`Attest`, enroll/renew |
| `ServerOpsPort`   | `./server` | hub/ops                           | обработка `OP`, ack событий, drain-ack                            |
| `ServerAdminPort` | `./server` | admin-bus                         | `admitted` / `evicted` / `closed` уведомления                     |

Каждый порт — единственная точка, где хост касается внешнего мира: заменить Bun на тестовый in-memory транспорт можно, не меняя ни kernel, ни хостовую логику.

## Публичный API

Полные сигнатуры — в `packages/tunnel/src/types.ts`, `client.ts`, `server.ts` (ре-экспорт type-only из `src/index.ts`). Ключевые элементы:

### Kernel — `@muzzle/tunnel`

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

// нет "connecting": сокет уже установлен до фабрики, `start()` запускает handshake
type TunnelState = "idle" | "handshaking" | "ready" | "draining" | "closing" | "closed";

interface Tunnel {
  readonly role: "client" | "server";
  readonly state: TunnelState;
  readonly signal: AbortSignal;
  readonly outSeq: number;
  readonly inSeq: number;
  /** Запускает handshake и таймеры — после того, как хост привязал `hooks` к сокету. */
  start(): void;
  send(type: number, body: unknown, opts?: { corr?: number; flags?: number }): boolean;
  sendPing(): boolean;
  close(code: TunnelCloseCode, reason: string, opts?: { retryAfterMs?: number }): void;
  hardClose(code: TunnelCloseCode, reason: string): void;
}

/** Фабрики возвращают хендл: сначала `attach(hooks)`, затем `tunnel.start()`. */
interface TunnelHandle<T extends Tunnel> {
  readonly tunnel: T;
  readonly hooks: SocketHooks;
}

interface ClientTunnel extends Tunnel {
  role: "client";
  welcome?: Welcome;
  ready?: Ready;
  sendOp(body: OpBody): number | null;
  sendRenew(body: Renew): boolean;
  sendDrainAck(body: DrainAck): boolean;
}
declare function createClientTunnel(options: ClientTunnelOptions): TunnelHandle<ClientTunnel>;

interface ServerTunnel extends Tunnel {
  role: "server";
  sendResult(corr: number, body: ResultBody): boolean;
  sendOpError(corr: number, body: ErrorBody): boolean;
  sendEvent(eventId: number, body: EventBody): boolean;
  sendDrain(body: Drain): boolean;
}
declare function createServerTunnel(options: ServerTunnelOptions): TunnelHandle<ServerTunnel>;
```

Решения handshake на сервере асинхронные по контракту: `onHello` и `onAttest` возвращают `HelloDecision | Promise<HelloDecision>` / `AttestDecision | Promise<AttestDecision>` — auth и admit могут ходить в БД или по сети. Типы решений вынесены в `HelloDecision` / `AttestDecision`.

### Client session — `@muzzle/tunnel/client`

```ts
interface ClientDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
}
interface ReconnectPolicy {
  /** ms до следующей попытки, либо null — реконнект запрещён (например, 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

interface ClientSession {
  readonly state: "idle" | "connecting" | "connected" | "backoff" | "stopped";
  readonly connectGen: number;
  readonly currentTunnel: ClientTunnel | null;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  sendOp(body: OpBody): number | null;
}
declare function createClientSession(options: ClientSessionOptions): ClientSession;
```

`ClientSessionOptions` несёт `dialer`, `buildHello`, `buildAttest`, опциональные `enroll`, `reconnect`, `autoRenew` (`shouldRenew` / `buildRenew` / `onCertNext`), таймауты (`handshakeTimeoutMs`, `closeTimeoutMs`, `heartbeatMs`, `deadWindowMs`), `writer` и `handlers`. Хендлеры — `onStateChange`, `onConnected(tunnel, ready, gen)`, `onDisconnected(info, gen)`, `onResult`, `onOpError`, `onEvent`, `onDrain`, `onEnrollResult`; `gen` — `connectGen` на момент события, чтобы хост мог отбросить события устаревшей попытки.

Порядок старта на попытку: `dialer.dial(hooks, signal)` → сокет установлен → `createClientTunnel({ socket, … })` → `attach(handle.hooks)` → `handle.tunnel.start()`.

### Server — `@muzzle/tunnel/server`

```ts
type ExclaveId = string;
interface PeerIdentity {
  fingerprint: string;
  remoteAddress?: string;
}
interface ServerConnection {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}
interface ServerListener {
  listen(onConnection: (conn: ServerConnection) => void): Promise<{ close(): Promise<void> }>;
}

interface TunnelServer {
  readonly tunnels: ReadonlyMap<ExclaveId, ServerTunnel>;
  getTunnel(exclaveId: ExclaveId): ServerTunnel | undefined;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}
declare function createTunnelServer(options: TunnelServerOptions): TunnelServer;
```

`TunnelServerOptions`: `listener`, `auth: ServerAuthPort`, `ops: ServerOpsPort`, опциональные `admin: ServerAdminPort`, `slotPolicy` (`"evict-old"` по умолчанию | `"reject-new"`), таймауты, `writer`. `ServerAuthPort` — `resolvePeer`, `onHello`, `onAttest` и опциональные `onEnroll` / `onRenew`; `ServerOpsPort` — `onOp`, опциональные `onEventAck` / `onDrainAck`; `ServerAdminPort` — опциональные `onAdmitted` / `onEvicted` / `onClosed`.

Wire-сообщения (`Hello`, `Welcome`, `Attest`, `Ready`, `OpBody`, `ResultBody`, `ErrorBody`, `EventBody`, `Drain`, `DrainAck`, `Enroll`, `EnrollResult`, `Renew`, `CertNext`, `WireFrame`) на Step 0 объявлены локальными placeholder-типами в `types.ts` с пометкой `// step 2: replace with the real type from @muzzle/protocol/wire` — `@muzzle/protocol/wire` пока не существует.

## Shared vs asymmetric

| Область                                                                        | Где живёт                                       |
| ------------------------------------------------------------------------------ | ----------------------------------------------- |
| codec / framing                                                                | shared (kernel, поверх `@muzzle/protocol/wire`) |
| atomic write (partial-write инвариант, backlog, FIN поверх backlog)            | shared (kernel)                                 |
| seq / corr, строгий inbound seq                                                | shared (kernel)                                 |
| keepalive (ping/pong, deadWindow)                                              | shared (kernel)                                 |
| close-policy (единая таблица кодов, handshake/close timeouts, phase whitelist) | shared (kernel)                                 |
| handshake StateMachine (Hello→Welcome→Attest→Ready)                            | shared (kernel)                                 |
| dial / TLS pin / connectGen / reconnect / auto-renew                           | client host (`@muzzle/tunnel/client`)           |
| listen / fingerprint→exclaveId / auth / slot arbitration / admin-bus           | server host (`@muzzle/tunnel/server`)           |
| TCP/TLS accept, mTLS-хендшейк, Telegram-адаптеры домена                        | порты (Bun-адаптеры — Step 3)                   |

## Lifecycle / state machine (kernel, одно соединение)

```
idle → handshaking → ready → draining → closing → closed
         │              │          │
         └─ reject ─────┴─ 1002/timeout ──┘  (любой путь → hardClose → closed)
```

Все переходы владеет kernel: `idle` (сокет установлен, `hooks` привязаны, `start()` ещё не позван) → `handshaking` (`start()`; Hello/Welcome/Attest/Ready идут, phase whitelist активен) → `ready` (обмен разрешён) → `draining` (peer прислал Drain, inbound закрыт, исходящий backlog дожимается) → `closing` (CLOSE ушёл или получен, ждём peer/closeTimeout) → `closed` (терминальный). `onClose` срабатывает ровно один раз — на переходе в `closed`; `signal` abort'ится там же.

`start()` существует именно ради устранения гонки старта: фабрика не отправляет ни одного байта и не заводит таймеров, пока хост не привязал `hooks` к сокету. Туннель одноразовый — после `closed` он не переиспользуется, новая попытка соединения означает новый `ClientTunnel`.

## Client session lifecycle

```
idle → connecting → connected → backoff → connecting → …
         │             │           │
         └─────────────┴───────────┴──→ stopped  (stop(), 4401/4402/4403, policy → null)
```

- `connecting` — сессия вызвала `dialer.dial`; `connectGen` уже увеличен, `currentTunnel` ещё `null`.
- `connected` — handshake дошёл до `ready`; фаер `onConnected(tunnel, ready, gen)`; запускается auto-renew, если `shouldRenew(ready)`.
- `backoff` — туннель закрылся; `onDisconnected(info, gen)`, затем `reconnect.nextDelayMs(attempt, info)`. `null` (например, `4401`/`4403`) — реконнект запрещён, переход в `stopped`.
- `stopped` — сессия больше не поднимается; `stop()` идемпотентен.
- auto-renew живёт внутри одной попытки: `sendRenew` на текущем туннеле, `onCertNext` сохраняет следующий сертификат, новое соединение не открывается.

## Server slot arbitration

1. `listener.listen(onConnection)` → `conn.attach(hooks)`;
2. `auth.resolvePeer(peer)` → `exclaveId`; отказ — close до создания туннеля (zero-state);
3. `createServerTunnel(...)` → `tunnel.start()` → `auth.onHello` / `auth.onAttest`;
4. `admit()`: если для `exclaveId` нет живого туннеля — запись в `tunnels`, `admin.onAdmitted`; если есть — `slotPolicy`:
   - `"evict-old"` — старый `close(4410, "superseded")`, `admin.onEvicted(old, new)`, новый admitted;
   - `"reject-new"` — новый `close(4409, …)`, живой туннель не трогается.
5. `onClose` туннеля — удаление из `tunnels` (только если это всё ещё admitted-туннель этого exclave) и `admin.onClosed`. Отклонённый handshake до `admit()` не попадает ни в `tunnels`, ни в eviction.

## Adoption plan

**Поглощается kernel'ом** (исчезает как отдельный код):

- `clients/basic/src/channel/wire.ts` — ручная запись кадров через writer, `endSocket`/`drainSocket` с отложенным FIN → atomic write + graceful FIN kernel'а;
- `clients/basic/src/channel/heartbeat.ts` и `server/src/features/hub/heartbeat.ts` — app-level ping-таймеры → keepalive kernel'а (`sendPing`, `deadWindowMs`);
- `BoundedSocketWriter` (инлайнен в `clients/basic/src/channel/socket.ts` после P1) — очередь/backlog/partial-write → writer kernel'а;
- ручной разбор кадров (`FrameParser` в `transport-tcp-exclave.ts` и аналоги) → codec + framing kernel'а.

**Остаётся доменом** (не трогаем):

- identity (сертификаты, пины, fingerprint), close-reason семантика домена, reconnect/backoff, session state, hub-модули сервера.

**Заменяется хостами:**

- `clients/basic/src/channel/socket.ts` → `createClientSession` (dial/pin/connectGen/reconnect/auto-renew) + `createClientTunnel` на попытку; `dial` идёт через `ClientDialer`;
- `clients/basic/src/channel/assemble.ts` → сборка сессии из `ClientSession` + доменных модулей;
- `server/src/features/hub/transport-tcp-exclave.ts` → `createTunnelServer` (`ServerListener` + `ServerAuthPort` + slot arbitration в хосте); fingerprint→exclaveId и хранение сессий остаются в домене;
- Bun-адаптеры (`Bun.listen`, `Bun.connect`) — Step 3; до этого тесты используют in-memory `ByteSocket` напрямую.

## Sudo hooks (зарезервированы)

Kernel и хосты резервируют точки расширения для sudo-функциональности, реализация позже:

- `ATTEST.posture` — поле в `Attest`, куда клиент вкладывает posture exclave'а;
- `READY.sudoEnabled` — флаг в `Ready` от сервера;
- `EVENT sudo.decision` / `EVENT sudo.revoke` + `EVENT_ACK` — события и их подтверждение через `sendEvent`/`onEventAck` (клиент — `onEvent`, сервер — `ServerOpsPort.onEventAck`);
- `OP sudo.request` / `OP sudo.report` — операции через `sendOp`/`ServerOpsPort.onOp`.

## Prior art

- hashicorp/yamux, xtaci/smux — shared kernel + роли, мультиплексирование поверх одного stream;
- snapview/tungstenite-rs — shared kernel с `Role`, close semantics поверх WebSocket;
- uNetworking/uWebSockets, websockets/ws — backpressure и close-vs-terminate (graceful FIN нельзя рвать partial write);
- golang/crypto/ssh, quinn — zero-state handshake: failed handshake не оставляет состояния;
- grpc-go HTTP/2 preface — magic/префикс без downgrade: чужой трафик отклоняется до разбора;
- grpc-go `Transport` vs `ClientConn`/`Server`, tonic `transport` vs `channel`/`server` — именно B-lite: одно соединение в ядре, реконнект и accept — в хостах;
- Go `net/http` `Conn` vs `Server`, ws `WebSocket` vs `WebSocketServer` — per-connection core и listener/hub как разные слои;
- tokio::io::duplex, Go `net.Pipe` — DI byte-socket, на чём строится тестовый in-memory socket;
- RFC 6455 (коды 4000–4999 для приложений), RFC 4253 (строгий seq в SSH).

## Пять обязательных правок

**(a) Таймауты в kernel.** `handshakeTimeoutMs` (дефолт 5–10s) — на любой фазе handshaking; `closeTimeoutMs` (дефолт 3–5s) — в `closing`/`draining`. По истечении любого из них kernel делает `hardClose(1002/1006 …)` без ожидания peer. Оба — опции `ClientTunnelOptions`/`ServerTunnelOptions`; хосты (`ClientSession`, `TunnelServer`) пробрасывают их в фабрику.

**(b) Partial-write инвариант.** Текущий недописанный буфер хранится отдельно от очереди целых кадров. `close()` ставит CLOSE **после** текущего недописанного кадра (и может отменять ещё не начатые app-кадры из очереди), затем FIN дожидается drain'а backlog'а. CLOSE никогда не вклинивается внутрь частично записанного кадра.

**(c) Seq wrap-around и headroom.** Outbound seq инкрементируется как `(seq + 1) >>> 0` (wrap на 2^32). Инвариант writer'а: `maxWriteQueueBytes >= maxFrameBytes + controlHeadroom` — в очереди всегда хватает места минимум на один полный кадр плюс control-кадр (CLOSE/PING), чтобы CLOSE не блокировался ожиданием места.

**(d) Phase whitelist.** Для каждой фазы handshake определён набор разрешённых типов кадров; любой кадр вне whitelist текущей фазы → close 1002 + hardClose. Это же закрывает downgrade/чужой-трафик до полного разбора (по мотиву HTTP/2 preface).

**(e) Тестовый in-memory ByteSocket.** Должен доставлять данные **асинхронно** (через microtask/queue, а не синхронно внутри `write`) и иметь настраиваемый `maxWindowBytes` (сколько байт может принять буфер; сверх того `write` возвращает partial/false). Фиксируем это в дизайне и типах сейчас, реализация — на шаге тестов.
