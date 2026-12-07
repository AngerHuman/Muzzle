# @muzzle/tunnel — дизайн shared-транспортного kernel'а «эксклав ↔ сервер»

Step 0: дизайн-документ и публичные типы (`packages/tunnel`). Рантайм-логики здесь нет — codec и реализация появятся на Step 2–5.

## Вердикт

Вводим единый shared-kernel `@muzzle/tunnel`, который владеет транспортом между эксклавом и сервером: framing, atomic write, seq/corr, keepalive, close-policy и handshake state machine. Поверх kernel'а — два тонких адаптера: `createClientTunnel` (dial/pin/connectGen/reconnect/auto-renew) и `createServerTunnel` (listen/fingerprint→exclaveId/slot arbitration/сессии/admin-bus). Kernel не знает про домен (identity, сессии, hub), адаптеры не знают про байты.

### Пять инвариантов

1. **Atomic frame write или terminate.** Кадр уходит в сокет целиком или соединение terminated. Частичная запись (partial write) никогда не смешивается с следующим кадром: недописанный буфер живёт отдельно от очереди целых кадров (см. правку (b)).
2. **Слои: codec → kernel → adapters.** Codec (Step 2, `@muzzle/protocol/wire`) отвечает только за encode/decode кадров; kernel — за доставку, seq, keepalive, close; адаптеры — за доменную семантику поверх `Tunnel`.
3. **Zero-state на rejected handshake.** Отклонённый handshake не оставляет никакого состояния: ни сессионных записей, ни writer'ов, ни таймеров. Unknown/revoked сертификат или неудачный attest не создают sessão и не вытесняют живой слот — отказ происходит до `admit()`.
4. **Единая таблица close-кодов и строгий seq.** Все close-коды — из одного типа `TunnelCloseCode` (RFC 6455: 1000–1011, 4000–4999 за нами: 4401–4410). Inbound seq строгий: `(seq + 1) >>> 0` на отправке, любой пропуск/регрессия/дубликат на приёме → 1002 + hardClose.
5. **Graceful FIN поверх backlog.** `close()` ставит CLOSE-кадр в очередь после текущего недописанного буфера и всех стоящих кадров, затем FIN дожидается drain'а backlog'а — FIN никогда не обгоняет последний кадр. По истечении `closeTimeoutMs` — hardClose.

## Публичный API

Полные сигнатуры — в `packages/tunnel/src/types.ts` (ре-экспорт type-only из `src/index.ts`). Ключевые элементы:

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
type TunnelState = "connecting" | "handshaking" | "ready" | "draining" | "closing" | "closed";

interface Tunnel {
  readonly role: "client" | "server";
  readonly state: TunnelState;
  readonly signal: AbortSignal;
  readonly outSeq: number;
  readonly inSeq: number;
  send(type: number, body: unknown, opts?: { corr?: number; flags?: number }): boolean;
  sendPing(): boolean;
  close(code: TunnelCloseCode, reason: string, opts?: { retryAfterMs?: number }): void;
  hardClose(code: TunnelCloseCode, reason: string): void;
}

interface ClientTunnel extends Tunnel {
  role: "client";
  welcome?: Welcome;
  ready?: Ready;
  sendOp(body: OpBody): number | null;
  sendRenew(body: Renew): boolean;
  sendDrainAck(body: DrainAck): boolean;
}
declare function createClientTunnel(options: ClientTunnelOptions): {
  tunnel: ClientTunnel;
  hooks: SocketHooks;
};

interface ServerTunnel extends Tunnel {
  role: "server";
  sendResult(corr: number, body: ResultBody): boolean;
  sendOpError(corr: number, body: ErrorBody): boolean;
  sendEvent(eventId: number, body: EventBody): boolean;
  sendDrain(body: Drain): boolean;
}
declare function createServerTunnel(options: ServerTunnelOptions): {
  tunnel: ServerTunnel;
  hooks: SocketHooks;
};
```

Wire-сообщения (`Hello`, `Welcome`, `Attest`, `Ready`, `OpBody`, `ResultBody`, `ErrorBody`, `EventBody`, `Drain`, `DrainAck`, `Enroll`, `EnrollResult`, `Renew`, `CertNext`, `V2Frame`, `WireFrame`) на Step 0 объявлены локальными placeholder-типами в `types.ts` с пометкой `// step 2: replace with the real type from @muzzle/protocol/wire` — `@muzzle/protocol/wire` пока не существует.

## Shared vs asymmetric

| Область                                                                        | Где живёт                                       |
| ------------------------------------------------------------------------------ | ----------------------------------------------- |
| codec / framing                                                                | shared (kernel, поверх `@muzzle/protocol/wire`) |
| atomic write (partial-write инвариант, backlog, FIN поверх backlog)            | shared (kernel)                                 |
| seq / corr, строгий inbound seq                                                | shared (kernel)                                 |
| keepalive (ping/pong, deadWindow)                                              | shared (kernel)                                 |
| close-policy (единая таблица кодов, handshake/close timeouts, phase whitelist) | shared (kernel)                                 |
| handshake StateMachine (Hello→Welcome→Attest→Ready)                            | shared (kernel)                                 |
| dial / pin / connectGen / reconnect / auto-renew                               | client adapter                                  |
| listen / fingerprint→exclaveId / slot arbitration / сессии / admin-bus         | server adapter                                  |

## Lifecycle / state machine

```
connecting → handshaking → ready → draining → closing → closed
                │                │          │
                └─ reject ───────┴─ 1002/timeout ──┘  (любой путь → hardClose → closed)
```

Все переходы владеет kernel: `connecting` (socket создан, handshake не начат) → `handshaking` (Hello/Welcome/Attest/Ready идут, phase whitelist активен) → `ready` (обмен разрешён) → `draining` (peer прислал Drain, inbound закрыт, исходящий backlog дожимается) → `closing` (CLOSE ушёл или получен, ждём peer/closeTimeout) → `closed` (терминальный). `onClose` срабатывает ровно один раз — на переходе в `closed`; `signal` abort'ится там же.

## Adoption plan

**Поглощается kernel'ом** (исчезает как отдельный код):

- `clients/basic/src/channel/wire.ts` — ручная запись кадров через writer, `endSocket`/`drainSocket` с отложенным FIN → atomic write + graceful FIN kernel'а;
- `clients/basic/src/channel/heartbeat.ts` и `server/src/features/hub/heartbeat.ts` — app-level ping-таймеры → keepalive kernel'а (`sendPing`, `deadWindowMs`);
- `BoundedSocketWriter` (инлайнен в `clients/basic/src/channel/socket.ts` после P1) — очередь/backlog/partial-write → writer kernel'а;
- ручной разбор кадров (`FrameParser` в `transport-tcp-exclave.ts` и аналоги) → codec + framing kernel'а.

**Остаётся доменом** (не трогаем):

- identity (сертификаты, пины, fingerprint), close-reason семантика домена, reconnect/backoff, session state, hub-модули сервера.

**Заменяется адаптерами:**

- `clients/basic/src/channel/socket.ts` → `createClientTunnel` (dial/pin/connectGen/reconnect/auto-renew поверх kernel'а);
- `clients/basic/src/channel/assemble.ts` → сборка сессии из `ClientTunnel` + доменных модулей;
- `server/src/features/hub/transport-tcp-exclave.ts` → `createServerTunnel` поверх `ByteSocket`, fingerprint→exclaveId и slot arbitration остаются в hub.

## Sudo hooks (зарезервированы)

Kernel/adapters резервируют точки расширения для sudo-функциональности, реализация позже:

- `ATTEST.posture` — поле в `Attest`, куда клиент вкладывает posture exclave'а;
- `READY.sudoEnabled` — флаг в `Ready` от сервера;
- `EVENT sudo.decision` / `EVENT sudo.revoke` + `EVENT_ACK` — события и их подтверждение через `sendEvent`/`onEventAck`;
- `OP sudo.request` / `OP sudo.report` — операции через `sendOp`/`onOp`.

## Prior art

- hashicorp/yamux, xtaci/smux — shared kernel + роли, мультиплексирование поверх одного stream;
- snapview/tungstenite-rs — shared kernel с `Role`, close semantics поверх WebSocket;
- uNetworking/uWebSockets, websockets/ws — backpressure и close-vs-terminate (graceful FIN нельзя рвать partial write);
- golang/crypto/ssh, quinn — zero-state handshake: failed handshake не оставляет состояния;
- grpc-go HTTP/2 preface — magic/префикс без downgrade: чужой трафик отклоняется до разбора;
- tokio::io::duplex, Go `net.Pipe` — DI byte-socket, на чём строится тестовый in-memory socket;
- RFC 6455 (коды 4000–4999 для приложений), RFC 4253 (строгий seq в SSH).

## Пять обязательных правок

**(a) Таймауты в kernel.** `handshakeTimeoutMs` (дефолт 5–10s) — на любой фазе handshaking; `closeTimeoutMs` (дефолт 3–5s) — в `closing`/`draining`. По истечении любого из них kernel делает `hardClose(1002/1006 …)` без ожидания peer. Оба — опции `ClientTunnelOptions`/`ServerTunnelOptions`.

**(b) Partial-write инвариант.** Текущий недописанный буфер хранится отдельно от очереди целых кадров. `close()` ставит CLOSE **после** текущего недописанного кадра (и может отменять ещё не начатые app-кадры из очереди), затем FIN дожидается drain'а backlog'а. CLOSE никогда не вклинивается внутрь частично записанного кадра.

**(c) Seq wrap-around и headroom.** Outbound seq инкрементируется как `(seq + 1) >>> 0` (wrap на 2^32). Инвариант writer'а: `maxWriteQueueBytes >= maxFrameBytes + controlHeadroom` — в очереди всегда хватает места минимум на один полный кадр плюс control-кадр (CLOSE/PING), чтобы CLOSE не блокировался ожиданием места.

**(d) Phase whitelist.** Для каждой фазы handshake определён набор разрешённых типов кадров; любой кадр вне whitelist текущей фазы → close 1002 + hardClose. Это же закрывает downgrade/чужой-трафик до полного разбора (по мотиву HTTP/2 preface).

**(e) Тестовый in-memory ByteSocket.** Должен доставлять данные **асинхронно** (через microtask/queue, а не синхронно внутри `write`) и иметь настраиваемый `maxWindowBytes` (сколько байт может принять буфер; сверх того `write` возвращает partial/false). Фиксируем это в дизайне и типах сейчас, реализация — на шаге тестов.
