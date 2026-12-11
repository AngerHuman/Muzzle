# Docs audit — сводка (2026-12-11)

Источники: три независимых Vibe-аудита по `main@6ba1e13`
(`protocol-tunnel-wire.md`, `sudo-ops-security.md`, `client-deploy-build.md`).
Всего ~85 расхождений; ниже — только то, что опасно до добавления sudo-доков.

## 1. Самое опасное (P0)

1. **`docs/protocol-v1.md` — ложный «действующий контракт».**
   Он описывает удалённый v1-wire (`uint32BE | uint8 type`, `welcome 0x01`,
   `op 0x02`, `pins 0x07`), а код гоняет v2 (`MZ2\0`, 10-байтовый header,
   `HELLO/WELCOME/ATTEST/READY/OP/...`). `server/README.md:949-950` при этом
   утверждает «контракт соблюдён». Любая sudo-дока, написанная «по
   protocol-v1», опишет несуществующий транспорт.
   → Нормативный источник: `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.

2. **Sudo не реализован, и ни один док не говорит этого прямо.**
   `Ready.sudoEnabled` всегда `false` (`ports-v2.ts:324`), `Attest.posture`
   сервером игнорируется (`ports-v2.ts:310-318`), `onEventAck` не подключён
   (`:395`), `Event.build` сервер не вызывает, методов `sudo.*` нет
   (`vocabulary.ts:45`), клиентский фасад не экспонирует `onEvent`.
   → Первый абзац sudo-доки обязан быть status-абзацем, иначе она читается
   как описание существующего.

3. **Security-утверждения врут.**
   - `server/README.md:929`: «CSRF на `SameSite=Strict`»; код — `Lax`
     (`cookies.ts:61`), реальная защита — Origin-guard (`origin.ts:6-15`).
   - `server/README.md:512`: «4401 = токен плох»; 4401 = invalid certificate.
   - `server/README.md:960`: «mock-манифест содержит сырой токен»; токена нет,
     `MUZZLE_EMBED_TOKEN` никто не читает, enroll мёртв.
   - `Dockerfile:65`: «Ed25519»; дефолт — `ml-dsa-65` (`config.ts:216`).

4. **Docker/deploy инструкция может сломать первый запуск.**
   `docker-compose.yml` монтирует `./secrets.json`, которого нет в свежем
   клоне (есть `secrets.example.json`); Docker создаст каталог, сервер
   стартует с warning. `MUZZLE_WEB_PASSWORD` в compose/доке не указан —
   в production пароль генерируется и печатается только в лог контейнера.

5. **4409 и лимиты описаны неверно.**
   Реально `close(4409, "session_conflict", { retryAfterMs })`
   (`hub.ts:439`, `transport-tcp-exclave.ts:135`), а не `stale_ms` в тексте.
   Кап кадра: 512 KiB wire + 128 KiB per-type Op, а не
   `max(512 KiB, 3 × MUZZLE_OPS_FRAME_BYTES)`; 3× — это inbound-очередь.
   `pins 0x07` не существует; пины едут в `ATTEST.pins`.
   `ErrorMessage` имеет обязательный `retryable`; код `overloaded` в доке
   отсутствует.

6. **`welcome` и примеры дизайн-дока разъехались с кодом.**
   В v2 `welcome` нет `exclaveId`/`sessionStaleMs`; `resume:false`,
   `eventWindow:0`, `sendWindowBytes:0`. В `muzzle-tunnel.md:126,138`
   примеры используют `min:2/max:2` и `version:2`, хотя клиент шлёт 1/1,
   а сервер `version=1` (0x02 — версия wire, не ops).

7. **`Op.deadlineMs` на wire обязателен, но сервер его не исполняет.**
   `ports-v2.ts:352-358` не пробрасывает `deadlineMs`; дедлайн 10 с —
   клиентский (`tcp.ts:22`). Sudo-дока не должна обещать серверный дедлайн ops.

8. **`docs/design/muzzle-tunnel.md` sudo-раздел устарел.**
   Он перечисляет `posture`/`sudoEnabled`/`event`/`onEventAck`/
   `sudo.request`/`sudo.report` как «зарезервированные точки», но не говорит,
   что в сервере их нет. Нужна приписка «wire-only, сервер не реализует».

## 2. Свалки и дубли (что мешает добавить sudo-доки)

- **`docs/protocol-v1.md`** — смесь живого (admin WS, REST `/api/logs`,
  конфликт сессий) и мёртвого (весь v1-wire). Кандидат: баннер «historical»
  - вынести живые части в отдельный ops/admin-док, либо переписать поверх v2.
- **`docs/plan-admin-live.md`** (882 строки) — superseded
  `plan-admin-live-rethink.md`; держит старый дизайн и неверное утверждение
  про LogsPage. В архив.
- **`docs/mcp-2026-plan.md`** — план частично реализован, часть ссылок ведёт
  во внешний репозиторий OpenCode (`packages/core/...`). В архив или пометить
  «design record, external».
- **`docs/plan-web-frontend.md`** — ссылается на несуществующие
  `packages/contract`, `scripts/check-web-rules.ts`, `script/ast-sgrep/...`.
  В архив.
- **`server/README.md`** (963 строки) — второй по опасности дубль: структура
  отстала на `vault/`, `sources/`, `external/`, `stats/`; protocol/deploy/
  security-утверждения устарели. Нужен rewrite, не точечные правки.
- **Дубли close-кодов** — три места (`protocol-v1.md`, `muzzle-tunnel.md`,
  код). Единственный источник — `packages/wire/src/close.ts`.

## 3. План чистки

### P0 — до sudo-доков (минимум)

1. `docs/protocol-v1.md`: баннер сверху «historical: v1 wire удалён; живой
   контракт — docs/design/muzzle-tunnel.md; admin/REST-части см. ...».
2. `server/README.md`: убрать «контракт соблюдён», `muzzle-tcp-v1`,
   `secrets/ops.ts`; починить CSRF (`Lax` + Origin), 4401, token, Vite-proxy,
   bench 22→30, workspaces 6→9.
3. `README.md`: 7→9 workspaces, добавить `packages/wire`/`packages/tunnel`
   в карту, ссылку на v2-док вместо protocol-v1, bench 30.
4. `web/README.md`: cookie `muzzle_session`, страницы/API (logs, sources,
   stats, sessions).
5. `docker-compose.yml`/`server/README.md`: `cp secrets.example.json
   secrets.json`, `MUZZLE_WEB_PASSWORD` (или «смотри лог контейнера»).
6. `Dockerfile:65`: Ed25519 → ML-DSA-65.
7. `docs/cert-rotation.md`: `pins`-фрейм → `ATTEST.pins`.
8. `docs/design/muzzle-tunnel.md`: примеры `min/max/version` → 1;
   sudo-хуки — приписка «wire-only, сервер не реализует».

### P1 — после sudo v1

- Полный rewrite `server/README.md` и разделение `protocol-v1.md`.
- Документировать `sources/`, `external/`, `vault/`, `stats/`, `MUZZLE_SOURCE_*`.
- Добавить `docs/README.md` — индекс: «current / historical / archive».
- Удалить мёртвые остатки: `TOKEN`→`MUZZLE_EMBED_TOKEN` в `build.sh`,
  `experiments` в `.dockerignore`, enroll-токен в доках.

## 4. Правила для sudo-доков

1. Ссылаться только на `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`
   - `server/src/**`; **никогда** на `docs/protocol-v1.md`.
2. Первый абзац — status: sudo не реализован, `sudoEnabled=false`, posture
   игнорируется, `onEventAck`/`Event.build`/`sudo.*` отсутствуют (с file:line).
3. Grant — в `OpResult` (128 KiB), не в `Event` (8 KiB); Event — только nudge.
4. Ошибки — с `retryable`; добавить `overloaded` и sudo-коды; close-коды
   брать из `packages/wire/src/close.ts`.
5. `Op.deadlineMs` — клиентский; sudo.wait/поллинг не обещать как серверный
   дедлайн.
6. `pool:true`/`cwd` — поведение клиента OpenCode, внешнее; в Muzzle —
   один admitted mTLS на exclave, дубликаты → 4409.
7. Phase 0 обязана сначала замкнуть event-plane/posture/onEvent/конкурентный
   `tools/call`; без этого sudo-дока описывает половину RPC.
