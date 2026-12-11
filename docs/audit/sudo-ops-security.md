# Docs audit: sudo / ops / security / approvals

База: `main@6ba1e13`, worktree `chore/docs-audit`. Дата аудита — по состоянию HEAD.
Проверялись: все `docs/**/*.md`, `README.md`, `server/README.md`, `web/README.md`
против `server/src/**`, `packages/{wire,tunnel,protocol}/src/**`, `clients/basic/src/**`, `web/src/**`.

Замечание по постановке: файла `to-be-fixed.md` в репозитории **нет** — ни в рабочем
дереве, ни в `git log --all -- '*to-be-fixed*'`, ни в `git ls-files '*.md'`. Проверять
было нечего (строка 1 в таблице).

---

## TL;DR (самое опасное)

1. **`docs/protocol-v1.md` не описывает провод, который реализован.** Док объявляет себя
   «shared contract, который implement'ят server/clients/e2e» (`docs/protocol-v1.md:3-5`),
   но реальный канал — v2: 10-байтовый хедер `MZ2\0 + version 0x02`
   (`packages/wire/src/header.ts:23-33`), типы `HELLO 0x01 … READY 0x04, OP 0x10`
   (`packages/wire/src/messages/constants.ts:8-34`). В доке — `bodyLen | type | body`,
   `welcome 0x01`, `op 0x02` (`docs/protocol-v1.md:73-75`). Любая sudo-дока, написанная
   «по protocol-v1», будет описывать несуществующий протокол.
2. **`server/README.md` объявляет соответствие этому доку** («Контракт из
   `docs/protocol-v1.md` соблюдён», `server/README.md:949-950`) и одновременно описывает
   v2-адаптер как v1 (`server/README.md:14-16`, `:353`).
3. **Sudo не существует ни в каком виде.** В коде нет ни одной реализации: единственные
   упоминания — зарезервированные поля (`packages/wire/src/messages/handshake.ts:171,189`)
   и фикстура теста (`packages/wire/src/codec.test.ts:70`). Ни один док не говорит этого
   явно, кроме раздела «Sudo hooks (зарезервированы)» (`docs/design/muzzle-tunnel.md:325-332`).
4. **`ready.sudoEnabled` — мёртвый флаг:** сервер жёстко пишет `false`
   (`server/src/features/hub/ports-v2.ts:324`), клиент это поле не читает вообще
   (`clients/basic/src/channel/assemble.ts:217-231`). Док называет его «флагом от hub'а»
   (`docs/design/muzzle-tunnel.md:330`).
5. **`attest.posture` отправляется, но не проверяется:** клиент кладёт его в ATTEST
   (`clients/basic/src/channel/assemble.ts:115,195`), сервер читает из attest только `pins`
   (`server/src/features/hub/ports-v2.ts:310-318`). Posture-writer без posture-reader — для
   sudo это значит «никакого posture-гейта нет», вопреки формулировке
   `docs/design/muzzle-tunnel.md:329`.
6. **`HubOpsPort.onEventAck` есть в библиотеке и отсутствует в сервере.** Ядро зовёт
   `ops.onEventAck?.(...)` (`packages/tunnel/src/hub.ts:692`), серверный порт его не
   реализует — прямой комментарий «intentionally absent» (`server/src/features/hub/ports-v2.ts:395`).
   Док перечисляет его как рабочую точку (`docs/design/muzzle-tunnel.md:331`).
7. **Close-причина `4409` другая, чем в трёх местах дока:** реально `close(4409, "session_conflict", {retryAfterMs})`
   (`packages/tunnel/src/hub.ts:439`), в доке — `session_conflict;stale_ms=<n>`
   (`docs/protocol-v1.md:80,488,648`), и клиент парсит именно `retryAfterMs`
   (`clients/basic/src/channel/reconnect.ts:100-107`).
8. **Security-утверждение про CSRF неверно:** `server/README.md:929` говорит
   «защита строится на `SameSite=Strict`», код ставит `SameSite=Lax`
   (`server/src/core/cookies.ts:61`). Реальная защита — Origin-guard
   (`server/src/core/http/origin.ts:6-15`), а не кука.
9. **Пути к файлам в доках мертвы:** `features/secrets/ops.ts` упоминается в
   `docs/protocol-v1.md:5` и `server/README.md:16,192,734` — такого файла нет; хендлер
   живёт в `server/src/features/vault/ops.ts:364`.
10. **`pins 0x07` не существует.** Док и runbook описывают отдельный фрейм после `welcome`
    (`docs/protocol-v1.md:105-113`, `docs/cert-rotation.md:28-29,76-78`), в v2 пины едут в
    `ATTEST.pins` (`packages/wire/src/messages/handshake.ts:167-168`), хеширование — в
    `onAttest` (`server/src/features/hub/ports-v2.ts:314-316`).

---

## Таблица расхождений

### A. Провод и контракт

| #   | Док (file:line)                       | Утверждение                                                                                                                                         | Код (file:line)                                                                                                                                                                                                                                         | Вердикт | Что делать                                                       |
| --- | ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ---------------------------------------------------------------- |
| 1   | `to-be-fixed.md` (нет файла)          | Файл предложен как источник расхождений                                                                                                             | отсутствует в дереве и в `git log --all -- '*to-be-fixed*'`                                                                                                                                                                                             | missing | delete из постановки / создать заново, если нужен                |
| 2   | `docs/protocol-v1.md:3-5`             | «Shared contract. server/, clients/* и e2e/ implement this document»; реализация в `features/secrets/ops.ts`                                        | `packages/wire/src/header.ts:23-33`; `server/src/features/hub/transport-tcp-exclave.ts:14` («Exclave transport (v2)»); `server/src/features/vault/ops.ts:364`                                                                                           | wrong   | rewrite (док перестаёт быть контрактом)                          |
| 3   | `docs/protocol-v1.md:73-75`           | Фрейм `uint32BE bodyLen \| uint8 type \| body`; `welcome 0x01`, `op 0x02`, `ok 0x03`, `err 0x04`, `ping 0x05`, `pong 0x06`, `pins 0x07`, `bye 0x7F` | `packages/wire/src/messages/constants.ts:8-34` (HELLO 0x01, WELCOME 0x02, ATTEST 0x03, READY 0x04, OP 0x10, RESULT 0x11, ERROR 0x12, EVENT 0x20, PING 0x30, BYE 0x7f)                                                                                   | stale   | rewrite                                                          |
| 4   | `docs/protocol-v1.md:82`              | Cap на фрейм `max(512 KiB, 3 × MUZZLE_OPS_FRAME_BYTES)`                                                                                             | `packages/wire/src/header.ts:33` (глобально 512 KiB, per-type maxBody), `server/README.md:376` (inbound queue `max(8 MiB, 3 × cap)` — это про очередь, не про фрейм)                                                                                    | stale   | rewrite                                                          |
| 5   | `docs/protocol-v1.md:87,90-101`       | После mTLS первым фреймом идёт `welcome` с `exclaveId` и `heartbeatIntervalMs`                                                                      | `packages/wire/src/messages/handshake.ts:110-161` (`version`, `serverNonce`, `heartbeatMs`, `ackEvery`, `trustEpoch`, `resume`, `limits`, `capabilities`, `serverTime`); порядок `hello → welcome → attest → ready` — `docs/design/muzzle-tunnel.md:66` | stale   | rewrite                                                          |
| 6   | `docs/protocol-v1.md:105-113`         | Отдельный фрейм `pins 0x07` сразу после каждого `welcome`                                                                                           | пинов как типа нет (`packages/wire/src/messages/constants.ts:8-34`); пины в `ATTEST.pins` (`packages/wire/src/messages/handshake.ts:167-168`)                                                                                                           | stale   | rewrite                                                          |
| 7   | `docs/protocol-v1.md:118-131,194-201` | `welcome` несёт `protocolVersion`, `limits{maxOpFrameBytes,maxConcurrentOps,opsPerWindow,windowMs,sessionStaleMs}`                                  | `packages/wire/src/messages/handshake.ts:117` (`version`, 1..0xffff), `:40-106` (`maxBody`, `maxInflight`, `opsPerWindow`, `windowMs`, `sendWindowBytes`, `eventWindow`)                                                                                | stale   | rewrite                                                          |
| 8   | `docs/protocol-v1.md:204-206`         | `sessionStaleMs` рекламируется в welcome, сервер гарантирует пол `≥ heartbeatIntervalMs + 1`                                                        | `server/src/features/hub/ports-v2.ts:296-305` (в welcome его нет); клиент зеркалит только 2 лимита — `clients/basic/src/channel/limits.ts:4-27`                                                                                                         | stale   | delete (окно едет в `retryAfterMs`)                              |
| 9   | `docs/protocol-v1.md:150-157`         | «после `welcome` значение из `limits.sessionStaleMs` снова авторитетно»                                                                             | `clients/basic/src/channel/reconnect.ts:100-107` (только `retryAfterMs` + дефолт)                                                                                                                                                                       | stale   | rewrite                                                          |
| 10  | `docs/protocol-v1.md:80,488-490,648`  | Close `4409` с причиной `session_conflict;stale_ms=<n>`                                                                                             | `packages/tunnel/src/hub.ts:439` (`tunnel.close(4409, "session_conflict", { retryAfterMs })`); `packages/tunnel/src/tunnel.ts:200`                                                                                                                      | stale   | rewrite                                                          |
| 11  | `docs/protocol-v1.md:124-127`         | Клиентская часть — `src/exclave/session.ts` + `src/api/tcp.ts`, «один op-фрейм → один ответ по opId»                                                | файлы есть, но реализуют v2: `clients/basic/src/api/tcp.ts:1-20` импортирует `@muzzle/wire` `Op`/`ErrorMessage`                                                                                                                                         | stale   | rewrite (ссылки верны, семантика — нет)                          |
| 12  | `docs/protocol-v1.md:214-217`         | Нет `protocolVersion` ⇒ «сервер до-ops-v1», инструменты отвечают «server has no secrets protocol»                                                   | такого текста/ветки нет; гейт — `capabilities.length > 0 && !capabilities.includes(method)` (`clients/basic/src/api/tcp.ts:108-113`); `hasSecretsProtocol` удалён (`docs/design/muzzle-tunnel.md:321`)                                                  | stale   | rewrite                                                          |
| 13  | `docs/protocol-v1.md:243-245`         | Фрейм больше `MUZZLE_OPS_FRAME_BYTES` → `err bad_request {reason:"too_large"}` от хендлера                                                          | в v2 кадр режет кодек/ядро: 1009 (`packages/wire/src/frame.ts:38-51`, `docs/design/muzzle-tunnel.md:262`); `oversize()` остался только в v1-остатках (`server/src/features/hub/session-lifecycle.ts:114`)                                               | wrong   | delete (противоречит `docs/protocol-v1.md:87-91` в том же файле) |
| 14  | `docs/protocol-v1.md:87-91`           | Кадр сверх лимита и не-JSON до диспетча не доходят, в `ops_log` не попадают                                                                         | `packages/wire/src/frame.ts:38-51`; `server/src/features/vault/ops.ts:374-399`                                                                                                                                                                          | keep    | —                                                                |
| 15  | `docs/protocol-v1.md:253-255`         | `err` с `opId: null` роняет все pending ops; неизвестный код рендерится `malformed_response`                                                        | `clients/basic/src/api/tcp.ts:174-181,166-168`                                                                                                                                                                                                          | keep    | —                                                                |

### B. `server/README.md`

| #   | Док (file:line)            | Утверждение                                                                                                         | Код (file:line)                                                                                                                                                                                 | Вердикт | Что делать                                                                |
| --- | -------------------------- | ------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------------------------------------------- |
| 16  | `server/README.md:14-16`   | «контракт эксклава — Ops v1 поверх mTLS TCP (`muzzle-tcp-v1`)»; хаб маршрутизирует `op` в `features/secrets/ops.ts` | `server/src/features/hub/transport-tcp-exclave.ts:14` (v2); `server/src/features/vault/ops.ts:364`                                                                                              | stale   | rewrite                                                                   |
| 17  | `server/README.md:166`     | `core/ops.ts` = «transport-neutral Ops **v1** port»                                                                 | `server/src/core/ops.ts:1-8` (v1-нейтральный порт, но его же комментарий `:5` шлёт в `features/secrets`, где ничего нет)                                                                        | stale   | rewrite (и поправить комментарий в коде)                                  |
| 18  | `server/README.md:189-196` | В срезе `secrets/` есть `ops.ts` («WS ops v1: конверт, диспетчер, rate window»)                                     | `server/src/features/secrets/` — `ops.ts` отсутствует; хендлер в `server/src/features/vault/ops.ts`                                                                                             | stale   | rewrite (дерево не знает про `vault/`, `sources/`, `external/`, `stats/`) |
| 19  | `server/README.md:353`     | `MUZZLE_EXCLAVE_TCP_PORT` (`8443`) — канал `muzzle-tcp-v1`                                                          | `server/src/core/config.ts:209-210`; провод v2 (`packages/wire/src/header.ts:23-33`)                                                                                                            | stale   | rewrite                                                                   |
| 20  | `server/README.md:864-865` | Бенч — «22 проверки»                                                                                                | `scripts/contract-bench.ts:6` («30 checks»), 30 вызовов `check(`                                                                                                                                | wrong   | rewrite                                                                   |
| 21  | `server/README.md:17`      | typecheck — «6 workspaces»; в `README.md:55` — «all seven workspaces»                                               | 9 пакетов с `typecheck`: `server`, `clients/basic`, `web`, `e2e`, `scripts`, `packages/{protocol,wire,tunnel,validator}` (по `package.json`)                                                    | wrong   | rewrite оба                                                               |
| 22  | `server/README.md:929`     | CSRF-защита «строится на `SameSite=Strict`»                                                                         | `server/src/core/cookies.ts:61` (`SameSite=Lax`); реальный guard — `server/src/core/http/origin.ts:6-15`                                                                                        | wrong   | rewrite (security-утверждение)                                            |
| 23  | `server/README.md:918-921` | «Протокол эксклава (ops v1) реализован…; `secrets.rest` — M3 (спека заморожена в `docs/protocol-v1.md`)»            | capabilities = 3 метода (`server/src/features/vault/ops.ts:353`), `rest` отсутствует (`server/src/features/hub/ports-v2.ts:322` → `OPS_METHOD_NAMES`, `packages/protocol/src/vocabulary.ts:45`) | stale   | move to archive + rewrite (спека не описывает живой провод)               |
| 24  | `server/README.md:949-950` | «Контракт из `docs/protocol-v1.md` соблюдён»                                                                        | см. строки 2-13 отчёта                                                                                                                                                                          | wrong   | delete                                                                    |
| 25  | `server/README.md:214`     | `logs/service.ts` — «разбор query (status/limit) + кламп»                                                           | `server/src/features/logs/service.ts:23` (есть `method`), `:22-26` (`exclaveId`, `before`)                                                                                                      | stale   | rewrite                                                                   |
| 26  | `server/README.md:374-377` | env-таблица ops-лимитов (`MUZZLE_OPS_*`, кламп в `welcome.limits.maxBody`)                                          | `server/src/core/config.ts:202-205`; `server/src/features/vault/ops.ts:355`; `server/src/features/hub/ports-v2.ts:297`                                                                          | keep    | —                                                                         |
| 27  | `server/README.md:845-862` | Таблица тестов и их гарантий                                                                                        | `server/test/` — все перечисленные файлы на месте                                                                                                                                               | keep    | —                                                                         |

### C. Cert rotation

| #   | Док (file:line)                     | Утверждение                                                                                           | Код (file:line)                                                                                                                                                 | Вердикт | Что делать |
| --- | ----------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ---------- |
| 28  | `docs/cert-rotation.md:3`           | Канал `muzzle-tcp-v1`                                                                                 | v2 (`server/src/features/hub/transport-tcp-exclave.ts:14`)                                                                                                      | stale   | rewrite    |
| 29  | `docs/cert-rotation.md:28-29`       | `lastPinsHash` — «пин-сет, который connected-бинарь подтвердил в `pins`-фрейме сразу после `welcome`» | `ATTEST.pins` → `pinsHashOfFingerprints` в `onAttest` (`server/src/features/hub/ports-v2.ts:310-318`)                                                           | stale   | rewrite    |
| 30  | `docs/cert-rotation.md:76-78`       | «Old binaries never send the `pins` frame»                                                            | старые бинари не шлют `ATTEST` вовсе (v1 vs v2), поведение то же, но причина другая                                                                             | stale   | rewrite    |
| 31  | `docs/cert-rotation.md:57`          | `MUZZLE_EMBED_SERVER_CERTS` — JSON-массив PEM                                                         | `packages/protocol/src/x509.ts:361-379` (JSON parse → array → PEM-check)                                                                                        | keep    | —          |
| 32  | `docs/cert-rotation.md:26-31,38-42` | Гейт `rotation-status`: `safeToRotate`, `stale`, `upgraded`                                           | `server/src/features/exclaves/routes.ts:63-99`; `packages/protocol/src/x509.ts:452-461`                                                                         | keep    | —          |
| 33  | `docs/protocol-v1.md:44-45`         | Multi-pin: «склейка в `ca` переводом строки, иначе `Invalid CA`»                                      | `packages/protocol/src/x509.ts:370-379` (строгий JSON-массив, иначе `problem` + `console.warn` и одиночный пин — `server/src/features/exclaves/build.ts:27-35`) | stale   | rewrite    |

### D. Sudo-хуки: зарезервировано vs реализовано

| #   | Док (file:line)                    | Утверждение                                                                                             | Код (file:line)                                                                                                                                                                                                                                                | Вердикт   | Что делать                                              |
| --- | ---------------------------------- | ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | ------------------------------------------------------- |
| 34  | `docs/design/muzzle-tunnel.md:329` | `attest.posture` — «поле в `Attest`, куда клиент вкладывает posture exclave'а»                          | поле есть (`packages/wire/src/messages/handshake.ts:171`), клиент заполняет (`clients/basic/src/channel/assemble.ts:115,195`), **сервер не читает** (`server/src/features/hub/ports-v2.ts:310-318` — только `attest.pins`)                                     | missing   | rewrite: «поле в проводе, сервером игнорируется»        |
| 35  | `docs/design/muzzle-tunnel.md:330` | `ready.sudoEnabled` — «флаг в `Ready` от hub'а»                                                         | поле есть (`packages/wire/src/messages/handshake.ts:189`), сервер всегда `false` (`server/src/features/hub/ports-v2.ts:324`), клиент не читает (`clients/basic/src/channel/assemble.ts:217-231`)                                                               | missing   | rewrite: «всегда false, никем не читается»              |
| 36  | `docs/design/muzzle-tunnel.md:331` | `event sudo.decision`/`sudo.revoke` + `eventAck`; hub — `HubOpsPort.onEventAck`                         | порт объявлен и вызывается (`packages/tunnel/src/hub.ts:132,692`), в сервере **не реализован** (`server/src/features/hub/ports-v2.ts:395`); продюсера `event` в сервере нет (`grep Event.build` — пусто)                                                       | missing   | rewrite: «точка есть в пакете, в сервере не подключена» |
| 37  | `docs/design/muzzle-tunnel.md:332` | `op sudo.request` / `op sudo.report`                                                                    | методов нет: `OPS_METHOD_NAMES` = 3 (`packages/protocol/src/vocabulary.ts:45`), всё прочее → `unknown_op` (`server/src/features/vault/ops.ts:388-392`)                                                                                                         | missing   | rewrite: «методов нет, вызов даёт `unknown_op`»         |
| 38  | `docs/design/muzzle-tunnel.md:331` | Подтверждение через `send({ type: "event", … })`                                                        | в сервере `Event.build` не вызывается нигде; в клиенте `onEvent` есть только в библиотеке (`packages/tunnel/src/exclave.ts:86,477,483`), фасад его не экспонирует (`docs/design/muzzle-tunnel.md:321`)                                                         | missing   | rewrite                                                 |
| 39  | `docs/design/muzzle-tunnel.md:270` | «для sudo `event.revoke` обязан срабатывать сразу»                                                      | правило про инлайн `eventAck`/`drain` в ядре реально соблюдено (`packages/tunnel/src/hub.ts:685-698`), но ревокать нечего                                                                                                                                      | abandoned | merge в новый sudo-док                                  |
| 40  | `docs/design/muzzle-tunnel.md:16`  | «Нет `sendOp`/`sendResult`/`sendEvent`/`sendDrainAck`»                                                  | `packages/tunnel/src/tunnel.ts:400` — единственный `send(message)`                                                                                                                                                                                             | keep      | —                                                       |
| 41  | `docs/design/muzzle-tunnel.md:323` | `enroll`/`renew`/`EVENT` сохранены «под будущие фичи (sudo, онлайн-ротация)»                            | `enroll`/`renew` в сервере отсутствуют намеренно (`server/src/features/hub/ports-v2.ts:394`), клиент отвечает `renew_unsupported` (`packages/tunnel/src/hub.ts:742-752`), `autoRenew` не включён в фасаде (`clients/basic/src/channel/assemble.ts` — нет поля) | abandoned | rewrite: «поверхность есть, сервер отвечает отказом»    |
| 42  | —                                  | Ни один док не говорит «sudo не реализован, `sudoEnabled=false`, posture игнорируется» как факт статуса | см. 34-37                                                                                                                                                                                                                                                      | missing   | rewrite (в новый sudo-док, первым абзацем)              |

### E. Дубли и противоречия между доками

| #   | Док (file:line)                                                              | Утверждение                                                                                                     | Код (file:line)                                                                                                                                                                                                                           | Вердикт   | Что делать                                                                                                      |
| --- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | --------------------------------------------------------------------------------------------------------------- |
| 43  | `docs/protocol-v1.md:1-659` vs `docs/design/muzzle-tunnel.md:88-140,265-303` | Два нормативных описания одного канала, расходящихся по формату фрейма, полям `welcome`, close-причинам и пинам | прав дизайн-док: `packages/wire/src/header.ts:23-33`, `packages/tunnel/src/hub.ts:439`                                                                                                                                                    | duplicate | move `protocol-v1.md` to archive (или переписать поверх v2), оставить дизайн-док единственным описанием провода |
| 44  | `docs/design/muzzle-tunnel.md:288`                                           | «v1-парсинга `stale_ms` из текста причины на клиенте больше нет»                                                | `clients/basic/src/channel/reconnect.ts:93-107` — подтверждает                                                                                                                                                                            | keep      | — (противоположно `docs/protocol-v1.md:150-157`)                                                                |
| 45  | `docs/design/muzzle-tunnel.md:307`                                           | «v1-транспорт удалён полностью — нет feature-флага и второго порта»                                             | подтверждается; но остались v1-следы: `server/src/features/hub/session-lifecycle.ts`, `server/src/features/hub/ports.ts:51` (`oversize`), `server/src/features/exclaves/build.ts:168` (`protocol: "muzzle-tcp-v1"` в манифесте артефакта) | stale     | rewrite (плюс баг в манифесте)                                                                                  |
| 46  | `docs/plan-admin-live.md:26-28`                                              | «the Logs page merges pages by id instead of replacing»                                                         | `web/src/pages/LogsPage.tsx:203-206` (`fetchFirst("baseline")` при возврате в live), `:117-125` (baseline режет старую историю), `:145` (Refresh = `merge`)                                                                               | stale     | rewrite (верно обратное, и `docs/protocol-v1.md:603-607` это описывает правильно)                               |
| 47  | `docs/plan-admin-live-rethink.md:50`                                         | `logs.watch {exclaveId, status, reqId}` — без `method`                                                          | `server/src/features/hub/admin-requests.ts:109-111` (`method`, `MaxLength(OPS_METHOD_CHARS)`); `docs/protocol-v1.md:564` его содержит                                                                                                     | missing   | rewrite                                                                                                         |
| 48  | `docs/plan-admin-live.md:3-9`                                                | Баннер «superseded in part by rethink»                                                                          | `docs/plan-admin-live-rethink.md:36-39` (что именно удалено)                                                                                                                                                                              | keep      | move to archive (после правки 46)                                                                               |
| 49  | `docs/plan-admin-live-rethink.md:128`                                        | «`bun test` (489 pass), typecheck 6/6»                                                                          | снимок момента; `bun run typecheck` сегодня — 9 пакетов                                                                                                                                                                                   | stale     | keep как исторический снимок, не читать как текущее                                                             |
| 50  | `docs/protocol-v1.md:555`                                                    | «только три запрос-фрейма (плюс неизменный `ping`)»: `resync`, `logs.watch`, `logs.unwatch`                     | `server/src/features/hub/admin-requests.ts:56-58,133-169` — ровно три                                                                                                                                                                     | keep      | —                                                                                                               |
| 51  | `README.md:105-106`                                                          | Артефакт говорит `server/discover` (2026-07-28) и `initialize` (2024-11-05)                                     | `clients/basic/src/mcp.ts:6-7,45-52,88,104`                                                                                                                                                                                               | keep      | —                                                                                                               |
| 52  | `README.md:98-101`                                                           | `inject` — не песочница; containment придёт с `rest` (M3); ссылка на `docs/protocol-v1.md`                      | `packages/protocol/src/vocabulary.ts:118` (`rest: true` в дефолте), метода `rest` нет (`server/src/features/vault/ops.ts:345-348`)                                                                                                        | stale     | rewrite ссылку (на дизайн-док / новый ops-док)                                                                  |
| 53  | `web/README.md:39`                                                           | `SameSite=Lax`                                                                                                  | `server/src/core/cookies.ts:61`                                                                                                                                                                                                           | keep      | — (противоположно `server/README.md:929`)                                                                       |

---

## Свалки и дубли (какие доки — свалка старых идей)

**`docs/protocol-v1.md` (659 строк) — главная свалка.** Документ смешивает три разных
времени: v1-провод (удалён), v1-admin-поверхность (частично жива: `snapshot`, события,
`resync`/`logs.watch`/`logs.unwatch` — `server/src/features/hub/admin-requests.ts:56-58`),
и M2/M3-планы по секретам (`secrets.rest`, «M3 добавит…» — `docs/protocol-v1.md:215-217,449-469`).
Живое и мёртвое не разделены; проверить утверждение чтением нельзя — приходится идти в код.

**`docs/design/muzzle-tunnel.md` (355 строк) — аккуратный, но с несколькими ролями сразу:**
это и спека v2 (верна), и «design proposal» с ретроспективой шагов Step 0-6
(`:5,305-332`), и место, где живут зарезервированные sudo-хуки. Sudo-раздел безнадёжно
устарел по смыслу: он описывает точки расширения, которых в сервере нет (строки 34-39 таблицы).

**`docs/plan-admin-live.md` (882 строки) — исторический план.** Баннер о том, что часть
заменена (`:3-9`), есть, но 882 строки деталей перекрываются 142 строками
`plan-admin-live-rethink.md`, и именно старый текст содержит неверное утверждение о
LogsPage (`:26-28`). Кандидат в архив целиком, без попытки починить.

**`docs/mcp-2026-plan.md` (239 строк)** — план по MCP 2026-07-28, реализован
(`clients/basic/src/mcp.ts:6-7,45-52,88,104`). С sudo/ops пересекается только в рассказе
про `pool: true` и `4409`, и там он согласован с `README.md:117-123`. Оставить как
design record, к sudo не относится.

**`docs/plan-web-frontend.md` (267), `docs/plan-muzzle-validator.md` (143)** — вне scope
sudo/ops. Валидатор помечен «реализовано и влито» (`:3`), веб-план — план рефактора.

**`server/README.md` (963 строки) — второй по опасности дубль.** §14 «Известные
ограничения» и §15 «Уточнения реализации» дублируют протокольные утверждения
`protocol-v1.md`, причём оба текста уже неверны (строки 22-24 таблицы отчёта).
Архитектурное дерево (`:157-220`) отстало на три среза (`vault/`, `sources/`, `external/`,
`stats/` не упомянуты; `secrets/ops.ts` не существует).

**Чего нет нигде:** статуса «sudo не реализован», описания `trustEpoch` (пишется `0` в
`server/src/features/hub/ports-v2.ts:294,326` и **не читается нигде** — ни сервером, ни
клиентом), и оговорки, что пустой `capabilities` в клиенте открывает гейт
(`clients/basic/src/api/tcp.ts:111`).

---

## Что проверить перед sudo-доками

1. **Определить носитель.** Sudo-дока не может ссылаться на `docs/protocol-v1.md`: он
   описывает удалённый провод. Нужен либо переписанный v2-док, либо `docs/design/muzzle-tunnel.md`
   как единственный нормативный источник (он единственный совпадает с
   `packages/wire/src/header.ts` и `packages/wire/src/messages/constants.ts`).
2. **Зафиксировать статус-абзац.** «Sudo не реализован: `Ready.sudoEnabled` всегда `false`
   (`server/src/features/hub/ports-v2.ts:324`), `Attest.posture` сервером игнорируется
   (`:310-318`), `HubOpsPort.onEventAck` не подключён (`:395`), методов `sudo.*` нет
   (`packages/protocol/src/vocabulary.ts:45`).» Без этого абзаца любая sudo-дока читается
   как описание существующего.
3. **Решить, что является гейтом.** Сейчас единственный серверный гейт — modes/scopes
   (`plain`/`inject`/`rest`) плюс `allowed_bins`, всё в
   `server/src/features/vault/ops.ts:345-348` и `packages/protocol/src/vocabulary.ts:111-124`.
   Sudo-дока обязана сказать, наследует ли sudo этот гейт или вводит свой.
4. **Posture — сначала читатель, потом писатель.** Прежде чем документировать posture,
   определить, кто и где его проверяет. Сегодня `onAttest`
   (`server/src/features/hub/ports-v2.ts:310-318`) читает только `pins`; поле `posture`
   едет в JSON и молча теряется (валидатор `@IsObject()` —
   `packages/wire/src/messages/handshake.ts:170-171`).
5. **События и ack.** Если sudo опирается на `event`/`eventAck`, нужен продюсер на сервере:
   сегодня `Event.build` не вызывается нигде, `onEventAck` не реализован, а фасад клиента
   `onEvent` не экспонирует (`docs/design/muzzle-tunnel.md:321`). Иначе документируется
   половина RPC без ответной половины.
6. **Close-коды.** Не изобретать новые: таблица живёт в
   `server/src/features/hub/close.ts:10-20` (`CloseReason` → `TunnelCloseCode`) и обратный
   маппинг `closeReasonFor` (`:23-47`). Добавление sudo-кода = правка обоих направлений плюс
   `packages/tunnel/src/types.ts`; в доке `4409` уже сейчас описана неверно (строка 10 таблицы).
7. **Env-переменные.** Новые `MUZZLE_SUDO_*` должны попасть в `server/src/core/config.ts`
   (все читаются одним `loadConfig`, `:161-234`) и в таблицу `server/README.md:350-379`;
   сейчас таблица верна — не разломать. `MUZZLE_SESSION_STALE_MS` не рекламируется в
   welcome (строка 8 таблицы), не описывать его как клиентский лимит.
8. **Права и аудит.** `ops_log` пишет только запросную сторону и никогда `result`
   (`protocol-v1.md:78-91` — эта часть совпадает с
   `server/src/features/vault/ops.ts:374-399` и `server/src/features/hub/ports-v2.ts:365-390`).
   Sudo-дока должна явно сказать, попадает ли sudo-op в `ops_log` и с какими полями.
9. **Никаких approvals.** В коде нет ни `approval`, ни `grant` (единственный `grant` —
   OAuth Vaultwarden, `server/src/features/sources/drivers/vaultwarden.ts:198,214`).
   Если sudo-дока вводит approve-флоу — это новая фича, а не документация существующей:
   помечать как proposal, а не как поведение.
10. **Почистить до, а не после.** Пока `docs/protocol-v1.md` объявляет себя контрактом
    (`:3-5`), а `server/README.md` подтверждает соответствие (`:949-950`), любая новая
    дока наследует противоречие. Минимум перед sudo: баннер «historical, see
    design/muzzle-tunnel.md» на `protocol-v1.md`, правка `server/README.md:14-16,189-196,949-950`,
    `SameSite=Strict` → `Lax` (`:929`), «22 проверки» → 30 (`:864-865`), «6 workspaces» → 9
    (`:17`, `README.md:55`).
