# Sudo Gate v2 — дизайн (allow-all mediated root channel)

**Статус:** реализовано, протокол `EXECD_PROTOCOL_VERSION = "2.0.0"`; это
дизайн-запись shipped-поведения, а не план. Эксплуатация —
[`docs/ops/sudo-execd.md`](../ops/sudo-execd.md); нормативные формы —
`packages/protocol/src/{sudo,execd,host-state,daemon-unit}.ts`.

Главное отличие от v1, зафиксированное в этом документе: **локальной политики
команд больше нет**. `muzzle-execd` не решает, _какую_ команду можно запускать —
он проверяет, что предъявленный grant подписан Hub'ом, выписан этому хосту и
этому uid, и что файл на диске — тот самый. Решение «что именно запускать»
принимается на Hub, и именно там появится риск-движок (шов описан в §7).

**Связанные решения:** мультиплексор на паузе (`feat/mcp-multiplexer`). Sudo
Gate **не опирается** на шаринг сессии между MCP-инстансами. Фазовые планы
`docs/design/sudo-phase-{0..5}.md` — исторические документы планирования: они
описывают в том числе удалённые `sudo-policy.json`, профили и
`--print-unit`/`--check-config`, и текущим источником истины не являются.

---

## 0. Решения v2 (зафиксировано)

- **Allow-all с медиацией.** Как только для exclave включён `sudo_enabled`
  («Allow sudo» в Console), разрешена любая команда. Ни списка бинарей, ни
  профилей, ни regex на argv на хосте нет.
- **Grant несёт спецификацию.** Подписывается ровно то, что агент исполнит:
  `execPath`, `binarySha256`, `argv`, `cwd`, `runAsUid/Gid`, `timeoutMs`,
  `maxOutputBytes`, `hostId`, `callerUid`, `jti`, `exp`. Исполнитель ничего не
  досочиняет: он либо запускает подписанное, либо отказывает.
- **`muzzle-execd` = верификатор + инварианты.** Его работа — проверить подпись
  и привязки, потратить `jti` и запустить команду внутри инвариантов
  (root-owned бинарь, чистый env, systemd scope). Никакой локальной политики,
  которую можно «сузить» или «расширить».
- **Единственная локальная авторизация — `host.json`:** `hostId` (неизменяемый),
  `allowedUids` (кому вообще можно подключиться к сокету) и `allowedExclaves`
  (чьи grant'ы хост признаёт).
- **Approval model в v1:** auto-approve (`always`), но каждый `sudo.request` идёт
  через Hub (OP → SQLite → `ops_log`/audit) и разрешён только при
  `sudo_enabled = 1`. `approve`/`lease`, step-up и каналы подтверждения — TODO.
- **Blast radius принят** (§6): скомпрометированный агент или Hub получает root в
  пределах инвариантов. Это осознанное решение, а не недосмотр.
- **Платформа:** Linux + systemd (cgroup v2, `SO_PEERCRED`). macOS/Windows не
  поддерживаются; на не-Linux `posture.available = false`, а sudo-инструмент не
  предлагается — `clients/basic` продолжает работать для секретов.

---

## 1. Архитектурные инварианты

1. **Один exclave = один агент = одна admitted mTLS-сессия.** Приватный mTLS-ключ
   и идентичность остаются у непривилегированного `clients/basic` под UID агента.
   Повторный MCP-инстанс без `pool: true` получает `4409 session_conflict`
   ([packages/tunnel/src/hub.ts:438-442](../../packages/tunnel/src/hub.ts)).
2. **Один host-level root-executor на компьютер — без сети, без mTLS и без ключей
   агентов.** Системный сервис `muzzle-execd.service` (`User=root`,
   `Group=muzzle-sudo`), UDS `/run/muzzle/exec.sock` (`0660 root:muzzle-sudo`,
   каталог `0750`), идентичность — `SO_PEERCRED` ядра.
3. **Авторизация — подписанный Hub'ом one-shot grant**, жёстко привязанный к
   `(exclaveId, hostId, callerUid, execPath, binarySha256, argv, cwd, runAsUid,
   runAsGid, timeoutMs, maxOutputBytes, iat, exp)` и одноразовому `jti`.
4. **Локального «потолка политики» нет.** Единственные локальные данные —
   `host.json` (списки uid/exclave + неизменяемый `hostId`) и
   `grant-keys.json` (пины публичных ключей). Оба root-owned, оба читаются
   заново по `SIGHUP`.
5. **Отзыв/kill в v1 — best-effort в пределах `grant.exp` (≤ 60 s) и
   `timeoutMs`.** Hub мгновенно прекращает выдачу новых grant'ов и шлёт
   `EVENT sudo.revoke`; уже выданный grant живёт ≤ 60 s, а запущенная команда
   убивается только при кооперации агента (`cancel(jti)`) или по таймауту.
   Узкий control-канал `muzzle-execd → Hub` (неподдельный remote kill) — отдельный
   апгрейд, не v1.
6. **Инварианты исполнения** (единственные правила формы команды, §5): фиксированный
   `PATH`, root-owned цепочка каталогов и файла, повторный `sha256` перед запуском,
   чистый env, `systemd-run --scope` для root-запусков, denylist интерпретаторов —
   **sanity guard, не граница безопасности**.

---

## 2. Сквозной поток выполнения

```text
Agent ──MCP──► clients/basic (agent UID, mTLS) ──UDS (SO_PEERCRED)──► muzzle-execd (root, offline)
                     │                                                        │
                     │ 1. UDS prepare(command, args, cwd) ───────────────────►│ чистая ОБСЕРВАЦИЯ:
                     │                                                        │ fixed PATH → realpath →
                     │                                                        │ root-owned chain → sha256
                     │ ◄── {hostId, callerUid, command, execPath, ────────────┤
                     │      binarySha256, argv, cwd}                          │
                     │                                                        │
                     │ 2. OP sudo.request (mTLS) ──► Hub                      │
                     │      gate: posture → canPostureElevate → sudo_enabled   │
                     │      ┌──────────────────────────────────────────────┐   │
                     │      │ ШОВ РИСК-ДВИЖКА (отдельный тикет, §7)        │   │
                     │      └──────────────────────────────────────────────┘   │
                     │      sign(spec as-is) → grant {payloadB64, sigB64}      │
                     │ ◄── OP sudo.request {status:"approved", grant, sig}    │
                     │     EVENT sudo.revoke / sudo.state — nudge             │
                     │                                                        │
                     │ 3. UDS exec({payloadB64, sigB64}) ────────────────────►│ envelope → kid → подпись →
                     │                                                        │ hostId → callerUid →
                     │                                                        │ allowedExclaves → iat/exp/TTL →
                     │                                                        │ claim jti → re-check бинаря →
                     │                                                        │ spawn в scope + audit
                     │ ◄── {exitCode, signal, durationMs, stdout, stderr, …}  │
                     │                                                        │
                     │ 4. OP sudo.report ──► Hub (audit row + ops_log)        │
```

**Ключевое свойство шага 1–2:** `prepare` — это наблюдение, а не разрешение.
Если скомпрометированный агент солжёт в `sudo.request` (подменит `hostId`,
`callerUid`, `execPath`, `binarySha256` или `argv`), Hub подпишет именно эти
значения — и `muzzle-execd` на шаге 3 отвергнет grant по несовпадению с реальным
`SO_PEERCRED`, локальным `hostId` или `sha256(fd)` (fail-closed). Никакого
второго «мнения» на хосте для этого не нужно: привязки и есть мнение.

**Важно для `clients/basic`:** `sudo.request` отвечает мгновенно (в v1 — сразу
`approved` + grant), не занимая `maxInflight`-слот; диспетчеризация `tools/call`
конкурентная и поддерживает `notifications/cancelled`, чтобы ожидание не
морозило `secrets.*` и `ping`. В v2-туннеле (`resume: false, eventWindow: 0`)
`EVENT` — только nudge, а SQLite на Hub — единственный source of truth; после
реконнекта клиент доопрашивает `OP sudo.status { requestId }` и получает тот же
подписанный grant, если он ещё не истёк.

---

## 3. Что подписывается: payload grant'а

Подпись ставится по **сырым байтам закодированного payload** (как JWS/PASETO),
поэтому канонизация не может разъехаться между Hub'ом и исполнителем:

```text
envelope     = { payloadB64: base64url(utf8(json)), sigB64: base64url(sig) }
signingInput = "muzzle-sudo-grant-v1\0" || ascii(payloadB64)
```

```json
{
  "v": 1,
  "kid": "a1b2c3d4e5f60708",
  "alg": "ed25519",
  "jti": "0194f0c0-...",
  "requestId": "sr_...",
  "exclaveId": "ex_b9b8d009",
  "hostId": "host_0194f0c0-1111-7222-8333-444455556666",
  "callerUid": 1001,
  "execPath": "/usr/bin/systemctl",
  "binarySha256": "<64 lowercase hex>",
  "argv": ["restart", "--", "nginx.service"],
  "cwd": "/",
  "runAsUid": 0,
  "runAsGid": 0,
  "timeoutMs": 60000,
  "maxOutputBytes": 1048576,
  "iat": 1765450000,
  "exp": 1765450060
}
```

Полей `profile`, `allowedBins` и `policyHash` в контракте нет: спецификация
команды и есть политика. Ограничения (`SUDO_REQUEST_LIMITS`) общие для Hub'а,
консоли и исполнителя: конверт ≤ 16 KiB, `timeoutMs` 1 000…600 000,
`maxOutputBytes` ≤ 1 MiB, `exp - iat` 5…60 s.

---

## 4. Проверки в `muzzle-execd`

`verifyGrant` (`clients/execd/src/verify.ts`) — шесть шагов, каждый fail-closed,
и все они про привязки, а не про «полезность» команды:

1. **Закалка конверта:** строгий base64url и размер ≤ 16 KiB _до_ декодирования.
2. **Подпись:** `kid` найден в `grant-keys.json`, `alg` совпадает с алгоритмом
   ключа, `sigB64` валиден над `prefix || payloadB64` verbatim. Неизвестный `kid`,
   дрейф алгоритма и плохая подпись дают один код `grant_invalid_signature`, но
   различимы в `details.reason` (`unknown_kid` / `alg_mismatch` /
   `bad_signature`).
3. **`payload.hostId === host.json.hostId`** — grant выписан этой машине.
4. **`payload.callerUid === SO_PEERCRED.uid`** — grant выписан этому подключению.
5. **`host.allowedExclaves.includes(payload.exclaveId)`** — exclave привязан к
   этому хосту. Список читается на каждый вызов, поэтому `SIGHUP`, добавивший
   exclave, действует без рестарта.
6. **Свежесть:** `iat ≤ now + clockSkewSec` (5 s), `now < exp`, `0 < exp - iat ≤
   maxGrantTtlSec` (60 s).

Дальше `runner.exec`:

7. **`jti`** атомарно вставляется в `jti.db` (SQLite WAL, `0600 root:root`) _до_
   спавна; конфликт → `grant_replayed`. Записи чистятся только после
   `exp + 300 s`, поэтому рестарт демона не открывает replay-окно.
8. **Файл — тот самый:** повторный `realpath`, проверка root-owned цепочки
   каталогов, `sha256` сравнивается с `payload.binarySha256`
   (`binary_changed`), и только потом спавн.

---

## 5. `muzzle-execd`: верификатор и инварианты

Раз политики нет, у исполнителя остаются две работы: доказать право на запуск
(§4) и удержать инварианты исполнения. Инварианты — это правила формы, а не
суждения о команде:

| Инвариант                | Что делает                                                                                                                                                | Где             |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- |
| Фиксированный `PATH`     | `/usr/sbin:/usr/bin:/sbin:/bin`, никогда `process.env.PATH`                                                                                               | `runner.ts`     |
| Root-owned цепочка       | бинарь — обычный файл, `uid 0`, без group/world-write; **вся** цепочка каталогов root-owned и не записываемая                                             | `runner.ts`     |
| `sha256` до и после      | хеш на `prepare`, повторная проверка перед спавном                                                                                                        | `runner.ts`     |
| Чистый env               | сборка `PATH`/`HOME`/`LANG`, никаких `LD_*`, никакого наследования                                                                                        | `invariants.ts` |
| Denylist интерпретаторов | `sh`, `bash`, `dash`, `zsh`, `ksh`, `fish`, `python*`, `perl`, `ruby`, `node`, `bun`, `deno`, `env`, `sudo`, `su`, `doas`, `chroot`, `nsenter`, `unshare` | `invariants.ts` |
| systemd scope            | `systemd-run --scope` с `TasksMax`/`MemoryMax`, `KillMode=control-group`; без реального systemd root-запуск отказывает (`scope_required`)                 | `runner.ts`     |
| Ресурсные потолки        | всё в `EXECD_DEFAULTS` (`config.ts`), без файла и без override на живом хосте                                                                             | `config.ts`     |
| Аудит                    | одна JSON-строка в journald на `exec`/`refused`/`cancelled`/`timeout`, без raw stdout/stderr/argv                                                         | `audit.ts`      |

**Denylist — это sanity guard, а не граница.** Он отсекает очевидный foot-gun
(«запусти shell и делай что хочешь») и держит строку аудита читаемой, но
обходится тривиально (`busybox sh`, скомпилированная обёртка, `system()` в
`awk`). Опираться на него в модели угроз нельзя — и в коде он так и
документирован.

Ту же роль играет отказ от `executor.json`: ресурсные и временные потолки
вкомпилированы, файла нет, значит нет и способа «поговорить» хост в более
широкие лимиты.

---

## 6. Принятый blast radius

Это не раздел «как мы защитились», а раздел «что произойдёт, когда что-то
сломается». Решение принято сознательно: v1 — медиируемый root-канал, а не
песочница.

| Сценарий                             | Последствие                                                                                                  | Чем ограничено                                                                                                                                                     |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Скомпрометированный **агент**        | Получает root на этом хосте: просит у Hub любую команду, при `sudo_enabled = 1` Hub подписывает              | Только инвариантами (`hostId`, `callerUid`, `allowedExclaves`, pinned kid, `jti`, root-owned бинарь) и ≤ 60 s на один grant. Никакой локальной политики команд нет |
| Скомпрометированный **Hub**          | Получает root на всех хостах, чьи `grant-keys.json` пинят его ключ, для каждого exclave из `allowedExclaves` | Локально: `host.json` (какие uid/какие exclave), deny-all-формы (пустые `keys`/`allowedUids`/`allowedExclaves`) и `systemctl stop muzzle-execd`                    |
| Агент игнорирует `EVENT sudo.revoke` | Использует уже полученный grant ровно один раз                                                               | `exp ≤ 60 s`; запущенная команда — `timeoutMs` либо `cancel`                                                                                                       |
| Агент исполняет «не то»              | Не может: grant связывает `execPath`+`binarySha256`+`argv`+`cwd`, а хост перепроверяет файл                  | Подпись + повторный `sha256` + root-owned цепочка                                                                                                                  |

Что действительно держится и на что можно опираться: короткоживущий подписанный
одноразовый grant на каждый вызов, root-owned пути с перепроверкой хеша,
переживающий рестарт replay-леджер, полная строка аудита на вызов и выключенный
по умолчанию гейт (`sudo_enabled = 0` у каждого exclave).

Ожидание «execd не даст сделать опасное» — **неверно** по построению. Если
нужно «только эти команды», это ограничение живёт на Hub'е (§7), а не на хосте.

---

## 7. Риск-движок: шов перед подписью

Место, где v2 станет «умным», уже определено и оставлено пустым намеренно:
`handleSudoRequest` (`server/src/features/sudo/service.ts`) собирает
`SudoGrantPayload` из подготовленной спецификации и вызывает
`deps.signer.signGrant(payload)`. **Всё, что будет решать «подписывать или
нет», встаёт между этими двумя строками.**

- Вход: подготовленная спецификация (`execPath`, `binarySha256`, `argv`, `cwd`,
  `timeoutMs`, `maxOutputBytes`), `exclaveId`, `hostId`, `callerUid`,
  `requestId`, история `sudo_requests`/`ops_log` этого exclave.
- Выход: `allow` (подписываем как сегодня), `deny` (типизированный `SudoError`,
  строка аудита) или `require_approval` (`pending` + `EVENT` + step-up UI).
- Почему именно здесь: до подписи нет «полуодобренного» артефакта, который
  кто-то сможет предъявить; после подписи любое решение — уже только отзыв в
  пределах 60 s.
- Что НЕ делаем в v1 и что остаётся тикетом риск-скоринга
  (`bafyreib43uqpgfpk32fclsffzn35yxsbmfhyhqyug3uljdupaskgyupogm`):
  правила, скоринг, `approve`/`lease`, step-up, `ApprovalsPage`. Локальный
  policy-файл для этого не возвращается: решение живёт на стороне, которая
  видит все exclave'ы и весь аудит.

---

## 8. Что удалено в 2.0.0 (и почему)

| Удалено                                                                                                     | Почему                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `/etc/muzzle/sudo-policy.json`, `clients/execd/src/policy.ts`, профили, `argv`-матчеры                      | Allow-all: политика команд переехала на Hub как будущий риск-движок; локальный файл давал ложное чувство границы и расходился с реальностью |
| `allowedBins` / `allowedBinsCorrupt` (`ExclaveSudoState`, `bin_not_allowed`, `scope_corrupt`)               | То же: списка бинарей больше нет ни на сервере, ни в UI                                                                                     |
| `profile` в `SudoGrantPayload`, `SudoRequestParams`, `ExecdPrepare*`                                        | Спецификация стала явной; подписывается exact spec                                                                                          |
| `policyHash` в posture                                                                                      | Нечего хешировать; posture показывает `hostId`, `pinnedGrantKids`, `agentUid`, `version`                                                    |
| Коды `policy_unavailable`, `policy_denied`                                                                  | Заменены `protocol_mismatch`; политики, которую можно не найти, больше нет                                                                  |
| `/etc/muzzle/executor.json`, `loadExecutorConfig`, `--config`, `--policy`, `--print-unit`, `--check-config` | Все потолки вкомпилированы (`EXECD_DEFAULTS`); CLI теперь `run`/`version`/`status`/`keys set`/`uninstall`                                   |
| Обратная совместимость `1.0.0`                                                                              | Dual-protocol shim не делаем: старый агент получает `protocol_mismatch` (эскалация на время rollout'а — принятая)                           |
| `fexecve`/`execveat` TOCTOU-закрытие                                                                        | Остаётся v2: сейчас root-owned цепочка + повторный `sha256` (спайк — [`spike-fexecve-result.md`](./spike-fexecve-result.md))                |

---

## 9. Ключи, ротация, replay, revoke

### 9.1. Ключ подписи грантов

- **Отдельный ключ** (не `server-key.pem` из `server/src/core/tls.ts`): ротация
  TLS и пересборка бинарей не ломают `muzzle-execd`, а ротация ключа грантов не
  требует пересборки `clients/basic`.
- **Алгоритм:** `alg: "ed25519" | "ml-dsa-65"` (оба в Bun `node:crypto`).
  Дефолт — `ed25519`; `ml-dsa-65` (~3.3 KiB) помещается в `OpResult`, но к
  подписям с TTL 60 s «harvest now, forge later» не применим, поэтому PQ —
  опция, а не необходимость.
- **Идентификатор:** `kid = sha256(spkiDer).slice(0, 16)`; публичный ключ в
  фрейме не передаётся, только `kid`.

### 9.2. Хранение и доставка

- **Hub:** `<dbDir>/sudo-grant-key.pem` (`0600`) + `<dbDir>/sudo-grant-pub.pem`
  (`0644`), пути переопределяются `MUZZLE_SUDO_SIGNING_KEY_PATH` /
  `MUZZLE_SUDO_SIGNING_PUB_PATH`. Половина пары на диске — abort старта (никакой
  тихой регенерации, которая молча сломает все хосты).
  `GET /api/sudo/signing-keys` отдаёт `{ active, staged, grantKeysJson }`.
- **Хост:** публичные ключи — **out-of-band, под root**, в
  `/etc/muzzle/grant-keys.json`. TOFU/автоподхват ключа через непривилегированный
  канал агента запрещён. Рядом — `/var/lib/muzzle-execd/host.json` с неизменяемым
  `hostId` (генерируется при установке как `host_<uuidv7>`, не путать с
  `hostname`) и двумя списками. Поддерживаемый путь записи `grant-keys.json` —
  `sudo muzzle-execd keys set <file>` (а не правка руками): валидация тем же
  лоадером, атомарная замена (`0644 root:root`) и `SIGHUP` одной командой.

### 9.3. Ротация (zero-downtime, по образцу `docs/cert-rotation.md`)

1. **Stage:** на Hub кладётся второй ключ (`MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH`);
   подпись продолжается `kid_old`.
2. **Distribute:** на каждом хосте `sudo muzzle-execd keys set <file>` с массивом
   `[old, new]` — файл заменяется атомарно, демон получает `SIGHUP`.
3. **Gate:** `probe` отдаёт `pinnedGrantKids`, exclave отправляет их в
   `Attest.posture`; `GET /api/sudo/rotation-status?kid=<kid_new>` показывает
   `safeToRotate: true`, когда все активные sudo-хосты подтвердили `kid_new`.
4. **Promote:** Hub переключает активный ключ на `kid_new`; старые гранты
   истекают за ≤ 60 s.
5. **Cleanup / emergency revoke:** `keys set` с файлом без скомпрометированного
   `kid` (вплоть до `{"v":1,"keys":[]}` — deny-all для всех grant'ов).

### 9.4. Replay, expiry, revoke

- **Replay:** блокируется локальным `used_jti` до спавна, переживает рестарт
  `muzzle-execd`. На Hub `jti` уникален в `sudo_requests`; повторный
  `sudo.status` новый `jti` не выписывает.
- **Expiry:** grant отвергается при `now >= exp` (`grant_expired`);
  `ExpiryCoordinator` зачищает истёкшие блобы, `sudo.report` стирает
  `grant_payload_b64`/`grant_sig_b64`.
- **Revoke:** до выдачи — 100 % гарантия (Hub прекращает выдачу); после выдачи —
  `EVENT sudo.revoke` + `revokeEpoch` у честного клиента; скомпрометированный
  агент ограничен одним использованием внутри `exp` (§6).

---

## 10. Требования к документации

Три независимых аудита (отчёты удалены из репо — история в git) нашли ~85
расхождений. Для sudo-доков остаются обязательными:

1. **Не ссылаться на `docs/archive/protocol-v1.md`** (удалённый v1-wire);
   нормативный источник — `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.
2. **Первый абзац sudo-доки — статус.** Для v2: `Ready.sudoEnabled`
   вычисляется из `sudo_enabled` + elevating posture; `Attest.posture`
   сохраняется в `onAttest` и питает `sudo.status`/rotation-status;
   `Event`/`EventAck` в проводке, `onEventAck` остаётся опциональным.
3. **Ошибки:** `ErrorMessage` имеет обязательный `retryable`; sudo-коды — из
   `EXECD_ERROR_CODES`, close-коды — из `packages/wire/src/close.ts`.
4. **4409** — `reason="session_conflict"` + `retryAfterMs` (структурное поле),
   не `stale_ms` в тексте.
5. **Лимиты:** wire 512 KiB, `Op` 128 KiB, `Event` 8 KiB; grant едет в
   `OpResult`, `Event` — только nudge.
6. **`Op.deadlineMs`** обязателен на wire, но сервер его не исполняет; дедлайн
   10 с — клиентский. Sudo не должен обещать серверный дедлайн.
7. **`pool:true`/`cwd`** — поведение клиента OpenCode, внешнее; в Muzzle — один
   admitted mTLS на exclave, дубликаты → 4409.
8. **Профили/policy не описывать как текущие.** `docs/design/sudo-phase-*.md` —
   исторические планы; актуальны этот документ и
   [`docs/ops/sudo-execd.md`](../ops/sudo-execd.md).

### Решения и TODO

**Зафиксировано:** allow-all с медиацией; grant несёт спецификацию; Ed25519 по
умолчанию, ML-DSA-65 опционально; `Event` не трогать; Linux-only; blob'ы grant'а
стирать после `sudo.report` и в `ExpiryCoordinator`.

**TODO:** риск-движок и `approve`/`lease` + step-up (шов в §7); `ApprovalsPage`
и по-токенный рендер `argv`; `fexecve`/`execveat` hardening; macOS executor
(`launchd`, `getpeereid`); проверка ML-DSA-65 в `node:crypto` на живом хосте;
политика хранения grant-блобов, если понадобится аудит.
