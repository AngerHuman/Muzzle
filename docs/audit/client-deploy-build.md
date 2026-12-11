# Docs audit: client / deploy / build / runtime

Scope: README.md, server/README.md, web/README.md, docs/**, Dockerfile, docker-compose.yml,
clients/basic (build.sh, src/config.ts), server/src/core/config.ts, server/src/features/exclaves/build.ts,
scripts/**, package.json, .github/workflows. База: main@6ba1e13 (ветка chore/docs-audit).

Вне scope и сознательно не оценено: packages/wire/tunnel protocol internals (другой аудитор),
CHANGELOG.md, web UI components. Замечания про protocol-v1.md ограничены тем, что влияет на
build/env/лимиты/close-коды клиента.

## TL;DR (самое опасное)

1. `docs/protocol-v1.md` описывает **старый v1 wire-фрейминг** (`uint32BE|uint8`, типы 0x01–0x7F) и
   `welcome.limits.{maxOpFrameBytes,maxConcurrentOps,sessionStaleMs}` — код давно гоняет v2 codec
   `@muzzle/wire` (10-байтовый заголовок `MZ2\0`, другие имена limits). Док «заморожен», но на
   уровне байтов устарел.
2. `server/README.md:778` требует Vite-прокси в dev — код (`web/vite.config.ts:5-9`) и `web/README.md`
   явно говорят «no proxy, CORS + VITE_API_BASE». Прямое противоречие в deploy-инструкции.
3. Docker-deploy: `docker-compose.yml:15-16` монтирует `./secrets.json`, которого нет в свежем
   клоне (есть только `secrets.example.json`, `secrets.json` в .gitignore) — Docker создаст
   **каталог**, и `VAULT_SEED_FILE_PATH` попадёт в варнинг при старте. И ни compose, ни
   `server/README.md:827-834` не говорят про `MUZZLE_WEB_PASSWORD` — в образе `NODE_ENV=production`,
   пароль генерируется и печатается только в лог контейнера.
4. `server/README.md:798,865` говорят «22 проверки» у `bench:server`; в `scripts/contract-bench.ts`
   ровно **30** `check()` (и шапка файла, и README.md:57 говорят 30).
5. `server/README.md:960` утверждает, что mock-манифест содержит сырой токен в `runtime.token` —
   в коде `build.ts:139-165` токена нет вообще, токен никуда не вшивается (`build.sh:13-14`
   маппит `TOKEN`→`MUZZLE_EMBED_TOKEN`, который **ничто не читает**). Security-relevant: доки
   намекают на token-аутентификацию, которой нет — идентичность только по fingerprint сертификата.
6. `Dockerfile:65` — комментарий «self-signed Ed25519 certs», а дефолт давно `ml-dsa-65`
   (`server/src/core/config.ts:216`, `server/src/core/tls.ts:35`).
7. `server/README.md` (структура :173-250, диаграмма :60-69, REST-таблица :618-650, конфиг :345-379)
   не знает про `features/sources`, `features/external`, `features/vault`, `core/providers` и про
   env `MUZZLE_SOURCE_*` (`config.ts:229-234`) — существующий `/api/sources*` вообще не задокументирован.
8. `web/README.md:67` называет cookie `muzzle_session_<port>` — в коде просто `muzzle_session`
   (`server/src/features/auth/service.ts:26`).
9. `README.md:44,55` — «7 workspaces», а их 9 (`package.json:7-17`); в карте репозитория нет
   `packages/wire` и `packages/tunnel`.
10. `docs/mcp-2026-plan.md` ссылается на несуществующие в этом репо пути (`packages/core/src/mcp/pool.ts:29,32`,
    worktree `.../mcp-pool-2026/...:200`) — это чужой репозиторий OpenCode; часть плана уже реализована
    (`clients/basic/src/mcp.ts`, `e2e/helpers/mcp.ts:172`). Секция про `pool:true` в README.md:105-123
    отсюда и в этом репо не проверяема.

## Таблица расхождений

| # | Док (file:line) | Утверждение | Код (file:line) | Вердикт | Что делать |
|---|-----------------|-------------|-----------------|---------|------------|
| 1 | docs/protocol-v1.md:73-75 | Фрейм = `uint32BE bodyLen \| uint8 type \| JSON`, типы `welcome 0x01 … bye 0x7F`, аддитивный `pins 0x07` | packages/wire/src/header.ts:10-33 — 10-байтовый заголовок `MZ2\0 \| ver 0x02 \| type \| bodyLen`; legacy-кадры обязаны падать (packages/wire/src/legacy.test.ts:6-17, version.ts:2 `PROTOCOL_VERSION = 2`) | stale (v1 wire откинут, v2 — текущий) | rewrite (или move to archive + ссылка на wire v2); согласовать с protocol-аудитором |
| 2 | docs/protocol-v1.md:193-199 | `welcome.limits = {maxOpFrameBytes, maxConcurrentOps, opsPerWindow, windowMs, sessionStaleMs}` | packages/wire/src/messages/handshake.ts:74-106 — `WelcomeLimits {maxBody, maxInflight, opsPerWindow, windowMs, sendWindowBytes, eventWindow}`; сборка в server/src/features/hub/ports-v2.ts:296-303 | stale | rewrite |
| 3 | docs/protocol-v1.md:82 | Cap фрейма `max(512 KiB, 3 × MUZZLE_OPS_FRAME_BYTES)` → bye 1009 | Wire cap фиксирован 512 KiB (packages/wire/src/header.ts:33 `WIRE_MAX_BODY`); per-type Op cap 128 KiB (packages/wire/src/messages/ops.ts:24); inbound-очередь `max(8 MiB, 3 × maxOpFrameBytes)` (server/src/features/hub/transport-tcp-exclave.ts:136-138, packages/tunnel/src/tunnel.ts:51). server/README.md:376 это описывает верно | wrong (док смешал wire-cap и очередь) | rewrite |
| 4 | server/README.md:778 | «В dev-режиме Vite-прокси должен перенаправлять /api и /ws на сервер» | web/vite.config.ts:5-9 — прокси нет, `VITE_API_BASE` из `MUZZLE_URL`; web/README.md:27-34 то же; README.md:26-27 — «talks to the real server directly over CORS» | wrong | rewrite (убрать про прокси, описать CORS + VITE_API_BASE) |
| 5 | server/README.md:812-813 | «MUZZLE_STATIC_DIR=/app/web/dist в Dockerfile — заглушка до решения по стратегии сборки UI» | Dockerfile:3-26 — multi-stage сборка web/dist; Dockerfile:56 `COPY --from=web /app/web/dist ./web/dist` | stale | rewrite (образ собирает UI) |
| 6 | Dockerfile:65 | «self-signed Ed25519 certs are generated in-process» | дефолт `ml-dsa-65`: server/src/core/config.ts:216 (`certAlgEnv(..., "ml-dsa-65")`), server/src/core/tls.ts:35 `DEFAULT_CERT_ALG = "ml-dsa-65"` | stale (комментарий) | rewrite комментарий |
| 7 | server/README.md:798, 864-865 | `bun run bench:server` — «22 проверки» | scripts/contract-bench.ts — 30 `await check(` (line 6: «30 checks»); README.md:57 «30-check» верно | stale | rewrite (22 → 30) |
| 8 | server/README.md:960 | «Mock-артефакт содержит сырой токен в `runtime.token`» | server/src/features/exclaves/build.ts:139-165 — манифест без `token`; `ArtifactBuildInput` (build.ts:45-63) токена не принимает; routes.ts:167-184 токен не передаёт | wrong | delete/rewrite; заодно убрать намёк на token-аутентификацию |
| 9 | clients/basic/build.sh:13-14 | `TOKEN` → `MUZZLE_EMBED_TOKEN` при сборке | `MUZZLE_EMBED_TOKEN` никто не читает: clients/basic/src/config.ts:50-82 — только `MUZZLE_EMBED_BASE_URL/_EXCLAVE_TCP_PORT/_CLIENT_CERT/_CLIENT_KEY/_SERVER_CERT/_SERVER_CERTS`; enroll-сообщение с token мертво (packages/wire/src/messages/enrollment.ts:17, server/src/features/hub/ports-v2.ts:331 «never an enroll») | stale (leftover откинутой идеи) | delete маппинг (в коде; в доках не упоминать) |
| 10 | server/README.md:512 | «4401 значит “токен терминально плох”» | 4401 = invalid_certificate по close-кодам (docs/protocol-v1.md close table; server/src/features/hub/close.ts); токен по проводу не проверяется — identity = fingerprint сертификата (transport-tcp-exclave.ts, ports-v2.ts resolvePeer) | wrong (security-relevant mislabel) | rewrite: 4401 = сертификат не валиден |
| 11 | server/README.md:456-458; web/README.md:59-60 | «Пароль для `bun run pair` берётся из `MUZZLE_PASSWORD`» | scripts/pair.ts:20-24 — `MUZZLE_WEB_PASSWORD ?? MUZZLE_SERVER_PASSWORD ?? MUZZLE_PASSWORD`; primary — `MUZZLE_WEB_PASSWORD` (как в quick start README.md:20) | stale (неполный список env) | rewrite (перечислить все три + приоритет) |
| 12 | web/README.md:67 | cookie `muzzle_session_<port>`, port-scoped | server/src/features/auth/service.ts:26 и server/src/core/cookies.ts:26 — `SESSION_COOKIE = "muzzle_session"`; server/README.md:109,500 то же | wrong | rewrite |
| 13 | docker-compose.yml:15-16 + server/README.md:833-834 | «опциональный `secrets.json`» монтируется в `/app/secrets.json` | repo: только secrets.example.json; .gitignore:45 `secrets.json`. При отсутствии файла Docker создаёт каталог → `VAULT_SEED_FILE_PATH` существует (dir) → `existsSync` true (server/src/app.ts:266) → `importFlatSeedFile` падает → warn (app.ts:273-276). Сервер стартует, но с шумом | wrong (deploy-инструкция вводит в заблуждение) | rewrite: `cp secrets.example.json secrets.json` или optional-монт; описать поведение |
| 14 | server/README.md:827-834 (Docker-секция); README.md (вообще нет Docker) | `docker compose up --build`, «монтирует ./data и опциональный secrets.json» — ни слова про пароль | Dockerfile:57 `NODE_ENV=production`; docker-compose.yml нет `MUZZLE_WEB_PASSWORD` → config.ts:151-155 генерирует случайный пароль, печать только в лог (server/README.md:395-397); docker-smoke.yml выставляет `-e MUZZLE_WEB_PASSWORD=smoke-test` | missing | дописать: задать MUZZLE_WEB_PASSWORD или читать баннер логов |
| 15 | README.md:44, 55; map :30-42 | «Bun workspaces: 7 перечислены», «typecheck — all seven workspaces»; в карте нет `packages/wire`, `packages/tunnel` | package.json:7-17 — 9 workspaces; у всех 9 есть script typecheck (`bun --filter '*' typecheck`, package.json:23) | stale + missing | rewrite (9 workspaces, добавить wire/tunnel в карту) |
| 16 | server/README.md:173-250 (структура), :60-69 (диаграмма), :618-650 (REST), :345-379 (env) | нет `features/sources`, `features/external`, `features/vault`, `core/providers|context|tls|ratelimit|text`; нет маршрутов `/api/sources*`, `/api/bindings/:secretId`, `/api/secrets/:id/binding|unbind`, `/api/exclaves/rotation-status`; нет env `MUZZLE_SOURCE_*` | server/src/features/{sources,external,vault}/; routes: sources/routes.ts:50-125, external/routes.ts:29-38, exclaves/routes.ts:63; env: config.ts:229-234 (`MUZZLE_SOURCE_SYNC_MS` 60s, `_MAX_CONCURRENT` 4, `_TIMEOUT_MS` 15s, `_OUTPUT_CAP` 4 MiB); build их чистит: build.ts:116-129 `scrubBuildEnv` | missing | rewrite секции (или отдельный док по sources) |
| 17 | server/README.md:645 | `GET /api/logs?exclaveId=&method=&status=&limit=` | код принимает ещё `before` (server/src/features/logs/service.ts:23-26; protocol-v1.md:127 с `before` верен) | stale (неполный список параметров) | rewrite (добавить `before`) |
| 18 | server/README.md:878-880 | coverage manifest покрывает `server/src/**` и `clients/basic/src/**` | scripts/check-coverage.ts:31-36 `PRODUCT_ROOTS` = server/src, clients/basic/src, **packages/protocol/src, packages/validator/src** | stale (неполно) | rewrite |
| 19 | web/README.md:110 (layout), :82-95 (API-таблица) | страницы «Login, Exclaves, Secrets»; API-таблица без logs/sources/stats/sessions | web/src/pages/: LoginPage, LogsPage, SecretsPage, SourcesPage, ExclavesPage; маршруты /api/logs, /api/sources*, /api/stats, /api/sessions есть (server routes) | stale | rewrite |
| 20 | docs/mcp-2026-plan.md:9,29,32,63,200,237-238 | ссылки на `packages/core/src/mcp/pool.ts`, `packages/core/test/mcp/pool.test.ts`, worktree `…/Muzzle-worktrees/mcp-pool-2026/scripts/spike-mcp-2026.ts` | в этом репо нет `packages/core` (есть protocol/tunnel/wire/validator); путь worktree — внешний репозиторий OpenCode. План частично реализован: dual-revision в clients/basic/src/mcp.ts:6-7,88; e2e discover в e2e/helpers/mcp.ts:168-172; spike лежит в scripts/spike-mcp-2026.ts | proposal (частично implemented; ссылки вне репо) | keep как дизайн-запись или move to archive; в README.md:105-123 отметить, что pool — поведение клиента OpenCode |
| 21 | README.md:105-123 | секция про `pool:true`/`cwd`/`protocol:"legacy"` → 4409 | верифицируемо только в OpenCode (внешний код); в этом репо сторона Muzzle: одна сессия на exclave → 4409 (server/src/features/hub), клиент ретраит (clients/basic) | proposal-sourced, in-repo part OK | keep, но пометить источник; проверить по opencode-репо |
| 22 | docs/plan-web-frontend.md:49,167,176,181-184 | `scripts/check-web-rules.ts`, `script/ast-grep/sgconfig.yml`, `packages/contract` | не существуют: scripts/ = check-coverage, contract-bench, pair, spike-mcp-2026; packages/ = protocol, tunnel, wire, validator; линт — biome (biome.json, package.json:22 `check`) | abandoned (proposal, ссылки на несуществующее) | move to archive или пометить implemented/superseded |
| 23 | docs/plan-admin-live.md:17,25; docs/plan-admin-live-rethink.md:128 | «typecheck 6 workspaces / 6/6», «489 pass» | сейчас 9 workspaces с typecheck (package.json:7-17) | stale (proposal-числа) | move to archive (plan-admin-live сам помечен superseded by rethink) |
| 24 | .dockerignore:9 | исключает `experiments` | каталога `experiments/` в репо нет (как и STUDY.md из scope) | stale (leftover) | delete строку (в коде; отметить) |
| 25 | server/README.md:367 | `MUZZLE_BUILD_SCRIPT` default `<repo>/clients/basic/build.sh` | server/src/core/config.ts:73-75 `DEFAULT_BUILD_SCRIPT` из `import.meta.url`; в Docker-образе резолвится в `/app/clients/basic/build.sh` (Dockerfile:53 `COPY clients/basic`) — ок | keep (верно) | keep |
| 26 | server/README.md:743-756 (env сборки) | build-скрипт получает `BUN_BIN, OUTFILE, BUILD_TARGET, MUZZLE_EMBED_BASE_URL/_EXCLAVE_TCP_PORT/_CLIENT_CERT/_CLIENT_KEY/_SERVER_CERT`; `MUZZLE_EMBED_SERVER_CERTS` пробрасывается | server/src/features/exclaves/build.ts:178-186 — в точности эти env; `MUZZLE_EMBED_SERVER_CERTS` проходит через `...process.env` и валидируется (build.ts:27-36,192); clients/basic/build.sh:18-22 `--env="MUZZLE_EMBED_*" --no-compile-autoload-dotenv --no-compile-autoload-bunfig` | keep (верно) | keep; добавить в конфиг-таблицу строку про `MUZZLE_EMBED_SERVER_CERTS` (сейчас только в §9) |
| 27 | clients/basic/src/config.ts:50-82 vs docs | fallback-env `BASE_URL/EXCLAVE_TCP_PORT/CLIENT_CERT/CLIENT_KEY/SERVER_CERT/SERVER_CERTS` для dev | build.sh:9-11 маппит только `BASE_URL`→`MUZZLE_EMBED_BASE_URL` (и мёртвый `TOKEN`); в скомпилированном бинарнике plain-env не вшиты (`--env="MUZZLE_EMBED_*"`) | missing в доках | задокументировать, какие env работают только в dev (не в бинарнике) |
| 28 | server/README.md:689 | `target`: 5 значений | packages/protocol/src/vocabulary.ts:10-16 `BUILD_TARGETS` — те же 5 | keep | keep |
| 29 | server/README.md:895-896 | e2e бюджет «30 s wall, 15 s на тест; KEEP=1» | e2e/binary.e2e.ts:9 «30 s wall, 15 s per test, 60 s setup», :15 `TEST_TIMEOUT = 15_000`, KEEP в :11 | keep (setup не упомянут — minor) | keep / дописать 60 s setup |
| 30 | docs/cert-rotation.md (весь) | runbook ротации: multi-pin `MUZZLE_EMBED_SERVER_CERTS`, `GET /api/exclaves/rotation-status?pinsHash=`, `pinsHashOfCerts` | server/src/features/exclaves/routes.ts:63-101 (gate есть, семантика совпадает); packages/protocol/src/x509.ts:459 `pinsHashOfCerts` есть; `createSelfSignedCert({keyPem})` — x509.ts:280-299; multi-pin в build.ts:27-36 и clients/basic/src/config.ts:40-86 | keep (верно) | keep — опора для sudo-доков |
| 31 | README.md:12, 14-24 (quick start) | Bun 1.4.5 pinned; `bun install --frozen-lockfile`; `bun run seed -- --force`; `MUZZLE_WEB_PASSWORD=change-me bun run start`; `MUZZLE_SEED_DEMO=1` | .bun-version = 1.4.5; package.json:5-8 engines `>=1.4.5 <1.5.0`; app.ts:249 requireBunVersion; package.json scripts start/seed; config.ts MUZZLE_WEB_PASSWORD/alias MUZZLE_SERVER_PASSWORD, MUZZLE_SEED_DEMO | keep | keep |
| 32 | README.md:26-27 | «без web/dist API всё равно работает» | server/src/features/static/service.ts:37-39 — нет директории/index → undefined, API не тронут | keep | keep |

## Свалки и дубли (куда уходят старые идеи)

- **docs/protocol-v1.md** — формально «замороженный контракт», но секции про wire-фрейминг (:73-83) и
  `welcome.limits` (:193-204) описывают **откинутый v1 codec**; реальный провод — v2 (`@muzzle/wire`,
  10-байтовый заголовок, см. docs/design/muzzle-tunnel.md «Wire-контракт v2»). Close-коды, по-видимому,
  сохранены через трансляцию (server/src/features/hub/close.ts). Это главный кандидат «док притворяется
  текущим состоянием, но на уровне байтов врет».
- **docs/mcp-2026-plan.md** — план-спайк: half-implemented (mcp.ts dual-revision уже в коде), ссылки на
  внешний репозиторий OpenCode (`packages/core/...`, worktree `mcp-pool-2026`) и на spike, который теперь
  лежит в `scripts/spike-mcp-2026.ts`. Дублирует секцию README.md:105-123 про `pool:true`.
- **docs/plan-admin-live.md** — сам себя помечает «superseded in part by plan-admin-live-rethink.md», но
  держит старый дизайн и старые цифры (6 workspaces, 16 CSS warnings). plan-admin-live-rethink.md:128 —
  «489 pass, 6/6». Оба — архив-кандидаты.
- **docs/plan-web-frontend.md** — proposal со ссылками на несуществующие `packages/contract`,
  `scripts/check-web-rules.ts`, `script/ast-grep/sgconfig.yml`.
- **docs/plan-muzzle-validator.md** — план, чей предмет уже существует (`packages/validator`); как исторический
  план ок, как навигация — нет.
- **Дубли между README.md и server/README.md**: команды (только здесь расходится число проверок бенчa),
  env vars (только в server/README §4), REST (server/README §7 vs урезанная таблица web/README.md:82-95).
  Единого места про deploy (Docker) нет вообще — только 8 строк в server/README.md:827-834.
- **Откинутые идеи, всплывшие в коде и попавшие в доки**: enroll/renew flow с токеном
  (packages/wire/src/messages/enrollment.ts — «never an enroll» по ports-v2.ts:331) и маппинг
  `TOKEN`→`MUZZLE_EMBED_TOKEN` в clients/basic/build.sh:13-14; `experiments/` в .dockerignore:9.

## Что проверить перед sudo-доками

1. С protocol-аудитором: какие части protocol-v1.md ещё «заморожены», а какие описывают v1-wire;
   подтвердить, что close-коды 4401-4410 проходят через v2-трансляцию без изменений (close.ts), и что
   `stale_ms` в 4409 теперь идёт как `retryAfterMs` (transport-tcp-exclave.ts:55-58), а не в bye-reason.
2. Token `ex_live_…` сейчас существует только как имя файла и маска в API — **не писать в sudo-доках про
   «token auth»**; 4401 — это сертификат. Решить судьбу мёртвого `MUZZLE_EMBED_TOKEN` в build.sh.
3. Env, которых нет в конфиг-таблице server/README: `MUZZLE_SOURCE_SYNC_MS/_MAX_CONCURRENT/_TIMEOUT_MS/_OUTPUT_CAP`
   (config.ts:229-234) и `MUZZLE_EMBED_SERVER_CERTS` (читается напрямую в build.ts:27, не из ServerConfig) —
   sudo-доки должны ссылаться на полный список.
4. Docker: задокументировать `MUZZLE_WEB_PASSWORD` (иначе пароль только в логах контейнера),
   `cp secrets.example.json secrets.json` до `docker compose up`, и что будет, если файла нет (каталог +
   warn). Порты 8081/8443 (compose + EXPOSE) ок.
5. Dev-режим web: никакого Vite-прокси — CORS (`MUZZLE_CORS_ORIGIN` дефолт включает :3000/:5173 в non-prod)
   + `VITE_API_BASE` из `MUZZLE_URL` (web/vite.config.ts:11-21). Cookie — `muzzle_session`, host-only.
6. `bun run pair` читает `MUZZLE_WEB_PASSWORD ?? MUZZLE_SERVER_PASSWORD ?? MUZZLE_PASSWORD`, URL — `MUZZLE_URL`,
   public URL — `MUZZLE_PUBLIC_URL` (scripts/pair.ts:18-25).
7. `pool:true`/`cwd`/`protocol:"legacy"` — поведение **клиента OpenCode**, в этом репо не проверяется
   (`packages/core` — внешний репо); в sudo-доках пометить как внешнюю зависимость. Сторона Muzzle:
   один активный сокет на exclave, 4409/4410.
8. Self-update: ни в доках, ни в коде нет механизма self-update — перед sudo-доками подтвердить, что его
   сознательно нет (иначе sudo-док будет врать).
9. Числа для цитирования: bench = 30 проверок (не 22), workspaces = 9 (не 7), workspaces в карте README —
   добавить `packages/wire`, `packages/tunnel`; e2e budget 30 s wall / 15 s test / 60 s setup.
10. Build env, вшиваемые в бинарник: только `MUZZLE_EMBED_*` (`build.sh:18-22`); plain `BASE_URL/TOKEN/...`
    работают лишь в dev/тестах (config.ts fallback) — в sudo-доках не советовать класть `.env` рядом с бинарником.
