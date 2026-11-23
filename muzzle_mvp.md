# Muzzle — Zero-Exposure Secrets Gateway для AI-агентов (MCP)

> **Суть проекта:** Self-hosted прокси-шлюз и матрица политик доступа (IAM) поверх существующих менеджеров паролей (Bitwarden / Vaultwarden) для автономных AI-агентов (Hermes Agent, Claude Code, Cursor, OpenClaw и др.).

---

## 1. Проблема и мотивация

Современные автономные AI-агенты работают по небезопасной модели доверия к секретам:

1. Все токены и пароли сваливаются открытым текстом в `.env` или конфиг MCP-сервера.
2. Агент имеет доступ к файловой системе и шеллу, а при парсинге внешних источников (например, форумов вроде RuTracker или GitHub Issues) подвержен атакам **Prompt Injection**.
3. Человеческие менеджеры паролей (Bitwarden / 1Password) работают по принципу «всё или ничего» и не дают возможности следить за активностью агента или мгновенно отрезать ему доступ при аномалиях.
4. Писать отдельный кастомный MCP-сервер под каждый внешний сервис (Emby, qBittorrent, TMDB, RuTracker) — трудоёмко и не масштабируется.

### Как Muzzle решает эту задачу

- **Нулевые конфиги на машине агента:** MCP-клиент поставляется как один скомпилированный статический бинарник со вшитым на этапе сборки/патчинга токеном или mTLS-сертификатом. Никаких `.env` рядом с агентом.
- **Три режима работы с секретами (Zero-Exposure):**
  1. `plain` — выдача значения секрета в контекст агента (запрещено по умолчанию, включается только явно).
  2. `inject` — выполнение шелл-команды с подстановкой секрета в `env` дочернего процесса и обязательным вырезанием (`[REDACTED]`) секрета из `stdout`/`stderr` перед возвратом ответа LLM.
  3. `rest` — выполнение HTTP-запроса **на стороне бэкенда** (секрет вообще не покидает сервер) с жёсткой привязкой к белому списку доменов (Domain Pinning).
- **Стейтфул-сессии и Kill-Switch:** Постоянное WebSocket-соединение между MCP-бинарником и бэкендом. При попытке нарушить политику (например, отправить ключ Emby на сторонний домен) срабатывает автоотсечка: соединение рвётся, агент переводится в статус `REVOKED`.
- **Обертка над существующими хранилищами:** Бэкенд не заставляет мигрировать пароли — он выступает слоем политик и аудита поверх `secrets.json` (в MVP) и Bitwarden / Vaultwarden (в релизе).

---

## 2. Целевой стек технологий

- **Монорепозиторий:** Bun Workspaces (единые релизы, общий контракт протокола).
- **Бэкенд (`server/`):** TypeScript + Bun (`Bun.serve`) + `MemoryVault`; Hono и SQLite — в планах (для политик, агентов и аудит-логов).
- **WebUI (`web/`):** React / Svelte + Vite + Tailwind, собирается в статику и раздаётся сервером из одного Docker-контейнера. Пока директория пуста.
- **MCP-клиент (`clients/basic`):** TypeScript/Bun, собирается в один бинарник через `bun build --compile` (~104 MiB). Нативные варианты (Zig, Rust, Go, C++) сделаны в экспериментальной ветке и в main не входят.
- **Транспорт:** JSON поверх WebSocket (WSS + mTLS). Протокол MCP между агентом (Hermes) и бинарником работает через стандартный JSON-RPC 2.0 (`stdin`/`stdout`). Лимит одного сообщения — 16 MiB, как в эталонных Go/Rust SDK: строка сверх лимита отбрасывается с пересинхронизацией по `\n`, а не роняет клиента.

---

## 3. Структура монорепозитория

```text
muzzle/
├── clients/                    # MCP-клиенты
│   └── basic/                  # Bun-реализация
│       ├── src/
│       │   ├── index.ts        # JSON-RPC 2.0 через stdin/stdout
│       │   ├── framing.ts      # ограниченное чтение строк (16 MiB, ресинк)
│       │   ├── config.ts       # BASE_URL + TOKEN, вшиваются при сборке
│       │   ├── api/            # HTTP-клиент к server/
│       │   └── tools/          # plain / list / inject / rest
│       ├── build.sh
│       └── package.json
│
├── server/                     # Бэкенд (Bun.serve)
│   ├── src/
│   │   ├── index.ts            # HTTP API: POST /build, GET /_temp/secret[/:key]
│   │   ├── config.ts           # порт, seed-файл, путь к build.sh клиента
│   │   ├── vault/              # Vault (абстракция) + MemoryVault (seed-файл)
│   │   └── builder/            # Сборка клиентских бинарников с вшитым токеном
│   ├── package.json
│   └── tsconfig.json
│
├── web/                        # WebUI (пока пусто)
│
├── Dockerfile                  # Multi-stage сборка сервера и клиентов
├── docker-compose.yml
├── secrets.example.json        # Плоский MVP-формат secrets.json
├── biome.json                  # Единый конфиг линтера и форматтера (Biome v2)
├── package.json                # Корневой workspace
├── tsconfig.base.json          # Базовые настройки TypeScript
└── muzzle_mvp.md
```

Пока не реализовано: `protocol/` (общий контракт сообщений), `server/src/engine/`
(политики, серверный `rest`-прокси, kill-switch), `server/src/ws/` (стейтфул-сессии),
адаптер Vaultwarden и WebUI в `web/`.

---

## 4. Базовые конфигурационные файлы

### Корневой `package.json`

```json
{
  "name": "muzzle",
  "private": true,
  "workspaces": ["server", "clients/basic"],
  "scripts": {
    "dev:server": "bun --watch server/src/index.ts",
    "dev:web": "bun --cwd web dev",
    "build:client": "./clients/basic/build.sh",
    "check": "biome check .",
    "check:fix": "biome check --write .",
    "typecheck": "bun --filter '*' typecheck"
  },
  "devDependencies": {
    "@biomejs/biome": "latest",
    "@types/bun": "latest",
    "typescript": "^7.0.2"
  }
}
```

### Корневой `tsconfig.base.json`

```json
{
  "compilerOptions": {
    "target": "ESNext",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ESNext"],

    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noImplicitOverride": true,
    "noFallthroughCasesInSwitch": true,
    "forceConsistentCasingInFileNames": true,

    "verbatimModuleSyntax": true,
    "isolatedModules": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "noEmit": true
  }
}
```

### Корневой `biome.json` (актуальный синтаксис Biome v2)

```json
{
  "$schema": "https://biomejs.dev/schemas/2.6.8/schema.json",
  "vcs": {
    "enabled": true,
    "clientKind": "git",
    "useIgnoreFile": true
  },
  "files": {
    "ignoreUnknown": true,
    "includes": ["**", "!!**/dist", "!**/*.db"]
  },
  "formatter": {
    "enabled": true,
    "indentStyle": "space",
    "indentWidth": 2,
    "lineWidth": 100
  },
  "linter": {
    "enabled": true,
    "rules": {
      "preset": "recommended",
      "style": {
        "useImportType": "off"
      }
    }
  },
  "javascript": {
    "parser": {
      "unsafeParameterDecoratorsEnabled": true
    },
    "formatter": {
      "quoteStyle": "double"
    }
  },
  "assist": {
    "enabled": true,
    "actions": {
      "source": {
        "organizeImports": "on"
      }
    }
  }
}
```

`tools.json` в клиентах исключён из форматирования: это байт-точный фикстур
ответа `tools/list`, иначе перестанет совпадать с остальными реализациями.

---

## 5. Формат `secrets.json`

### Текущий формат (этап 1)

`MemoryVault` читает плоскую карту «ключ → значение» из файла, путь к которому
задаётся через `VAULT_SEED_FILE_PATH`. Ровно такой файл лежит в
`secrets.example.json`:

```json
{
  "emby_key": "real_emby_token_here",
  "rutracker_cookie": "bb_session=123456",
  "qbit_pass": "super_secret_pass"
}
```

### Целевой формат (этап 2)

Политики и привязка к доменам и бинарникам. Поля `modes`, `allowed_domains` и
`allowed_bins` пока не читаются — их реализует движок политик.

```json
{
  "agents": {
    "ag_live_9f8a7b6c": {
      "name": "hermes-anime",
      "active": true
    }
  },
  "secrets": {
    "emby_key": {
      "value": "real_emby_token_here",
      "modes": ["rest"],
      "allowed_domains": ["192.168.1.50"]
    },
    "rutracker_cookie": {
      "value": "bb_session=123456...",
      "modes": ["rest"],
      "allowed_domains": ["rutracker.org"]
    },
    "qbit_pass": {
      "value": "super_secret_pass",
      "modes": ["inject"],
      "allowed_bins": ["qbt-cli"]
    }
  }
}
```

---

## 6. Дорожная карта (от MVP к продакшну)

### Этап 1: Прототип — сделано

- ✅ `server/`: HTTP API `POST /build` и `GET /_temp/secret[/:key]`, `MemoryVault`
  с seed-файлом, сборка клиента через `clients/basic/build.sh` (или любой другой
  скрипт через `CLIENT_BUILD_SCRIPT`).
- ✅ `clients/basic` (Bun): протокол, четыре тула, лимит сообщения 16 MiB.
  Нативные реализации (Zig, Rust, Go, C++) сделаны в экспериментальной ветке
  и в main не входят.
- ✅ Токен вшивается при сборке, конфига на машине агента нет:

  ```bash
  BASE_URL="http://192.168.1.100:8081" \
  TOKEN="ag_live_9f8a7b6c" \
  OUTFILE="dist/muzzle-hermes" \
    ./clients/basic/build.sh
  ```

- ✅ Лимит одного сообщения — 16 MiB с ресинхронизацией по `\n`.
- ⬜ Подключить `dist/muzzle-hermes` в Hermes Agent и прогнать боевой сценарий
  (RuTracker → qBittorrent → Emby).
- ⬜ Закрыть `POST /build`: сейчас он без аутентификации, а `tokens` живут в
  памяти, поэтому рестарт сервера отзывает все выданные бинарники.

### Этап 2: SQLite, WebUI и Kill-Switch (план)

- Перенести агентов, политики, токены и аудит-логи в SQLite (персистентные
  токены и отзыв вместо `Set` в памяти).
- Движок политик: `plain` / `inject` / `rest`, белые списки доменов и бинарников,
  выполнение `rest` на стороне сервера.
- Постоянное WebSocket-соединение, стейтфул-сессии и kill-switch.
- WebUI в `web/`: живые сессии, логи запросов, кнопка «Отозвать агента».

### Этап 3: Vaultwarden и mTLS (план)

- Адаптер `server/src/vault/vaultwarden.ts` (через `bw serve` или API), чтобы не
  хранить значения секретов в Muzzle.
- mTLS между клиентом и сервером, патчинг сертификата при сборке.
- Затирание ключей в памяти: `@memset` в Zig, `zeroize` в Rust.
- Кнопка «Скачать бинарник агента» прямо из WebUI.
