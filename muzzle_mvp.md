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
* **Нулевые конфиги на машине агента:** MCP-клиент поставляется как один скомпилированный статический бинарник со вшитым на этапе сборки/патчинга токеном или mTLS-сертификатом. Никаких `.env` рядом с агентом.
* **Три режима работы с секретами (Zero-Exposure):**
  1. `plain` — выдача значения секрета в контекст агента (запрещено по умолчанию, включается только явно).
  2. `inject` — выполнение шелл-команды с подстановкой секрета в `env` дочернего процесса и обязательным вырезанием (`[REDACTED]`) секрета из `stdout`/`stderr` перед возвратом ответа LLM.
  3. `rest` — выполнение HTTP-запроса **на стороне бэкенда** (секрет вообще не покидает сервер) с жёсткой привязкой к белому списку доменов (Domain Pinning).
* **Стейтфул-сессии и Kill-Switch:** Постоянное WebSocket-соединение между MCP-бинарником и бэкендом. При попытке нарушить политику (например, отправить ключ Emby на сторонний домен) срабатывает автоотсечка: соединение рвётся, агент переводится в статус `REVOKED`.
* **Обертка над существующими хранилищами:** Бэкенд не заставляет мигрировать пароли — он выступает слоем политик и аудита поверх `secrets.json` (в MVP) и Bitwarden / Vaultwarden (в релизе).

---

## 2. Целевой стек технологий

* **Монорепозиторий:** Bun Workspaces (единые релизы, общий контракт протокола).
* **Бэкенд (`server/`):** TypeScript + Bun + Hono + SQLite (для политик, агентов и аудит-логов).
* **WebUI (`web/`):** React / Svelte + Vite + Tailwind (собирается в статику и раздаётся самим сервером из одного Docker-контейнера).
* **MCP-клиент (`agents/`):**
  * **MVP (`agents/bun-mcp`):** TypeScript, компилируется в единый бинарник через `bun build --compile` со вшиванием токена через `--define` или бинарный патчинг.
  * **Продакшн (`agents/zig-mcp`):** Нативный бинарник на **Zig** (~0.5–1.5 МБ), ноль рантайм-зависимостей, ручное затирание ключей в памяти (`@memset`), кросс-компиляция из коробки и паттинг mTLS-сертификата по магическим байтам.
* **Транспорт:** JSON поверх WebSocket (WSS + mTLS). Протокол MCP между агентом (Hermes) и бинарником работает через стандартный JSON-RPC 2.0 (`stdin`/`stdout`).

---

## 3. Структура монорепозитория

```text
muzzle/
├── protocol/                   # Единый контракт (Single Source of Truth)
│   ├── schema/                 # JSON Schema для сообщений WS и MCP-тулзов
│   │   ├── ws-messages.json    # Формат пакетов (AUTH, EXEC_REST, EXEC_INJECT, KILL)
│   │   └── mcp-tools.json      # Описание тулзов для AI-агента
│   └── types/                  # TypeScript-типы для server и web
│       └── index.ts
│
├── server/                     # Бэкенд (Bun + Hono)
│   ├── src/
│   │   ├── adapters/           # Слой хранилищ секретов
│   │   │   ├── interface.ts    # SecretProvider { listMeta(), getSecret() }
│   │   │   ├── json-file.ts    # MVP: чтение из secrets.json
│   │   │   └── vaultwarden.ts  # Будущее: интеграция через bw serve / API
│   │   ├── engine/             # Ядро безопасности
│   │   │   ├── policy.ts       # Проверка прав (plain / inject / rest + домены)
│   │   │   ├── proxy.ts        # Выполнение HTTP-запросов в режиме rest
│   │   │   └── killswitch.ts   # Детект аномалий и блокировка агентов
│   │   ├── builder/            # Генератор клиентских бинарников
│   │   │   └── patcher.ts      # Вшивание токена/сертификата в шаблонный бинарь
│   │   ├── ws/                 # Стейтфул-сессии подключённых агентов
│   │   └── index.ts            # Точка входа (HTTP API + WebSocket + статика WebUI)
│   ├── templates/              # Шаблонные бинарники, собранные в CI
│   ├── secrets.example.json
│   ├── package.json
│   └── tsconfig.json
│
├── agents/                     # Клиентские MCP-бинарники (полиглотная директория)
│   ├── bun-mcp/                # MVP на Bun
│   │   ├── src/
│   │   │   ├── mcp.ts          # JSON-RPC 2.0 через stdin/stdout
│   │   │   ├── transport.ts    # WebSocket-клиент к server/
│   │   │   └── inject.ts       # Запуск child_process + санитайзинг stdout
│   │   ├── package.json
│   │   └── tsconfig.json
│   └── zig-mcp/                # Будущий нативный клиент на Zig
│       ├── src/
│       └── build.zig
│
├── web/                        # WebUI для управления политиками и рубильниками
│   ├── src/
│   ├── package.json
│   └── tsconfig.json
│
├── deploy/
│   ├── Dockerfile              # Multi-stage сборка (агенты + web + server)
│   └── docker-compose.yml
│
├── biome.json                  # Единый конфиг линтера и форматтера (Biome v2)
├── package.json                # Корневой workspace
├── tsconfig.base.json          # Базовые настройки TypeScript
└── README.md
```

---

## 4. Базовые конфигурационные файлы

### Корневой `package.json`
```json
{
  "name": "muzzle",
  "private": true,
  "workspaces": [
    "protocol",
    "server",
    "agents/bun-mcp",
    "web"
  ],
  "scripts": {
    "dev:server": "bun --watch server/src/index.ts",
    "dev:web": "bun --cwd web dev",
    "build:agent": "bun build --compile agents/bun-mcp/src/mcp.ts --outfile dist/muzzle-mcp",
    "check": "biome check .",
    "check:fix": "biome check --write .",
    "typecheck": "bun --filter '*' typecheck"
  },
  "devDependencies": {
    "@biomejs/biome": "latest",
    "@types/bun": "latest",
    "typescript": "^5.7.0"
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
  "$schema": "./node_modules/@biomejs/biome/configuration_schema.json",
  "vcs": {
    "enabled": true,
    "clientKind": "git",
    "useIgnoreFile": true
  },
  "files": {
    "ignoreUnknown": true,
    "includes": [
      "**",
      "!!**/dist",
      "!!agents/zig-mcp",
      "!!server/templates",
      "!**/*.db"
    ]
  },
  "formatter": {
    "enabled": true,
    "indentStyle": "space",
    "indentWidth": 2,
    "lineWidth": 100
  },
  "assist": {
    "enabled": true,
    "actions": {
      "source": {
        "organizeImports": "on"
      }
    }
  },
  "linter": {
    "enabled": true,
    "rules": {
      "preset": ["recommended"],
      "style": {
        "noNonNullAssertion": "off",
        "useImportType": "error"
      },
      "suspicious": {
        "noExplicitAny": "warn"
      }
    }
  },
  "javascript": {
    "formatter": {
      "quoteStyle": "double",
      "semicolons": "always"
    }
  }
}
```

---

## 5. Пример конфигурации политик (`secrets.json` для MVP)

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

### Этап 1: Рабочий прототип за один вечер (MVP)
* Инициализировать `protocol/`, `server/` и `agents/bun-mcp/`.
* Хранить секреты и правила в `secrets.json`.
* Собрать первый клиентский бинарник со вшитым токеном:
  ```bash
  bun build --compile agents/bun-mcp/src/mcp.ts \
    --define "process.env.MUZZLE_TOKEN='\"ag_live_9f8a7b6c\"'" \
    --define "process.env.MUZZLE_SERVER='\"http://192.168.1.100:8080\"'" \
    --outfile dist/muzzle-hermes
  ```
* Подключить `dist/muzzle-hermes` в Hermes Agent и прогнать боевой сценарий (RuTracker → qBittorrent → Emby).

### Этап 2: SQLite, WebUI и Kill-Switch
* Перенести хранение агентов, политик и аудит-логов в SQLite.
* Поднять WebUI для просмотра живых WebSocket-сессий, логов запросов и ручного отзыва токенов (кнопка «Отозвать агента»).

### Этап 3: Интеграция с Vaultwarden и нативный клиент на Zig
* Реализовать адаптер `server/src/adapters/vaultwarden.ts` (через `bw serve` или API), чтобы не хранить значения секретов в Muzzle.
* Переписать MCP-бинарник на **Zig** (`agents/zig-mcp`) с поддержкой mTLS и бинарным патчингом (кнопка «Скачать бинарник агента» прямо из WebUI).