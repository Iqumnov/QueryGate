# QueryGate

[English version (README.en.md)](README.en.md) · [Заметки по архитектуре](docs/design-notes.md) · [Live Demo (`querygate.iqumnov.com`)](https://querygate.iqumnov.com)

**QueryGate** — защищённый аналитический шлюз и сервис вопросов-ответов к реляционным витринам (SQLite / D1 / PostgreSQL) и корпоративным регламентам (Markdown RAG) с ролевым доступом (RBAC), маскированием персональных данных, кэшированием, MCP JSON-RPC 2.0 и 20 автоматическими проверками качества.

Второй проект линейки: работает автономно (в том числе без платных LLM-ключей) и напрямую подтягивает витрины из [**Commercial DWH**](https://github.com/Iqumnov/Commercial-DWH) через команду `sync-dwh`.

## Как работает ИИ в QueryGate (локально vs Cloudflare)

Локальную модель (весом несколько гигабайт) нельзя загрузить внутри Cloudflare Worker (лимит V8-изолята — 128 МБ RAM), поэтому проект поддерживает три прозрачных режима под разную среду запуска:

1. **Локально / в Docker (`Python FastAPI`):** подключается по OpenAI-совместимому протоколу (`QUERYGATE_LLM_BASE_URL`) к **локальному серверу Ollama** (`http://localhost:11434/v1`, без платного API-ключа) или к внешнему API (`QUERYGATE_LLM_API_KEY`, e.g., OpenAI/DeepSeek/OpenRouter) для multi-turn вызова инструментов MCP и плотных эмбеддингов (`/embeddings`).
2. **На Cloudflare Workers / Pages (`Edge JS`):** при подключённой привязке **`AI`** в `wrangler.jsonc` использует **Cloudflare Workers AI** (`@cf/meta/llama-3.1-8b-instruct` на GPU Cloudflare — генерация `SELECT` и синтез ответа строго по полученным строкам/цитатам) или внешний API (`LLM_BASE_URL` + `LLM_API_KEY`).
3. **Офлайн-детерминированный режим (по умолчанию в CI/без ключей):** гибридный поиск (BM25 + TF-IDF RRF), строгий роутер намерений, read-only SQLite authorizer и RBAC работают с предсказуемой задержкой < 1 мс (20/20 тестов).

## Возможности

- **Многоуровневая защита SQL:** статический разбор CTE (`WITH ... SELECT`), allowlist таблиц (`finance_kpis`, `logistics_otif`, `incident_tickets`), обрезка `LIMIT <= 100`, запрет `sqlite_master` и многострочных запросов + драйверный `sqlite3.set_authorizer`.
- **Гибридный поиск по регламентам:** BM25 + косинусное сходство (TF-IDF офлайн или плотные эмбеддинги с сохранением в SQLite `kb_embeddings_cache` / `pgvector`) + RRF (`k=60`).
- **Приватность и контроль доступа:** маскирование телефонов, email, банковских карт, ИНН и СНИЛС до кэша, логов и LLM; детектор prompt injection (RU/EN); per-role RPM-лимиты через Redis / KV / память.
- **Русскоязычный интерфейс по умолчанию:** классическая светлая тема, мгновенный переключатель `RU / EN`, SEO-разметка (`robots.txt`, `sitemap.xml`).

## Быстрый старт (Python / Docker / Ollama)

```bash
python3 -m pip install -r requirements.txt
cp .env.example .env

# 1. Прогнать 20 эталонных тестов качества
PYTHONPATH=src python3 -m querygate.cli eval --kb-dir knowledge_base

# 2. (Опционально) Подтянуть свежие данные из Commercial DWH
PYTHONPATH=src python3 -m querygate.cli sync-dwh \
  --dwh-db ../commercial-dwh/output/commercial_dwh.sqlite \
  --db output/querygate.sqlite

# 3. Запуск с локальной моделью Ollama (пример):
# QUERYGATE_LLM_BASE_URL=http://localhost:11434/v1 QUERYGATE_LLM_MODEL=qwen2.5:7b-instruct \
PYTHONPATH=src python3 -m querygate.cli serve --host 127.0.0.1 --port 8082
```

## Деплой на Cloudflare Workers и Pages

```bash
npm run dev      # wrangler dev (локальный эмулятор Workers + Assets)
npm run deploy   # деплой Worker + статики public/ + Workers AI (env.AI); свой домен подключите в Cloudflare Dashboard -> Domains & Routes
npx wrangler pages deploy public
```

## Тестирование

```bash
PYTHONPATH=src pytest -v tests
npm test
```
