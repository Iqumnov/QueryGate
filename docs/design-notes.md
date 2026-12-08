# Архитектура и инженерные решения QueryGate

## 1. Почему модель ИИ подключается по-разному локально и на Cloudflare

- **Локально и в Docker (`Python`):** доступны RAM и GPU/CPU хоста, поэтому достаточно указать `QUERYGATE_LLM_BASE_URL=http://localhost:11434/v1` для работы через локальный сервер **Ollama** (или любой внешний OpenAI-совместимый API с `QUERYGATE_LLM_API_KEY`).
- **На Cloudflare Workers / Pages (`Edge JS`):** V8-изолят ограничен ~128 МБ памяти и не может держать веса LLM в процессе. Поэтому на Edge оптимально использовать встроенный **Cloudflare Workers AI** (`ai: { binding: "AI" }` в `wrangler.jsonc`, модель `@cf/meta/llama-3.1-8b-instruct`) либо внешний HTTPS LLM API. Сгенерированный ИИ запрос всегда проходит через жёсткий `validateSql` перед выполнением.
- **Без ключей (детерминированный режим):** работает локально, в тестах CI и на Edge через гибридный BM25 + TF-IDF RRF и SQLite-песочницу, гарантируя стабильные ответы и 20/20 прохождение golden-проверок.

## 2. Многоуровневая защита SQL (`sql_sandbox.py` и `worker/shared.js`)

1. **Предварительный синтаксический фильтр:** удаление комментариев, запрет `;`, разрешение только `SELECT` / `WITH ... SELECT`, отслеживание CTE-алиасов, проверка всех таблиц `FROM` / `JOIN` (включая синтаксис через запятую) по allowlist, проверка `OFFSET` и обрезка `LIMIT <= 100`.
2. **Драйверный `set_authorizer` (Python SQLite):** на уровне движка отклоняет операции записи (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `ATTACH`, `PRAGMA`) и служебные таблицы (`sqlite_master`, `sqlite_schema`).
3. **Edge-валидатор и D1 (`worker/shared.js`):** поддерживает привязку Cloudflare D1 (`env.DB`), а без неё выполняет `SELECT`, `WITH`, `AND/OR`, `ABS()`, `LIKE`, `GROUP BY`, `ORDER BY` и агрегаты в защищённой среде Worker.

## 3. Ролевой доступ (RBAC), PII и связка с Commercial DWH

- **viewer:** только чтение базы знаний (`PolicyRAGAgent`).
- **analyst:** база знаний, read-only SQL и аудит отклонений бюджета/OTIF (`SQLAnalystAgent`, `check_sla_breaches`).
- **ops_admin:** все 6 инструментов MCP, включая создание эскалационных тикетов (`create_escalation_ticket`).
- **Связка с Commercial DWH:** команда `querygate sync-dwh --dwh-db ../commercial-dwh/output/commercial_dwh.sqlite` обновляет витрины `finance_kpis` и `logistics_otif` из последнего ETL-прогона.
