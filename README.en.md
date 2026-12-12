# QueryGate

[Русская версия (README.md)](README.md) · [Architecture notes (RU)](docs/design-notes.md) · [Live Demo (`querygate.iqumnov.com`)](https://querygate.iqumnov.com)

**QueryGate** is a governed SQL and RAG access gateway for analytics marts and corporate SOP documentation, combining RBAC enforcement, PII redaction, Redis/KV rate limiting, SQLite authorizer read-only protection, JSON-RPC 2.0 MCP tools, and a 20-case golden evaluation gate.

It works standalone and connects directly to [**Commercial DWH**](https://github.com/Iqumnov/Commercial-DWH) via `querygate sync-dwh`.

## AI Execution Modes (Local vs Cloudflare Edge)

Large weights cannot run inside a 128 MB Cloudflare Worker V8 isolate, so QueryGate explicitly supports three execution modes:

1. **Local / Docker (`Python FastAPI`):** Set `QUERYGATE_LLM_BASE_URL=http://localhost:11434/v1` for **local Ollama** (no external paid key required) or connect any OpenAI-compatible API (`QUERYGATE_LLM_API_KEY`) for multi-turn MCP tool calling and cached `/embeddings`.
2. **Cloudflare Workers / Pages (`Edge JS`):** Bind Cloudflare **`AI`** (`@cf/meta/llama-3.1-8b-instruct`) in `wrangler.jsonc` for serverless Workers AI Text-to-SQL (validated through the same allowlist/LIMIT guardrails) and grounded answer synthesis, or pass `LLM_BASE_URL` / `QUERYGATE_LLM_API_KEY`.
3. **Deterministic Fallback (zero keys):** Hybrid BM25 + TF-IDF RRF search, bilingual RU/EN intent routing, and SQLite authorizer run locally and in CI with 20/20 eval pass rate.

## Quick Start

```bash
python3 -m pip install -r requirements.txt
PYTHONPATH=src python3 -m querygate.cli eval --kb-dir knowledge_base
PYTHONPATH=src python3 -m querygate.cli serve --host 127.0.0.1 --port 8082
```

Cloudflare edge tests & deploy:

```bash
# Bind a custom domain in Cloudflare Dashboard -> Domains & Routes (or uncomment "routes" in wrangler.jsonc once your DNS zone is active on Cloudflare)
npm test
npm run deploy
```
