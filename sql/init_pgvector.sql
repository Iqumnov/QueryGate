-- QueryGate PostgreSQL 16 + pgvector schema

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    chunk_id      TEXT PRIMARY KEY,
    source_file   TEXT NOT NULL,
    heading       TEXT NOT NULL,
    section       TEXT NOT NULL,
    content       TEXT NOT NULL,
    embedding     vector(384),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_hnsw
    ON knowledge_chunks USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS query_traces (
    trace_id            TEXT PRIMARY KEY,
    role                TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'ops_admin')),
    selected_agent      TEXT NOT NULL,
    tool_calls          JSONB NOT NULL DEFAULT '[]'::jsonb,
    citations           JSONB NOT NULL DEFAULT '[]'::jsonb,
    pii_redactions      INTEGER NOT NULL DEFAULT 0,
    blocked_action      TEXT,
    tokens_in           INTEGER NOT NULL DEFAULT 0,
    tokens_out          INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd  NUMERIC(10, 6) NOT NULL DEFAULT 0.0,
    latency_ms          DOUBLE PRECISION NOT NULL,
    spans_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_query_traces_created_at
    ON query_traces (created_at DESC, selected_agent);
