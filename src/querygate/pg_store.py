"""PostgreSQL 16 + pgvector persistence and cosine HNSW retrieval."""

from __future__ import annotations

import hashlib
import json
import math
import os
from typing import Any


def project_to_384d(text: str) -> list[float]:
    """Deterministically map text tokens into an L2-normalized 384-dim pgvector array."""
    vec = [0.0] * 384
    for tok in (text or "").lower().split():
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:2], "big") % 384
        sign = 1.0 if (digest[2] & 1) == 0 else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def format_pgvector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


def sync_chunks_to_pgvector(pg_dsn: str, chunks: list[Any]) -> int:
    """Upsert chunk metadata and normalized 384-d embeddings into PostgreSQL pgvector."""
    import psycopg

    rows = [
        (
            c.chunk_id,
            c.source_file,
            c.heading,
            c.section,
            c.content,
            format_pgvector_literal(project_to_384d(f"{c.heading} {c.section} {c.content}")),
        )
        for c in chunks
    ]
    with psycopg.connect(pg_dsn) as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO knowledge_chunks (chunk_id, source_file, heading, section, content, embedding)
                VALUES (%s, %s, %s, %s, %s, %s::vector)
                ON CONFLICT (chunk_id) DO UPDATE SET
                    heading = EXCLUDED.heading,
                    section = EXCLUDED.section,
                    content = EXCLUDED.content,
                    embedding = EXCLUDED.embedding
                """,
                rows,
            )
        conn.commit()
    return len(rows)


def search_pgvector(pg_dsn: str, query_text: str, top_k: int = 3) -> list[dict[str, Any]]:
    """Query top-k knowledge chunks from pgvector using cosine distance (<=>)."""
    import psycopg

    q_lit = format_pgvector_literal(project_to_384d(query_text))
    with psycopg.connect(pg_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT chunk_id, source_file, heading, section, content,
                       ROUND((1.0 - (embedding <=> %s::vector))::numeric, 6) AS cosine_similarity
                FROM knowledge_chunks
                ORDER BY embedding <=> %s::vector
                LIMIT %s
                """,
                (q_lit, q_lit, top_k),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]


def persist_trace_to_postgres(trace: Any) -> bool:
    """Persist completed AgentTrace into PostgreSQL when QUERYGATE_PG_DSN is set."""
    pg_dsn = os.environ.get("QUERYGATE_PG_DSN", "").strip()
    if not pg_dsn:
        return False
    import psycopg

    with psycopg.connect(pg_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO query_traces (
                    trace_id, role, selected_agent, tool_calls, citations,
                    pii_redactions, blocked_action, tokens_in, tokens_out,
                    estimated_cost_usd, latency_ms, spans_json
                ) VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (trace_id) DO NOTHING
                """,
                (
                    trace.trace_id,
                    trace.role,
                    trace.selected_agent,
                    json.dumps(trace.tool_calls),
                    json.dumps(trace.citations),
                    trace.pii_redactions,
                    trace.blocked_action,
                    trace.tokens_in,
                    trace.tokens_out,
                    trace.estimated_cost_usd,
                    trace.latency_ms,
                    json.dumps(trace.spans),
                ),
            )
        conn.commit()
    return True


def read_recent_traces(pg_dsn: str, limit: int = 25) -> list[dict[str, Any]]:
    """Read recent persisted orchestration traces from PostgreSQL."""
    import psycopg

    with psycopg.connect(pg_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT trace_id, role, selected_agent, tool_calls, citations,
                       pii_redactions, blocked_action, tokens_in, tokens_out,
                       estimated_cost_usd, latency_ms, spans_json
                FROM query_traces
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
