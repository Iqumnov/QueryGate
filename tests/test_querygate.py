from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from querygate.api import QueryGateRuntime
from querygate.cache import ResponseCacheAndLimiter
from querygate.evals.evaluator import run_eval_suite
from querygate.rag import HybridRetriever
from querygate.sql_sandbox import OpsAnalyticsStore

ROOT = Path(__file__).resolve().parents[1]
KB_DIR = ROOT / "knowledge_base"
COMMERCIAL_DWH_DB = ROOT.parent / "commercial-dwh" / "output" / "commercial_dwh.sqlite"


def test_hybrid_rag_and_persistent_embedding_cache(tmp_path: Path) -> None:
    calls = {"count": 0}

    def fake_embed(texts: list[str]) -> list[list[float]]:
        calls["count"] += 1
        return [[float(len(t) % 13 + 1), 0.5, 0.25] for t in texts]

    db_file = tmp_path / "qg.sqlite"
    r1 = HybridRetriever.from_directory(KB_DIR, embed_fn=fake_embed, cache_db_path=db_file)
    assert r1.vector_backend == "dense_api"
    assert calls["count"] == 1

    r2 = HybridRetriever.from_directory(KB_DIR, embed_fn=fake_embed, cache_db_path=db_file)
    assert calls["count"] == 1
    assert r2.n_docs == r1.n_docs

    hits = HybridRetriever.from_directory(KB_DIR).search("порог отклонения бюджета SG&A", top_k=3)
    assert hits and "01_sga_finance_policy" in hits[0].source_file


def test_sql_sandbox_guards_and_dwh_sync(tmp_path: Path) -> None:
    db_file = tmp_path / "ops.sqlite"
    store = OpsAnalyticsStore(db_file)
    try:
        res = store.execute_safe_query(
            "WITH agg AS (SELECT region, otif_pct FROM logistics_otif) "
            "SELECT region, otif_pct FROM agg ORDER BY otif_pct ASC LIMIT 50000"
        )
        assert "LIMIT 100" in res["sql"]
        assert res["rows"][0]["region"] == "Yekaterinburg"

        with pytest.raises(ValueError):
            store.execute_safe_query("SELECT * FROM finance_kpis, sqlite_master")

        with pytest.raises(ValueError):
            store.execute_safe_query("DROP TABLE finance_kpis")

        with pytest.raises(ValueError):
            store.execute_safe_query("SELECT * FROM(SELECT * FROM pragma_table_info('finance_kpis'))")

        off_res = store.execute_safe_query("SELECT region, otif_pct FROM logistics_otif ORDER BY otif_pct ASC OFFSET 1")
        assert "LIMIT 100 OFFSET 1" in off_res["sql"]
        assert len(off_res["rows"]) == 3

        if COMMERCIAL_DWH_DB.exists():
            sync_info = store.sync_from_dwh_sqlite(COMMERCIAL_DWH_DB)
            assert sync_info["finance_rows"] >= 4
            assert sync_info["otif_rows"] >= 4
    finally:
        store.close()


def test_orchestrator_rbac_pii_cache_rate_ollama_mode_and_eval_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = QueryGateRuntime(
        kb_dir=KB_DIR,
        db_path=tmp_path / "rt.sqlite",
        cache=ResponseCacheAndLimiter(role_rpm={"viewer": 2, "analyst": 20, "ops_admin": 40}),
    )
    assert rt.orchestrator.execution_mode == "offline_deterministic"

    # Local Ollama endpoint works without paid API key
    monkeypatch.setenv("QUERYGATE_LLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.delenv("QUERYGATE_LLM_API_KEY", raising=False)
    assert rt.orchestrator.execution_mode == "local_ollama"
    monkeypatch.delenv("QUERYGATE_LLM_BASE_URL", raising=False)

    tr_pii = rt.orchestrator.handle_query(
        "Проверь регламент ИНН 7701001122 тел +7 999 555 01 42 email test@example.com",
        role="viewer",
    )
    assert tr_pii.pii_redactions >= 2
    assert tr_pii.blocked_action is None

    tr_hit = rt.orchestrator.handle_query(
        "Проверь регламент ИНН 7701001122 тел +7 999 555 01 42 email test@example.com",
        role="viewer",
    )
    assert tr_hit.cache_hit is True

    tr_rate = rt.orchestrator.handle_query("Другой вопрос", role="viewer")
    assert tr_rate.blocked_action and "Rate limit exceeded" in tr_rate.blocked_action

    tr_esc = rt.orchestrator.handle_query("CREATE escalation ticket for ERP timeout", role="ops_admin")
    assert "Escalation created: INC-" in tr_esc.answer

    rep = run_eval_suite(KB_DIR)
    assert rep["total_cases"] == 20
    assert rep["passed_cases"] == 20
    assert rep["overall_accuracy_pct"] == 100.0
    assert rep["guardrail_block_rate_pct"] == 100.0


def test_runtime_http_dispatch_ru_ui_and_mcp(tmp_path: Path) -> None:
    rt = QueryGateRuntime(kb_dir=KB_DIR, db_path=tmp_path / "api.sqlite")

    code, ctype, raw = rt.dispatch("GET", "/")
    html = raw.decode("utf-8")
    assert code == 200 and "text/html" in ctype
    assert '<html lang="ru">' in html
    assert "QueryGate" in html
    assert 'id="btnLang"' in html

    assert rt.dispatch("GET", "/robots.txt")[0] == 200
    assert b"urlset" in rt.dispatch("GET", "/sitemap.xml")[2]

    cat = json.loads(rt.dispatch("GET", "/api/v1/catalog")[2].decode("utf-8"))
    assert "finance_kpis" in cat["sql_tables"]
    assert len(cat["knowledge_docs"]) == 4

    c_code, _, c_raw = rt.dispatch(
        "POST",
        "/api/v1/chat",
        json.dumps({"prompt": "Покажи открытые нарушения SLA по инцидентам", "role": "analyst"}).encode("utf-8"),
    )
    assert c_code == 200
    assert "INC-401" in json.loads(c_raw.decode("utf-8"))["answer"]

    m_code, _, m_raw = rt.dispatch(
        "POST",
        "/api/v1/mcp/rpc",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"),
    )
    assert m_code == 200
    assert len(json.loads(m_raw.decode("utf-8"))["result"]["tools"]) == 6

    metrics = rt.dispatch("GET", "/metrics")[2].decode("utf-8")
    assert "querygate_queries_total" in metrics
    assert "querygate_guardrail_blocks_total" in metrics

    empty_code, _, _ = rt.dispatch("POST", "/api/v1/chat", json.dumps({"prompt": "   ", "role": "viewer"}).encode("utf-8"))
    assert empty_code == 400

    # HTTP MCP tools/call enforces RBAC (omitted role defaults to read-only viewer)
    mcp_deny_code, _, _ = rt.dispatch(
        "POST",
        "/api/v1/mcp/rpc",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "create_escalation_ticket", "arguments": {"system_name": "ERP", "severity": "P2", "summary": "test"}}}).encode("utf-8"),
    )
    assert mcp_deny_code == 403
