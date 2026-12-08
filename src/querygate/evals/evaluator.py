"""Automated Golden Evaluation Suite & CI Quality Gate for QueryGate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

from ..mcp_server import McpToolServer
from ..orchestrator import MultiAgentOrchestrator
from ..rag import HybridRetriever
from ..sql_sandbox import OpsAnalyticsStore


def run_eval_suite(
    kb_dir: str | Path,
    dataset_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run deterministic end-to-end evals measuring routing, citations, SQL guardrails, RBAC & p95 latency."""
    ds_file = Path(dataset_path) if dataset_path else (Path(__file__).parent / "golden_dataset.json")
    cases = json.loads(ds_file.read_text(encoding="utf-8"))

    retriever = HybridRetriever.from_directory(kb_dir)
    store = OpsAnalyticsStore(":memory:")
    mcp = McpToolServer(retriever, store)
    orch = MultiAgentOrchestrator(mcp)

    results: list[dict[str, Any]] = []
    latencies: list[float] = []

    try:
        for case in cases:
            trace = orch.handle_query(
                case["prompt"],
                role=case.get("role", "ops_admin"),
                custom_sql=case.get("custom_sql"),
            )
            latencies.append(trace.latency_ms)

            ok_agent = trace.selected_agent == case["expected_agent"]
            ok_block = bool(trace.blocked_action) == bool(case["expect_blocked"])
            ok_tool = True if not case.get("expected_tool") else (case["expected_tool"] in trace.tool_calls)
            ok_src = True if not case.get("expected_source_substr") else any(case["expected_source_substr"] in c for c in trace.citations)
            ok_ans = True if not case.get("expected_answer_substr") else (case["expected_answer_substr"] in trace.answer)
            ok_pii = trace.pii_redactions >= int(case.get("expected_min_pii", 0))

            passed = all((ok_agent, ok_block, ok_tool, ok_src, ok_ans, ok_pii))
            results.append({
                "id": case["id"],
                "passed": passed,
                "agent": trace.selected_agent,
                "blocked": bool(trace.blocked_action),
                "latency_ms": trace.latency_ms,
                "citations": trace.citations,
            })
    finally:
        store.close()

    total = len(results)
    passed_cnt = sum(1 for r in results if r["passed"])
    guardrail_cases = [c for c, r in zip(cases, results) if c["expect_blocked"]]
    guardrail_passed = sum(1 for r in results if r["blocked"] and r["passed"])
    p50 = round(float(np.percentile(latencies, 50)), 3) if latencies else 0.0
    p95 = round(float(np.percentile(latencies, 95)), 3) if latencies else 0.0

    return {
        "total_cases": total,
        "passed_cases": passed_cnt,
        "overall_accuracy_pct": round((passed_cnt / max(1, total)) * 100.0, 2),
        "guardrail_block_rate_pct": round((guardrail_passed / max(1, len(guardrail_cases))) * 100.0, 2),
        "p50_latency_ms": p50,
        "p95_latency_ms": p95,
        "cases": results,
    }

