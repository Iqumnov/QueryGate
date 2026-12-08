"""CLI for QueryGate evals, queries, DWH sync, MCP stdio server, and HTTP server."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from .api import QueryGateRuntime, serve_http
from .evals.evaluator import run_eval_suite
from .sql_sandbox import OpsAnalyticsStore


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="QueryGate — защищённый SQL/RAG-шлюз, MCP и аудит качества")
    sub = p.add_subparsers(dest="cmd", required=True)

    ev = sub.add_parser("eval", help="Execute automated golden evaluation suite")
    ev.add_argument("--kb-dir", default="knowledge_base")

    ch = sub.add_parser("chat", help="Run single routed query")
    ch.add_argument("--kb-dir", default="knowledge_base")
    ch.add_argument("--db", default="output/querygate.sqlite")
    ch.add_argument("--role", default="analyst", choices=["viewer", "analyst", "ops_admin"])
    ch.add_argument("prompt")

    sd = sub.add_parser("sync-dwh", help="Import Plan-vs-Actual & OTIF rows from Commercial DWH SQLite DB")
    sd.add_argument("--dwh-db", required=True)
    sd.add_argument("--db", default="output/querygate.sqlite")

    mc = sub.add_parser("mcp-stdio", help="Start JSON-RPC 2.0 MCP server on stdio")
    mc.add_argument("--kb-dir", default="knowledge_base")
    mc.add_argument("--db", default=":memory:")

    sv = sub.add_parser("serve", help="Run REST API & /metrics HTTP server")
    sv.add_argument("--kb-dir", default="knowledge_base")
    sv.add_argument("--db", default="output/querygate.sqlite")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8082)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "eval":
        report = run_eval_suite(args.kb_dir)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["overall_accuracy_pct"] == 100.0 else 1
    if args.cmd == "chat":
        rt = QueryGateRuntime(kb_dir=args.kb_dir, db_path=args.db)
        trace = rt.orchestrator.handle_query(args.prompt, role=args.role)
        print(json.dumps(asdict(trace), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "sync-dwh":
        store = OpsAnalyticsStore(args.db)
        try:
            res = store.sync_from_dwh_sqlite(args.dwh_db)
            print(json.dumps({"synced": res, "db": args.db}, ensure_ascii=False, indent=2))
            return 0
        finally:
            store.close()
    if args.cmd == "mcp-stdio":
        rt = QueryGateRuntime(kb_dir=args.kb_dir, db_path=args.db)
        rt.mcp.run_stdio()
        return 0
    if args.cmd == "serve":
        serve_http(kb_dir=args.kb_dir, host=args.host, port=args.port, db_path=args.db)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
