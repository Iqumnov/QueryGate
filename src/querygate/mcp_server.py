"""JSON-RPC 2.0 MCP Server with schema validation and notification compliance."""

from __future__ import annotations

import json
import sys
import uuid
from typing import Any

from .rag import HybridRetriever
from .sql_sandbox import OpsAnalyticsStore, SqlSafetyViolation

ALLOWED_SEVERITIES = frozenset({"P1", "P2", "P3", "P4"})

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "search_knowledge_base",
        "description": "Hybrid BM25 + vector search across SOPs, compliance policies, and L2 runbooks.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "top_k": {"type": "integer", "default": 3}},
            "required": ["query"],
        },
    },
    {
        "name": "query_analytics_sql",
        "description": "Execute read-only SQL (SELECT/WITH) against finance_kpis, logistics_otif, and incident_tickets.",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}},
            "required": ["sql"],
        },
    },
    {
        "name": "get_incident_ticket",
        "description": "Fetch live SLA status and diagnostic summary for a given incident ticket ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"ticket_id": {"type": "string"}},
            "required": ["ticket_id"],
        },
    },
    {
        "name": "create_escalation_ticket",
        "description": "Open a new L2/L3 escalation ticket (requires ops_admin RBAC role).",
        "inputSchema": {
            "type": "object",
            "properties": {"system_name": {"type": "string"}, "severity": {"type": "string"}, "summary": {"type": "string"}},
            "required": ["system_name", "severity", "summary"],
        },
    },
    {
        "name": "check_sla_breaches",
        "description": "List all open incidents currently exceeding their SLA response threshold.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "audit_policy_compliance",
        "description": "Find cost centers exceeding the 5.0% SG&A Plan-vs-Actual variance threshold.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

_TOOL_REQUIRED: dict[str, tuple[str, ...]] = {
    t["name"]: tuple(t["inputSchema"].get("required") or ()) for t in TOOL_DEFINITIONS
}


class McpParamError(ValueError):
    """Raised when tools/call parameters fail schema constraints."""


class McpToolServer:
    """In-process, HTTP, and stdio JSON-RPC 2.0 MCP tool host."""

    def __init__(self, retriever: HybridRetriever, store: OpsAnalyticsStore) -> None:
        self.retriever = retriever
        self.store = store

    def handle_rpc(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0" or "method" not in payload:
            return {"jsonrpc": "2.0", "id": payload.get("id") if isinstance(payload, dict) else None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}

        has_id = "id" in payload and payload["id"] is not None
        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}

        if method.startswith("notifications/"):
            return None if not has_id else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "querygate-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "pong"}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            if not isinstance(params, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "params must be an object"}}
            name = str(params.get("name") or "")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be an object"}}
            try:
                res = self.call_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "structuredContent": res},
                }
            except McpParamError as ex:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(ex)}}
            except Exception as ex:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(ex)}}

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name not in _TOOL_REQUIRED:
            raise SqlSafetyViolation(f"Unsupported MCP tool: {name}")
        for req_field in _TOOL_REQUIRED[name]:
            val = args.get(req_field)
            if not isinstance(val, str) or not val.strip():
                raise McpParamError(f"Missing or empty required parameter '{req_field}' for tool '{name}'")

        if name == "search_knowledge_base":
            q = args["query"].strip()
            raw_k = args.get("top_k", 3)
            if isinstance(raw_k, bool) or not isinstance(raw_k, int) or raw_k < 1 or raw_k > 20:
                raise McpParamError("Parameter 'top_k' must be an integer between 1 and 20")
            hits = self.retriever.search(q, top_k=raw_k)
            return {
                "hits": [
                    {
                        "chunk_id": h.chunk_id,
                        "source_file": h.source_file,
                        "heading": h.heading,
                        "section": h.section,
                        "content": h.content,
                        "score": h.score,
                        "bm25_score": h.bm25_score,
                        "vector_score": h.vector_score,
                    }
                    for h in hits
                ]
            }
        if name == "query_analytics_sql":
            return self.store.execute_safe_query(args["sql"])
        if name == "get_incident_ticket":
            tid = args["ticket_id"].strip()
            t = self.store.get_ticket(tid)
            return {"ticket": t} if t else {"error": f"Ticket {tid} not found"}
        if name == "create_escalation_ticket":
            sev = args["severity"].strip().upper()
            if sev not in ALLOWED_SEVERITIES:
                raise McpParamError(f"Severity must be one of {sorted(ALLOWED_SEVERITIES)}")
            tid = f"INC-{uuid.uuid4().hex[:5].upper()}"
            t = self.store.create_ticket(tid, args["system_name"].strip(), sev, args["summary"].strip())
            return {"created": t}
        if name == "check_sla_breaches":
            return self.store.execute_safe_query(
                "SELECT ticket_id, system_name, severity, sla_minutes, elapsed_minutes, summary "
                "FROM incident_tickets WHERE status = 'OPEN' AND elapsed_minutes > sla_minutes "
                "ORDER BY elapsed_minutes DESC"
            )
        return self.store.execute_safe_query(
            "SELECT period_month, cost_center, budget_rub, actual_rub, variance_pct "
            "FROM finance_kpis WHERE ABS(variance_pct) > 5.0 ORDER BY ABS(variance_pct) DESC"
        )

    def run_stdio(self, in_stream=None, out_stream=None) -> None:
        src = in_stream or sys.stdin
        dst = out_stream or sys.stdout
        for line in src:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
                resp = self.handle_rpc(req)
            except Exception as ex:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(ex)}}
            if resp is not None:
                dst.write(json.dumps(resp, ensure_ascii=False) + "\n")
                dst.flush()
