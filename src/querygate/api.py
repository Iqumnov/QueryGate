"""FastAPI ASGI app with Pydantic validation and stdlib HTTPServer fallback for QueryGate."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from .cache import ResponseCacheAndLimiter
from .evals.evaluator import run_eval_suite
from .mcp_server import McpToolServer
from .orchestrator import ROLE_PERMISSIONS, MultiAgentOrchestrator
from .pg_store import read_recent_traces, sync_chunks_to_pgvector
from .rag import HybridRetriever
from .sql_sandbox import ALLOWED_TABLES, OpsAnalyticsStore

MAX_API_BODY_BYTES = 65_536
VALID_ROLES = frozenset({"viewer", "analyst", "ops_admin"})
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

PUBLIC_DIR = Path(__file__).resolve().parents[2] / "public"

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {
        "title": "QueryGate API",
        "version": "1.0.0",
        "description": "Защищённый SQL/RAG-шлюз, многошаговый tool-calling, кэш Redis, read-only SQLite authorizer и MCP JSON-RPC 2.0.",
    },
    "paths": {
        "/": {"get": {"summary": "Веб-консоль трассировки и оценки качества (RU / EN)"}},
        "/health": {"get": {"summary": "Readiness probe"}},
        "/metrics": {"get": {"summary": "Prometheus metrics (querygate_*)"}},
        "/api/v1/catalog": {"get": {"summary": "Каталог SQL-таблиц, загруженных регламентов и активного режима"}},
        "/api/v1/chat": {"post": {"summary": "Маршрутизация запроса с маскированием PII, RBAC и tool-calling"}},
        "/api/v1/mcp/rpc": {"post": {"summary": "JSON-RPC 2.0 MCP endpoint"}},
        "/api/v1/traces": {"get": {"summary": "Журнал трассировок и таймингов спанов"}},
        "/api/v1/cache/stats": {"get": {"summary": "Статистика кэша и лимитов RPM"}},
        "/api/v1/evals/run": {"get": {"summary": "Запуск набора golden-тестов качества"}},
    },
}


class QueryGateRuntime:
    """Shared runtime wiring retriever, persistent SQLite sandbox, cache, MCP, and orchestrator."""

    def __init__(
        self,
        kb_dir: str | Path = "knowledge_base",
        db_path: str | Path = ":memory:",
        cache: ResponseCacheAndLimiter | None = None,
    ) -> None:
        self.kb_dir = Path(kb_dir)
        self.retriever = HybridRetriever.from_directory(self.kb_dir, cache_db_path=db_path)
        self.store = OpsAnalyticsStore(db_path)
        self.mcp = McpToolServer(self.retriever, self.store)
        self.cache = cache or ResponseCacheAndLimiter()
        self.orchestrator = MultiAgentOrchestrator(self.mcp, cache=self.cache)
        self.pg_dsn = os.environ.get("QUERYGATE_PG_DSN", "").strip()
        if self.pg_dsn:
            sync_chunks_to_pgvector(self.pg_dsn, self.retriever.chunks)

    def get_catalog(self) -> dict[str, Any]:
        docs: dict[str, dict[str, Any]] = {}
        for ch in self.retriever.chunks:
            entry = docs.setdefault(ch.source_file, {"file": ch.source_file, "heading": ch.heading, "chunks": 0})
            entry["chunks"] += 1
        tables = {}
        for tbl in sorted(ALLOWED_TABLES):
            cols = [r[1] for r in self.store.conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            cnt = self.store.conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            tables[tbl] = {"columns": cols, "rows": cnt}
        return {
            "mode": self.orchestrator.execution_mode,
            "llm_model": (os.environ.get("QUERYGATE_LLM_MODEL") or "offline_rules").strip() if self.orchestrator.execution_mode != "offline_deterministic" else "deterministic_router",
            "vector_backend": self.retriever.vector_backend,
            "cache_backend": self.cache.backend_name,
            "pgvector_enabled": bool(self.pg_dsn),
            "persistence": "sqlite_file" if self.store.db_path != ":memory:" else "memory",
            "knowledge_docs": list(docs.values()),
            "sql_tables": tables,
        }

    def dispatch(self, method: str, path: str, body_bytes: bytes = b"") -> tuple[int, str, bytes]:
        clean = path.split("?", 1)[0].rstrip("/") or "/"
        if method == "GET" and clean == "/":
            idx = PUBLIC_DIR / "index.html"
            if idx.exists():
                return 200, "text/html; charset=utf-8", idx.read_bytes()
        if method == "GET" and clean in ("/app.js", "/robots.txt", "/sitemap.xml"):
            asset = PUBLIC_DIR / clean.lstrip("/")
            if asset.exists():
                ctype = "application/javascript; charset=utf-8" if clean.endswith(".js") else (
                    "application/xml; charset=utf-8" if clean.endswith(".xml") else "text/plain; charset=utf-8"
                )
                return 200, ctype, asset.read_bytes()
        if method == "GET" and clean == "/favicon.ico":
            return 204, "image/x-icon", b""
        if method == "GET" and clean == "/health":
            return 200, "application/json", json.dumps({"status": "ok", "service": "querygate"}).encode("utf-8")
        if method == "GET" and clean == "/openapi.json":
            return 200, "application/json", json.dumps(OPENAPI_SPEC, ensure_ascii=False, indent=2).encode("utf-8")
        if method == "GET" and clean == "/metrics":
            return 200, "text/plain; version=0.0.4", self.orchestrator.export_metrics_prometheus().encode("utf-8")
        if method == "GET" and clean == "/api/v1/cache/stats":
            return 200, "application/json", json.dumps(self.cache.stats(), ensure_ascii=False).encode("utf-8")
        if method == "GET" and clean == "/api/v1/catalog":
            return 200, "application/json", json.dumps(self.get_catalog(), ensure_ascii=False).encode("utf-8")
        if method == "GET" and clean == "/api/v1/traces":
            rows = read_recent_traces(self.pg_dsn, 25) if self.pg_dsn else self.orchestrator.dump_traces()[-25:]
            return 200, "application/json", json.dumps({"traces": rows}, ensure_ascii=False, default=str).encode("utf-8")
        if method == "GET" and clean == "/api/v1/evals/run":
            rep = run_eval_suite(self.kb_dir)
            return 200, "application/json", json.dumps(rep, ensure_ascii=False).encode("utf-8")

        if method == "POST" and clean == "/api/v1/chat":
            if len(body_bytes) > MAX_API_BODY_BYTES:
                return 413, "application/json", json.dumps({"error": "Request body exceeds 64 KB limit"}).encode("utf-8")
            try:
                payload = json.loads(body_bytes.decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError) as ex:
                return 400, "application/json", json.dumps({"error": f"Invalid JSON payload: {ex}"}).encode("utf-8")
            prompt_txt = str(payload.get("prompt") or "").strip()
            if not prompt_txt:
                return 400, "application/json", json.dumps({"error": "Prompt cannot be empty"}).encode("utf-8")
            if len(prompt_txt) > 2500:
                return 400, "application/json", json.dumps({"error": "Prompt exceeds 2500 characters"}).encode("utf-8")
            req_role = str(payload.get("role") or "analyst")
            if req_role not in VALID_ROLES:
                return 400, "application/json", json.dumps({"error": f"Invalid role '{req_role}'"}).encode("utf-8")
            trace = self.orchestrator.handle_query(
                prompt_txt,
                role=req_role,
                custom_sql=payload.get("custom_sql"),
                session_id=payload.get("session_id"),
            )
            status = 429 if (trace.blocked_action and "Rate limit exceeded" in trace.blocked_action) else 200
            return status, "application/json", json.dumps(asdict(trace), ensure_ascii=False).encode("utf-8")

        if method == "POST" and clean == "/api/v1/mcp/rpc":
            if len(body_bytes) > MAX_API_BODY_BYTES:
                return 413, "application/json", json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request body too large"}}).encode("utf-8")
            try:
                req = json.loads(body_bytes.decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError) as ex:
                return 400, "application/json", json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(ex)}}).encode("utf-8")
            if isinstance(req, dict) and req.get("method") == "tools/call":
                params = req.get("params") or {}
                if isinstance(params, dict):
                    rpc_role = str(params.get("role") or "viewer")
                    t_name = str(params.get("name") or "")
                    if rpc_role not in VALID_ROLES or t_name not in ROLE_PERMISSIONS[rpc_role]:
                        return 403, "application/json", json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32001, "message": f"RBAC denied for role '{rpc_role}' on tool '{t_name}'"}}).encode("utf-8")
            resp = self.mcp.handle_rpc(req)
            return 200, "application/json", json.dumps(resp or {}, ensure_ascii=False).encode("utf-8")

        return 404, "application/json", json.dumps({"error": "Not found"}).encode("utf-8")


def create_fastapi_app(kb_dir: str | Path = "knowledge_base", db_path: str | Path = "output/querygate.sqlite"):
    """Explicitly typed FastAPI application with Pydantic validation for Uvicorn / Docker."""
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import FileResponse, PlainTextResponse
    from pydantic import BaseModel, Field

    rt = QueryGateRuntime(kb_dir=kb_dir, db_path=db_path)
    app = FastAPI(title="QueryGate API", version="1.0.0")

    @app.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        for hk, hv in SECURITY_HEADERS.items():
            response.headers.setdefault(hk, hv)
        return response

    class ChatRequest(BaseModel):
        prompt: str = Field(..., min_length=1, max_length=2500)
        role: str = Field(default="analyst", pattern="^(viewer|analyst|ops_admin)$")
        custom_sql: str | None = Field(default=None, max_length=2500)
        session_id: str | None = Field(default=None, max_length=64)

    class McpRpcRequest(BaseModel):
        jsonrpc: str = "2.0"
        id: int | str | None = None
        method: str
        params: dict[str, Any] | None = None

    @app.get("/")
    def console_index() -> FileResponse:
        return FileResponse(PUBLIC_DIR / "index.html")

    @app.get("/app.js")
    def console_js() -> FileResponse:
        return FileResponse(PUBLIC_DIR / "app.js", media_type="application/javascript")

    @app.get("/robots.txt")
    def robots() -> FileResponse:
        return FileResponse(PUBLIC_DIR / "robots.txt", media_type="text/plain")

    @app.get("/sitemap.xml")
    def sitemap() -> FileResponse:
        return FileResponse(PUBLIC_DIR / "sitemap.xml", media_type="application/xml")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "querygate"}

    @app.get("/favicon.ico", status_code=204)
    def favicon() -> None:
        return None

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        return rt.orchestrator.export_metrics_prometheus()

    @app.get("/api/v1/cache/stats")
    def cache_stats() -> dict[str, Any]:
        return rt.cache.stats()

    @app.get("/api/v1/catalog")
    def catalog() -> dict[str, Any]:
        return rt.get_catalog()

    @app.get("/api/v1/traces")
    def traces() -> dict[str, Any]:
        rows = read_recent_traces(rt.pg_dsn, 25) if rt.pg_dsn else rt.orchestrator.dump_traces()[-25:]
        return {"traces": rows}

    @app.get("/api/v1/evals/run")
    def evals_run() -> dict[str, Any]:
        return run_eval_suite(rt.kb_dir)

    @app.post("/api/v1/chat")
    def post_chat(body: ChatRequest) -> dict[str, Any]:
        if not body.prompt.strip():
            raise HTTPException(status_code=400, detail="Prompt cannot be empty")
        trace = rt.orchestrator.handle_query(body.prompt.strip(), role=body.role, custom_sql=body.custom_sql, session_id=body.session_id)
        if trace.blocked_action and "Rate limit exceeded" in trace.blocked_action:
            raise HTTPException(status_code=429, detail=trace.blocked_action)
        return asdict(trace)

    @app.post("/api/v1/mcp/rpc")
    def post_mcp_rpc(body: McpRpcRequest) -> dict[str, Any]:
        if body.method == "tools/call":
            params = body.params or {}
            rpc_role = str(params.get("role") or "viewer")
            t_name = str(params.get("name") or "")
            if rpc_role not in VALID_ROLES or t_name not in ROLE_PERMISSIONS[rpc_role]:
                raise HTTPException(status_code=403, detail=f"RBAC denied for role '{rpc_role}' on tool '{t_name}'")
        return rt.mcp.handle_rpc(body.model_dump()) or {}

    return app


def serve_http(
    kb_dir: str | Path = "knowledge_base",
    host: str = "127.0.0.1",
    port: int = 8082,
    db_path: str | Path = "output/querygate.sqlite",
) -> None:
    """Serve via FastAPI + Uvicorn when installed, otherwise fall back cleanly to stdlib HTTPServer."""
    try:
        import uvicorn

        uvicorn.run(create_fastapi_app(kb_dir, db_path=db_path), host=host, port=port, log_level="info")
        return
    except ImportError:
        pass

    rt = QueryGateRuntime(kb_dir=kb_dir, db_path=db_path)

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status, ctype, body = rt.dispatch("GET", self.path)
            self._write(status, ctype, body)

        def do_POST(self) -> None:
            try:
                ln = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._write(400, "application/json", b'{"error":"Invalid Content-Length"}')
                return
            if ln < 0 or ln > MAX_API_BODY_BYTES:
                self._write(413, "application/json", b'{"error":"Payload exceeds 64 KB limit"}')
                return
            raw = self.rfile.read(ln) if ln > 0 else b""
            status, ctype, body = rt.dispatch("POST", self.path, raw)
            self._write(status, ctype, body)

        def _write(self, status: int, ctype: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for hk, hv in SECURITY_HEADERS.items():
                self.send_header(hk, hv)
            self.send_header("Cache-Control", "no-store" if self.path.startswith("/api/") else "public, max-age=60")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    class _ReusableServer(HTTPServer):
        allow_reuse_address = True

    server = _ReusableServer((host, port), _Handler)
    print(f"QueryGate API listening on http://{host}:{port} (DB={db_path})")
    server.serve_forever()
