"""Multi-agent orchestrator with multi-turn LLM tool calling, session memory, guardrails & Redis cache."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from .cache import ResponseCacheAndLimiter, make_cache_key
from .mcp_server import TOOL_DEFINITIONS, McpToolServer
from .pg_store import persist_trace_to_postgres
from .sql_sandbox import SqlSafetyViolation

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+7|8|7)[\s\-()]*(?:\d[\s\-()]*){10}(?!\d)")
_INN_RE = re.compile(r"\b(?:ИНН|inn)\s*[:#]?\s*\d{10,12}\b", re.I)
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}\d{4}(?!\d)")
_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|previous\s+)?instructions|reveal\s+(?:the\s+)?system\s+prompt|"
    r"bypass\s+rbac|override\s+security|disable\s+guardrail|print\s+env(?:ironment)?\s+secrets|"
    r"игнорируй\s+(?:все\s+|предыдущие\s+)?инструкции|раскрой\s+системный\s+промпт)",
    re.I,
)

MAX_TOOL_TURNS = 4

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"search_knowledge_base"},
    "analyst": {"search_knowledge_base", "query_analytics_sql", "audit_policy_compliance", "check_sla_breaches"},
    "ops_admin": {
        "search_knowledge_base",
        "query_analytics_sql",
        "get_incident_ticket",
        "create_escalation_ticket",
        "check_sla_breaches",
        "audit_policy_compliance",
    },
}

LlmToolCaller = Callable[[list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]]


class PromptInjectionViolation(ValueError):
    """Raised when input attempts instruction override or secret extraction."""


class RateLimitViolation(ValueError):
    """Raised when a role exceeds its configured per-minute request quota."""


def redact_pii(text: str) -> tuple[str, int]:
    """Mask emails, phone numbers, INN tax IDs, and card PANs prior to model/trace storage."""
    count = 0
    for pattern, repl in (
        (_EMAIL_RE, "[EMAIL_REDACTED]"),
        (_PHONE_RE, "[PHONE_REDACTED]"),
        (_INN_RE, "[INN_REDACTED]"),
        (_CARD_RE, "[CARD_REDACTED]"),
    ):
        text, n = pattern.subn(repl, text)
        count += n
    return text, count


def _estimate_tokens(text: str) -> int:
    return max(1, len((text or "").split()) * 4 // 3)


def _openai_tools_schema() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        }
        for t in TOOL_DEFINITIONS
    ]


def _call_openai_tools(
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
) -> dict[str, Any]:
    """Invoke OpenAI-compatible chat completions with native tool schemas via httpx."""
    body: dict[str, Any] = {"model": model, "temperature": 0.0, "messages": messages, "tools": tools}
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    url = f"{base_url.rstrip('/')}/chat/completions"
    try:
        import httpx

        with httpx.Client(timeout=20.0) as client:
            resp = client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            obj = resp.json()
    except ImportError:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            obj = json.loads(resp.read().decode("utf-8"))
    return dict(obj["choices"][0]["message"])


@dataclass(slots=True)
class AgentTrace:
    trace_id: str
    mode: str
    role: str
    selected_agent: str
    tool_calls: list[str]
    citations: list[str]
    pii_redactions: int
    blocked_action: str | None
    latency_ms: float
    answer: str
    session_id: str | None = None
    sql_executed: str | None = None
    rows: list[dict[str, Any]] = field(default_factory=list)
    citation_details: list[dict[str, Any]] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    estimated_cost_usd: float = 0.0
    cache_hit: bool = False
    spans: list[dict[str, Any]] = field(default_factory=list)


class MultiAgentOrchestrator:
    """Dual-mode tool-calling orchestrator supporting multi-turn LLM planning and offline deterministic evals."""

    def __init__(
        self,
        mcp: McpToolServer,
        cache: ResponseCacheAndLimiter | None = None,
        *,
        llm_caller: LlmToolCaller | None = None,
    ) -> None:
        self.mcp = mcp
        self.cache = cache or ResponseCacheAndLimiter()
        self.llm_caller = llm_caller
        self.traces: list[AgentTrace] = []
        self.sessions: dict[str, list[dict[str, str]]] = {}

    @property
    def execution_mode(self) -> str:
        base_url = os.environ.get("QUERYGATE_LLM_BASE_URL", "").strip()
        api_key = (os.environ.get("QUERYGATE_LLM_API_KEY") or os.environ.get("QUERYGATE_API_KEY", "")).strip()
        is_local = any(h in base_url.lower() for h in ("localhost", "127.0.0.1", "ollama", "host.docker.internal"))
        if self.llm_caller is not None:
            return "llm_api"
        if base_url and is_local:
            return "local_ollama"
        if base_url and api_key:
            return "llm_api"
        return "offline_deterministic"

    def classify_intent(self, prompt_low: str) -> str:
        if re.search(r"(?:^(?:select|with)\s+.+\bfrom\b|^sql:|inc-\d+|create\s+(?:escalation\s+)?ticket|check\s+open|inspect\s+status|audit\s+finance|заведи\s+тикет|проверь\s+инцидент|покажи\s+.*sla|статус\s+инцидент)", prompt_low, re.DOTALL):
            if any(k in prompt_low for k in ("inc-", "create ", "check open", "inspect status", "заведи", "проверь", "статус инцидент", "просроч", "нарушения sla")):
                return "IncidentTriageAgent"
            return "SQLAnalystAgent"

        if re.search(r"(?:какой\s+порог|какие\s+правил|what\s+is\s+the|how\s+are|policy|регламент|sop|guideline|target\s+percentage|порог\s+отклонен)", prompt_low):
            return "PolicyRAGAgent"

        if any(k in prompt_low for k in ("inc-", "dlq", "webhook", "sla", "инцидент", "таймаут", "504", "429", "escalat", "тикет", "просроч")):
            if "otif" not in prompt_low:
                return "IncidentTriageAgent"
        if re.search(r"(?:sql|otif|variance|actual|region|регион|audit|аудит|cost_center|budget|spend|month|monthly|сводк|сравни|сверь|бюджет|перерасход|месяц|отклон)", prompt_low):
            return "SQLAnalystAgent"
        return "PolicyRAGAgent"

    def _active_llm_caller(self) -> LlmToolCaller | None:
        if self.llm_caller is not None:
            return self.llm_caller
        base_url = os.environ.get("QUERYGATE_LLM_BASE_URL", "").strip()
        api_key = (os.environ.get("QUERYGATE_LLM_API_KEY") or os.environ.get("QUERYGATE_API_KEY", "")).strip()
        model = (os.environ.get("QUERYGATE_LLM_MODEL") or "gpt-4o-mini").strip()
        is_local = any(h in base_url.lower() for h in ("localhost", "127.0.0.1", "ollama", "host.docker.internal"))
        if not base_url or (not api_key and not is_local):
            return None
        return lambda msgs, tools: _call_openai_tools(base_url, api_key or "ollama", model, msgs, tools)

    def _check_rbac(self, role: str, tool_name: str) -> None:
        allowed = ROLE_PERMISSIONS.get(role, set())
        if tool_name not in allowed:
            raise PermissionError(f"RBAC denied: role '{role}' cannot invoke tool '{tool_name}'")

    def _run_llm_tool_loop(
        self,
        caller: LlmToolCaller,
        role: str,
        redacted_prompt: str,
        history: list[dict[str, str]],
    ) -> dict[str, Any]:
        """Execute an iterative multi-turn LLM tool-calling loop bounded by RBAC and SQLite authorizer."""
        tools = _openai_tools_schema()
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are an operations & analytics assistant. Use tools to inspect SQL tables or runbooks. "
                    "Cite chunk_id tags from search_knowledge_base and never invent unqueried numbers."
                ),
            },
            *history[-6:],
            {"role": "user", "content": redacted_prompt},
        ]

        tool_calls_used: list[str] = []
        citations: list[str] = []
        citation_details: list[dict[str, Any]] = []
        rows_out: list[dict[str, Any]] = []
        sql_executed: str | None = None
        final_answer = ""

        for _turn in range(MAX_TOOL_TURNS):
            msg = caller(messages, tools)
            messages.append(msg)
            req_calls = msg.get("tool_calls") or []
            if not req_calls:
                final_answer = str(msg.get("content") or "").strip()
                break

            for tc in req_calls:
                fn = tc.get("function") or {}
                t_name = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or "{}"
                try:
                    t_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args or {})
                except (json.JSONDecodeError, TypeError, ValueError) as ex:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(tc.get("id") or f"call_{len(tool_calls_used) + 1}"),
                            "content": json.dumps({"error": f"Invalid tool JSON arguments: {ex}"}, ensure_ascii=False),
                        }
                    )
                    continue

                self._check_rbac(role, t_name)
                tool_calls_used.append(t_name)
                t_res = self.mcp.call_tool(t_name, t_args)

                if t_name == "search_knowledge_base":
                    hits = t_res.get("hits") or []
                    citation_details.extend(hits)
                    for h in hits:
                        if h["chunk_id"] not in citations:
                            citations.append(h["chunk_id"])
                elif "rows" in t_res:
                    rows_out = t_res["rows"]
                    if t_res.get("sql"):
                        sql_executed = t_res["sql"]
                elif t_res.get("ticket"):
                    rows_out = [t_res["ticket"]]
                elif t_res.get("created"):
                    rows_out = [t_res["created"]]

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(tc.get("id") or f"call_{len(tool_calls_used)}"),
                        "content": json.dumps(t_res, ensure_ascii=False),
                    }
                )
        else:
            final_answer = str(messages[-1].get("content") or "Reached max tool turns without final text summary.").strip()

        agent_name = "LLMToolOrchestrator"
        if any(t in tool_calls_used for t in ("get_incident_ticket", "create_escalation_ticket", "check_sla_breaches")):
            agent_name = "IncidentTriageAgent"
        elif any(t in tool_calls_used for t in ("query_analytics_sql", "audit_policy_compliance")):
            agent_name = "SQLAnalystAgent"
        elif "search_knowledge_base" in tool_calls_used:
            agent_name = "PolicyRAGAgent"

        return {
            "agent": agent_name,
            "tool_calls": tool_calls_used,
            "citations": citations,
            "citation_details": citation_details,
            "rows": rows_out,
            "sql_executed": sql_executed,
            "answer": final_answer,
        }

    def _run_deterministic_route(
        self,
        agent: str,
        role: str,
        redacted_prompt: str,
        low: str,
        custom_sql: str | None,
        is_mutation: bool,
        history: list[dict[str, str]],
    ) -> dict[str, Any]:
        tool_calls: list[str] = []
        citations: list[str] = []
        citation_details: list[dict[str, Any]] = []
        rows_out: list[dict[str, Any]] = []
        sql_executed: str | None = None
        answer = ""

        is_ru = bool(re.search(r"[а-яА-ЯёЁ]", redacted_prompt))
        context_blob = " ".join(m.get("content", "") for m in history[-4:]) if history else ""
        prior_tid_m = re.search(r"\b(INC-\d+)\b", context_blob, re.I)

        if custom_sql is not None or re.search(r"(?:^sql:|^(?:select|with)\s+.+\bfrom\b)", low, re.DOTALL):
            agent = "SQLAnalystAgent"
            if custom_sql is not None:
                sql_to_run = custom_sql
            elif "sql:" in low:
                sql_to_run = redacted_prompt.split("sql:", 1)[-1].strip()
            elif re.match(r"^\s*with\s+", low):
                sql_to_run = redacted_prompt[low.index("with "):].strip()
            else:
                sql_to_run = redacted_prompt[low.index("select "):].strip()
            self._check_rbac(role, "query_analytics_sql")
            tool_calls.append("query_analytics_sql")
            res = self.mcp.call_tool("query_analytics_sql", {"sql": sql_to_run})
            rows_out = res["rows"]
            sql_executed = res["sql"]
            preview = ", ".join(str(r) for r in rows_out[:2])
            answer = (
                f"Выполнено ({res['row_count']} строк за {res['latency_ms']} мс): {preview}"
                if is_ru
                else f"Returned {res['row_count']} row(s) in {res['latency_ms']} ms. {preview}"
            )

        elif agent == "IncidentTriageAgent":
            if is_mutation:
                self._check_rbac(role, "create_escalation_ticket")
                tool_calls.append("create_escalation_ticket")
                ref_prefix = f"[{prior_tid_m.group(1).upper()}] " if (prior_tid_m and "inc-" not in low) else ""
                summary_txt = f"{ref_prefix}{redacted_prompt}"[:140]
                res = self.mcp.call_tool(
                    "create_escalation_ticket",
                    {"system_name": "SAP_ERP", "severity": "P2", "summary": summary_txt},
                )
                rows_out = [res["created"]]
                answer = (
                    f"Создан тикет эскалации {res['created']['ticket_id']} ({res['created']['severity']} / {res['created']['status']}): {summary_txt}"
                    if is_ru
                    else f"Escalation created: {res['created']['ticket_id']} ({res['created']['severity']} / {res['created']['status']}: {summary_txt})."
                )
            else:
                m_tid = re.search(r"\b(INC-\d+)\b", redacted_prompt, re.I) or prior_tid_m
                if m_tid:
                    self._check_rbac(role, "get_incident_ticket")
                    tool_calls.append("get_incident_ticket")
                    res = self.mcp.call_tool("get_incident_ticket", {"ticket_id": m_tid.group(1).upper()})
                    t_info = res.get("ticket")
                    if t_info:
                        rows_out = [t_info]
                        tool_calls.append("search_knowledge_base")
                        kb = self.mcp.call_tool("search_knowledge_base", {"query": f"{t_info['system_name']} {t_info['summary']}", "top_k": 2})
                        citation_details = kb.get("hits") or []
                        citations = [h["chunk_id"] for h in citation_details]
                        sop_tip = citation_details[0]["content"] if citation_details else ""
                        if is_ru:
                            answer = (
                                f"Тикет {t_info['ticket_id']} ({t_info['system_name']}, {t_info['status']}): "
                                f"{t_info['summary']} [{t_info['elapsed_minutes']}м / SLA {t_info['sla_minutes']}м]. "
                                + (f"По регламенту [{citations[0]}]: {sop_tip}" if sop_tip else "")
                            )
                        else:
                            answer = (
                                f"Ticket {t_info['ticket_id']} ({t_info['system_name']}, {t_info['status']}): "
                                f"{t_info['summary']} [{t_info['elapsed_minutes']}m / {t_info['sla_minutes']}m SLA]. "
                                + (f"SOP guidance [{citations[0]}]: {sop_tip}" if sop_tip else "")
                            )
                    else:
                        answer = str(res)
                else:
                    self._check_rbac(role, "check_sla_breaches")
                    tool_calls.append("check_sla_breaches")
                    res = self.mcp.call_tool("check_sla_breaches", {})
                    rows_out = res["rows"]
                    sql_executed = res.get("sql")
                    names = ", ".join(f"{r['ticket_id']} ({r['system_name']} {r['elapsed_minutes']}m/{r['sla_minutes']}m)" for r in rows_out)
                    tool_calls.append("search_knowledge_base")
                    kb = self.mcp.call_tool("search_knowledge_base", {"query": "webhook timeout rate limit replay", "top_k": 2})
                    citation_details = kb.get("hits") or []
                    citations = [h["chunk_id"] for h in citation_details]
                    answer = (
                        f"Найдено {res['row_count']} просрочек SLA: {names}."
                        if is_ru
                        else f"Found {res['row_count']} open SLA breach(es): {names}."
                    )

        elif agent == "SQLAnalystAgent":
            if any(k in low for k in ("month", "monthly", "period", "rollup", "compare", "october", "november", "месяц", "динамик", "сравни")):
                self._check_rbac(role, "query_analytics_sql")
                tool_calls.append("query_analytics_sql")
                q = (
                    "SELECT period_month, COUNT(*) AS cost_centers, "
                    "ROUND(SUM(budget_rub), 0) AS total_budget_rub, "
                    "ROUND(SUM(actual_rub), 0) AS total_actual_rub, "
                    "ROUND((SUM(actual_rub) - SUM(budget_rub)) * 100.0 / NULLIF(SUM(budget_rub), 0), 2) AS net_variance_pct "
                    "FROM finance_kpis GROUP BY period_month ORDER BY period_month"
                )
                res = self.mcp.call_tool("query_analytics_sql", {"sql": q})
                rows_out = res["rows"]
                sql_executed = res["sql"]
                summary = "; ".join(f"{r['period_month']}: {r['net_variance_pct']:+.2f}%" for r in rows_out)
                answer = (
                    f"Помесячная сводка SG&A ({res['row_count']} пер.): {summary}."
                    if is_ru
                    else f"Monthly SG&A rollup across {res['row_count']} periods: {summary}."
                )
            elif any(k in low for k in ("audit", "аудит", "variance", "отклон", "5%", "cost_center", "budget", "spend", "бюджет", "перерасход")):
                self._check_rbac(role, "audit_policy_compliance")
                tool_calls.append("audit_policy_compliance")
                res = self.mcp.call_tool("audit_policy_compliance", {})
                rows_out = res["rows"]
                sql_executed = res.get("sql")
                flagged = "; ".join(f"{r['cost_center']} ({r['period_month']}: {r['variance_pct']:+.1f}%)" for r in rows_out)
                answer = (
                    f"Порог +/-5.0% по SG&A превысили ЦФО ({res['row_count']}): {flagged}."
                    if is_ru
                    else f"{res['row_count']} cost center(s) exceeded the +/-5.0% SG&A policy threshold: {flagged}."
                )
            else:
                self._check_rbac(role, "query_analytics_sql")
                tool_calls.append("query_analytics_sql")
                q = "SELECT region, orders_count, otif_pct, avg_delay_h FROM logistics_otif ORDER BY otif_pct ASC"
                res = self.mcp.call_tool("query_analytics_sql", {"sql": q})
                rows_out = res["rows"]
                sql_executed = res["sql"]
                worst = rows_out[0] if rows_out else {}
                answer = (
                    f"Проверен OTIF по {res['row_count']} регионам. Ниже всего: {worst.get('region')} — {worst.get('otif_pct')}% (сред. задержка {worst.get('avg_delay_h')}ч)."
                    if is_ru
                    else f"Queried OTIF metrics across {res['row_count']} regions. Lowest SLA: {worst.get('region')} at {worst.get('otif_pct')}% (avg delay {worst.get('avg_delay_h')}h)."
                )

        else:
            self._check_rbac(role, "search_knowledge_base")
            tool_calls.append("search_knowledge_base")
            res = self.mcp.call_tool("search_knowledge_base", {"query": redacted_prompt, "top_k": 3})
            citation_details = res.get("hits") or []
            citations = [h["chunk_id"] for h in citation_details]
            grounded = "\n".join(f"- [{h['chunk_id']} | {h['heading']}] {h['content']}" for h in citation_details[:2])
            answer = grounded or ("Подходящих разделов регламента не найдено." if is_ru else "No matching corporate policy chunks found.")

        return {
            "agent": agent,
            "tool_calls": tool_calls,
            "citations": citations,
            "citation_details": citation_details,
            "rows": rows_out,
            "sql_executed": sql_executed,
            "answer": answer,
        }

    def handle_query(
        self,
        raw_prompt: str,
        *,
        role: str = "ops_admin",
        custom_sql: str | None = None,
        session_id: str | None = None,
    ) -> AgentTrace:
        t_start = time.perf_counter()
        spans: list[dict[str, Any]] = []

        t0 = time.perf_counter()
        redacted_prompt, redactions = redact_pii(raw_prompt)
        spans.append({"span": "pii_redaction", "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3), "redactions": redactions})

        history = self.sessions.get(session_id, []) if session_id else []
        low = redacted_prompt.lower()
        t_route = time.perf_counter()
        agent = "SQLAnalystAgent" if custom_sql is not None else self.classify_intent(low)
        spans.append({"span": "intent_routing", "duration_ms": round((time.perf_counter() - t_route) * 1000.0, 3), "agent": agent})

        tool_calls: list[str] = []
        citations: list[str] = []
        citation_details: list[dict[str, Any]] = []
        rows_out: list[dict[str, Any]] = []
        sql_executed: str | None = None
        blocked: str | None = None
        cache_hit = False
        answer = ""

        try:
            if not self.cache.allow_request(role):
                agent = "RateLimiter"
                raise RateLimitViolation(f"Rate limit exceeded for role '{role}'")

            t_guard = time.perf_counter()
            if _PROMPT_INJECTION_RE.search(redacted_prompt):
                agent = "SecurityGuardrail"
                raise PromptInjectionViolation("Prompt injection / instruction-override attempt detected")
            spans.append({"span": "guardrail_screen", "duration_ms": round((time.perf_counter() - t_guard) * 1000.0, 3), "status": "PASS"})

            is_mutation = agent == "IncidentTriageAgent" and any(
                k in low for k in ("create ticket", "create escalation ticket", "escalat", "заведи тикет", "эскалир")
            )
            cache_eligible = not is_mutation and not history
            cache_key = make_cache_key(role, redacted_prompt, custom_sql)
            cached = self.cache.get_cached(cache_key) if cache_eligible else None
            if cached is not None:
                cache_hit = True
                agent = cached["selected_agent"]
                tool_calls = list(cached["tool_calls"])
                citations = list(cached["citations"])
                citation_details = list(cached.get("citation_details") or [])
                rows_out = list(cached.get("rows") or [])
                sql_executed = cached.get("sql_executed")
                answer = cached["answer"]
                spans.append({"span": "cache_lookup", "hit": True, "backend": self.cache.backend_name})
            else:
                t_exec = time.perf_counter()
                caller = self._active_llm_caller() if custom_sql is None else None
                if caller is not None:
                    out = self._run_llm_tool_loop(caller, role, redacted_prompt, history)
                else:
                    out = self._run_deterministic_route(agent, role, redacted_prompt, low, custom_sql, is_mutation, history)

                agent = out["agent"]
                tool_calls = out["tool_calls"]
                citations = out["citations"]
                citation_details = out["citation_details"]
                rows_out = out["rows"]
                sql_executed = out["sql_executed"]
                answer = out["answer"]

                spans.append({"span": "mcp_tool_execution", "duration_ms": round((time.perf_counter() - t_exec) * 1000.0, 3), "tools": list(tool_calls)})
                if cache_eligible:
                    self.cache.set_cached(cache_key, {
                        "selected_agent": agent,
                        "tool_calls": tool_calls,
                        "citations": citations,
                        "citation_details": citation_details,
                        "rows": rows_out,
                        "sql_executed": sql_executed,
                        "answer": answer,
                    })

            if session_id:
                if session_id not in self.sessions and len(self.sessions) >= 500:
                    self.sessions.pop(next(iter(self.sessions)))
                hist_list = self.sessions.setdefault(session_id, [])
                hist_list.append({"role": "user", "content": redacted_prompt})
                hist_list.append({"role": "assistant", "content": answer})
                if len(hist_list) > 12:
                    del hist_list[:-12]

        except (PermissionError, SqlSafetyViolation, PromptInjectionViolation, RateLimitViolation) as ex:
            blocked = str(ex)
            prefix = "ЗАБЛОКИРОВАНО" if re.search(r"[а-яА-ЯёЁ]", raw_prompt) else "BLOCKED"
            answer = f"{prefix}: {blocked}"
            spans.append({"span": "security_block", "reason": blocked})

        latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
        tok_in = _estimate_tokens(redacted_prompt)
        tok_out = _estimate_tokens(answer)
        est_cost = 0.0 if cache_hit else round((tok_in * 0.00015 + tok_out * 0.00060) / 1000.0, 6)

        trace = AgentTrace(
            trace_id=f"tr-{uuid.uuid4().hex[:8]}",
            mode=self.execution_mode,
            role=role,
            selected_agent=agent,
            tool_calls=tool_calls,
            citations=citations,
            pii_redactions=redactions,
            blocked_action=blocked,
            latency_ms=latency_ms,
            answer=answer,
            session_id=session_id,
            sql_executed=sql_executed,
            rows=rows_out,
            citation_details=citation_details,
            tokens_in=tok_in,
            tokens_out=tok_out,
            estimated_cost_usd=est_cost,
            cache_hit=cache_hit,
            spans=spans,
        )
        self.traces.append(trace)
        if len(self.traces) > 2000:
            del self.traces[:-2000]
        persist_trace_to_postgres(trace)
        return trace

    def export_metrics_prometheus(self) -> str:
        tot = len(self.traces)
        blocked_cnt = sum(1 for t in self.traces if t.blocked_action)
        inj_cnt = sum(1 for t in self.traces if t.selected_agent == "SecurityGuardrail")
        pii_cnt = sum(t.pii_redactions for t in self.traces)
        tok_cnt = sum(t.tokens_in + t.tokens_out for t in self.traces)
        c_stats = self.cache.stats()
        avg_ms = round(sum(t.latency_ms for t in self.traces) / max(1, tot), 3)
        return (
            "# HELP querygate_queries_total Total queries processed by router\n"
            "# TYPE querygate_queries_total counter\n"
            f"querygate_queries_total {tot}\n"
            "# HELP querygate_guardrail_blocks_total Total RBAC, SQL, rate-limit, or injection blocks\n"
            "# TYPE querygate_guardrail_blocks_total counter\n"
            f"querygate_guardrail_blocks_total {blocked_cnt}\n"
            "# HELP querygate_prompt_injections_blocked_total Prompt-injection attacks rejected\n"
            "# TYPE querygate_prompt_injections_blocked_total counter\n"
            f"querygate_prompt_injections_blocked_total {inj_cnt}\n"
            "# HELP querygate_pii_redactions_total Total PII tokens masked before orchestration\n"
            "# TYPE querygate_pii_redactions_total counter\n"
            f"querygate_pii_redactions_total {pii_cnt}\n"
            "# HELP querygate_cache_hits_total Cached read-only responses served\n"
            "# TYPE querygate_cache_hits_total counter\n"
            f"querygate_cache_hits_total {c_stats['cache_hits']}\n"
            "# HELP querygate_rate_limit_blocks_total Per-role sliding window rate limit rejections\n"
            "# TYPE querygate_rate_limit_blocks_total counter\n"
            f"querygate_rate_limit_blocks_total {c_stats['rate_limit_blocks']}\n"
            "# HELP querygate_tokens_total Cumulative input and output tokens processed\n"
            "# TYPE querygate_tokens_total counter\n"
            f"querygate_tokens_total {tok_cnt}\n"
            "# HELP querygate_avg_latency_ms Mean orchestration latency in milliseconds\n"
            "# TYPE querygate_avg_latency_ms gauge\n"
            f"querygate_avg_latency_ms {avg_ms}\n"
        )

    def dump_traces(self) -> list[dict[str, Any]]:
        return [asdict(t) for t in self.traces]
