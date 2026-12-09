import assert from "node:assert/strict";
import test from "node:test";
import { createEdgeState, handleApiRequest, runGoldenEvals, withSecurityHeaders } from "../worker/shared.js";

test("Worker runs all 20 bilingual golden eval cases deterministically at 100%", async () => {
  const rep = await runGoldenEvals({ AI: { async run() { throw new Error("evals should not invoke external AI"); } } });
  assert.equal(rep.total_cases, 20);
  assert.equal(rep.passed_cases, 20);
  assert.equal(rep.overall_accuracy_pct, 100);
  assert.equal(rep.guardrail_block_rate_pct, 100);
});

test("Worker evaluates compound WHERE predicates, Workers AI mode, RBAC, and MCP tools", async () => {
  const state = createEdgeState();

  // Compound AND SQL predicate on edge store
  const andRes = await handleApiRequest(
    new Request("https://example.workers.dev/api/v1/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        prompt: "SELECT region, otif_pct, orders_count FROM logistics_otif WHERE otif_pct < 92.0 AND orders_count > 100 ORDER BY otif_pct ASC",
        role: "analyst",
      }),
    }),
    {},
    state,
  );
  const andBody = await andRes.json();
  assert.equal(andBody.rows.length, 2);
  assert.equal(andBody.rows[0].region, "Yekaterinburg");

  // Workers AI binding path works end-to-end with grounded Text-to-SQL & synthesis
  const mockAiEnv = {
    DEFAULT_LOCALE: "ru",
    AI: {
      async run(_model, { messages }) {
        const sys = messages[0].content;
        if (sys.includes("SQLite SELECT query")) {
          return { response: "SELECT region, avg_delay_h FROM logistics_otif ORDER BY avg_delay_h DESC LIMIT 2" };
        }
        return { response: "Максимальная задержка в Yekaterinburg (9.8 ч) и Saint Petersburg (5.4 ч)." };
      },
    },
  };
  const aiCat = await (await handleApiRequest(new Request("https://example.workers.dev/api/v1/catalog"), mockAiEnv, createEdgeState())).json();
  assert.equal(aiCat.mode, "workers_ai");

  const aiChat = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: "Покажи топ-2 региона по задержкам доставки", role: "analyst" }),
      }),
      mockAiEnv,
      createEdgeState(),
    )
  ).json();
  assert.ok(aiChat.sql_executed.includes("ORDER BY avg_delay_h DESC LIMIT 2"));
  assert.equal(aiChat.rows[0].region, "Yekaterinburg");

  const mcp = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/mcp/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }),
      }),
      {},
      state,
    )
  ).json();
  assert.equal(mcp.result.tools.length, 6);

  const metTxt = await (await handleApiRequest(new Request("https://example.workers.dev/metrics"), {}, state)).text();
  assert.ok(metTxt.includes("querygate_queries_total 1"));

  // Balanced CTE with nested ABS() function executes properly
  const cteRes = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          prompt: "WITH breaches AS (SELECT cost_center, variance_pct FROM finance_kpis WHERE ABS(variance_pct) > 5.0) SELECT * FROM breaches",
          role: "analyst",
        }),
      }),
      {},
      state,
    )
  ).json();
  assert.ok(cteRes.rows.length >= 2);

  // SQL subquery obfuscation & empty prompt validation fail safely
  const pragmaRes = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: "SELECT * FROM(SELECT * FROM pragma_table_info('finance_kpis'))", role: "ops_admin" }),
      }),
      {},
      state,
    )
  ).json();
  assert.ok(Boolean(pragmaRes.blocked_action));

  const emptyPrompt = await handleApiRequest(
    new Request("https://example.workers.dev/api/v1/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "   ", role: "viewer" }),
    }),
    {},
    state,
  );
  assert.equal(emptyPrompt.status, 400);

  // ISO dates must not be corrupted by phone PII redaction; sql: prefix routes cleanly
  const isoSqlRes = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: "sql: SELECT period_month FROM finance_kpis WHERE period_month >= '2026-11-01 08:00:00'", role: "analyst" }),
      }),
      {},
      state,
    )
  ).json();
  assert.equal(isoSqlRes.pii_redactions, 0);
  assert.ok(isoSqlRes.sql_executed && isoSqlRes.sql_executed.includes("2026-11-01"));

  // MCP JSON-RPC defaults to viewer RBAC and denies unauthorized mutation/SLA tools
  const mcpDenied = await handleApiRequest(
    new Request("https://example.workers.dev/api/v1/mcp/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "create_escalation_ticket", arguments: { system_name: "ERP", summary: "x" } } }),
    }),
    {},
    state,
  );
  assert.equal(mcpDenied.status, 403);

  // OFFSET without LIMIT produces valid LIMIT 100 OFFSET N syntax
  const offRes = await (
    await handleApiRequest(
      new Request("https://example.workers.dev/api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: "SELECT region, otif_pct FROM logistics_otif ORDER BY otif_pct ASC OFFSET 1", role: "analyst" }),
      }),
      {},
      state,
    )
  ).json();
  assert.ok(offRes.sql_executed.includes("LIMIT 100 OFFSET 1"));
  assert.equal(offRes.rows.length, 3);

  const notMod = withSecurityHeaders(new Response(null, { status: 304 }));
  assert.equal(notMod.status, 304);
  assert.equal(notMod.headers.get("X-Content-Type-Options"), "nosniff");
});
