export async function runAgentQuery(prompt, role, customSql, sessionId) {
  const res = await fetch("/api/v1/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      prompt,
      role,
      custom_sql: customSql || null,
      session_id: sessionId || null,
    }),
  });
  const data = await res.json();
  if (!res.ok && res.status !== 429) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export async function fetchCatalog() {
  const res = await fetch("/api/v1/catalog");
  return res.json();
}

export async function runEvalGate() {
  const res = await fetch("/api/v1/evals/run");
  return res.json();
}

export async function fetchMcpTools() {
  const res = await fetch("/api/v1/mcp/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  return res.json();
}

export async function fetchTraces() {
  const res = await fetch("/api/v1/traces");
  return res.json();
}

export async function fetchCacheStats() {
  const res = await fetch("/api/v1/cache/stats");
  return res.json();
}

