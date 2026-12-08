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

async function readJsonSafe(res) {
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || data.detail || `HTTP ${res.status}`);
  }
  return data;
}

export async function fetchCatalog() {
  return readJsonSafe(await fetch("/api/v1/catalog"));
}

export async function runEvalGate() {
  return readJsonSafe(await fetch("/api/v1/evals/run"));
}

export async function fetchMcpTools() {
  return readJsonSafe(
    await fetch("/api/v1/mcp/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
  );
}

export async function fetchTraces() {
  return readJsonSafe(await fetch("/api/v1/traces"));
}

export async function fetchCacheStats() {
  return readJsonSafe(await fetch("/api/v1/cache/stats"));
}

