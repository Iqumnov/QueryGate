export interface AgentSpan {
  span: string;
  duration_ms?: number;
  [key: string]: unknown;
}

export interface CitationDetail {
  chunk_id: string;
  source_file: string;
  heading: string;
  section: string;
  content: string;
  score: number;
  bm25_score: number;
  vector_score: number;
}

export interface ChatTraceResponse {
  trace_id: string;
  mode: string;
  role: string;
  selected_agent: string;
  tool_calls: string[];
  citations: string[];
  pii_redactions: number;
  blocked_action: string | null;
  latency_ms: number;
  answer: string;
  session_id?: string | null;
  sql_executed?: string | null;
  rows?: Array<Record<string, unknown>>;
  citation_details?: CitationDetail[];
  tokens_in: number;
  tokens_out: number;
  estimated_cost_usd: number;
  cache_hit: boolean;
  spans: AgentSpan[];
}

export async function runAgentQuery(
  prompt: string,
  role: string,
  customSql?: string | null,
  sessionId?: string | null,
): Promise<ChatTraceResponse> {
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
  const data = (await res.json()) as ChatTraceResponse & { error?: string };
  if (!res.ok && res.status !== 429) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export async function fetchCatalog(): Promise<Record<string, unknown>> {
  const res = await fetch("/api/v1/catalog");
  return (await res.json()) as Record<string, unknown>;
}

export async function runEvalGate(): Promise<Record<string, unknown>> {
  const res = await fetch("/api/v1/evals/run");
  return (await res.json()) as Record<string, unknown>;
}

export async function fetchMcpTools(): Promise<unknown> {
  const res = await fetch("/api/v1/mcp/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  return res.json();
}

export async function fetchTraces(): Promise<unknown> {
  const res = await fetch("/api/v1/traces");
  return res.json();
}

export async function fetchCacheStats(): Promise<unknown> {
  const res = await fetch("/api/v1/cache/stats");
  return res.json();
}

