-- Схема Cloudflare D1 (edge SQLite) для QueryGate
CREATE TABLE IF NOT EXISTS finance_kpis (
    period_month TEXT NOT NULL,
    cost_center TEXT NOT NULL,
    budget_rub REAL NOT NULL,
    actual_rub REAL NOT NULL,
    variance_pct REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS logistics_otif (
    region TEXT PRIMARY KEY,
    orders_count INTEGER NOT NULL,
    otif_pct REAL NOT NULL,
    avg_delay_h REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_tickets (
    ticket_id TEXT PRIMARY KEY,
    system_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    sla_minutes INTEGER NOT NULL,
    elapsed_minutes INTEGER NOT NULL,
    summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS query_traces (
    trace_id TEXT PRIMARY KEY,
    session_id TEXT,
    role TEXT NOT NULL,
    selected_agent TEXT NOT NULL,
    blocked_action TEXT,
    latency_ms REAL NOT NULL,
    created_at TEXT NOT NULL
);

