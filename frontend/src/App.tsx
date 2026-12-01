import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

type Alert = {
  id: string; detected_at: string; source_ip: string; destination_ip?: string;
  destination_port?: number; protocol?: string; attack_type: string; severity: string;
  status: string; attack_probability?: number; confidence?: number;
  decision_threshold?: number; action?: string; model_version?: string;
  evidence: Record<string, unknown>;
};
type Activity = {
  events: Array<{ id: number; actor: string; event_type: string; from_status?: string; to_status?: string; created_at: string }>;
  notes: Array<{ id: number; author: string; body: string; created_at: string }>;
};
type Summary = { total: number; by_severity: Record<string, number>; by_status: Record<string, number>; average_attack_probability?: number };
type Point = { timestamp: string; count: number };

const apiBase = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";
async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem("netsentry_token");
  const response = await fetch(`${apiBase}${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed (${response.status})`);
  }
  return response.json();
}

function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const result = await api<{ access_token: string }>("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });
      localStorage.setItem("netsentry_token", result.access_token); onLogin();
    } catch (e) { setError(e instanceof Error ? e.message : "Sign in failed"); }
    finally { setBusy(false); }
  }
  return <main className="login-page"><form className="login-card" onSubmit={submit}><span className="brand-mark">N</span><p className="eyebrow">NETSENTRY ANALYST ACCESS</p><h1>Sign in</h1><p className="muted">Use the analyst account configured for this deployment.</p><label>Username<input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></label><label>Password<input autoComplete="current-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>{error && <div className="notice">{error}</div>}<button disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button></form></main>;
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(() => Boolean(localStorage.getItem("netsentry_token")));
  const [view, setView] = useState<"alerts" | "analytics">("alerts");
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [attackTypeFilter, setAttackTypeFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [interval, setInterval] = useState("hour");
  const [breakdownBy, setBreakdownBy] = useState("severity");
  const [activity, setActivity] = useState<Activity>({ events: [], notes: [] });
  const [summary, setSummary] = useState<Summary | null>(null);
  const [points, setPoints] = useState<Point[]>([]);
  const [breakdown, setBreakdown] = useState<Array<{ key: string; count: number }>>([]);
  const [topSources, setTopSources] = useState<Array<{ source_ip: string; count: number }>>([]);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const selected = useMemo(() => alerts.find((alert) => alert.id === selectedId), [alerts, selectedId]);
  const featureDrivers = (selected?.evidence.global_feature_importance as Array<{ feature: string; importance: number; observed_value: unknown }> | undefined) ?? [];
  const loadAlerts = useCallback(async () => {
    const params = new URLSearchParams();
    if (statusFilter) params.set("status", statusFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (attackTypeFilter.trim()) params.set("attack_type", attackTypeFilter.trim());
    if (sourceFilter.trim()) params.set("source_ip", sourceFilter.trim());
    const query = params.toString();
    const rows = await api<Alert[]>(`/api/v1/alerts${query ? `?${query}` : ""}`);
    setAlerts(rows);
    if (!rows.some((row) => row.id === selectedId)) setSelectedId(rows[0]?.id || "");
  }, [selectedId, statusFilter, severityFilter, attackTypeFilter, sourceFilter]);

  const loadAnalytics = useCallback(async () => {
    const range = new URLSearchParams();
    if (startDate) range.set("start", `${startDate}T00:00:00Z`);
    if (endDate) range.set("end", `${endDate}T23:59:59Z`);
    const summaryQuery = range.toString() ? `?${range.toString()}` : "";
    const timeQuery = new URLSearchParams(range);
    timeQuery.set("interval", interval);
    const breakdownQuery = new URLSearchParams(range);
    breakdownQuery.set("group_by", breakdownBy);
    const [s, t, b, top] = await Promise.all([
      api<Summary>(`/api/v1/analytics/summary${summaryQuery}`),
      api<{ points: Point[] }>(`/api/v1/analytics/timeseries?${timeQuery.toString()}`),
      api<{ items: Array<{ key: string; count: number }> }>(`/api/v1/analytics/breakdown?${breakdownQuery.toString()}`),
      api<{ items: Array<{ source_ip: string; count: number }> }>(`/api/v1/analytics/top-sources${summaryQuery}`),
    ]);
    setSummary(s); setPoints(t.points); setBreakdown(b.items); setTopSources(top.items);
  }, [startDate, endDate, interval, breakdownBy]);

  const loadActivity = useCallback(async (id: string) => {
    if (!id) return;
    setActivity(await api<Activity>(`/api/v1/alerts/${id}/activity`));
  }, []);

  const refresh = useCallback(async () => {
    setError("");
    try {
      await loadAlerts();
      await loadAnalytics();
    } catch (e) { setError(e instanceof Error ? e.message : "Could not load NetSentry data"); }
  }, [loadAlerts, loadAnalytics]);

  const refreshRef = useRef(refresh);
  useEffect(() => { refreshRef.current = refresh; }, [refresh]);
  useEffect(() => { if (authenticated) void refresh(); }, [authenticated, refresh]);
  useEffect(() => { void loadActivity(selectedId).catch((e) => setError(e.message)); }, [loadActivity, selectedId]);
  useEffect(() => {
    if (!authenticated) return;
    let stopped = false;
    let reconnectTimer: number | undefined;
    let socket: WebSocket | undefined;
    const connect = () => {
      const token = localStorage.getItem("netsentry_token");
      if (!token || stopped) return;
      const wsBase = apiBase.replace(/^http/, "ws");
      socket = new WebSocket(`${wsBase}/ws/alerts`);
      socket.onopen = () => socket?.send(JSON.stringify({ access_token: token }));
      socket.onmessage = (event) => {
        try {
          const message = JSON.parse(String(event.data));
          if (!["connected", "heartbeat"].includes(message.type)) void refreshRef.current();
        } catch { void refreshRef.current(); }
      };
      socket.onclose = (event) => {
        if (event.code === 4401) {
          localStorage.removeItem("netsentry_token");
          setAuthenticated(false);
        } else if (!stopped && event.code !== 1013) {
          reconnectTimer = window.setTimeout(connect, 3000);
        }
      };
    };
    connect();
    return () => { stopped = true; if (reconnectTimer) window.clearTimeout(reconnectTimer); socket?.close(); };
  }, [authenticated]);

  async function updateStatus(status: string) {
    if (!selected) return;
    setBusy(true); setError("");
    try {
      await api(`/api/v1/alerts/${selected.id}/status`, { method: "PATCH", body: JSON.stringify({ status }) });
      await refresh(); await loadActivity(selected.id);
    } catch (e) { setError(e instanceof Error ? e.message : "Status update failed"); }
    finally { setBusy(false); }
  }

  async function addNote(event: React.FormEvent) {
    event.preventDefault();
    if (!selected || !note.trim()) return;
    setBusy(true); setError("");
    try {
      await api(`/api/v1/alerts/${selected.id}/notes`, { method: "POST", body: JSON.stringify({ body: note }) });
      setNote(""); await loadActivity(selected.id);
    } catch (e) { setError(e instanceof Error ? e.message : "Could not add note"); }
    finally { setBusy(false); }
  }

  if (!authenticated) return <Login onLogin={() => setAuthenticated(true)} />;

  return <main className="shell">
    <header className="topbar">
      <div className="brand"><span className="brand-mark">N</span><div><strong>NetSentry</strong><small>Network threat operations</small></div></div>
      <nav><button className={view === "alerts" ? "active" : ""} onClick={() => setView("alerts")}>Investigations</button><button className={view === "analytics" ? "active" : ""} onClick={() => setView("analytics")}>Analytics</button></nav>
      <div className="account-actions"><button className="refresh" onClick={() => void refresh()}>Refresh data</button><button className="signout" onClick={() => { localStorage.removeItem("netsentry_token"); setAuthenticated(false); }}>Sign out</button></div>
    </header>
    {error && <div className="notice" role="alert">{error}</div>}
    {view === "alerts" ? <>
      <section className="page-heading"><div><p className="eyebrow">ALERT INVESTIGATION</p><h1>Threat queue</h1><p>Review detections, capture findings, and keep a clear status history.</p></div>
        <div className="filter-row"><label className="filter">Status <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}><option value="">All statuses</option><option>open</option><option>investigating</option><option>resolved</option><option value="false_positive">False positive</option></select></label><label className="filter">Severity <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}><option value="">All severities</option><option>warning</option><option>alert</option><option>block</option></select></label><label className="filter">Attack type <input className="source-filter" value={attackTypeFilter} onChange={(e) => setAttackTypeFilter(e.target.value)} placeholder="Filter type" /></label><label className="filter">Source IP <input className="source-filter" value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} placeholder="Filter IP" /></label></div>
      </section>
      <section className="workspace">
        <div className="panel queue"><div className="panel-title"><h2>Alerts</h2><span>{alerts.length} shown</span></div>
          {alerts.length === 0 ? <p className="empty">No alerts match this view.</p> : alerts.map((alert) => <button key={alert.id} className={`alert-row ${selectedId === alert.id ? "chosen" : ""}`} onClick={() => setSelectedId(alert.id)}>
            <span className={`severity ${alert.severity}`}>{alert.severity}</span><strong>{alert.attack_type.replaceAll("_", " ")}</strong><small>{alert.source_ip} · {new Date(alert.detected_at).toLocaleString()}</small><span className="row-status">{alert.status.replaceAll("_", " ")}</span>
          </button>)}
        </div>
        <div className="panel details">{selected ? <>
          <div className="detail-head"><div><p className="eyebrow">ALERT DETAILS</p><h2>{selected.attack_type.replaceAll("_", " ")}</h2><p className="muted">{selected.id}</p></div><label className="filter">Status <select disabled={busy} value={selected.status} onChange={(e) => void updateStatus(e.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></label></div>
          <div className="facts"><div><small>Source</small><strong>{selected.source_ip}</strong></div><div><small>Destination</small><strong>{selected.destination_ip || "—"}{selected.destination_port ? `:${selected.destination_port}` : ""}</strong></div><div><small>Severity</small><strong>{selected.severity}</strong></div><div><small>Action recorded</small><strong>{selected.action || "—"}</strong></div></div>
          <section className="subsection"><h3>Why it was flagged</h3><div className="explain-grid"><div><small>Attack probability</small><strong>{selected.attack_probability == null ? "Not recorded" : `${(selected.attack_probability * 100).toFixed(1)}%`}</strong></div><div><small>Decision threshold</small><strong>{selected.decision_threshold == null ? "Not recorded" : `${(selected.decision_threshold * 100).toFixed(1)}%`}</strong></div><div><small>Model version</small><strong>{selected.model_version || "Not recorded"}</strong></div></div>
            {featureDrivers.length > 0 && <div className="feature-drivers"><h4>Top model feature context</h4><p>Global Random Forest importance with this alert's observed values; these ranks are not local attribution.</p>{featureDrivers.map((item) => <div className="driver-row" key={item.feature}><span>{item.feature}<small>value: {String(item.observed_value ?? "—")}</small></span><div className="driver-track"><i style={{ width: `${Math.max(2, item.importance * 100)}%` }} /></div><b>{(item.importance * 100).toFixed(1)}%</b></div>)}</div>}
            <details className="raw-evidence"><summary>Recorded evidence details</summary><pre>{JSON.stringify(selected.evidence || {}, null, 2)}</pre></details></section>
          <section className="subsection"><h3>Investigation notes</h3><form className="note-form" onSubmit={addNote}><textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Record what you checked or found…" rows={3} /><button disabled={busy || !note.trim()}>Add note</button></form>
            <div className="timeline">{activity.events.map((event) => <div className="timeline-item" key={`e${event.id}`}><span className="timeline-dot"/><div><strong>{event.event_type.replaceAll("_", " ")}</strong><small>{event.actor} · {new Date(event.created_at).toLocaleString()}</small>{event.to_status && <p>{event.from_status || "new"} → {event.to_status}</p>}</div></div>)}{activity.notes.map((n) => <div className="timeline-item" key={`n${n.id}`}><span className="timeline-dot note-dot"/><div><strong>Analyst note</strong><small>{n.author} · {new Date(n.created_at).toLocaleString()}</small><p>{n.body}</p></div></div>)}{activity.events.length + activity.notes.length === 0 && <p className="empty">No activity recorded yet.</p>}</div></section>
        </> : <div className="empty large">Select an alert to start an investigation.</div>}</div>
      </section>
    </> : <>
      <section className="page-heading"><div><p className="eyebrow">DETECTION OVERVIEW</p><h1>Analytics</h1><p>Explore recorded alert volume and the sources producing the most detections.</p></div></section>
      <section className="analytics-controls"><label>From <input type="date" value={startDate} onChange={(e) => setStartDate(e.target.value)} /></label><label>To <input type="date" value={endDate} onChange={(e) => setEndDate(e.target.value)} /></label><label>Time bucket <select value={interval} onChange={(e) => setInterval(e.target.value)}><option value="minute">Minute</option><option value="hour">Hour</option><option value="day">Day</option></select></label><label>Break down by <select value={breakdownBy} onChange={(e) => setBreakdownBy(e.target.value)}><option value="severity">Severity</option><option value="attack_type">Attack type</option><option value="status">Status</option></select></label></section>
      <section className="metrics">{[["Total alerts", summary?.total ?? 0], ["Open", summary?.by_status.open ?? 0], ["High severity", (summary?.by_severity.block ?? 0) + (summary?.by_severity.alert ?? 0)], ["Avg. attack probability", summary?.average_attack_probability == null ? "—" : `${(summary.average_attack_probability * 100).toFixed(1)}%`]].map(([label, value]) => <div className="metric panel" key={String(label)}><small>{label}</small><strong>{value}</strong></div>)}</section>
      <section className="analytics-grid"><div className="panel chart-panel"><h2>Alerts over time</h2>{points.length ? <ResponsiveContainer width="100%" height={280}><BarChart data={points}><CartesianGrid strokeDasharray="3 3" vertical={false}/><XAxis dataKey="timestamp" tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}/><YAxis allowDecimals={false}/><Tooltip labelFormatter={(v) => new Date(String(v)).toLocaleString()}/><Bar dataKey="count" fill="#2a78e4" radius={[5, 5, 0, 0]}/></BarChart></ResponsiveContainer> : <p className="empty">No alert history for this range.</p>}</div>
        <div className="panel chart-panel"><h2>{breakdownBy.replaceAll("_", " ")} breakdown</h2>{breakdown.length ? <><ResponsiveContainer width="100%" height={280}><BarChart data={breakdown}><CartesianGrid strokeDasharray="3 3" vertical={false}/><XAxis dataKey="key"/><YAxis allowDecimals={false}/><Tooltip/><Bar dataKey="count" fill="#13a68a" radius={[5, 5, 0, 0]}/></BarChart></ResponsiveContainer><div className="drilldown-list">{breakdown.map((item) => <button key={item.key} onClick={() => { if (breakdownBy === "severity") setSeverityFilter(item.key); else if (breakdownBy === "status") setStatusFilter(item.key); else setAttackTypeFilter(item.key); setView("alerts"); }}>{item.key.replaceAll("_", " ")} · {item.count}</button>)}</div></> : <p className="empty">No breakdown data.</p>}</div>
        <div className="panel chart-panel"><h2>Top source IPs</h2>{topSources.length ? <ol className="source-list">{topSources.map((source) => <li key={source.source_ip}><button onClick={() => { setSourceFilter(source.source_ip); setView("alerts"); }}>{source.source_ip}<strong>{source.count}</strong></button></li>)}</ol> : <p className="empty">No source data.</p>}</div>
      </section>
    </>}</main>;
}
