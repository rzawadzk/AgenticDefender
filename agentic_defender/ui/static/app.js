// AgenticDefender Analyst Console — vanilla JS, no dependencies.
// Security notes:
//   • All dynamic content rendered via textContent — never innerHTML with data.
//   • Bearer token kept in sessionStorage (clears on tab close), never localStorage.
//   • Uses same-origin fetch only; no third-party calls.
//   • No eval/new Function; CSP blocks them anyway.
(() => {
  "use strict";

  const TOKEN_KEY = "defender_token";
  const POLL_MS = 5000;

  const $ = (id) => document.getElementById(id);

  // ── Token handling ──────────────────────────────
  const getToken = () => sessionStorage.getItem(TOKEN_KEY) || "";
  const setToken = (t) => sessionStorage.setItem(TOKEN_KEY, t);
  const clearToken = () => sessionStorage.removeItem(TOKEN_KEY);

  // ── API wrapper ─────────────────────────────────
  async function api(path, opts = {}) {
    const headers = {
      "Accept": "application/json",
      ...(opts.headers || {}),
    };
    const token = getToken();
    if (token) headers["Authorization"] = "Bearer " + token;
    if (opts.body && typeof opts.body !== "string") {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, { ...opts, headers, credentials: "omit", cache: "no-store" });
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      const err = new Error(detail || res.statusText);
      err.status = res.status;
      throw err;
    }
    if (res.status === 204) return null;
    return res.json();
  }

  // ── Connection indicator ────────────────────────
  function setStatus(connected, label) {
    const el = $("conn-status");
    el.classList.toggle("connected", !!connected);
    el.querySelector(".status-text").textContent = label;
  }

  // ── Safe formatters ─────────────────────────────
  function formatTime(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleTimeString(); } catch { return String(iso); }
  }
  function formatDateTime(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleString(); } catch { return String(iso); }
  }
  function severityClass(sev) {
    const s = String(sev || "info").toLowerCase();
    return "sev sev-" + (["info","low","medium","high","critical"].includes(s) ? s : "info");
  }

  // ── DOM helpers that ALWAYS use textContent ─────
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // ── Rendering ───────────────────────────────────
  function renderStats(report) {
    $("stat-events").textContent    = report.total_events ?? "—";
    $("stat-incidents").textContent = report.open_incidents ?? "—";
    $("stat-sigma").textContent     = report.sigma_matches_recent ?? "—";
    $("stat-responses").textContent = report.responses_recent ?? "—";
  }

  function renderIncidents(payload) {
    const list = $("incident-list");
    clearChildren(list);
    const incidents = (payload && payload.items) || [];
    const total = (payload && payload.total) || 0;
    const limit = (payload && payload.limit) || incidents.length || 50;
    const offset = (payload && payload.offset) || 0;

    // Pager state
    const start = total === 0 ? 0 : offset + 1;
    const end = Math.min(offset + incidents.length, total);
    $("inc-pageinfo").textContent =
      total === 0 ? "0 of 0" : `${start}–${end} of ${total}`;
    $("inc-prev").disabled = offset <= 0;
    $("inc-next").disabled = offset + limit >= total;

    if (incidents.length === 0) {
      list.appendChild(el("li", "placeholder", "No incidents match."));
      return;
    }
    for (const inc of incidents) {
      const li = document.createElement("li");
      const row = el("div", "incident-row");
      row.setAttribute("role", "button");
      row.setAttribute("tabindex", "0");
      row.setAttribute("aria-label", "Incident " + inc.id);

      const badge = el("span", severityClass(inc.severity || "high"),
                       "score " + (inc.risk_score ?? "?"));
      const main = el("div");
      main.appendChild(el("div", "incident-id", inc.id));
      main.appendChild(el("div", "incident-meta",
        (inc.source || "unknown") + " · last seen " + formatTime(inc.last_seen)));
      const chev = el("span", "muted", "›");

      row.appendChild(badge);
      row.appendChild(main);
      row.appendChild(chev);

      const open = () => loadAndOpenIncident(inc);
      row.addEventListener("click", open);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); }
      });

      li.appendChild(row);
      list.appendChild(li);
    }
  }

  function renderEvents(events) {
    const list = $("event-list");
    clearChildren(list);
    if (!events || events.length === 0) {
      list.appendChild(el("li", "placeholder", "No events yet."));
      return;
    }
    for (const e of events) {
      const li = document.createElement("li");
      const row = el("div", "event-row");
      row.appendChild(el("span", "event-ts", formatTime(e.timestamp)));
      const middle = el("div");
      middle.appendChild(el("span", "event-type", e.event_type));
      middle.appendChild(document.createTextNode(" "));
      middle.appendChild(el("span", "event-source", "· " + (e.source || "")));
      row.appendChild(middle);
      row.appendChild(el("span", severityClass(e.severity), e.severity));
      li.appendChild(row);

      const snippet = (e.data && (e.data.raw || e.data.message)) || "";
      if (snippet) li.appendChild(el("div", "event-snippet", snippet));
      list.appendChild(li);
    }
  }

  // ── Incident dialog ─────────────────────────────
  let currentIncident = null;

  function fillIncidentHeader(inc) {
    $("inc-id").textContent      = inc.id || "—";
    $("inc-dstatus").textContent = inc.status || "open";
    $("inc-score").textContent   = inc.risk_score ?? "—";
    $("inc-source").textContent  = inc.source || "—";
    $("inc-first").textContent   = formatDateTime(inc.first_seen);
    $("inc-last").textContent    = formatDateTime(inc.last_seen);
  }

  function renderTriggerEvent(ev) {
    const sec = $("trigger-section");
    const box = $("trigger-event");
    clearChildren(box);
    if (!ev) { sec.hidden = true; return; }
    sec.hidden = false;
    const head = el("div", "label",
      `${ev.event_type} · ${ev.source || ""} · ${formatDateTime(ev.timestamp)}`);
    box.appendChild(head);
    const snippet = (ev.data && (ev.data.raw || ev.data.message)) || "";
    if (snippet) {
      const p = el("div", null, snippet);
      box.appendChild(p);
    }
  }

  function renderMiniList(sectionId, listId, countId, items, formatItem) {
    const sec = $(sectionId);
    const list = $(listId);
    clearChildren(list);
    if (!items || items.length === 0) { sec.hidden = true; return; }
    sec.hidden = false;
    $(countId).textContent = `(${items.length})`;
    for (const item of items) {
      const li = document.createElement("li");
      formatItem(li, item);
      list.appendChild(li);
    }
  }

  function renderSigmaMatches(matches) {
    renderMiniList("sigma-section", "sigma-list", "sigma-count", matches, (li, m) => {
      li.appendChild(el("span", "ts", formatTime(m.timestamp)));
      const main = el("div");
      main.appendChild(el("span", "label", m.rule || m.rule_id || "(rule)"));
      const tags = el("div");
      for (const t of (m.tactics || []).slice(0, 4)) tags.appendChild(el("span", "tag", t));
      for (const tk of (m.techniques || []).slice(0, 4)) tags.appendChild(el("span", "tag", tk));
      main.appendChild(tags);
      li.appendChild(main);
      li.appendChild(el("span", severityClass(m.severity), m.severity || "info"));
    });
  }

  function renderRelatedEvents(events) {
    renderMiniList("related-section", "related-list", "related-count", events, (li, e) => {
      li.appendChild(el("span", "ts", formatTime(e.timestamp)));
      li.appendChild(el("span", "label", `${e.event_type} · ${e.source || ""}`));
      li.appendChild(el("span", severityClass(e.severity), e.severity || "info"));
    });
  }

  function renderResponses(actions) {
    renderMiniList("responses-section", "responses-list", "responses-count", actions, (li, a) => {
      li.appendChild(el("span", "ts", formatTime(a.timestamp)));
      const lbl = `${a.action || "?"}${a.target ? " → " + a.target : ""}${a.dry_run ? " (dry-run)" : ""}`;
      li.appendChild(el("span", "label", lbl));
    });
  }

  async function loadAndOpenIncident(inc) {
    currentIncident = inc;
    // Update URL hash so the incident is deep-linkable / shareable.
    const desired = "#/incidents/" + encodeURIComponent(inc.id);
    if (location.hash !== desired) {
      history.replaceState(null, "", desired);
    }
    fillIncidentHeader(inc);
    // Reset detail sections to a clean state before fetch
    renderTriggerEvent(null);
    renderSigmaMatches([]);
    renderRelatedEvents([]);
    renderResponses([]);
    $("resolve-error").hidden = true;
    $("resolve-notes").value = "";
    $("incident-dialog").hidden = false;

    try {
      const detail = await api(`/v1/incidents/${encodeURIComponent(inc.id)}`);
      if (!currentIncident || currentIncident.id !== inc.id) return; // user moved on
      fillIncidentHeader(detail.incident || inc);
      renderTriggerEvent(detail.trigger_event);
      renderSigmaMatches(detail.sigma_matches || []);
      renderRelatedEvents(detail.related_events || []);
      renderResponses(detail.responses_fired || []);
    } catch (err) {
      const box = $("resolve-error");
      box.textContent = "Failed to load detail: " + (err.message || "unknown");
      box.hidden = false;
    }
  }

  function closeIncident() {
    $("incident-dialog").hidden = true;
    currentIncident = null;
    if (location.hash.startsWith("#/incidents/")) {
      history.replaceState(null, "", location.pathname);
    }
  }

  async function submitResolve(e) {
    e.preventDefault();
    if (!currentIncident) return;
    const kind = $("resolve-kind").value;
    const notes = $("resolve-notes").value.slice(0, 1000);
    try {
      await api(`/v1/incidents/${encodeURIComponent(currentIncident.id)}/resolve`, {
        method: "POST",
        body: { resolution: kind, notes },
      });
      toast("Incident resolved", "ok");
      closeIncident();
      refresh();
    } catch (err) {
      const box = $("resolve-error");
      box.textContent = "Failed to resolve: " + (err.message || "unknown");
      box.hidden = false;
    }
  }

  // ── Toast ───────────────────────────────────────
  let toastTimer = 0;
  function toast(msg, kind) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast " + (kind || "");
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 3000);
  }

  // ── Auth flow ───────────────────────────────────
  async function probeAuth() {
    // Any authenticated endpoint will do; /v1/plugins is cheap.
    await api("/v1/plugins");
  }

  async function signIn(e) {
    e.preventDefault();
    const token = $("token-input").value.trim();
    const errBox = $("login-error");
    errBox.hidden = true;
    if (!token) { errBox.textContent = "Token required."; errBox.hidden = false; return; }
    setToken(token);
    try {
      await probeAuth();
      $("login").hidden = true;
      $("app").hidden = false;
      $("logout-btn").hidden = false;
      startLiveUpdates();
    } catch (err) {
      clearToken();
      errBox.textContent = err.status === 401 ? "Invalid token." : "Could not reach the server.";
      errBox.hidden = false;
    }
  }

  function signOut() {
    clearToken();
    stopLiveUpdates();
    $("app").hidden = true;
    $("logout-btn").hidden = true;
    $("login").hidden = false;
    $("token-input").value = "";
    setStatus(false, "disconnected");
  }

  // ── Polling loop ────────────────────────────────
  let pollTimer = 0;
  let sevFilter = "";
  const incidentQuery = {
    q: "",
    status: "open",
    min_score: "",
    limit: 25,
    offset: 0,
  };

  function buildIncidentParams() {
    const p = new URLSearchParams();
    p.set("status", incidentQuery.status);
    if (incidentQuery.q) p.set("q", incidentQuery.q);
    if (incidentQuery.min_score) p.set("min_score", incidentQuery.min_score);
    p.set("limit", String(incidentQuery.limit));
    p.set("offset", String(incidentQuery.offset));
    return p.toString();
  }

  let currentIncidentsPayload = { items: [] };
  async function refresh() {
    try {
      const eventParams = new URLSearchParams({ n: "50" });
      if (sevFilter) eventParams.set("severity", sevFilter);
      const [stats, incidents, events] = await Promise.all([
        api("/v1/stats"),
        api("/v1/incidents?" + buildIncidentParams()),
        api("/v1/events/recent?" + eventParams.toString()),
      ]);
      renderStats(stats);
      currentIncidentsPayload = incidents;
      renderIncidents(incidents);
      renderEvents(events);
      setStatus(true, "connected");
    } catch (err) {
      setStatus(false, err.status === 401 ? "unauthorised" : "offline");
      if (err.status === 401) signOut();
    }
  }

  // Debounce helper for the search input
  function debounce(fn, ms) {
    let h = 0;
    return (...args) => { clearTimeout(h); h = setTimeout(() => fn(...args), ms); };
  }

  // ── Live stream (SSE) ───────────────────────────
  // We try EventSource first. EventSource doesn't support custom headers,
  // so we pass the token as a query param (?token=…). The server accepts
  // Bearer tokens in Authorization; a small adapter at the endpoint could
  // honour ?token, but to keep the server Authorization-header-only and
  // still have XSS-safe auth, we fall back to polling when the browser
  // won't send our Bearer. We instead use fetch + ReadableStream which
  // DOES allow headers.
  let streamAbort = null;
  let streamRefreshTimer = 0;
  let pollTimer = 0;

  function setStreamLabel(state, text) {
    const el = $("stream-indicator");
    el.classList.remove("live", "polling", "idle");
    el.classList.add(state);
    $("stream-label").textContent = text;
  }

  async function startStream() {
    stopStream();
    const ctl = new AbortController();
    streamAbort = ctl;
    const token = getToken();
    try {
      const res = await fetch("/v1/events/stream", {
        headers: { "Authorization": "Bearer " + token, "Accept": "text/event-stream" },
        signal: ctl.signal,
        cache: "no-store",
        credentials: "omit",
      });
      if (!res.ok || !res.body) {
        throw new Error("stream not available: " + res.status);
      }
      setStreamLabel("live", "live");
      // Kick a first refresh so the UI has data right away.
      refresh();
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        // SSE frames are separated by double-newline
        let idx;
        while ((idx = buf.indexOf("\n\n")) !== -1) {
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          handleSseFrame(frame);
        }
      }
      throw new Error("stream ended");
    } catch (err) {
      if (ctl.signal.aborted) return;
      // Fall back to polling — show degraded indicator.
      setStreamLabel("polling", "polling");
      startLiveUpdates();
    }
  }

  function handleSseFrame(frame) {
    // Ignore comments (lines starting with ":")
    const lines = frame.split("\n").filter(l => l && !l.startsWith(":"));
    let data = "";
    for (const l of lines) {
      if (l.startsWith("data:")) data += l.slice(5).trim();
    }
    if (!data) return;
    try {
      const ev = JSON.parse(data);
      // Nudge a debounced refresh so rendering stays consistent with server state.
      scheduleStreamRefresh();
    } catch { /* ignore malformed */ }
  }

  function scheduleStreamRefresh() {
    clearTimeout(streamRefreshTimer);
    streamRefreshTimer = setTimeout(() => refresh(), 300);
  }

  function stopStream() {
    if (streamAbort) { try { streamAbort.abort(); } catch {} }
    streamAbort = null;
    clearTimeout(streamRefreshTimer);
    streamRefreshTimer = 0;
  }

  function startPolling() {
    refresh();
    stopPolling();
    pollTimer = setInterval(refresh, POLL_MS);
  }
  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = 0;
  }

  function startLiveUpdates() {
    setStreamLabel("idle", "connecting…");
    startStream();
  }
  function stopLiveUpdates() {
    stopStream();
    stopPolling();
    setStreamLabel("idle", "idle");
  }

  // ── Tab navigation ──────────────────────────────
  let currentView = "dashboard";
  async function switchView(view) {
    if (!["dashboard", "rules"].includes(view)) return;
    currentView = view;
    for (const v of ["dashboard", "rules"]) {
      $("view-" + v).hidden = v !== view;
      const t = $("tab-" + v);
      t.classList.toggle("active", v === view);
      t.setAttribute("aria-selected", String(v === view));
    }
    if (view === "rules") loadRules();
  }

  // ── Rules + coverage rendering ──────────────────
  let allRules = [];
  function renderCoverage(cov) {
    const grid = $("coverage-grid");
    clearChildren(grid);
    $("rule-count").textContent = `${cov.rule_count} rule${cov.rule_count === 1 ? "" : "s"} loaded`;
    for (const t of cov.tactics) {
      const cls = t.rule_count === 0 ? "c0"
                : t.rule_count === 1 ? "c1"
                : t.rule_count <= 3  ? "c2"
                : t.rule_count <= 6  ? "c3" : "c4";
      const cell = el("div", "coverage-cell " + cls);
      cell.appendChild(el("div", "tactic-name", t.name.replace(/_/g, " ")));
      cell.appendChild(el("div", "tactic-id", t.id));
      cell.appendChild(el("div", "count", String(t.rule_count)));
      grid.appendChild(cell);
    }
  }

  function renderRules(rules) {
    const list = $("rules-list");
    clearChildren(list);
    if (!rules || rules.length === 0) {
      list.appendChild(el("li", "placeholder", "No rules loaded."));
      return;
    }
    for (const r of rules) {
      const li = document.createElement("li");
      const head = el("div");
      head.appendChild(el("span", severityClass(r.level), r.level));
      head.appendChild(document.createTextNode(" "));
      head.appendChild(el("span", "rule-title", r.title));
      li.appendChild(head);
      if (r.description) li.appendChild(el("div", "rule-desc", r.description));

      const meta = el("div", "rule-meta");
      for (const t of (r.mitre_tactics || []).slice(0, 6)) meta.appendChild(el("span", "tag", t));
      for (const tk of (r.mitre_techniques || []).slice(0, 6)) meta.appendChild(el("span", "tag", tk));
      if (r.source_file) meta.appendChild(el("span", "muted", r.source_file.split("/").slice(-1)[0]));
      li.appendChild(meta);
      list.appendChild(li);
    }
  }

  function filterRules(q) {
    q = (q || "").trim().toLowerCase();
    if (!q) { renderRules(allRules); return; }
    const hits = allRules.filter(r =>
      (r.title || "").toLowerCase().includes(q) ||
      (r.description || "").toLowerCase().includes(q) ||
      (r.mitre_techniques || []).some(t => t.toLowerCase().includes(q)) ||
      (r.mitre_tactics || []).some(t => t.toLowerCase().includes(q))
    );
    renderRules(hits);
  }

  async function loadRules() {
    try {
      const [rules, cov] = await Promise.all([
        api("/v1/rules"),
        api("/v1/mitre/coverage"),
      ]);
      allRules = rules || [];
      renderCoverage(cov || { rule_count: 0, tactics: [] });
      filterRules($("rules-search").value);
    } catch (err) {
      if (err.status === 401) signOut();
    }
  }

  // ── CSV export ──────────────────────────────────
  async function exportCsv(path, suggestedName) {
    const token = getToken();
    try {
      const res = await fetch(path, {
        headers: { "Authorization": "Bearer " + token },
        cache: "no-store", credentials: "omit",
      });
      if (!res.ok) throw new Error("export failed: " + res.status);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = suggestedName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Exported " + suggestedName, "ok");
    } catch (err) {
      toast("Export failed: " + (err.message || "unknown"), "err");
    }
  }

  // ── Keyboard shortcuts ──────────────────────────
  let incidentCursor = -1;
  let pendingChord = "";
  function clearChord() { pendingChord = ""; }

  function moveCursor(delta) {
    const items = (currentIncidentsPayload && currentIncidentsPayload.items) || [];
    if (items.length === 0) { incidentCursor = -1; return; }
    incidentCursor = Math.max(0, Math.min(items.length - 1, incidentCursor + delta));
    highlightIncidentRow(incidentCursor);
  }
  function highlightIncidentRow(idx) {
    const rows = document.querySelectorAll("#incident-list .incident-row");
    rows.forEach((r, i) => r.classList.toggle("cursor", i === idx));
    if (rows[idx]) rows[idx].scrollIntoView({ block: "nearest" });
  }
  function openSelectedIncident() {
    const items = (currentIncidentsPayload && currentIncidentsPayload.items) || [];
    const inc = items[incidentCursor];
    if (inc) loadAndOpenIncident(inc);
  }

  function handleShortcut(e) {
    // Skip when typing in a text field
    const tag = (e.target && e.target.tagName) || "";
    const isTyping = ["INPUT", "TEXTAREA", "SELECT"].includes(tag);
    if (e.key === "Escape") {
      if (!$("incident-dialog").hidden) closeIncident();
      else if (!$("help-dialog").hidden) $("help-dialog").hidden = true;
      return;
    }
    if (isTyping) return;

    // Chord: g then d/r
    if (pendingChord === "g") {
      clearChord();
      if (e.key === "d") { switchView("dashboard"); e.preventDefault(); return; }
      if (e.key === "r") { switchView("rules"); e.preventDefault(); return; }
    }
    switch (e.key) {
      case "/": e.preventDefault(); $("inc-search").focus(); break;
      case "j": moveCursor(1); e.preventDefault(); break;
      case "k": moveCursor(-1); e.preventDefault(); break;
      case "Enter": if (incidentCursor >= 0) { openSelectedIncident(); e.preventDefault(); } break;
      case "r": refresh(); e.preventDefault(); break;
      case "?": $("help-dialog").hidden = false; e.preventDefault(); break;
      case "g": pendingChord = "g"; setTimeout(clearChord, 1000); break;
    }
  }

  // ── Deep-linking (#/incidents/<id>) ─────────────
  async function handleHashChange() {
    const m = location.hash.match(/^#\/incidents\/([^/?#]+)/);
    if (!m) return;
    const id = decodeURIComponent(m[1]);
    try {
      const detail = await api(`/v1/incidents/${encodeURIComponent(id)}`);
      loadAndOpenIncident(detail.incident || { id });
    } catch { /* ignore */ }
  }

  // ── Wiring ──────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    $("login-form").addEventListener("submit", signIn);
    $("logout-btn").addEventListener("click", signOut);
    $("refresh-btn").addEventListener("click", refresh);
    $("close-dialog").addEventListener("click", closeIncident);
    $("incident-dialog").addEventListener("click", (e) => {
      if (e.target.id === "incident-dialog") closeIncident();
    });
    $("resolve-form").addEventListener("submit", submitResolve);
    $("severity-filter").addEventListener("change", (e) => {
      sevFilter = e.target.value;
      refresh();
    });

    // Incident filters / pagination
    $("inc-search").addEventListener("input", debounce((e) => {
      incidentQuery.q = e.target.value.trim().slice(0, 120);
      incidentQuery.offset = 0;
      refresh();
    }, 250));
    $("inc-status").addEventListener("change", (e) => {
      incidentQuery.status = e.target.value;
      incidentQuery.offset = 0;
      refresh();
    });
    $("inc-min-score").addEventListener("change", (e) => {
      incidentQuery.min_score = e.target.value;
      incidentQuery.offset = 0;
      refresh();
    });
    $("inc-prev").addEventListener("click", () => {
      incidentQuery.offset = Math.max(0, incidentQuery.offset - incidentQuery.limit);
      refresh();
    });
    $("inc-next").addEventListener("click", () => {
      incidentQuery.offset += incidentQuery.limit;
      refresh();
    });

    // Tabs
    for (const v of ["dashboard", "rules"]) {
      $("tab-" + v).addEventListener("click", () => switchView(v));
    }

    // Rules search
    $("rules-search").addEventListener("input", debounce((e) => {
      filterRules(e.target.value);
    }, 150));

    // CSV exports
    $("inc-export").addEventListener("click", () => {
      const params = new URLSearchParams();
      params.set("status", incidentQuery.status);
      if (incidentQuery.q) params.set("q", incidentQuery.q);
      if (incidentQuery.min_score) params.set("min_score", incidentQuery.min_score);
      params.set("limit", "1000");
      params.set("format", "csv");
      exportCsv("/v1/incidents?" + params.toString(), "incidents.csv");
    });
    $("ev-export").addEventListener("click", () => {
      const p = new URLSearchParams({ n: "500", format: "csv" });
      if (sevFilter) p.set("severity", sevFilter);
      exportCsv("/v1/events/recent?" + p.toString(), "events.csv");
    });

    // Help + keyboard shortcuts
    $("help-btn").addEventListener("click", () => { $("help-dialog").hidden = false; });
    $("close-help").addEventListener("click", () => { $("help-dialog").hidden = true; });
    $("help-dialog").addEventListener("click", (e) => {
      if (e.target.id === "help-dialog") $("help-dialog").hidden = true;
    });
    document.addEventListener("keydown", handleShortcut);

    // Deep link
    window.addEventListener("hashchange", handleHashChange);

    // Attempt auto-login if we still have a token from this tab session.
    if (getToken()) {
      probeAuth()
        .then(() => {
          $("login").hidden = true;
          $("app").hidden = false;
          $("logout-btn").hidden = false;
          startLiveUpdates();
          handleHashChange();
        })
        .catch(() => { clearToken(); });
    }
  });
})();
