import { list, finite, num, integer, trust, stamp, clock, elapsed, bytes, shortID, reasonText, outcome, publicEvent, overviewTotals, failedSummary, buildEventIndex, filterEvents, virtualWindow, recordedAt, filterURL, secondTicks, diagnosticGroups } from "/session-view-model.js";

// Paint the static loading shell before fetching and compiling the Flow renderer.
const shellPaintFrame = await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
const { SessionTopology } = await import("/session-topology.js");

(() => {
  "use strict";
  const $ = (id) => document.getElementById(id), SVG = "http://www.w3.org/2000/svg";
  const views = ["overview", "timeline", "agents", "inspector"], filterIDs = { lane: "filter-lane", agent: "filter-agent", chunk: "filter-chunk", type: "filter-type", reason: "filter-reason", q: "filter-search" };
  const state = { snapshot: null, /* static-live-state:start */ csrf: "", loginPending: false, /* static-live-state:end */ epoch: 0, refreshing: false, initialAuthCheck: true, view: "overview", index: [], filtered: [],
    filters: { lane: "", agent: "", chunk: "", type: "", reason: "", q: "", first: null, last: null }, selectedSequence: null, selectedChunk: null,
    domain: null, expandedLanes: new Set(), scrollRAF: 0, crosshair: null, empty: false, detailReturnFocus: null, overviewProjection: null, diagnosticPresentation: null, loadingTimer: 0, loadingPolls: 0, loading: null };
  const metrics = { ready: false, loaded_event_count: 0, filtered_event_count: 0, visible_event_rows: 0, filter_duration_ms: 0, view_render_count: 0,
    full_render_count: 0, api_requests: 0, data_revision: 0, view_switch_count: 0, first_interactive_ms: null, skeleton_visible_ms: shellPaintFrame };
  const signatures = new WeakMap(), agentCharts = new Map(), renderedSources = new WeakMap();
  let chartSerial = 0;
  const topology = new SessionTopology((selection) => {
    clearFilters(false);
    if (selection.kind === "lane") state.filters.lane = selection.id;
    if (selection.kind === "agent") state.filters.agent = selection.id;
    if (selection.kind === "edge") { state.filters.lane = selection.lane_id || ""; state.filters.agent = selection.agent_id || ""; }
    if (selection.kind === "source") state.filters.type = "assignment";
    if (selection.kind === "event" && selection.event) { state.filters.lane = selection.event.lane_id || ""; state.filters.agent = selection.event.agent_id || ""; state.filters.chunk = finite(selection.event.chunk_index) ? String(selection.event.chunk_index) : ""; state.selectedSequence = selection.event.sequence; }
    syncFilters(); applyFilters(); setView("inspector");
    if (selection.kind === "event" && selection.event) openEvent(selection.event);
  }, (projection) => {
    if (!state.snapshot) return;
    state.overviewProjection = projection;
    renderOverview(overviewSnapshot(projection));
    revealAgentHistory(projection);
  });
  window.transferSessionViewMetrics = () => ({ ...metrics, view: state.view, agent_chart_registry_size: agentCharts.size, timeline_domain: state.domain ? { ...state.domain } : null, timeline_effective_domain: timelineDomain() });

  const diagnosticLabels = { receiver_write_failed: "Repeated Receiver write rejections", matching_failure_boundary: "Matching failure boundaries across lanes", failure_before_fault: "Lane failure before fault injection", concentrated_expiry: "Concentrated lease expiry or stale results", prolonged_deprioritization: "Prolonged agent deprioritization" };
  const warningLabels = {
    trust_history_contains_exact_observations_only_no_interpolation: "Trust history contains exact recorded observations. Missing values are not inferred.",
    manifest_header_is_observational_not_reauthenticated: "Manifest metadata is observational, not independently reauthenticated.",
    manifest_header_identity_or_decode_failed: "Manifest metadata could not be decoded or its identity did not match.",
    partial_event_line_pending: "An unfinished event line is pending; it is excluded until complete.", event_decode_failed: "An event line could not be decoded. Preserve the original evidence.",
    rotation_discarded_partial_line: "Rotation left an unfinished line that was not counted.", event_file_rotated: "Event rotation detected; segments need separate integrity checks.",
    event_file_truncated: "The event file was truncated and rescanned.", event_history_modified_rescanned: "Previously read history changed and was rescanned.",
    event_byte_limit_32_mib: "The 32 MiB event limit was reached.", event_line_limit_20000: "The 20,000-line event limit was reached.", event_single_line_limit_8_mib: "An event exceeded the 8 MiB single-line limit.",
    events_not_created_yet: "Waiting for the coordinator to create events.jsonl.", observed_lane_limit_32: "The 32-lane observation limit was reached.", observed_agent_limit_256: "The 256-agent observation limit was reached.",
    agent_trust_point_limit_20000: "Trust history reached the 20,000-observation limit.", checkpoint_directory_unavailable: "The checkpoint directory is unavailable.", checkpoint_directory_limit: "The checkpoint directory entry limit was reached.",
    checkpoint_lane_limit: "The checkpoint lane limit was reached.", checkpoint_total_byte_limit_32_mib: "Checkpoint data reached the 32 MiB limit.", checkpoint_artifact_unavailable: "Some checkpoints are unavailable.",
    checkpoint_mac_failed: "Checkpoint MAC verification failed.", checkpoint_identity_or_decode_failed: "A checkpoint identity or decode check failed and it was excluded.", checkpoint_mac_not_checked_no_secret: "No secret was supplied; checkpoint MAC was not checked.",
    external_receipt_unavailable: "The scenario receipt is unavailable; fault markers may be missing.", fault_receipt_decode_failed: "The scenario receipt could not be decoded.",
    fault_markers_are_unsigned_operator_receipt_observations: "Fault markers are unsigned operator-receipt observations, separate from the authenticated event chain."
  };
  function el(tag, className, text) { const node = document.createElement(tag); if (className) node.className = className; if (text !== undefined && text !== null) node.textContent = String(text); return node; }
  function svg(tag, attrs = {}, text) { const node = document.createElementNS(SVG, tag); attrsSet(node, attrs); if (text !== undefined) node.textContent = String(text); return node; }
  function attrsSet(node, attrs) { for (const [key, value] of Object.entries(attrs)) if (node.getAttribute(key) !== String(value)) node.setAttribute(key, String(value)); }
  function text(node, value) { if (node && node.textContent !== String(value ?? "—")) node.textContent = String(value ?? "—"); }
  function set(id, value) { text($(id), value); }
  function on(id, type, handler, options) { $(id)?.addEventListener(type, handler, options); }
  function empty(message) { return el("div", "empty-state", message); }
  function cached(node, value, update) { const signature = JSON.stringify(value); if (signatures.get(node) === signature) return; signatures.set(node, signature); update(); }
  function layoutSignature() { return `${innerWidth}:${innerHeight}:${devicePixelRatio}:${document.body.dataset.navCollapsed}:${document.body.dataset.presentation}`; }
  function keyed(parent, items, key, create, update) {
    if (!parent) return;
    const old = new Map(Array.from(parent.children).map((node) => [node.dataset.key, node]));
    items.forEach((item, index) => { const id = String(key(item)); let node = old.get(id); if (!node) { node = create(item); node.dataset.key = id; } old.delete(id); update(node, item); if (parent.children[index] !== node) parent.insertBefore(node, parent.children[index] || null); });
    old.forEach((node) => node.remove());
  }
  function badge(node, value) { node.className = "state-pill"; if (["active", "paused", "verified", "failed", "healthy", "deprioritized", "quarantined", "probation", "pending", "completed", "rejected"].includes(value)) node.classList.add(value); text(node, reasonText(value)); }
  function timeNode(value) { const node = el("time", "timestamp", clock(value)); node.title = clock(value, true); return node; }
  function idNode(value, label = "Copy ID") { const button = el("button", "id-copy mono", shortID(value)); button.type = "button"; button.title = String(value || "not recorded"); button.setAttribute("aria-label", `${label}: ${shortID(value)} (${value || "not recorded"})`); button.addEventListener("click", (event) => { event.stopPropagation(); if (value) void copy(String(value)); }); return button; }
  async function copy(value) { try { await navigator.clipboard.writeText(value); set("copy-status", "Copied"); } catch { set("copy-status", "Clipboard unavailable. Select and copy the displayed text."); } }

  /* static-live-transport:start */
  async function request(path, options = {}) {
    const epoch = state.epoch, controller = new AbortController(), timeout = setTimeout(() => controller.abort(), 12000); metrics.api_requests++;
    try {
      const response = await fetch(path, { ...options, credentials: "same-origin", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer", signal: controller.signal });
      if (epoch !== state.epoch) throw Object.assign(new Error("stale response"), { stale: true });
      let value; try { value = await response.json(); } catch { value = {}; }
      if (!response.ok) throw Object.assign(new Error(`Request failed (HTTP ${response.status})`), { status: response.status });
      return value;
    } finally { clearTimeout(timeout); }
  }
  function showLogin(message = "Use the token printed by transferctl, or the configured control-token file.", failed = false) {
    ++state.epoch; topology.reset(); state.snapshot = null; state.overviewProjection = null; state.csrf = ""; state.refreshing = false; state.initialAuthCheck = false; metrics.ready = false;
    if ($("boot-loading")) $("boot-loading").hidden = true;
    state.index = []; state.filtered = []; state.selectedSequence = null; state.selectedChunk = null; state.diagnosticPresentation = null; clearTimeout(state.loadingTimer); state.loadingTimer = 0; state.loadingPolls = 0; state.loading = null; state.agentRenderSource = null; state.agentRenderWidth = null; state.chartPreparationKey = null; agentCharts.clear();
    $("console-token").value = ""; $("app-view").hidden = true; $("login-view").hidden = false;
    set("login-message", message); $("login-message").className = failed ? "error-text" : "muted";
    for (const id of ["lane-list", "agent-list", "event-list", "attempt-list", "timeline-chart", "marker-list", "diagnostic-list", "diagnostic-more-list", "receiver-observations"]) $(id)?.replaceChildren();
    closeDetails();
  }
  function loadState(kind, detail = "") {
    if ($("boot-loading")) $("boot-loading").hidden = true;
    $("login-view").hidden = true; $("app-view").hidden = false;
    for (const id of ["session-loading", "session-error"]) if ($(id)) $(id).hidden = id !== `session-${kind}`;
    if ($("session-empty")) $("session-empty").hidden = true;
    document.querySelectorAll(".view-panel").forEach((panel) => { panel.hidden = true; });
    if (kind === "error") set("session-error-detail", detail);
  }
  function showLoadingProgress(loading) {
    const percent = finite(loading.percent) ? Math.max(0, Math.min(99, Math.floor(loading.percent))) : 0;
    const phase = loading.phase === "building_session_view" ? "Building session view" : loading.phase === "unavailable" ? "Waiting for session evidence" : "Verifying event chain";
    const message = `${phase} · ${percent}%`;
    set("boot-message", message); set("session-loading-progress", message); set("integrity-toggle", "Verifying evidence");
    $("integrity-toggle").classList.remove("broken"); $("integrity-panel").hidden = true; $("integrity-toggle").setAttribute("aria-expanded", "false");
    if (!state.initialAuthCheck) loadState("loading");
    metrics.loading = { phase: loading.phase, percent, bytes_processed: loading.bytes_processed, bytes_total: loading.bytes_total };
    clearTimeout(state.loadingTimer);
    const epoch = state.epoch, delay = Math.min(1000, 200 + state.loadingPolls++ * 100);
    state.loadingTimer = setTimeout(() => { state.loadingTimer = 0; if (epoch === state.epoch && !state.snapshot) void refresh(); }, delay);
  }
  async function refresh() {
    if (state.refreshing) return;
    state.refreshing = true; $("refresh-button").disabled = true; $("app-view").setAttribute("aria-busy", "true");
    if (state.initialAuthCheck) {
      if ($("boot-loading")) $("boot-loading").setAttribute("aria-busy", "true");
      if ($("boot-retry")) $("boot-retry").disabled = true;
    } else if (!state.snapshot) loadState("loading");
    try {
      const loading = await request("/api/loading"); state.loading = loading;
      if (!loading || typeof loading.ready !== "boolean") throw new Error("Session loading progress unavailable");
      if (!loading.ready && state.snapshot) {
        renderIntegrity(state.snapshot);
        set("refresh-status", loading.phase === "unavailable" ? "Verification unavailable. Showing the previous completed snapshot." : "Verifying new observations. Showing the previous completed snapshot.");
        $("refresh-status").classList.toggle("error-text", loading.phase === "unavailable"); return;
      }
      if (!state.snapshot) {
        if (!loading.ready) { showLoadingProgress(loading); return; }
        clearTimeout(state.loadingTimer); state.loadingTimer = 0; state.loadingPolls = 0; delete metrics.loading;
      }
      const data = await request("/api/status");
      if (!data || !data.integrity || typeof data.integrity !== "object") throw new Error("Session data format unavailable");
      for (const key of ["lanes", "agents", "events", "timeline", "markers", "attempts", "diagnostics", "diagnostic_rules", "warnings", "receiver_status"]) {
        if (data[key] !== null && data[key] !== undefined && !Array.isArray(data[key])) throw new Error("Session data format unavailable"); data[key] = list(data[key]);
      }
      const sceneChanged = state.snapshot && state.snapshot.session_id !== data.session_id;
      if (sceneChanged) { state.domain = null; state.overviewProjection = null; state.diagnosticPresentation = null; state.expandedLanes.clear(); agentCharts.clear(); closeDetails(); metrics.full_render_count++; }
      if (!state.snapshot) metrics.full_render_count++;
      state.snapshot = data; state.csrf = typeof data.csrf_token === "string" ? data.csrf_token : "";
      state.initialAuthCheck = false; if ($("boot-loading")) $("boot-loading").hidden = true;
      state.index = buildEventIndex(data.events);
      metrics.loaded_event_count = data.events.length; metrics.data_revision++;
      $("login-view").hidden = true; $("app-view").hidden = false; $("refresh-status").classList.remove("error-text");
      render(data); metrics.ready = true;
      if (metrics.first_interactive_ms === null) metrics.first_interactive_ms = performance.now();
      set("refresh-status", `Snapshot ${clock(data.observed_at)} UTC${loading.refreshing ? " · verifying new observations" : ""}`);
    } catch (error) {
      if (error.stale) return;
      if (error.status === 401) showLogin();
      else if (error.status === 503 && !state.snapshot) showLoadingProgress({ phase: "verifying_event_chain", percent: 0 });
      else if (state.initialAuthCheck) { set("boot-message", error.name === "AbortError" ? "Local access check timed out. Check the service and retry." : "Unable to open the local session. Check the service and evidence files, then retry."); if ($("boot-retry")) $("boot-retry").hidden = false; }
      else if (state.snapshot) {
        // A successful loading poll does not guarantee the following status
        // read will succeed: a background reload can invalidate its cache in
        // between. Keep the old observation, but never label it as current.
        state.loading = { ...(state.loading || {}), ready: false, refreshing: false, phase: "unavailable" };
        renderIntegrity(state.snapshot);
        set("refresh-status", "Refresh failed. Showing the previous completed snapshot; retry Refresh."); $("refresh-status").classList.add("error-text");
      }
      else loadState("error", error.name === "AbortError" ? "Session read timed out. Check the local service, then use Refresh." : "Unable to read this session. Check the local service and evidence paths, then use Refresh.");
    } finally { state.refreshing = false; $("refresh-button").disabled = false; $("app-view").setAttribute("aria-busy", "false"); if ($("boot-loading")) $("boot-loading").setAttribute("aria-busy", String(!$("boot-loading").hidden && !metrics.ready)); if ($("boot-retry")) $("boot-retry").disabled = false; }
  }
  /* static-live-transport:end */
  function render(data) {
    for (const id of ["session-loading", "session-error"]) if ($(id)) $(id).hidden = true;
    state.empty = data.lanes.length === 0 && data.events.length === 0;
    showPanels(state.view);
    renderSessionIdentity(data);
    /* static-live-mode:start */
    set("mode-badge", data.mode === "live" ? "LIVE" : "REPLAY"); $("mode-badge").classList.toggle("live", data.mode === "live");
    /* static-live-mode:end */
    renderIntegrity(data);
    if ((state.view !== "overview" || state.empty) && topology.visible) topology.setVisible(false);
    topology.updateSnapshot(data); if (!state.overviewProjection) renderOverview(data);
    // Initial interaction does not wait for hidden charts. They are prepared
    // in idle tasks, or immediately on entry if the operator gets there first.
    if (state.view === "agents") renderAgents(data);
    if (state.view === "inspector") renderFilters(data);
    applyFilters(false, false);
    if (state.view === "timeline") { renderTimeline(); renderMarkers(data); }
    set("evidence-size", `${integer(data.integrity.lines)} event lines · ${bytes(data.integrity.bytes)} · UTC`);
    if (state.selectedSequence !== null) { const selected = data.events.find((event) => event.sequence === state.selectedSequence); if (selected) renderDetails(selected); else closeDetails(); }
    setView(state.view, false);
    scheduleChartPreparation(data);
  }
  function renderSessionIdentity(data) {
    const title = document.body.dataset.publicReplay === "true" ? document.body.dataset.recordingTitle : "";
    set("session-id", title || shortID(data.session_id)); $("session-id").title = title || data.session_id || "not recorded";
    $("session-id-copy").setAttribute("aria-label", title ? `${title}; copy recorded session ID` : `Copy full session ID ${shortID(data.session_id)}`);
  }
  function scheduleChartPreparation(data) {
    const key = `${data.session_id}:${layoutSignature()}`;
    if (state.chartPreparationKey === key || state.empty) return;
    state.chartPreparationKey = key;
    const pending = ["timeline", "agents", "inspector"];
    const idle = (job) => typeof requestIdleCallback === "function" ? requestIdleCallback(job, { timeout: 1500 }) : setTimeout(job, 100);
    const next = () => idle(() => {
      if (state.snapshot !== data || state.chartPreparationKey !== key || $("app-view").hidden) return;
      const view = pending.shift(), panel = $(`${view}-view`);
      if (panel.hidden) {
        // Layout at the real content width without showing or focusing the view.
        // This is actual reusable presentation work, never synthetic evidence.
        panel.classList.add("preparing-view"); panel.hidden = false;
        try {
          if (view === "agents") renderAgents(data);
          else if (view === "timeline") { renderTimeline(); renderMarkers(data); }
          else { renderFilters(data); renderEventRows(true); }
        } finally { panel.hidden = true; panel.classList.remove("preparing-view"); }
      }
      if (pending.length) next();
    });
    next();
  }
  /* static-live-integrity:start */
  function renderIntegrity(data) {
    const v = data.integrity, broken = v.chain_status === "broken" || v.mac_status === "failed", complete = !v.truncated && v.chain_status === "verified" && v.mac_status === "verified";
    const button = $("integrity-toggle"), title = v.chain_status === "broken" ? "Chain broken" : v.mac_status === "failed" ? "MAC verification failed" : v.truncated ? "Evidence incomplete" : complete ? "Chain + MAC verified" : v.chain_status === "verified" ? "Chain verified · MAC not checked" : v.chain_status === "empty" ? "Waiting for evidence" : "Integrity not confirmed";
    const refreshing = state.loading?.refreshing === true || state.loading?.ready === false;
    text(button, refreshing ? `${title} · previous snapshot` : title); button.className = `integrity-toggle ${broken ? "broken" : complete ? "verified" : "pending"}`;
    set("integrity-title", title); set("integrity-icon", broken ? "!" : complete ? "✓" : "—");
    set("chain-badge", `Chain: ${v.chain_status || "not recorded"}`); set("mac-badge", `MAC: ${v.mac_status === "not_provided" ? "not checked — no secret supplied" : v.mac_status || "not recorded"}`);
    set("integrity-detail", `${broken ? "Preserve the original evidence. These records are not marked verified." : "Verification is read-only; source evidence is unchanged."}${refreshing ? `${state.loading?.phase === "unavailable" ? " Current evidence verification is unavailable." : " New observations are being checked."} This badge applies only to the displayed completed snapshot.` : ""}${num(v.first_break_line) > 0 ? ` First break: line ${integer(v.first_break_line)}.` : ""}${v.truncated ? " Read limits were reached. Counts cover only the loaded evidence." : ""}`);
    keyed($("warning-list"), data.warnings, (x) => x, () => el("li", "read-warning"), (node, value) => text(node, warningLabels[value] || `Read warning: ${value}`));
  }
  /* static-live-integrity:end */
  function overviewSnapshot(projection) {
    if (projection.at_end) return state.snapshot;
    return { ...state.snapshot, lanes: projection.lanes, agents: projection.agents, ended_at: null,
      observed_at: stamp(projection.cursor) === null ? null : new Date(projection.cursor).toISOString() };
  }
  function renderOverview(data) {
    const totals = overviewTotals(data), summary = [
      { key: "verified", label: `${totals.verified}/${totals.receivers} receivers verified`, action: () => { setView("overview"); $("lane-list").scrollIntoView({ block: "nearest" }); } },
      { key: "completed", label: `${integer(totals.completed)}/${integer(totals.total)} chunks`, action: () => inspectSearch("completed") },
      { key: "rejected", label: `${integer(totals.rejected)} rejected upload${totals.rejected === 1 ? "" : "s"}`, action: () => inspectSearch("rejected") },
      { key: "failed", label: failedSummary(state.snapshot, state.overviewProjection), action: () => inspectSearch("failed") },
      { key: "agents", label: `${totals.quarantined} agent${totals.quarantined === 1 ? "" : "s"} quarantined`, action: () => setView("agents") },
      { key: "duration", label: elapsed(totals.duration), action: () => setView("timeline") }
    ];
    metrics.overview_at_end = state.overviewProjection?.at_end ?? true;
    metrics.overview_cursor = state.overviewProjection?.cursor ?? null;
    metrics.overview_lanes = data.lanes.map(({ id, state, completed, rejected, failed, pending, requeue, total }) => ({ id, state, completed, rejected, failed, pending, requeue, total }));
    keyed($("summary-strip"), summary, (x) => x.key, () => el("button", "summary-item"), (node, item) => { node.type = "button"; text(node, item.label); node.onclick = item.action; });
    set("session-start", clock(data.started_at)); if ($("session-start")) $("session-start").title = clock(data.started_at, true);
    set("session-elapsed", elapsed(totals.duration)); set("lane-count", `${data.lanes.length} receivers`);
    let table = $("lane-list").querySelector("table");
    if (!table) {
      table = el("table", "receiver-table"); const head = el("thead"), row = el("tr");
      ["Receiver", "State", "Progress", "Completed", "Rejected", "Failed", "Requeues", "Duration", "BLAKE3"].forEach((label) => { const cell = el("th", "", label); cell.scope = "col"; row.append(cell); }); head.append(row); table.append(head); $("lane-list").replaceChildren(table);
    }
    const oldGroups = new Map(Array.from(table.tBodies).map((group) => [group.dataset.key, group]));
    data.lanes.forEach((lane, index) => {
      let group = oldGroups.get(lane.id); if (!group) { group = createReceiver(); group.dataset.key = lane.id; }
      oldGroups.delete(lane.id); updateReceiver(group, lane);
      if (table.children[index + 1] !== group) table.insertBefore(group, table.children[index + 1] || null);
    });
    oldGroups.forEach((group) => group.remove());
    let emptyNode = $("lane-list").querySelector(".empty-state");
    if (!data.lanes.length && !emptyNode) $("lane-list").append(empty(data.mode === "live" ? "Waiting for receiver evidence. This view will update automatically." : "No receiver evidence in this session. Check the selected evidence directory."));
    else if (data.lanes.length && emptyNode) emptyNode.remove();
    const rules = data.diagnostic_rules, diagnostics = data.diagnostics, old = state.diagnosticPresentation;
    if (!old || old.diagnostics !== diagnostics || old.events !== data.events || old.markers !== data.markers) state.diagnosticPresentation = {
      diagnostics, events: data.events, markers: data.markers, groups: diagnosticGroups(diagnostics, data.events, data.markers) };
    const groups = state.diagnosticPresentation.groups;
    set("diagnostic-summary", `${rules.length} checks · ${groups.length ? `${groups.length} rule${groups.length === 1 ? "" : "s"} triggered · ${diagnostics.length} finding${diagnostics.length === 1 ? "" : "s"}` : "none triggered"} · full loaded session`);
    $("diagnostic-summary").setAttribute("aria-label", `${$("diagnostic-summary").textContent}; ${rules.length} rules evaluated, ${diagnostics.length} recorded findings`);
    if (!groups.length) $("diagnostic-findings").open = false;
    keyed($("diagnostic-rule-list"), rules, (x) => x.code, () => el("li"), (node, rule) => cached(node, rule, () => { node.replaceChildren(el("strong", "", diagnosticLabels[rule.code] || rule.code), el("span", "", rule.description || "Description not recorded")); node.dataset.ruleCode = rule.code; }));
    const updateGroup = (node, group) => cached(node, group, () => {
      const summary = el("summary"), label = group.code === "concentrated_expiry" ? "Concentrated lease expiry" : diagnosticLabels[group.code] || group.code;
      summary.append(el("strong", "", `${label} · ${group.count} ${group.code === "concentrated_expiry" ? "agents/intervals" : group.count === 1 ? "finding" : "findings"}`));
      const findings = el("ol", "diagnostic-evidence-list");
      group.items.forEach((item) => {
        const entry = el("li", "diagnostic-evidence"), body = el("div"), identity = [item.agent_id ? `Agent ${shortID(item.agent_id)}` : list(item.lane_ids).map(shortID).join(", ") || "Recorded interval"];
        if (item.evidence_first !== null) identity.push(`${clock(item.evidence_first).slice(0, 8)}–${clock(item.evidence_last - 1).slice(0, 8)} UTC`);
        body.append(el("strong", "", identity.join(" · ")), el("p", "", item.message || "There may be an issue; inspect the evidence."));
        if (item.receiver_context) body.append(el("p", "diagnostic-context", "These lease expiries or stale results may be caused by an unreachable Receiver rather than the agents. Receiver unreachability, pause, or failure is recorded during this interval."));
        const button = el("button", "text-button", "View evidence"); button.type = "button"; button.addEventListener("click", () => {
          inspectFilters({ lane: list(item.lane_ids).length === 1 ? item.lane_ids[0] : "", agent: item.agent_id || "", first: item.evidence_first, last: item.evidence_last }); focusSequence(item.sequence);
        });
        entry.dataset.sequence = item.sequence; entry.dataset.receiverContext = String(item.receiver_context); entry.dataset.hitIndex = findings.children.length; entry.classList.add("diagnostic-hit"); entry.append(body, button); findings.append(entry);
      });
      node.dataset.code = group.code; node.dataset.ruleCode = group.code; node.dataset.hitCount = group.count; node.classList.add("diagnostic-group"); node.replaceChildren(summary, findings);
    });
    keyed($("diagnostic-list"), groups.slice(0, 3), (x) => x.code, () => el("details", "diagnostic"), updateGroup);
    keyed($("diagnostic-more-list"), groups.slice(3), (x) => x.code, () => el("details", "diagnostic"), updateGroup);
    $("diagnostic-more").hidden = groups.length <= 3; text($("diagnostic-more").querySelector("summary"), `Show all · ${groups.length - Math.min(3, groups.length)} more rules`);
  }
  function createReceiver() {
    const section = el("tbody", "receiver-section"); // Keyed groups keep the data row and its expanded evidence together.
    const row = el("tr", "receiver-row"), identity = el("td"), toggle = el("button", "receiver-expand"); toggle.setAttribute("aria-expanded", "false"); identity.append(toggle, el("span", "lane-os receiver-os")); row.append(identity);
    row.append(el("td", "receiver-state"), el("td", "receiver-progress lane-progress"));
    for (const [key, label] of [["completed", "Completed"], ["rejected", "Rejected"], ["failed", "Failed"], ["requeue", "Requeues"], ["duration", "Duration"], ["hash", "BLAKE3"]]) { const cell = el("td", `receiver-${key}`); cell.dataset.label = label; row.append(cell); }
    const details = el("tr", "receiver-mini-row"), cell = el("td"); cell.colSpan = 9; cell.append(el("div", "receiver-mini")); details.append(cell); details.hidden = true;
    section.append(row, details); return section;
  }
  function updateReceiver(group, lane) {
    const row = group.firstElementChild, detail = group.lastElementChild, toggle = row.querySelector(".receiver-expand"); row.dataset.laneId = lane.id; row.dataset.state = lane.state || "not recorded";
    for (const key of ["total", "completed", "rejected", "failed", "pending", "requeue"]) row.dataset[key] = String(lane[key] ?? null);
    row.dataset.verified = String(lane.verified === true);
    text(toggle, shortID(lane.id)); toggle.title = lane.id; toggle.onclick = () => { if (state.expandedLanes.has(lane.id)) state.expandedLanes.delete(lane.id); else state.expandedLanes.add(lane.id); updateReceiver(group, lane); };
    row.onclick = (event) => { if (!event.target.closest("button,a")) toggle.click(); };
    const expanded = state.expandedLanes.has(lane.id); toggle.setAttribute("aria-expanded", String(expanded)); detail.hidden = !expanded;
    const os = row.querySelector(".lane-os");
    cached(os, [lane.os, lane.os_detail], () => {
      const known = ["linux", "windows"].includes(lane.os); os.dataset.os = known ? lane.os : "not recorded"; os.title = lane.os_detail || "OS version not recorded";
      if (!known) { text(os, "not recorded"); return; }
      const icon = svg("svg", { viewBox: "0 0 16 16", width: 16, height: 16, class: "receiver-os-icon", fill: "none", stroke: "currentColor", "stroke-width": 1.25, "aria-hidden": "true", focusable: "false" });
      if (lane.os === "windows") icon.append(svg("path", { d: "M1 2h6v5H1zM9 2h6v5H9zM1 9h6v5H1zM9 9h6v5H9z", fill: "currentColor", stroke: "none" }));
      else icon.append(svg("rect", { x: 1, y: 2, width: 14, height: 12, rx: 1 }), svg("path", { d: "M4 6l2 2-2 2M8 10h4", "stroke-linecap": "round", "stroke-linejoin": "round" }));
      os.replaceChildren(icon, el("span", "", lane.os));
    });
    const status = row.querySelector(".receiver-state"); if (!status.firstChild) status.append(el("span")); badge(status.firstChild, lane.state); status.title = reasonText(lane.reason);
    const progress = row.querySelector(".receiver-progress"); cached(progress, [lane.completed, lane.rejected, lane.failed, lane.total], () => {
      const chart = svg("svg", { viewBox: "0 0 100 6", preserveAspectRatio: "none", role: "img", "aria-label": `${lane.id}: ${integer(lane.completed)} completed, ${integer(lane.rejected)} rejected, ${finite(lane.failed) ? integer(lane.failed) : "not recorded"} failed, ${integer(lane.total)} total chunks. Segments show recorded outcomes only.` });
      // Result counts can exceed unique chunks through retries. Segment widths
      // use their sum as a display denominator; original counts remain unchanged.
      const denominator = Math.max(num(lane.total), num(lane.completed) + num(lane.rejected) + num(lane.failed), 1); let offset = 0;
      for (const kind of ["completed", "rejected", "failed"]) { const width = Math.max(0, num(lane[kind])) / denominator * 100; chart.append(svg("rect", { x: offset, y: 0, width, height: 6, class: kind })); offset += width; }
      progress.replaceChildren(chart);
    });
    for (const key of ["completed", "rejected", "failed", "requeue"]) { const cell = row.querySelector(`.receiver-${key}`); text(cell, finite(lane[key]) ? integer(lane[key]) : "not recorded"); cell.dataset.kind = key; cell.dataset.count = String(lane[key] ?? null); }
    text(row.querySelector(".receiver-duration"), elapsed(lane.duration_ms));
    const hash = row.querySelector(".receiver-hash"); cached(hash, lane.final_hash || "", () => hash.replaceChildren(lane.final_hash ? idNode(lane.final_hash, "Copy BLAKE3 digest") : el("span", "muted", "not recorded")));
    if (expanded) renderMiniTimeline(detail.querySelector(".receiver-mini"), lane);
  }
  function renderMiniTimeline(container, lane) {
    const buckets = state.snapshot.timeline.filter((x) => x.lane_id === lane.id), extent = timelineExtent(), observation = state.snapshot.receiver_status.find((x) => x.lane_id === lane.id);
    cached(container, [buckets, observation, extent, container.clientWidth], () => {
      if (!extent || !buckets.length) { container.replaceChildren(empty("No timestamped results recorded.")); return; }
      const width = Math.max(1, container.clientWidth || 800), chart = svg("svg", { viewBox: `0 0 ${width} 84`, role: "img", "aria-label": `${lane.id} result history; click to inspect` }), max = buckets.reduce((n, bucket) => Math.max(n, num(bucket.counts?.completed)), 1);
      for (const bucket of buckets) {
        const x = 8 + (stamp(bucket.timestamp) - extent.first) / Math.max(1, extent.last - extent.first) * (width - 16), groups = {};
        Object.entries(bucket.counts || {}).forEach(([key, count]) => { if (num(count) > 0) groups[outcome(key)] = (groups[outcome(key)] || 0) + count; });
        if (groups.completed) chart.append(svg("rect", { x, y: 60 - groups.completed / max * 34, width: 3, height: groups.completed / max * 34, class: "completed-bar", "data-category": "completed", "data-count": groups.completed }));
        let offset = 0;
        for (const kind of ["rejected", "failed", "timeout", "stale", "unrouted"]) if (groups[kind]) {
          const cy = 8 + offset * 10;
          const mark = kind === "rejected" ? svg("path", { d: `M${x},${cy - 4} l4,4 -4,4 -4,-4 Z` }) : kind === "failed" ? svg("rect", { x: x - 4, y: cy - 4, width: 8, height: 8 }) : svg("circle", { cx: x, cy, r: 4 });
          attrsSet(mark, { class: `outcome-marker ${kind}`, "data-category": kind, "data-count": groups[kind], "data-lane-id": lane.id, "data-timestamp": bucket.timestamp });
          mark.append(svg("title", {}, `${clock(bucket.timestamp, true)} · ${kind} ${groups[kind]}`)); chart.append(mark); offset++;
        }
      }
      chart.append(svg("text", { x: 8, y: 80 }, clock(extent.first)), svg("text", { x: width - 8, y: 80, "text-anchor": "end" }, clock(extent.last)));
      const button = el("button", "text-button", "Inspect receiver events"); button.addEventListener("click", () => inspectFilters({ lane: lane.id })); container.replaceChildren(el("p", "muted", "Full loaded receiver history"), chart, button);
      if (observation) {
        const details = el("details", "receiver-independent-status"); details.append(el("summary", "", "Independent Receiver /status observation"));
        details.append(el("p", "", observation.available ? `Receiver reports ${integer(observation.completed)} / ${integer(observation.total)}; final verified: ${observation.final_verified === true}. Coordinator result is unchanged.` : `Receiver /status unavailable: ${reasonText(observation.reason)}`));
        const observed = el("p", "", `Authentication: ${observation.authentication || "not recorded"} · `); observed.append(timeNode(observation.observed_at)); details.append(observed); container.append(details);
      }
    });
  }

  function renderAgents(data) {
    // Revisiting an unchanged snapshot must not reparse and stringify every
    // recorded trust sample. A new snapshot or actual width change invalidates
    // this presentation cache; all exact vertices are still retained.
    const layout = layoutSignature();
    if (state.agentRenderSource === data && state.agentRenderLayout === layout) return;
    const viewWidth = $("agent-list").clientWidth;
    if (state.agentRenderSource === data && state.agentRenderWidth === viewWidth) { state.agentRenderLayout = layout; return; }
    for (const id of agentCharts.keys()) if (!data.agents.some((agent) => agent.id === id)) agentCharts.delete(id);
    const allTimes = data.agents.flatMap((agent) => list(agent.history).map((x) => stamp(x.timestamp))).filter((x) => x !== null);
    const first = allTimes.length ? allTimes.reduce((n, value) => Math.min(n, value), Infinity) : stamp(data.started_at), last = allTimes.length ? allTimes.reduce((n, value) => Math.max(n, value), -Infinity) : first;
    keyed($("agent-list"), data.agents, (agent) => agent.id, () => { const row = el("article", "agent-row"); row.append(el("div", "agent-meta"), el("div", "agent-chart")); return row; }, (row, agent) => {
      row.dataset.agentId = agent.id; const meta = row.querySelector(".agent-meta"), container = row.querySelector(".agent-chart");
      cached(meta, [agent.id, agent.state, agent.evidence, agent.security_trust, agent.operational_reliability], () => {
        const head = el("div", "agent-name"); head.append(idNode(agent.id), el("span", "state-pill")); badge(head.lastChild, agent.state);
        const values = el("p", "trust-values", `S ${trust(agent.security_trust)} · O ${trust(agent.operational_reliability)}`), evidence = el("div", "evidence-tags");
        Object.entries(agent.evidence || {}).filter(([, n]) => num(n) > 0).sort(([a], [b]) => a.localeCompare(b)).forEach(([kind, count]) => { const button = el("button", "evidence-tag", `${kind} ${integer(count)}`); button.addEventListener("click", () => inspectFilters({ agent: agent.id, reason: kind })); evidence.append(button); });
        if (!evidence.children.length) evidence.append(el("span", "muted", "No classified evidence")); meta.replaceChildren(head, values, evidence);
      });
      cached(container, [data.session_id, agent.history, agent.transitions, first, last, container.clientWidth], () => createAgentChart(container, agent, first, last));
    });
    if (!data.agents.length && !$("agent-list").children.length) $("agent-list").append(empty("No agent observations recorded. Exact samples will appear here when available."));
    state.agentRenderSource = data; state.agentRenderWidth = viewWidth; state.agentRenderLayout = layout;
  }
  function createAgentChart(container, agent, first, last) {
    const history = list(agent.history).filter((x) => stamp(x.timestamp) !== null).slice().sort((a, b) => stamp(a.timestamp) - stamp(b.timestamp));
    if (!history.length || first === null) { container.replaceChildren(empty("No exact trust samples recorded.")); agentCharts.delete(agent.id); return; }
    const width = Math.max(1, container.clientWidth || 920), height = 112, left = 40, right = 18, top = 24, bottom = 24, end = Math.max(first + 1, last), x = (t) => left + (t - first) / (end - first) * (width - left - right), y = (v) => top + (1 - Math.min(1, Math.max(0, v))) * (height - top - bottom);
    const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": `${agent.id} exact S and O observations; vertical axis 0 to 1`, "data-plot-top": top, "data-plot-bottom": bottom, "data-plot-left": left, "data-plot-right": right });
    [0, .55, .8, 1].forEach((value) => chart.append(svg("text", { x: 30, y: y(value) + 4, "text-anchor": "end", class: "trust-axis-label" }, value === 0 ? "0" : trust(value))));
    [.8, .55].forEach((value) => chart.append(svg("line", { x1: left, x2: width - right, y1: y(value), y2: y(value), class: "trust-threshold threshold" })));
    chart.append(svg("line", { x1: left, x2: width - right, y1: 8, y2: 8, class: "agent-state-track" }));
    const reveal = svg("rect", { x: left, y: 0, width: width - left - right, height }), clipID = `trust-progress-${++chartSerial}`;
    const defs = svg("defs"), clip = svg("clipPath", { id: clipID }); clip.append(reveal); defs.append(clip); chart.append(defs);
    const hoverPoints = [], transitionMarks = [];
    for (const [key, cls] of [["security_trust", "trust-s"], ["operational_reliability", "trust-o"]]) {
      const observations = history.filter((point) => finite(point[key]));
      if (observations.length > 1) chart.append(svg("polyline", { points: observations.map((point) => `${x(stamp(point.timestamp))},${y(point[key])}`).join(" "), class: cls, "data-series": key, "clip-path": `url(#${clipID})` }));
      // Every exact observation remains a polyline vertex. Sample markers are
      // shown only at the inspected recorded point, never as a dense dot cloud.
      const point = svg("circle", { cx: left, cy: top, r: key === "security_trust" ? 3 : 4, class: `${cls} trust-hover-point`, "data-series": key, visibility: "hidden", "aria-hidden": "true" });
      hoverPoints.push({ node: point, key }); chart.append(point);
    }
    list(agent.transitions).forEach((event) => { const t = stamp(event.timestamp); if (t === null || t < first || t > end) return; const mark = svg("g", { class: "agent-transition-mark", tabindex: 0, role: "button", "aria-label": `${reasonText(event.status || event.type)} ${clock(t, true)} · ${reasonText(event.reason)}` }), px = x(t);
      const icon = event.status === "quarantined" ? svg("rect", { x: px - 4, y: 4, width: 8, height: 8, class: "agent-state-icon quarantined" }) : svg("path", { d: `M${px},3 l5,5 -5,5 -5,-5 Z`, class: "agent-state-icon" });
      mark.append(svg("line", { x1: px, x2: px, y1: 0, y2: 16, class: event.status === "quarantined" ? "quarantine-line grid" : "transition-line grid" }), icon, svg("title", {}, `${reasonText(event.status || event.type)} · ${clock(t, true)} · ${reasonText(event.reason)}`)); mark.addEventListener("click", () => inspectEvent(event)); mark.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); inspectEvent(event); } }); transitionMarks.push({ node: mark, time: t }); chart.append(mark); });
    chart.append(svg("text", { x: left, y: height - 4 }, clock(first).slice(0, 8)), svg("text", { x: width - right, y: height - 4, "text-anchor": "end" }, clock(end).slice(0, 8)));
    const crosshair = svg("line", { x1: left, x2: left, y1: top, y2: height - bottom, class: "agent-crosshair", visibility: "hidden" }); chart.append(crosshair);
    const caption = el("div", "agent-hover", "Hover or use arrow keys to inspect recorded values.");
    const transitions = el("ul", "agent-transitions"); list(agent.transitions).forEach((event) => { const item = el("li"); item.append(timeNode(event.timestamp), el("span", "", `${event.status || event.type}: ${reasonText(event.reason)}`)); transitions.append(item); });
    chart.addEventListener("pointermove", (event) => { const point = new DOMPoint(event.clientX, event.clientY).matrixTransform(chart.getScreenCTM().inverse()); syncCrosshair(first + Math.max(0, Math.min(1, (point.x - left) / (width - left - right))) * (end - first)); });
    chart.addEventListener("pointerleave", () => syncCrosshair(null));
    chart.addEventListener("focusout", (event) => { if (!chart.contains(event.relatedTarget)) syncCrosshair(null); });
    chart.setAttribute("tabindex", "0"); chart.addEventListener("keydown", (event) => { if (event.key === "ArrowLeft" || event.key === "ArrowRight") { event.preventDefault(); event.stopPropagation(); const direction = event.key === "ArrowLeft" ? -1 : 1; syncCrosshair(Math.max(first, Math.min(end, (state.crosshair ?? first) + direction * Math.max(1, (end - first) / 100)))); } });
    container.replaceChildren(chart, caption, transitions); agentCharts.set(agent.id, { crosshair, caption, history, first, end, x, y, hoverPoints, reveal, left, transitionMarks });
    revealAgentHistory(state.overviewProjection);
  }
  // Only the visible extent is clipped. Every stored exact S/O sample and
  // transition remains unchanged and is available to the evidence inspector.
  function revealAgentHistory(projection) {
    const cursor = stamp(projection?.cursor), atEnd = !projection || projection.at_end;
    metrics.agent_reveal_cursor = cursor;
    for (const chart of agentCharts.values()) {
      const until = atEnd ? chart.end : cursor === null ? chart.first : Math.max(chart.first, Math.min(chart.end, cursor));
      chart.reveal.setAttribute("width", String(Math.max(0, chart.x(until) - chart.left)));
      for (const mark of chart.transitionMarks) {
        const visible = atEnd || cursor !== null && mark.time <= cursor;
        mark.node.setAttribute("visibility", visible ? "visible" : "hidden");
        mark.node.setAttribute("tabindex", visible ? "0" : "-1");
      }
    }
    if (!projection) return;
    for (const row of $("agent-list").querySelectorAll(".agent-row")) {
      const agent = projection.agents.find((item) => item.id === row.dataset.agentId);
      if (!agent) continue;
      const statePill = row.querySelector(".state-pill"), values = row.querySelector(".trust-values");
      if (statePill) badge(statePill, agent.state);
      if (values) text(values, `S ${trust(agent.security_trust)} · O ${trust(agent.operational_reliability)}`);
    }
  }
  function syncCrosshair(time) {
    state.crosshair = time;
    for (const chart of agentCharts.values()) {
      chart.crosshair.setAttribute("visibility", time === null ? "hidden" : "visible");
      if (time === null) { chart.hoverPoints.forEach(({ node }) => node.setAttribute("visibility", "hidden")); text(chart.caption, "Hover or use arrow keys to inspect recorded values."); continue; }
      const x = chart.x(Math.max(chart.first, Math.min(chart.end, time))); attrsSet(chart.crosshair, { x1: x, x2: x }); const point = recordedAt(chart.history, time);
      chart.hoverPoints.forEach(({ node, key }) => {
        const visible = point && finite(point[key]); node.setAttribute("visibility", visible ? "visible" : "hidden");
        if (visible) attrsSet(node, { cx: chart.x(stamp(point.timestamp)), cy: chart.y(point[key]) });
      });
      chart.caption.title = point ? `Cursor: ${clock(time, true)} · observation: ${clock(point.timestamp, true)}` : clock(time, true);
      text(chart.caption, point ? `${clock(time)} cursor · last recorded ${clock(point.timestamp)} · S ${trust(point.security_trust)} · O ${trust(point.operational_reliability)} · ${point.source || "recorded event"}` : `${clock(time)} cursor · no observation recorded at or before this time`);
    }
  }

  function timelineExtent() {
    const data = state.snapshot; if (!data) return null; const times = [...data.timeline.map((x) => stamp(x.timestamp)), ...data.markers.map((x) => stamp(x.timestamp))].filter((x) => x !== null);
    return times.length ? { first: Math.floor(times.reduce((n, value) => Math.min(n, value), Infinity) / 1000) * 1000, last: Math.floor(times.reduce((n, value) => Math.max(n, value), -Infinity) / 1000) * 1000 + 1000 } : null;
  }
  function timelineDomain() { const extent = timelineExtent(); if (!extent) return null; if (!state.domain) return extent; const domain = { first: Math.max(extent.first, state.domain.first), last: Math.min(extent.last, state.domain.last) }; return domain.first >= domain.last ? extent : domain; }
  function renderTimeline() {
    const data = state.snapshot, domain = timelineDomain(), parent = $("timeline-chart"); if (!data) return;
    if (!domain || !data.lanes.length) { if (!parent.querySelector(".empty-state")) parent.replaceChildren(empty("No timestamped results recorded yet.")); return; }
    const layout = layoutSignature(), previous = renderedSources.get(parent);
    if (previous?.data === data && previous.layout === layout && previous.first === domain.first && previous.last === domain.last) return;
    let chart = parent.querySelector("svg");
    if (!chart) { chart = svg("svg", { class: "timeline-svg", role: "group", "aria-label": "Receiver result timeline. Drag to zoom; double-click to reset." }); parent.replaceChildren(chart); installTimelineInteraction(chart); }
    const width = Math.max(1, parent.clientWidth || 1120);
    if (previous?.data === data && previous.width === width && previous.first === domain.first && previous.last === domain.last) { previous.layout = layout; return; }
    const left = 112, right = 20, top = 112, rowHeight = 96, height = top + data.lanes.length * rowHeight + 30, plotWidth = width - left - right, span = Math.max(1, domain.last - domain.first), x = (t) => left + (t - domain.first) / span * plotWidth;
    chart._timeline = { domain, left, top, rowHeight, height, width, right, x };
    attrsSet(chart, { viewBox: `0 0 ${width} ${height}` });
    cached(chart, [data.timeline, data.markers, data.lanes.map((lane) => [lane.id, lane.state]), domain, width], () => {
      let axis = chart.querySelector(".timeline-axis"); if (!axis) { axis = svg("g", { class: "timeline-axis" }); chart.prepend(axis); }
      const ticks = secondTicks(domain.first, domain.last).map((time, index, values) => ({ time, index, count: values.length }));
      keyed(axis, ticks, (tick) => tick.time, () => svg("g"), (node, tick) => { attrsSet(node, { "data-tick-ms": tick.time }); node.replaceChildren(svg("line", { class: "axis-line", x1: x(tick.time), x2: x(tick.time), y1: top - 8, y2: height - 28 }), svg("text", { x: x(tick.time), y: height - 8, "text-anchor": tick.index === 0 ? "start" : tick.index === tick.count - 1 ? "end" : "middle" }, clock(tick.time).slice(0, 8))); });
      let tracks = chart.querySelector(".timeline-event-tracks"); if (!tracks) { tracks = svg("g", { class: "timeline-event-tracks" }); chart.insertBefore(tracks, axis); }
      keyed(tracks, ["Fault", "Agent", "Lane", "Network"], (label) => label, () => svg("g", { class: "event-track-row" }), (node, label) => {
        const index = ["Fault", "Agent", "Lane", "Network"].indexOf(label), y = index * 24;
        attrsSet(node, { "data-track": label.toLowerCase(), "data-track-y": y });
        node.replaceChildren(svg("rect", { x: left, y, width: plotWidth, height: 24, class: "event-track-background" }), svg("line", { x1: left, x2: width - right, y1: y + 24, y2: y + 24, class: "event-track-divider" }), svg("text", { x: 6, y: y + 16 }, label));
      });
      let laneGroup = chart.querySelector(".timeline-lanes"); if (!laneGroup) { laneGroup = svg("g", { class: "timeline-lanes" }); chart.append(laneGroup); }
      const visible = data.timeline.filter((bucket) => stamp(bucket.timestamp) >= domain.first && stamp(bucket.timestamp) < domain.last), max = visible.reduce((n, bucket) => Math.max(n, num(bucket.counts?.completed)), 1);
      keyed(laneGroup, data.lanes, (lane) => lane.id, () => svg("g"), (node, lane) => {
        const index = data.lanes.indexOf(lane), base = top + index * rowHeight; let background = node.querySelector(".lane-background");
        if (!background) { background = svg("rect", { class: "lane-background" }); node.append(background, svg("text", { class: "lane-label" }), svg("g", { class: "timeline-buckets" })); }
        attrsSet(background, { x: left, y: base, width: plotWidth, height: rowHeight - 12 }); const label = node.querySelector(".lane-label"); attrsSet(label, { x: 6, y: base + 40 }); text(label, shortID(lane.id)); label.replaceChildren(svg("title", {}, lane.id), document.createTextNode(shortID(lane.id)));
        keyed(node.querySelector(".timeline-buckets"), visible.filter((bucket) => bucket.lane_id === lane.id), (bucket) => bucket.timestamp, () => svg("g"), (group, bucket) => cached(group, [bucket, domain, max], () => {
          const time = stamp(bucket.timestamp), grouped = {}; Object.entries(bucket.counts || {}).forEach(([key, count]) => { const kind = outcome(key); if (num(count) > 0) grouped[kind] = (grouped[kind] || 0) + count; });
          const detail = `${clock(time, true)} · ${lane.id} · ${Object.entries(bucket.counts || {}).filter(([, n]) => num(n) > 0).map(([key, n]) => `${key} ${integer(n)}`).join(" · ")}`, children = [], h = num(grouped.completed) / max * 44, px = x(time), barWidth = Math.min(14, Math.max(1, plotWidth / Math.max(1, span / 1000) - 1));
          if (grouped.completed) children.push(svg("rect", { x: px, y: base + 72 - h, width: barWidth, height: Math.max(1, h), class: "completed-bar", "data-category": "completed", "data-count": grouped.completed }));
          let offset = 0;
          for (const kind of ["rejected", "failed", "timeout", "stale", "unrouted"]) if (grouped[kind]) {
            const cy = base + 18 + offset * 12; let mark;
            if (kind === "rejected") mark = svg("path", { d: `M${px + 3},${cy - 5} l5,5 -5,5 -5,-5 Z` });
            else if (kind === "failed") mark = svg("rect", { x: px - 2, y: cy - 5, width: 10, height: 10 });
            else mark = svg("circle", { cx: px + 3, cy, r: 4.5 });
            attrsSet(mark, { class: `outcome-marker ${kind}`, "data-category": kind, "data-count": grouped[kind] }); children.push(mark); offset++;
          }
          children.forEach((mark) => { attrsSet(mark, { tabindex: 0, role: "button", "aria-label": detail, "data-lane-id": lane.id, "data-timestamp": bucket.timestamp }); mark.onkeydown = (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); event.stopPropagation(); inspectInterval(lane.id, time, time + 1000); } }; });
          attrsSet(group, { "aria-label": detail, "data-lane-id": lane.id, "data-timestamp": bucket.timestamp }); group.replaceChildren(svg("title", {}, detail), ...children);
          group.onfocus = () => set("timeline-hover", detail); group.onpointerenter = () => set("timeline-hover", detail); group.onkeydown = (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); event.stopPropagation(); inspectInterval(lane.id, time, time + 1000); } };
        }));
      });
      let markers = chart.querySelector(".timeline-markers"); if (!markers) { markers = svg("g", { class: "timeline-markers" }); chart.append(markers); }
      keyed(markers, data.markers.filter((event) => stamp(event.timestamp) >= domain.first && stamp(event.timestamp) < domain.last), (event) => `${event.sequence}:${event.type}:${event.timestamp}`, () => svg("g"), (node, event) => {
        const px = x(stamp(event.timestamp)), label = `${clock(event.timestamp, true)} · ${event.type} · ${reasonText(event.reason)}`;
        const kind = event.type.includes("fault") ? "fault" : event.type.includes("agent") || event.type.includes("quarantine") ? "agent" : event.type.includes("shared") || event.type.includes("network") ? "network" : "lane", cy = { fault: 12, agent: 36, lane: 60, network: 84 }[kind];
        const icon = kind === "fault" ? svg("path", { d: `M${px},${cy - 5} l5,9 -10,0 Z` }) : kind === "agent" ? svg("path", { d: `M${px},${cy - 5} l5,5 -5,5 -5,-5 Z` }) : kind === "lane" ? svg("rect", { x: px - 4, y: cy - 4, width: 8, height: 8 }) : svg("circle", { cx: px, cy, r: 4 });
        attrsSet(node, { class: `timeline-event-marker marker-${kind}`, tabindex: 0, role: "button", "aria-label": label, "data-marker-kind": kind, "data-marker-state": event.status || "" });
        node.replaceChildren(svg("line", { x1: px, x2: px, y1: cy, y2: height - 28, class: "timeline-mark" }), icon, svg("title", {}, label));
        node.onclick = (e) => { e.stopPropagation(); inspectEvent(event); }; node.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); inspectEvent(event); } };
      });
      let selection = chart.querySelector(".timeline-selection"); if (!selection) { selection = svg("rect", { class: "timeline-selection", visibility: "hidden", "pointer-events": "none" }); chart.append(selection); }
    });
    set("timeline-range", `${clock(domain.first).slice(0, 8)} — ${clock(domain.last).slice(0, 8)} UTC`);
    renderedSources.set(parent, { data, width, layout, first: domain.first, last: domain.last });
  }
  function installTimelineInteraction(chart) {
    const coordinates = (event) => new DOMPoint(event.clientX, event.clientY).matrixTransform(chart.getScreenCTM().inverse()); let drag = null;
    chart.addEventListener("pointerdown", (event) => { if (event.button !== 0 || event.target.closest(".timeline-event-marker")) return; const p = coordinates(event), layout = chart._timeline; if (!layout || p.x < layout.left || p.x > layout.width - layout.right) return; drag = { start: p, current: p, id: event.pointerId }; chart.setPointerCapture(event.pointerId); });
    chart.addEventListener("pointermove", (event) => { if (!drag) return; drag.current = coordinates(event); const layout = chart._timeline, selection = chart.querySelector(".timeline-selection"); attrsSet(selection, { x: Math.min(drag.start.x, drag.current.x), y: layout.top - 6, width: Math.abs(drag.start.x - drag.current.x), height: layout.height - layout.top - 24, visibility: "visible" }); });
    chart.addEventListener("pointerup", (event) => { if (!drag) return; const from = drag.start, to = coordinates(event), layout = chart._timeline; drag = null; chart.querySelector(".timeline-selection").setAttribute("visibility", "hidden");
      const time = (px) => layout.domain.first + Math.max(0, Math.min(1, (px - layout.left) / (layout.width - layout.left - layout.right))) * (layout.domain.last - layout.domain.first);
      if (Math.abs(to.x - from.x) > 5) { state.domain = { first: Math.min(time(from.x), time(to.x)), last: Math.max(time(from.x), time(to.x)) }; renderTimeline(); }
      else { const index = Math.floor((from.y - layout.top) / layout.rowHeight); if (index >= 0 && index < state.snapshot.lanes.length) { const t = Math.floor(time(from.x) / 1000) * 1000; inspectInterval(state.snapshot.lanes[index].id, t, t + 1000); } }
    });
    chart.addEventListener("pointercancel", () => { drag = null; chart.querySelector(".timeline-selection")?.setAttribute("visibility", "hidden"); });
    chart.addEventListener("dblclick", () => { state.domain = null; renderTimeline(); });
    chart.addEventListener("wheel", (event) => { const layout = chart._timeline; if (!layout) return; event.preventDefault(); const p = coordinates(event), extent = timelineExtent(), ratio = Math.max(0, Math.min(1, (p.x - layout.left) / (layout.width - layout.left - layout.right))), current = layout.domain.last - layout.domain.first, span = Math.max(1000, Math.min(extent.last - extent.first, current * (event.deltaY > 0 ? 1.25 : .8))), anchor = layout.domain.first + current * ratio, first = Math.max(extent.first, Math.min(extent.last - span, anchor - span * ratio)); state.domain = { first, last: first + span }; renderTimeline(); }, { passive: false });
  }
  function renderMarkers(data) { keyed($("marker-list"), data.markers.slice(0, 200), (event) => `${event.sequence}:${event.type}:${event.timestamp}`, () => el("button", "marker-row marker-card"), (node, event) => cached(node, event, () => { node.replaceChildren(timeNode(event.timestamp), el("span", "", event.type), el("span", "muted", reasonText(event.reason))); node.onclick = () => inspectEvent(event); })); }

  function options(id, values, label) {
    const node = $(id), unique = [...new Set(values.filter((x) => typeof x === "string" && x))].sort();
    cached(node, unique, () => { const all = el("option", "", label); all.value = ""; const nodes = [all]; for (const value of unique) { const option = el("option", "", shortID(value)); option.value = value; option.title = value; if (["filter-type", "filter-reason"].includes(id)) option.textContent = value; nodes.push(option); } node.replaceChildren(...nodes); });
  }
  function renderFilters(data) {
    const parent = $("filter-lane");
    if (renderedSources.get(parent) === data) { syncFilters(); return; }
    options("filter-lane", [...data.lanes.map((x) => x.id), ...data.events.map((x) => x.lane_id)], "All lanes");
    options("filter-agent", [...data.agents.map((x) => x.id), ...data.events.map((x) => x.agent_id)], "All agents");
    options("filter-type", data.events.map((x) => x.type), "All types"); options("filter-reason", data.events.map((x) => x.reason), "All reasons"); syncFilters(); renderedSources.set(parent, data);
  }
  function syncFilters() { for (const [key, id] of Object.entries(filterIDs)) if ($(id)) $(id).value = state.filters[key]; }
  function clearFilters(update = true) { for (const key of Object.keys(filterIDs)) state.filters[key] = ""; state.filters.first = null; state.filters.last = null; state.selectedSequence = null; syncFilters(); if (update) applyFilters(); }
  function applyFilters(updateURL = true, resetScroll = true) {
    if (!state.snapshot) return; const started = performance.now();
    state.filtered = filterEvents(state.index, state.filters); metrics.filtered_event_count = state.filtered.length;
    if (resetScroll) $("event-scroll").scrollTop = 0;
    renderEventRows(); metrics.filter_duration_ms = performance.now() - started;
    set("event-count", `${integer(state.filtered.length)} / ${integer(state.index.length)} events`);
    set("event-time-filter", state.filters.first !== null ? `${clock(state.filters.first)} — ${clock(state.filters.last)} UTC` : "");
    if (updateURL) writeURL();
  }
  function eventRow() { const row = el("tr", "event-row"); row.tabIndex = 0; for (let i = 0; i < 6; i++) row.append(el("td", i === 4 ? "event-result" : i === 3 ? "event-type" : "")); return row; }
  function renderEventRows(measure = false) {
    const parent = $("event-list"), viewport = $("event-scroll"); if (!parent || !viewport) return;
    if ($("app-view").hidden || $("inspector-view").hidden) return;
    const layout = layoutSignature(), previous = renderedSources.get(parent);
    if (!measure && previous?.data === state.filtered && previous.selected === state.selectedSequence && previous.layout === layout) return;
    const range = virtualWindow(state.filtered.length, viewport.scrollTop, viewport.clientHeight || 480);
    // Re-entering a loaded view must not serialize and rewrite the same rows.
    // Filtering, selection, virtual range and a new snapshot each invalidate it.
    if (previous?.data === state.filtered && previous.selected === state.selectedSequence && previous.start === range.start && previous.end === range.end) { previous.layout = layout; return; }
    const items = [{ spacer: "before", height: range.before }, ...state.filtered.slice(range.start, range.end), { spacer: "after", height: range.after }];
    keyed(parent, items, (item) => item.spacer || item.sequence, (item) => { if (!item.spacer) return eventRow(); const row = el("tr", "event-spacer"), cell = el("td"); cell.colSpan = 6; cell.append(svg("svg", { width: 1, height: 0, "aria-hidden": "true" })); row.setAttribute("aria-hidden", "true"); row.append(cell); return row; }, (row, event) => {
      if (event.spacer) { attrsSet(row.firstChild.firstChild, { height: event.height }); return; }
      cached(row, [publicEvent(event), event.sequence === state.selectedSequence], () => {
        row.dataset.sequence = event.sequence; row.classList.toggle("selected", event.sequence === state.selectedSequence); row.setAttribute("aria-selected", String(event.sequence === state.selectedSequence));
        const cells = row.children; text(cells[0], clock(event.timestamp)); cells[0].title = clock(event.timestamp, true);
        text(cells[1], `${shortID(event.lane_id)} / ${shortID(event.agent_id)}`); cells[1].title = `${event.lane_id || "not recorded"} / ${event.agent_id || "not recorded"}`;
        text(cells[2], finite(event.chunk_index) ? `${event.chunk_index} · ${event.attempt || "—"}` : "—"); text(cells[3], event.type); cells[3].title = event.type;
        text(cells[4], `${event.status || "—"}${event.reason ? ` · ${event.reason}` : ""}${event.expired ? " · expired" : ""}`); cells[4].title = `${event.status || "not recorded"} · ${reasonText(event.reason)}${event.expired ? " · expired; not credited as completed" : ""}`; cells[4].dataset.status = event.type === "timeout" ? "timeout" : event.status;
        text(cells[5], elapsed(event.duration_ms)); row.onclick = () => openEvent(event); row.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); openEvent(event); } };
      });
    });
    metrics.visible_event_rows = parent.querySelectorAll("tr[data-sequence]").length; metrics.view_render_count++;
    if (!state.filtered.length) set("events-empty", "No matching events. Change or clear the filters.");
    if ($("events-empty")) $("events-empty").hidden = state.filtered.length > 0;
    renderedSources.set(parent, { data: state.filtered, selected: state.selectedSequence, start: range.start, end: range.end, layout });
  }
  function inspectFilters(filters) { clearFilters(false); Object.assign(state.filters, filters); syncFilters(); applyFilters(false); setView("inspector"); writeURL(); }
  function inspectSearch(q) { inspectFilters({ q }); }
  function inspectInterval(lane, first, last) { inspectFilters({ lane, first, last }); }
  function inspectEvent(event) { inspectFilters({ lane: event.lane_id || "", agent: event.agent_id || "" }); focusSequence(event.sequence); openEvent(event); }
  function focusSequence(sequence) { if (!finite(sequence)) return; const index = state.filtered.findIndex((event) => event.sequence === sequence); if (index >= 0) { $("event-scroll").scrollTop = Math.max(0, index * 32 - $("event-scroll").clientHeight / 2); renderEventRows(true); } }
  function openEvent(event) { state.detailReturnFocus = document.activeElement; state.selectedSequence = event.sequence; state.selectedChunk = finite(event.chunk_index) ? event.chunk_index : null; renderDetails(event); renderEventRows(); $("close-history")?.focus({ preventScroll: true }); }
  function renderDetails(event) {
    const drawer = $("chunk-history"); drawer.hidden = false; drawer.dataset.testid = "event-detail"; drawer.dataset.sequence = event.sequence;
    set("event-detail-title", `Event ${event.sequence}${finite(event.chunk_index) ? ` · chunk ${event.chunk_index}` : ""}`); set("chunk-title", "Attempt history across receivers");
    set("event-json", JSON.stringify(publicEvent(event), null, 2)); $("event-json").dataset.kind = "sanitized-event-projection";
    const attempts = finite(event.chunk_index) ? state.snapshot.attempts.filter((attempt) => attempt.chunk_index === event.chunk_index).slice().sort((a, b) => (stamp(a.assigned_at) ?? Infinity) - (stamp(b.assigned_at) ?? Infinity) || String(a.lane_id).localeCompare(String(b.lane_id)) || num(a.attempt) - num(b.attempt)) : [];
    keyed($("attempt-list"), attempts, (attempt) => `${attempt.lane_id}:${attempt.attempt}:${attempt.agent_id}`, () => el("li", "attempt-row"), (row, attempt) => cached(row, attempt, () => {
      row.dataset.status = attempt.status || ""; const head = el("div", "attempt-head"); head.append(idNode(attempt.lane_id, "Copy Receiver ID"), el("strong", "", `attempt ${attempt.attempt || "—"}`), el("span", "", shortID(attempt.agent_id)));
      const timing = el("div", "attempt-time"); timing.append(timeNode(attempt.assigned_at), " → ", timeNode(attempt.result_at), ` · ${elapsed(attempt.duration_ms)}`);
      row.replaceChildren(head, timing, el("div", "attempt-result", `${attempt.status || "not recorded"} · ${reasonText(attempt.reason)}`), el("div", attempt.expired ? "attempt-expired" : "muted", attempt.expired ? "Expired result; not credited as completed" : `Evidence events ${list(attempt.event_sequences).join(", ") || "not recorded"}`));
    }));
    if (!attempts.length && !$("attempt-list").children.length) $("attempt-list").append(el("li", "empty-state", finite(event.chunk_index) ? "No attempts can be reconstructed from the loaded evidence." : "This event does not identify a chunk."));
  }
  function closeDetails() { const returnFocus = $("chunk-history")?.contains(document.activeElement); state.selectedSequence = null; state.selectedChunk = null; if ($("chunk-history")) $("chunk-history").hidden = true; if (returnFocus && state.detailReturnFocus?.isConnected) state.detailReturnFocus.focus({ preventScroll: true }); }
  function showPanels(view) {
    document.querySelectorAll(".view-panel").forEach((panel) => { const hidden = panel.id !== `${view}-view` || state.empty && view === "overview"; if (panel.hidden !== hidden) panel.hidden = hidden; });
    if ($("session-empty")) $("session-empty").hidden = !state.empty || view !== "overview";
  }
  function setView(view, historyUpdate = true) {
    if (!views.includes(view)) return; if (state.view !== view) { metrics.view_switch_count++; syncCrosshair(null); } state.view = view;
    // Save browser history before changing visibility; pushState may capture
    // scroll geometry, so it must not force a layout halfway through DOM writes.
    if (historyUpdate) writeURL();
    showPanels(view);
    const flowVisible = view === "overview" && !state.empty; if (topology.visible !== flowVisible) topology.setVisible(flowVisible);
    document.querySelectorAll("[data-view]").forEach((button) => { const active = button.dataset.view === view; button.classList.toggle("active", active); if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current"); });
    if (view === "inspector" && state.snapshot) { renderFilters(state.snapshot); renderEventRows(); }
    if (view === "timeline" && state.snapshot) { renderTimeline(); renderMarkers(state.snapshot); } if (view === "agents" && state.snapshot) { renderAgents(state.snapshot); revealAgentHistory(state.overviewProjection); }
  }
  function writeURL() { const next = filterURL(location.href, state.view, state.filters); if (next !== location.href) history.pushState({}, "", next); }
  function readURL() {
    const params = new URL(location.href).searchParams; state.view = views.includes(params.get("view")) ? params.get("view") : "overview";
    for (const key of Object.keys(filterIDs)) state.filters[key] = (params.get(key) || "").slice(0, 240);
    let invalidRange = false;
    for (const [field, key] of [["first", "from"], ["last", "to"]]) { const value = params.get(key); state.filters[field] = value !== null && value !== "" ? stamp(Number(value)) : null; if (value !== null && value !== "" && state.filters[field] === null) invalidRange = true; }
    if (invalidRange || state.filters.first !== null && state.filters.last !== null && state.filters.first >= state.filters.last) { state.filters.first = null; state.filters.last = null; }
    syncFilters(); if (state.snapshot) { applyFilters(false); setView(state.view, false); }
  }

  /* static-live-actions:start */
  on("login-form", "submit", async (event) => {
    event.preventDefault(); if (state.loginPending) return; const token = $("console-token").value.trim(); if (!token) return;
    state.loginPending = true; $("login-button").disabled = true; ++state.epoch; set("login-message", "Checking local access…");
    try { const response = await request("/api/session", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) }); $("console-token").value = ""; state.csrf = typeof response.csrf_token === "string" ? response.csrf_token : ""; await refresh(); }
    catch (error) { if (!error.stale) showLogin(error.status === 401 ? "Token rejected. Check the local token and try again." : "Unable to sign in. Check the local service and try again.", true); }
    finally { $("console-token").value = ""; state.loginPending = false; $("login-button").disabled = false; }
  });
  on("logout-button", "click", async () => { let confirmed = false; try { await request("/api/logout", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf }, body: "{}" }); confirmed = true; } catch (error) { if (error.stale) return; } showLogin(confirmed ? "Signed out." : "Sign-out was not confirmed. Close this browser tab and check the local service.", !confirmed); });
  on("refresh-button", "click", () => void refresh()); on("session-id-copy", "click", () => { if (state.snapshot?.session_id) void copy(state.snapshot.session_id); });
  on("boot-retry", "click", () => { set("boot-message", "Checking local access…"); if ($("boot-retry")) $("boot-retry").hidden = true; void refresh(); });
  /* static-live-actions:end */
  document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
  document.querySelector(".brand")?.addEventListener("click", (event) => { event.preventDefault(); setView("overview"); });
  for (const [key, id] of Object.entries(filterIDs)) on(id, key === "q" || key === "chunk" ? "input" : "change", () => { state.filters[key] = $(id).value; state.selectedSequence = null; applyFilters(); });
  on("clear-filters", "click", () => clearFilters()); on("close-history", "click", () => { closeDetails(); renderEventRows(); });
  on("copy-event-json", "click", () => { if (!$("chunk-history").hidden) void copy($("event-json").textContent); });
  on("event-scroll", "scroll", () => { if (!state.scrollRAF) state.scrollRAF = requestAnimationFrame(() => { state.scrollRAF = 0; renderEventRows(true); }); }, { passive: true });
  on("integrity-toggle", "click", () => { const panel = $("integrity-panel"); panel.hidden = !panel.hidden; $("integrity-toggle").setAttribute("aria-expanded", String(!panel.hidden)); });
  on("nav-toggle", "click", () => { const collapsed = document.body.dataset.navCollapsed !== "true"; document.body.dataset.navCollapsed = String(collapsed); $("nav-toggle").setAttribute("aria-expanded", String(!collapsed)); $("nav-toggle").setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation"); $("nav-toggle").title = collapsed ? "Expand navigation" : "Collapse navigation"; scheduleViewResize(); });
  on("presentation-button", "click", () => scheduleViewResize());
  const shortcuts = () => { const dialog = $("shortcuts-dialog"); if (!dialog) return; if (typeof dialog.showModal === "function") dialog.showModal(); else dialog.hidden = false; };
  const closeShortcuts = () => { const dialog = $("shortcuts-dialog"); if (!dialog) return; if (typeof dialog.close === "function") dialog.close(); else dialog.hidden = true; };
  on("shortcuts-button", "click", shortcuts); on("close-shortcuts", "click", closeShortcuts);
  on("timeline-reset", "click", () => { state.domain = null; renderTimeline(); });
  on("timeline-zoom", "change", () => { const extent = timelineExtent(); if (!extent) return; const seconds = Number($("timeline-zoom").value); state.domain = Number.isFinite(seconds) && seconds > 0 ? { first: extent.first, last: Math.min(extent.last, extent.first + seconds * 1000) } : null; renderTimeline(); });
  for (const [id, direction] of [["timeline-prev", -1], ["timeline-next", 1]]) on(id, "click", () => { const extent = timelineExtent(), domain = timelineDomain(); if (!extent || !domain) return; const span = domain.last - domain.first, first = Math.max(extent.first, Math.min(extent.last - span, domain.first + direction * span)); state.domain = { first, last: first + span }; renderTimeline(); });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") { closeDetails(); closeShortcuts(); if ($("integrity-panel")) $("integrity-panel").hidden = true; $("integrity-toggle")?.setAttribute("aria-expanded", "false"); if (state.snapshot) renderEventRows(); return; }
    if (event.ctrlKey || event.metaKey || event.altKey || $("app-view").hidden || /INPUT|SELECT|TEXTAREA/.test(event.target.tagName) || event.target.isContentEditable) return;
    if (/^[1-4]$/.test(event.key)) { event.preventDefault(); setView(views[Number(event.key) - 1]); }
    else if (event.key === "/") { event.preventDefault(); setView("inspector"); $("filter-search").focus(); }
    else if (event.key === "?") { event.preventDefault(); shortcuts(); }
    else if (event.key === " " && !event.target.closest("button,a,[role=button]")) { event.preventDefault(); topology.togglePlay(); }
    else if (event.key === "ArrowLeft" || event.key === "ArrowRight") { event.preventDefault(); topology.step(event.key === "ArrowLeft" ? -1 : 1); }
  });
  window.addEventListener("popstate", readURL);
  let resizeRAF = 0;
  function scheduleViewResize() {
    if (resizeRAF) return;
    resizeRAF = requestAnimationFrame(() => { resizeRAF = 0; if (!state.snapshot) return; renderSessionIdentity(state.snapshot); if (state.view === "inspector") renderEventRows(true); else if (state.view === "agents") renderAgents(state.snapshot); else if (state.view === "timeline") renderTimeline(); else renderOverview(state.overviewProjection ? overviewSnapshot(state.overviewProjection) : state.snapshot); });
  }
  window.addEventListener("resize", scheduleViewResize);
  /* static-live-poll:start */
  setInterval(() => { if (!$("app-view").hidden && !document.hidden && !state.loginPending && state.snapshot?.mode === "live") void refresh(); }, 2000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("app-view").hidden && state.snapshot?.mode === "live") void refresh(); });
  readURL(); void refresh();
  /* static-live-poll:end */
})();
