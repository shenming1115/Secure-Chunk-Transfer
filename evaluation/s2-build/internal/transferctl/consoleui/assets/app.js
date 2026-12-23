(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const state = { snapshot: null, csrf: "", hadSession: false, filter: "all", search: "", eventSearch: "", eventTask: "", eventLimit: 40, pending: false, online: false, statusSequence: 0, refreshing: false, loginPending: false, authEpoch: 0, cancelTarget: null };
  const labels = { running: "传输中", active: "传输中", pending: "等待传输", draining: "等待在途结束", paused: "已暂停", cancelling: "正在取消", cancelled: "已取消", completed: "已完成", verification_pending: "已记录完成", failed: "失败", rejected: "已拒绝", in_progress: "传输中", eligible: "可调度", healthy: "正常", quarantined: "已隔离", probation: "观察中", recovering: "恢复中", unavailable: "不可用", revoked: "已撤销", stale: "心跳过期", disconnected: "未连接", ready: "就绪", registered: "已注册", incompatible: "版本不兼容", cooldown: "冷却中" };
  const descriptions = { running: "继续分派新工作，已验证进度保持可见。", active: "继续分派新工作，已验证进度保持可见。", draining: "已停止分派新工作，等待在途工作结束后暂停。", paused: "任务已暂停。显式恢复后继续传输剩余内容。", cancelling: "已停止分派新工作，等待在途工作结束后取消。", cancelled: "已验证进度会保留。请显式恢复已取消任务后继续。", failed: "任务遇到失败。查看重试原因或事件，修复后可显式恢复。", completed: "文件校验及发布已完成。已完成任务不可再操作。" };
  const eventLabels = { batch_started: "批次开始", batch_completed: "批次完成", task_published: "分派传输任务", batch_result: "收到传输结果", session_resumed: "恢复传输会话", control_requested: "收到控制请求", control_applied: "控制状态更新", task_paused: "文件任务已暂停", batch_paused: "批次已暂停", task_resumed: "恢复文件任务", batch_resumed: "恢复批次", task_cancelled: "文件任务已取消", batch_cancelled: "批次已取消", receiver_reconciled: "校对已验证进度", task_failed: "文件任务失败", batch_failed: "批次失败", retry: "重新尝试传输" };
  Object.assign(eventLabels, { control_phase_changed: "控制状态更新", control_pause: "请求暂停", control_resume: "请求恢复", control_cancel: "请求取消", agent_control_incompatible: "Agent 版本不兼容", agent_heartbeat: "Agent 心跳", agent_state_transition: "Agent 状态更新", agent_quarantined: "Agent 已隔离", agent_revocation_enforced: "Agent 访问已撤销", lease_timeout: "传输工作超时", coordinator_resumed: "恢复传输协调", receiver_completed: "接收端确认完成" });

  function text(id, value) { $(id).textContent = value; }
  function number(value) { return typeof value === "number" && Number.isFinite(value) ? value : null; }
  function integer(value) { const n = number(value); return n === null ? "—" : n.toLocaleString("zh-CN", { maximumFractionDigits: 0 }); }
  function bytes(value) {
    const n = number(value);
    if (n === null || n < 0) return "—";
    if (n === 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
    return `${(n / (1024 ** i)).toLocaleString("zh-CN", { maximumFractionDigits: i ? 1 : 0 })} ${units[i]}`;
  }
  function rate(value) { const n = number(value); return n === null || n < 0 ? "—" : n.toLocaleString("zh-CN", { minimumFractionDigits: 1, maximumFractionDigits: 2 }); }
  function progress(value, complete) { const n = number(value); return complete ? 100 : n === null ? null : Math.max(0, Math.min(100, n * 100)); }
  function stateLabel(value) { return labels[value] || value || "等待状态"; }
  function currentEvidence() { return state.online && state.snapshot?.authenticated === true && state.snapshot?.connection_state === "connected"; }
  function time(value, full = false) {
    const date = new Date(value);
    if (!value || Number.isNaN(date.valueOf())) return "—";
    return date.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit", ...(full ? { year: "numeric", month: "2-digit", day: "2-digit" } : {}) });
  }
  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined && content !== null) node.textContent = String(content);
    return node;
  }
  function badge(value) { return element("span", `state-badge ${Object.hasOwn(labels, value) ? value : "pending"}`, stateLabel(value)); }
  function notify(message, error = false) {
    text("toast", message);
    $("toast").className = `toast${error ? " error" : ""}`;
    $("toast").hidden = false;
    window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => { $("toast").hidden = true; }, 3500);
  }
  function feedback(message, kind = "success") {
    text("action-feedback", message);
    $("action-feedback").className = `notice ${kind}`;
    $("action-feedback").hidden = false;
  }

  async function request(path, options = {}) {
    const epoch = state.authEpoch;
    const abort = new AbortController();
    const timeout = window.setTimeout(() => abort.abort(), 8000);
    try {
      const response = await fetch(path, { ...options, credentials: "same-origin", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer", signal: abort.signal });
      const body = await response.text();
      if (epoch !== state.authEpoch) throw Object.assign(new Error("stale_session_response"), { stale: true });
      let data;
      try { data = body ? JSON.parse(body) : {}; } catch { data = {}; }
      if (!response.ok) {
        const error = new Error(typeof data.error === "string" ? data.error.slice(0, 280) : `请求未成功（HTTP ${response.status}）`);
        error.status = response.status;
        throw error;
      }
      return data;
    } finally { window.clearTimeout(timeout); }
  }

  function showLogin(message = "输入独立的控制台令牌以继续。", error = false) {
    ++state.authEpoch; ++state.statusSequence;
    ++replay.sequence; ++replay.catalogSequence;
    state.refreshing = false;
    replay.loading = false; replay.loadedCatalog = false;
    features.refreshing = false; features.pending = false; features.configured = null;
    state.snapshot = null;
    clearReplay();
    state.csrf = "";
    state.online = false;
    $("app-view").hidden = true;
    $("login-view").hidden = false;
    text("login-message", message);
    $("login-message").className = `login-message${error ? " error" : ""}`;
  }

  async function refresh(force = false) {
    if (state.refreshing && !force) return;
    const sequence = ++state.statusSequence;
    state.refreshing = true;
    $("refresh-button").disabled = true;
    try {
      const snapshot = await request("/api/status");
      if (sequence !== state.statusSequence) return;
      if (!snapshot.batch || typeof snapshot.batch !== "object" || !Array.isArray(snapshot.files) || !Array.isArray(snapshot.agents) || !Array.isArray(snapshot.events)) throw new Error("状态响应格式无效，请重新刷新。");
      state.snapshot = snapshot;
      state.hadSession = true;
      state.csrf = typeof snapshot.csrf_token === "string" ? snapshot.csrf_token : "";
      state.online = snapshot.connection_state === "connected" && snapshot.authenticated === true;
      $("login-view").hidden = true;
      $("app-view").hidden = false;
      render();
    } catch (error) { if (error.stale) return;
      if (sequence !== state.statusSequence) return;
      state.online = false;
      if (error.status === 401) { showLogin(state.hadSession ? "访问会话已失效，请重新输入控制台令牌。" : "输入本地控制台令牌以继续。", state.hadSession); return; }
      if (error.status === 403) { showLogin("访问请求被拒绝，请使用本地控制台地址。", true); return; }
      if (state.snapshot) {
        render();
        renderConnection("disconnected", error.name === "AbortError" ? "状态请求超时。正在保留上次快照，请刷新重试。" : "暂时无法连接后端。正在保留上次快照，控制操作已停用。");
        updateControls();
      } else showLogin(error.name === "AbortError" ? "本地控制台连接超时，请确认服务正在运行。" : "暂时无法读取本地控制台，请确认服务正在运行后重试。", true);
    } finally {
      if (sequence === state.statusSequence) { state.refreshing = false; $("refresh-button").disabled = false; }
    }
  }

  function renderConnection(value, error = "") {
    const status = ["connected", "stale", "disconnected"].includes(value) ? value : "disconnected";
    $("connection-pill").className = `connection-pill ${status}`;
    text("connection-label", { connected: "实时连接", stale: "状态滞后", disconnected: "连接中断" }[status]);
    $("connection-warning").hidden = status === "connected";
    if (status !== "connected") text("connection-warning", error || (status === "stale" ? "显示上次可用快照，当前状态尚未确认。恢复实时连接前，控制操作不可用。" : "后端连接中断。当前数据为最近快照，控制操作不可用。"));
  }

  function render() {
    const { batch, files, agents } = state.snapshot;
    const evidenceCurrent = currentEvidence();
    const completionVerified = evidenceCurrent && Number.isInteger(batch.total_files) && batch.total_files >= 0 && batch.completed_files === batch.total_files;
    const batchState = batch.state === "completed" && !completionVerified ? "verification_pending" : batch.state;
    const connection = state.online ? "connected" : state.snapshot.connection_state === "connected" ? state.snapshot.authenticated === true ? "disconnected" : "stale" : state.snapshot.connection_state;
    renderConnection(connection, state.snapshot.authenticated === true ? "" : "状态证据尚未通过校验，当前快照仅供诊断。校验恢复前，控制操作不可用。");
    text("batch-id", batch.id || "当前传输批次");
    text("batch-generation", state.online ? "实时状态" : "最近快照");
    const p = evidenceCurrent && batchState !== "verification_pending" ? progress(batch.progress, batch.state === "completed" && completionVerified) : null;
    text("batch-percent", p === null ? "待核验" : p.toLocaleString("zh-CN", { maximumFractionDigits: 1 }));
    document.querySelector(".percent-sign").hidden = p === null;
    if (p === null) $("batch-progress").removeAttribute("value"); else $("batch-progress").value = p;
    text("batch-verified", batch.state === "completed" ? completionVerified ? "全部文件校验完成" : "完成记录待校验" : "已验证进度");
    text("batch-byte-label", `${bytes(batch.verified_bytes)} / ${bytes(batch.total_bytes)}${p === null ? " · 最近记录" : ""}`);
    text("batch-file-label", p === null ? "当前文件校验未确认" : `${integer(batch.completed_files)} / ${integer(batch.total_files)} 文件`);
    $("batch-state").className = `state-badge ${Object.hasOwn(labels, batchState) ? batchState : "pending"}`;
    text("batch-state", stateLabel(batchState));
    text("batch-state-description", `${batchState === "verification_pending" ? "批次已记录完成，当前文件校验尚未确认。请检查接收端状态。" : descriptions[batch.state] || "正在等待后端确认任务状态。"}${batch.reason ? ` 原因：${batch.reason}` : ""}`);
    text("batch-inflight", `${integer(batch.in_flight)} 个工作在途`);
    text("metric-speed", rate(batch.throughput_mbps));
    text("metric-completed", evidenceCurrent ? `${integer(batch.completed_files)} / ${integer(batch.total_files)}` : "待核验");
    text("metric-completed-note", batch.state === "completed" && completionVerified ? "全部文件已完成校验与发布" : "以最终校验结果为准");
    const retries = files.reduce((sum, file) => sum + (number(file.retries) ?? 0), 0);
    text("metric-retries", integer(retries));
    text("metric-agents", integer(agents.filter((agent) => agent.registered && !agent.revoked).length));
    text("metric-agents-note", `${agents.length} 个 Agent · ${agents.filter((agent) => agent.revoked).length} 个已撤销`);
    text("nav-file-count", files.length);
    text("file-total", files.length);
    text("agent-total", agents.length);
    text("last-updated", `最近更新 ${time(state.snapshot.generated_at, true)}`);
    renderFiles();
    renderAgents();
    renderEvents();
    renderDecisions();
    updateFeatureControls();
    void refreshFeatures();
    updateControls();
  }

  const features = { configured: null, pending: false, refreshing: false, lastRefresh: 0, jobs: [], preflight: null, network: null, versions: [], historyTask: "", rollback: null, decisionKey: "", historyAgent: "" };
  const replay = { runs: [], page: null, selected: 0, cursor: 0, previous: [], loading: false, sequence: 0, timer: null, loadedCatalog: false, catalogSequence: 0 };
  const replayLabels = { allocation: "块分配", verified: "验证成功", rejection: "认证拒绝", unsuccessful: "未形成验证转换", resume: "恢复观测", timeout: "租约超时", decision: "调度抑制", lifecycle: "生命周期", observation: "观测 / 验证未知" };
  function stopReplay() { if (replay.timer !== null) window.clearInterval(replay.timer); replay.timer = null; text("replay-play", "播放本页"); }
  function replayControls() {
    const available = Boolean(features.configured?.replay && !replay.loading);
    $("replay-refresh").disabled = !available;
    $("replay-run").disabled = !available;
    $("replay-task").disabled = !available || !replay.page;
    $("replay-kind").disabled = !available || !replay.page;
    $("replay-prev").disabled = !available || !replay.previous.length;
    $("replay-next").disabled = !available || replay.page?.next_cursor == null;
    $("replay-play").disabled = !available || !replay.page?.events.length;
    $("replay-position").disabled = !available || !replay.page?.events.length;
  }
  function clearReplay() { stopReplay(); replay.page = null; $("replay-list").replaceChildren(); $("replay-detail").replaceChildren(); $("replay-facts").replaceChildren(); $("replay-diagnosis").replaceChildren(); text("replay-position-note", ""); replayControls(); }
  async function loadReplays() {
    if (replay.loading || !features.configured?.replay) return;
    const sequence = ++replay.catalogSequence; const epoch = state.authEpoch;
    replay.loading = true; replayControls();
    try {
      const runs = await request("/api/replays");
      if (sequence !== replay.catalogSequence || epoch !== state.authEpoch) return;
      replay.runs = runs; replay.loadedCatalog = true;
      const select = $("replay-run"); const old = select.value;
      select.replaceChildren(element("option", "", "选择已保存实验"), ...replay.runs.map((run) => { const option = element("option", "", `${run.batch_id || run.id} · ${run.state === "available" ? `${run.audit_lines} 条认证观测` : run.reason}`); option.value = run.id; return option; })); select.options[0].value = ""; select.value = old;
      text("replay-state", replay.runs.length ? "选择已保存实验。不可用实验会显示验证失败原因。" : "指定目录中没有保存的 batch state。");
    } catch (e) { if (e.stale || sequence !== replay.catalogSequence || epoch !== state.authEpoch) return; clearReplay(); text("replay-state", `回放不可用：${e.message}`); if (e.status === 401) showLogin(); }
    finally { if (sequence === replay.catalogSequence && epoch === state.authEpoch) { replay.loading = false; replayControls(); } }
  }
  async function loadReplayPage(cursor = 0, preserveDigest = false) {
    stopReplay(); const id = $("replay-run").value; const sequence = ++replay.sequence;
    if (!id) { clearReplay(); return; }
    const digest = preserveDigest ? replay.page?.run.digest : "";
    replay.loading = true; replayControls();
    const query = new URLSearchParams({ cursor: String(cursor) });
    if ($("replay-task").value) query.set("task", $("replay-task").value);
    if ($("replay-kind").value) query.set("kind", $("replay-kind").value);
    if (digest) query.set("digest", digest);
    try {
      const page = await request(`/api/replays/${encodeURIComponent(id)}?${query}`);
      if (sequence !== replay.sequence) return;
      replay.page = page; replay.cursor = cursor; replay.selected = 0;
      const taskSelect = $("replay-task"); const oldTask = taskSelect.value;
      taskSelect.replaceChildren(element("option", "", "全部任务"), ...page.run.files.map((f) => { const option = element("option", "", f.name); option.value = f.task_id; return option; })); taskSelect.options[0].value = ""; taskSelect.value = oldTask;
      renderReplay();
    } catch (e) { if (e.stale || sequence !== replay.sequence) return; if (sequence === replay.sequence) { clearReplay(); text("replay-state", `回放停止：${e.message}。需重新加载实验。`); } if (e.status === 401) showLogin(); }
    finally { if (sequence === replay.sequence) { replay.loading = false; replayControls(); } }
  }
  function renderReplayDiagnosis(diagnosis, signals) {
    const content = document.createDocumentFragment();
    if (!diagnosis) { $("replay-diagnosis").replaceChildren(element("p", "extension-note", "Diagnosis: unknown; no authenticated diagnostic projection.")); return; }
    const heading = element("h3", "", `Root cause: ${diagnosis.root_cause}`); heading.dataset.diagnosticRoot = diagnosis.root_cause;
    content.append(heading, element("p", "extension-note", `Entire available audit, through #${diagnosis.observed_through}; ${diagnosis.completeness}. Stages describe recorded history, not the current location of a blocked process.`));
    const stages = table(["Stage", "Recorded observations", "Latest source"], diagnosis.stages.map((stage) => [stage.category, `${stage.state} (${stage.observations})`, stage.latest ? `#${stage.latest.sequence} ${stage.latest.code}` : "unknown / unmeasured"]));
    stages.dataset.diagnosticStages = "true"; content.append(stages);
    const checks = element("details"); checks.append(element("summary", "", "Checks suggested by the recorded evidence"));
    diagnosis.stages.forEach((stage) => { const note = element("p", "extension-note", `${stage.category}: ${stage.check}`); note.dataset.diagnosticCategory = stage.category; note.dataset.diagnosticCount = stage.observations; checks.append(note); }); content.append(checks);
    const limits = element("details"); limits.append(element("summary", "", "Evidence limits")); diagnosis.limits.forEach((limit) => limits.append(element("p", "extension-note", limit))); content.append(limits);
    content.append(element("h4", "", "Selected event evidence"));
    if (!signals.length) content.append(element("p", "extension-note", "Unknown: this event has no captured diagnostic signal. Missing legacy fields do not establish a cause."));
    signals.forEach((signal) => {
      const note = element("div", "diagnostic-signal"); note.dataset.diagnosticSequence = signal.sequence; note.dataset.diagnosticCode = signal.code;
      note.append(element("strong", "", `${signal.category}: ${signal.code}`), element("p", "extension-note", signal.meaning), element("p", "extension-note", `${signal.source} #${signal.sequence} · ${signal.source_code} · fields: ${signal.fields.join(", ")}`), element("code", "", `Event SHA256 ${signal.event_hash}`));
      if (signal.timings_us) note.append(table(["Whole function", "Microseconds (CPU, locks, encoding and I/O)"], Object.entries(signal.timings_us)));
      if (signal.duration_ms !== undefined) note.append(element("p", "extension-note", `Confirmation operation duration: ${signal.duration_ms} ms; not pure network latency.`));
      content.append(note);
    });
    $("replay-diagnosis").replaceChildren(content);
  }
  function renderReplay() {
    const page = replay.page; if (!page) return;
    const names = new Map(page.run.files.map((f) => [f.task_id, f.name]));
    const selected = page.events[replay.selected];
    renderReplayDiagnosis(page.diagnosis, selected?.diagnostic_signals || []);
    text("replay-state", `认证链与 MAC 已验证 · ${page.run.audit_lines} 条日志 · ${page.run.completeness === "terminal_event_observed" ? "观察到 batch_completed；独立终态凭据未知" : "认证前缀；终态未知"} · SHA256 ${page.run.digest.slice(0, 16)}`);
    $("replay-position").max = String(Math.max(0, page.events.length - 1)); $("replay-position").value = String(replay.selected);
    text("replay-position-note", selected ? `序号 ${selected.sequence} / ${page.run.audit_lines}` : "无匹配事件");
    const list = document.createDocumentFragment();
    page.events.forEach((event, index) => { const button = element("button", `decision-item${index === replay.selected ? " selected" : ""}`); button.type = "button"; button.dataset.replaySequence = event.sequence; button.append(element("strong", "", `#${event.sequence} · ${replayLabels[event.kind]}${event.kind === "allocation" && event.attempt > 1 ? " / 重试" : ""}`), element("span", "", `${names.get(event.task_id) || "批次"}${event.chunk_index === null ? "" : ` · 块 ${event.chunk_index}`} · ${event.agent_id || "Agent 未知"}`), element("small", "", `${time(event.timestamp)} · ${event.offset_ms} ms`)); button.addEventListener("click", () => { stopReplay(); replay.selected = index; renderReplay(); }); list.append(button); }); $("replay-list").replaceChildren(list);
    const detail = document.createDocumentFragment();
    if (selected) {
      detail.append(element("h3", "", `#${selected.sequence} ${selected.type}`), element("p", "extension-note", `${names.get(selected.task_id) || "批次事件"} · 块 ${selected.chunk_index ?? "未知 / 不适用"} · 尝试 ${selected.attempt || "未知"} · ${selected.agent_id || "Agent 未知"}`), table(["字段", "已有证据"], [["状态", selected.status], ["原因代码", selected.reason], ["证据范围", selected.evidence], ["记录时间", time(selected.timestamp, true)], ["相对时间", `${selected.offset_ms} ms`]]));
      if (selected.kind === "unsuccessful") detail.append(element("p", "extension-note", "缺少认证拒绝判定时，不能从未成功结果推断攻击类型。"));
      if (selected.type === "batch_result" && selected.kind === "observation") detail.append(element("p", "extension-note", "旧日志缺少 verified_transition：验证转换未知。已记录 completed 状态不单独证明验证成功，也不能把未知结果计为失败。"));
      if (selected.kind === "rejection") detail.append(element("p", "extension-note", `来源归因：${selected.source_classification}。认证接收凭据与被拒绝上传的来源归因分别核验；来源未知时不关联 Agent。`));
      if (selected.kind === "resume") detail.append(element("p", "extension-note", "恢复事件只证明已有恢复观测；没有显式块身份时，恢复块与避免字节数未知。"));
      const d = selected.decision;
      if (d) { detail.append(element("h3", "", `实际调度：${d.selected_agent || "未选择 Agent"} · ${d.reason} · ${d.criterion}`), table(["Agent / 排名", "可选 / 排除原因", "信任 / 可靠性", "分数", "已有测量 Mbit/s", "预测系数"], d.candidates.map((c) => [`${c.agent_id} / ${c.rank || "未知"}${c.selected ? " · 选中" : ""}`, c.eligible ? c.pool : c.exclusion || "unknown", `${metric(c.security_trust)} / ${metric(c.operational_reliability)}`, metric(c.score), c.verified_throughput_mbps === null ? "未知" : metric(c.verified_throughput_mbps), c.prediction_factor === null ? "未知" : metric(c.prediction_factor)]))); }
      else if (selected.kind === "allocation" || selected.kind === "decision") detail.append(element("p", "extension-note", "没有 selection-time trace，具体调度原因保持未知。"));
    } else detail.append(element("p", "extension-note", "没有匹配的认证事件。"));
    $("replay-detail").replaceChildren(detail);
    const facts = selected?.facts;
    $("replay-facts").replaceChildren(facts ? table(["截至该事件的已记录事实", "数量"], [["发布分配", facts.allocations], ["尝试 > 1 的发布", facts.retry_publications], ["已验证成功转换", facts.verified_transitions], ["认证拒绝", facts.authenticated_rejections], ["明确未形成验证转换", facts.unsuccessful_results], ["恢复观测", facts.resume_observations]]) : element("p", "extension-note", "未知"));
    replayControls();
  }
  const decisionReasons = { quarantined: "安全隔离", trusted_key_revoked: "身份已吊销", operational_cooldown: "网络冷却", adaptive_window: "Agent 自适应窗口已满", adaptive_unavailable: "自适应容量尚未认证或已失联", capacity_exhausted: "Agent 容量已满", advertised_slots_exhausted: "Agent 广告槽位耗尽", probation_inflight_limit: "观察期单任务限制", heartbeat_expired: "心跳过期", prior_failure_for_chunk: "该块此前失败", fallback_suppressed: "抑制先前失败节点的回退分配", diversity_constraint: "故障域约束", global_window: "全局窗口已满", task_window: "文件窗口已满", control_denied: "生命周期控制拒绝发布", paused: "已暂停", not_registered: "未注册", healthy_registered: "健康候选", healthy_registered_avoiding_prior_failure: "避开该块先前失败节点", shared_queue_no_registered_agent: "没有可发布候选", unknown: "未知" };
  function metric(value, digits = 3) { const n = number(value); return n === null ? "未知" : n.toLocaleString("zh-CN", { maximumFractionDigits: digits }); }
  function table(headers, rows) {
    const node = element("table", "detail-table"); const head = element("thead"); const tr = element("tr"); headers.forEach((h) => tr.append(element("th", "", h))); head.append(tr); const body = element("tbody"); rows.forEach((values) => { const row = element("tr"); values.forEach((v) => { const cell = element("td"); if (v instanceof Node) cell.append(v); else cell.textContent = String(v ?? "未知"); row.append(cell); }); body.append(row); }); node.append(head, body); return node;
  }
  function renderDecisions() {
    const records = Array.isArray(state.snapshot.decisions) ? state.snapshot.decisions : [];
    const names = new Map(state.snapshot.files.map((f) => [f.task_id, f.name]));
    const key = (d) => `${d.timestamp}/${d.task_id}/${d.chunk_index}/${d.attempt}/${d.outcome}`;
    const selected = records.find((d) => key(d) === features.decisionKey) || records.at(-1);
    text("decision-total", `${records.length} RECORDS`);
    text("decision-note", `${state.snapshot.decisions_current ? "已认证事件链" : "决策来源当前不可验证"}。显示最近 ${records.length} / 200 条真实事件；旧运行未捕获的数据为未知。操作耗时由任务报告提供，EWMA 含操作结果；预测因子单独列出。`);
    const list = document.createDocumentFragment();
    records.slice(-12).reverse().forEach((d) => { const b = element("button", `decision-item${d === selected ? " selected" : ""}`); b.type = "button"; b.append(element("strong", "", `${d.outcome === "published" ? "已发布" : "已抑制"} · 块 #${d.chunk_index}`), element("span", "", names.get(d.task_id) || d.task_id || "未知文件"), element("small", "", `${time(d.timestamp)} · ${d.selected_agent || "未选择 Agent"}`)); b.addEventListener("click", () => { features.decisionKey = key(d); renderDecisions(); }); list.append(b); });
    $("decision-list").replaceChildren(list);
    const detail = document.createDocumentFragment();
    if (!selected) detail.append(element("p", "extension-note", "尚无在实际调度边界捕获的决策。检查点快照不会转换成历史。"));
    else {
      detail.append(element("h3", "", `${selected.outcome === "published" ? "实际分配" : "发布被抑制"}：${selected.selected_agent || "无目标"}`), element("p", "extension-note", `${decisionReasons[selected.reason] || selected.reason || "未知原因"} · ${selected.criterion} · ${selected.policy_version} · 配置 ${selected.config_digest}`));
      detail.append(table(["排名 / Agent", "结果 / 约束", "分数", "安全 / 操作信任", "已验证吞吐 Mbit/s", "操作 EWMA Mbit/s / ms", "预测因子", "占用 / 容量"], (selected.candidates || []).map((c) => [`${c.rank || "—"} · ${c.agent_id}${c.selected ? " ✓" : ""}`, c.eligible ? c.pool === "fallback" ? "回退池" : "合格候选" : decisionReasons[c.exclusion] || c.exclusion || "未知", metric(c.score), `${metric(c.security_trust)} / ${metric(c.operational_reliability)} (${c.security_observations}/${c.operational_observations} 次观察)`, metric(c.verified_throughput_mbps), `${metric(c.operation_ewma_throughput_mbps)} / ${metric(c.operation_ewma_latency_ms, 1)}`, c.prediction_warmup ? "预热 / 未知" : metric(c.prediction_factor), `${c.in_flight} / ${c.capacity}`])));
      if (!(selected.candidates || []).length) detail.append(element("p", "extension-note", "本次在准入阶段等待，尚未评估 Agent 排名。"));
      if (selected.candidate_count > (selected.candidates || []).length) detail.append(element("p", "extension-note", `候选总数 ${selected.candidate_count}，只展示前 256 个。`));
    }
    $("decision-detail").replaceChildren(detail);
    $("decision-detail").append(element("p", "extension-note", "Verified aggregate throughput = verified representation bytes / Agent-reported total operation duration (including failures). Operation EWMAs use Agent reports. Local verified observation and actual Sender limiter waits are shown separately below; predictions are not measurements."));
    const ids = Array.from(new Set(records.flatMap((d) => (d.candidates || []).map((c) => c.agent_id)))).sort();
    const select = $("decision-agent"); const current = features.historyAgent || select.value;
    select.replaceChildren(element("option", "", "选择 Agent"), ...ids.map((id) => { const o = element("option", "", id); o.value = id; return o; })); select.options[0].value = ""; select.value = current;
    const samples = records.flatMap((d) => (d.candidates || []).filter((c) => c.agent_id === current).map((c) => [time(d.timestamp), `#${d.chunk_index}`, metric(c.score), `${metric(c.security_trust)} / ${metric(c.operational_reliability)}`, metric(c.verified_throughput_mbps), metric(c.operation_ewma_latency_ms, 1), c.exclusion || d.outcome])).slice(-20).reverse();
    $("decision-history").replaceChildren(samples.length ? table(["决策时间", "块", "分数", "信任", "已验证吞吐 Mbit/s", "操作 EWMA ms", "状态"], samples) : element("p", "extension-note", "选择 Agent 查看最多 20 个调度时刻的真实指标快照。"));
    const historySelect = $("history-task"); const oldTask = historySelect.value;
    historySelect.replaceChildren(element("option", "", "选择文件"), ...state.snapshot.files.map((f) => { const o = element("option", "", f.name); o.value = f.task_id; return o; })); historySelect.options[0].value = ""; historySelect.value = oldTask;
  }
  function updateFeatureControls() {
    const allowed = Boolean(state.csrf && !features.pending && features.configured);
    $("preflight-run").disabled = !(allowed && features.configured.preflight);
    $("comparison-start").disabled = !(allowed && features.configured.comparisons && !features.jobs.some((j) => ["queued", "running"].includes(j.state)));
    $("history-load").disabled = !(allowed && features.configured.history && $("history-task").value);
    document.querySelectorAll("[data-rollback-version]").forEach((b) => { b.disabled = !(allowed && features.configured.history && b.dataset.rollbackAllowed === "true"); });
  }
  async function featurePost(path, body) {
    if (features.pending || !state.csrf) return null;
    const epoch = state.authEpoch;
    features.pending = true; updateFeatureControls();
    try { return await request(path, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf }, body: JSON.stringify(body) }); }
    catch (e) { if (e.stale) throw e; feedback(e.name === "AbortError" ? "请求超时；请刷新核对真实后端状态。" : e.message, "error"); if (e.status === 401 || e.status === 403) showLogin("会话需要重新登录", true); throw e; }
    finally { if (epoch === state.authEpoch) { features.pending = false; updateFeatureControls(); } }
  }
  async function refreshFeatures(force = false) {
    if (!state.snapshot || features.refreshing || (!force && Date.now() - features.lastRefresh < 1800)) return;
    const epoch = state.authEpoch;
    features.refreshing = true; features.lastRefresh = Date.now();
    try {
      if (!features.configured) features.configured = await request("/api/features");
      if (features.configured.replay && !replay.loadedCatalog) await loadReplays();
      if (epoch !== state.authEpoch) return;
      replayControls();
      if (features.configured.comparisons) { features.jobs = await request("/api/comparisons"); renderComparisons(); } else text("comparison-state", "未配置可信本地实验程序目录；真实实验不可用。原 128 块性能观察仍未解决。");
      if (features.configured.network) { try { features.network = await request("/api/network"); renderNetwork(); } catch (e) { if (e.stale) return; text("network-state", `实测反馈未知：${e.message}`); } } else text("network-state", "自适应反馈未配置；吞吐、耗时与窗口历史为未知。");
      if (!features.configured.preflight) text("preflight-state", "预检未配置；需要可信 CLI 配置角色身份与端点。");
      if (!features.configured.history) text("history-state", "版本管理未配置；需要独立 Receiver 管理凭证。");
    } catch (e) { if (e.stale) return; if (e.status === 401 || e.status === 403) showLogin("会话需要重新登录", true); }
    finally { if (epoch === state.authEpoch) { features.refreshing = false; updateFeatureControls(); } }
  }
  function renderNetwork() {
    const n = features.network; const snapshot = n?.snapshot || n;
    if (!snapshot?.global) { text("network-state", "当前运行未启用网络自适应；窗口反馈为未知。"); $("network-details").replaceChildren(); return; }
    text("network-state", `${n.current === false ? "历史认证快照；运行已离线。" : "已认证的自适应检查点。"} 表示字节含加密标签或 v4 分片，不能当作最终文件有效吞吐。操作耗时含完整传输和验证，不能当作纯 RTT。`);
    const windows = [["全局", snapshot.global], ...Object.entries(snapshot.agents || {})];
    const body = document.createDocumentFragment();
    body.append(table(["范围", "窗口 / 上限", "阶段 / 原因", "已验证表示字节", "表示吞吐 Mbit/s", "操作 EWMA ms", "操作丢失率"], windows.map(([id, w]) => { const m = w.measured || {}; return [id, `${w.window} / ${w.maximum}`, `${w.warmup ? "预热" : "反馈中"} · ${w.reason || "未知"}`, bytes(m.verified_representation_bytes), m.verified_samples ? metric(m.ewma_verified_representation_bytes_per_second * 8 / 1e6) : "未知", m.verified_samples ? metric(m.ewma_verified_operation_latency_ms, 1) : "未知", (m.verified_samples || m.operational_losses) ? metric(m.ewma_operational_loss_rate) : "未知"]; })));
    body.append(element("p", "extension-note", `反馈间隔 ${metric(snapshot.config?.interval_ns / 1e6, 0)} ms · 冷却 ${metric(snapshot.config?.cooldown_ns / 1e6, 0)} ms · 预热 ${snapshot.config?.warmup_samples ?? "未知"} 个已验证样本。参数从 CLI 固定导入。`));
    body.append(table(["时间", "范围", "窗口变化", "实际原因"], (snapshot.decisions || []).slice(-12).reverse().map((d) => [time(d.at), d.agent_id || d.scope, `${d.previous_window} → ${d.window}`, d.reason])));
    body.append(element("p", "extension-note", n?.sender_limiter ? `Sender payload reader: ${bytes(n.sender_limiter.rate_bytes_per_second)}/s cap; ${n.sender_limiter.waited_requests} limiter waits / ${metric(n.sender_limiter.wait_nanoseconds / 1e6, 1)} ms; charged ${bytes(n.sender_limiter.charged_bytes)}, refunded ${bytes(n.sender_limiter.refunded_bytes)}. Reader charges do not prove delivery.` : "Sender limiter measurements: unknown; Coordinator rate target does not prove Sender enforcement."));
    $("network-details").replaceChildren(body);
    if (n?.sender_limiter) {
      const names = new Map(state.snapshot.files.map((f) => [f.task_id, f.name]));
      const limiters = [["Sender global", n.sender_limiter], ...Object.entries(n.sender_task_limiters || {}).map(([id,l]) => [names.get(id) || id,l])];
      $("network-details").append(table(["Payload reader", "Configured cap", "Actual waits", "Wait ms", "Charged / refunded"], limiters.map(([id,l]) => [id,`${bytes(l.rate_bytes_per_second)}/s`,l.waited_requests,metric(l.wait_nanoseconds/1e6,1),`${bytes(l.charged_bytes)} / ${bytes(l.refunded_bytes)}`])));
    }
  }
  function renderComparisons() {
    const body = document.createDocumentFragment();
    features.jobs.slice(0, 5).forEach((j) => {
      const card = element("article", "comparison-card"); card.append(element("h3", "", `${j.request?.scenario || "实验"} · ${j.state} · ${j.id}`));
      card.append(table(["模式", "完成 / 计划", "失败 / 超时 / 中止", "有效吞吐 Mbit/s", "测量分母"], (j.summaries || []).map((s) => { const m = s.metrics?.verified_throughput_mbps; return [s.mode, `${s.completion_numerator} / ${s.completion_denominator}`, `${s.failed} / ${s.timed_out} / ${s.aborted + s.interrupted}`, m?.distribution?.median == null ? "未知" : metric(m.distribution.median), m ? `${m.measured_attempts} / ${m.total_planned_attempts}（${m.unavailable_attempts} 未知）` : "未知"]; })));
      const actions = element("div", "extension-tools");
      (j.summaries || []).forEach((s) => {
        const exposure = s.insufficient_exposure > 0 ? `\u6076\u610f\u6837\u672c\u66b4\u9732\u4e0d\u8db3 ${s.insufficient_exposure} \u6b21` : `${s.exposed_malicious_agents || 0} / ${s.expected_malicious_agents || 0} \u4e2a\u6076\u610f Agent \u5b9e\u9645\u83b7\u5206\u914d`;
        card.append(element("p", "extension-note", `${s.mode}: ${exposure}; \u5b8c\u6210\u4ec5\u8868\u793a\u6570\u636e\u4f20\u8f93\u901a\u8fc7\u9a8c\u8bc1\uff0c\u4e0d\u8868\u793a\u6076\u610f\u68c0\u6d4b\u5b9e\u9a8c\u901a\u8fc7\u3002`));
      });
      ["json", "csv", "md"].forEach((format) => { const a = element("a", "button secondary", `导出 ${format.toUpperCase()}`); a.href = `/api/comparisons/${encodeURIComponent(j.id)}/report?format=${format}`; a.download = `comparison-${j.id}.${format}`; actions.append(a); });
      if (["queued", "running"].includes(j.state)) { const b = element("button", "button danger", "取消实验"); b.type = "button"; b.disabled = features.pending; b.addEventListener("click", async () => { try { await featurePost(`/api/comparisons/${j.id}/cancel`, {}); await refreshFeatures(true); } catch {} }); actions.append(b); }
      card.append(actions, element("p", "extension-note", (j.limitations || []).join(" "))); body.append(card);
    }); $("comparison-list").replaceChildren(body); text("comparison-state", features.jobs.length ? "每个计划运行都计入分母；缺测值为未知。实验包含进程启动，不能代表跨 VM 性能或统计优势。" : "已配置真实本地进程实验；尚无任务。原 128 块性能观察仍未解决。");
  }
  function renderPreflight() {
    const p = features.preflight; text("preflight-state", `${p.status} · ${time(p.generated_at, true)}。这是当前时点预检，后续变更仍会重新验证。`);
    $("preflight-results").replaceChildren(table(["角色 / 检查", "结果", "原因", "空间需求 / 可用"], (p.checks || []).map((c) => [`${c.role} / ${c.id}${c.required ? " *" : ""}`, c.status, c.code, c.required_bytes == null ? "—" : `${bytes(c.required_bytes)} / ${bytes(c.available_bytes)}`])), table(["Agent", "身份 / 兼容", "实际路由", "原因"], (p.agents || []).map((a) => [a.id, `${a.authenticated ? "已认证" : "未知"} / ${a.compatible ? "兼容" : "未知"}`, a.route_status, a.reason])));
  }
  function renderHistory() {
    const list = features.versions; const current = list.find((v) => v.current === true);
    const rows = list.map((v) => { const action = element("button", "button secondary", v.current ? "当前版本" : "恢复此版本"); action.type = "button"; action.dataset.rollbackVersion = v.id; action.dataset.rollbackAllowed = String(!v.current && !v.expired && Boolean(current) && Number.isSafeInteger(current.generation)); action.disabled = action.dataset.rollbackAllowed !== "true" || features.pending; action.addEventListener("click", () => { if (action.dataset.rollbackAllowed !== "true") return; features.rollback = { task: features.historyTask, request: { version_id: v.id, expected_generation: current.generation, expected_current_hash: current.hash } }; text("rollback-description", `将恢复 ${v.file_version || v.id}，当前版本会保留；当前代际 ${current.generation} 与哈希必须仍然一致。活跃写入会拒绝操作。`); $("rollback-dialog").showModal(); }); return [v.current ? `当前 · ${v.generation}` : v.generation, v.file_version || v.id, `${v.source_kind}${v.restored_from ? ` ← ${v.restored_from}` : ""}`, bytes(v.size), String(v.hash || "未知").slice(0, 16), time(v.created_at, true), action]; });
    $("history-list").replaceChildren(rows.length ? table(["代际", "文件版本", "来源", "大小", "哈希前缀", "提交时间", "操作"], rows) : element("p", "extension-note", "尚无可验证的已提交版本。")); text("history-state", "已认证 Receiver 历史。版本回滚是本地文件版本变更；新批次完成仍需新的独立 Receiver 证明。");
  }

  function actionAllowed(target, action) {
    if (!target || state.pending || !state.online || !state.csrf || !Number.isSafeInteger(target.generation)) return false;
    if (target.state === "completed") return false;
    return target[`can_${action}`] === true;
  }

  function updateControls() {
    const batch = state.snapshot?.batch;
    ["pause", "resume", "cancel"].forEach((action) => { $(`batch-${action}`).disabled = !actionAllowed(batch, action); });
    if (batch) {
      const resumeText = batch.state === "cancelled" || batch.state === "cancelling" ? "恢复已取消任务" : batch.state === "failed" ? "恢复并重试" : "恢复全部";
      $("batch-resume").replaceChildren(element("span", "", "▷"), document.createTextNode(` ${resumeText}`));
    }
    document.querySelectorAll("[data-file-action]").forEach((button) => {
      const target = state.snapshot?.files.find((file) => file.task_id === button.dataset.taskId);
      button.disabled = !actionAllowed(target, button.dataset.fileAction);
    });
    $("copy-button").disabled = !state.snapshot;
    $("app-view").setAttribute("aria-busy", String(state.pending));
  }

  function isAttention(file) { return ["failed", "rejected", "cancelled", "cancelling"].includes(file.state) || (file.state === "completed" && (!currentEvidence() || !file.final_verified)) || (number(file.retries) ?? 0) > 0 || Boolean(file.retry_reason); }
  function matchesFilter(file) {
    return state.filter === "all" || (state.filter === "completed" && currentEvidence() && file.final_verified === true) || (state.filter === "attention" && isAttention(file)) || (state.filter === "active" && !file.final_verified && ["running", "active", "in_progress", "draining", "pending"].includes(file.state));
  }
  function rowAction(file, action, icon, label) {
    const button = element("button", `row-button ${action}`, icon);
    button.type = "button";
    button.dataset.fileAction = action;
    button.dataset.focusAction = action;
    button.dataset.taskId = file.task_id;
    button.title = label;
    button.setAttribute("aria-label", `${label}：${file.name || file.task_id}`);
    button.disabled = !actionAllowed(file, action);
    button.addEventListener("click", () => requestControl(action, file.task_id));
    return button;
  }

  function renderFiles() {
    const files = state.snapshot.files;
    const focused = document.activeElement;
    const restoreFocus = $("file-list").contains(focused) && focused.dataset.focusAction ? { taskId: focused.dataset.taskId, action: focused.dataset.focusAction } : null;
    text("count-all", files.length);
    text("count-active", files.filter((file) => !file.final_verified && ["running", "active", "in_progress", "draining", "pending"].includes(file.state)).length);
    text("count-completed", currentEvidence() ? files.filter((file) => file.final_verified).length : "—");
    text("count-attention", files.filter(isAttention).length);
    const visible = files.filter((file) => matchesFilter(file) && String(file.name || "").toLocaleLowerCase().includes(state.search));
    const fragment = document.createDocumentFragment();
    visible.forEach((file) => {
      const row = element("tr");
      row.dataset.taskId = file.task_id;
      const nameCell = element("td");
      const body = element("div", "file-cell");
      const evidenceCurrent = currentEvidence();
      const fileVerified = evidenceCurrent && file.final_verified === true;
      const historicalCompletion = file.state === "completed" && !fileVerified;
      body.append(element("span", "file-icon", fileVerified ? "✓" : "▤"));
      const details = element("div", "file-details");
      details.append(element("div", "file-name", file.name || "未命名文件"));
      const p = evidenceCurrent && !historicalCompletion ? progress(file.progress, fileVerified) : null;
      const meta = element("div", "file-meta");
      meta.append(element("span", "", `${bytes(file.verified_bytes)} / ${bytes(file.total_bytes)}${p === null ? " · 最近记录" : ""}`), element("span", "", p === null ? "待核验" : `${p.toLocaleString("zh-CN", { maximumFractionDigits: 1 })}%`));
      const bar = element("progress", fileVerified ? "complete" : "");
      bar.max = 100;
      if (p !== null) bar.value = p;
      bar.setAttribute("aria-label", `${file.name || "文件"}已验证进度`);
      details.append(meta, bar, element("div", "file-meta", `${integer(file.completed_chunks)} / ${integer(file.total_chunks)} 块${p === null ? "最近记录" : "已验证"}`));
      body.append(details);
      nameCell.append(body);
      const statusCell = element("td");
      statusCell.append(badge(historicalCompletion ? "verification_pending" : file.state));
      const speedCell = element("td", "speed-cell", rate(file.throughput_mbps));
      speedCell.append(element("span", "speed-unit", "Mbit/s"));
      const retryCell = element("td");
      retryCell.append(element("span", `retry-number${file.retries > 0 ? " has-retries" : ""}`, `${integer(file.retries)} 次`));
      if (file.retry_reason) retryCell.append(element("span", "retry-reason", file.retry_reason));
      const actionsCell = element("td");
      const actions = element("div", "file-actions");
      const resumeLabel = ["cancelled", "cancelling"].includes(file.state) ? "恢复已取消任务" : file.state === "failed" ? "恢复并重试" : "恢复文件";
      actions.append(rowAction(file, "pause", "Ⅱ", "暂停文件"), rowAction(file, "resume", "▷", resumeLabel), rowAction(file, "cancel", "■", "取消文件"));
      const inspect = element("button", "row-button events", "⋯");
      inspect.type = "button";
      inspect.dataset.taskId = file.task_id;
      inspect.dataset.focusAction = "events";
      inspect.title = "查看文件事件";
      inspect.setAttribute("aria-label", `查看事件：${file.name || file.task_id}`);
      inspect.addEventListener("click", () => { state.eventTask = file.task_id; state.eventLimit = 40; renderEvents(); $("events").scrollIntoView({ behavior: "smooth", block: "start" }); });
      actions.append(inspect);
      actionsCell.append(actions);
      row.append(nameCell, statusCell, speedCell, retryCell, actionsCell);
      fragment.append(row);
    });
    $("file-list").replaceChildren(fragment);
    if (restoreFocus) {
      const button = Array.from($("file-list").querySelectorAll("[data-focus-action]")).find((item) => item.dataset.taskId === restoreFocus.taskId && item.dataset.focusAction === restoreFocus.action);
      if (button && !button.disabled) button.focus({ preventScroll: true });
    }
    $("file-empty").hidden = visible.length > 0;
    text("file-visible-label", `显示 ${visible.length} / ${files.length} 个文件`);
  }

  function renderAgents() {
    const fragment = document.createDocumentFragment();
    state.snapshot.agents.forEach((agent) => {
      const card = element("article", "agent-card");
      const top = element("div", "agent-top");
      const identity = element("div");
      identity.append(element("div", "agent-name", agent.id || "未命名 Agent"), element("div", "agent-subtitle", `${agent.registered ? "已注册" : "未注册"} · ${agent.revoked ? "访问已撤销" : "访问未撤销"}`));
      top.append(element("span", "agent-avatar", "⌘"), identity, badge(agent.revoked ? "revoked" : agent.state));
      const capacity = element("div", "agent-capacity");
      const bar = element("progress");
      bar.max = Math.max(1, number(agent.capacity) ?? 1);
      bar.value = Math.max(0, number(agent.in_flight) ?? 0);
      bar.setAttribute("aria-label", `${agent.id || "Agent"}在途工作占容量`);
      capacity.append(bar, element("span", "", `${integer(agent.in_flight)} / ${integer(agent.capacity)} 在途`));
      const stats = element("div", "agent-stats");
      const trust = number(agent.security_trust);
      const reliability = number(agent.operational_reliability);
      [["安全信任", trust === null ? "—" : trust.toFixed(2)], ["运行可靠性", reliability === null ? "—" : reliability.toFixed(2)], ["完成 / 超时", `${integer(agent.completed)} / ${integer(agent.timeouts)}`]].forEach(([label, value]) => { const item = element("span", "", label); item.append(element("strong", "", value)); stats.append(item); });
      card.append(top, capacity, stats);
      if (agent.state === "incompatible") card.append(element("p", "retry-reason", "此 Agent 尚不支持任务去重确认，升级后才能参与可暂停的传输任务。"));
      fragment.append(card);
    });
    $("agent-list").replaceChildren(fragment);
    $("agent-empty").hidden = state.snapshot.agents.length > 0;
  }

  function renderEvents() {
    const names = new Map(state.snapshot.files.map((file) => [file.task_id, file.name]));
    const events = state.snapshot.events.filter((event) => (!state.eventTask || event.task_id === state.eventTask) && [event.type, event.reason, event.status, event.agent_id, names.get(event.task_id)].join(" ").toLocaleLowerCase().includes(state.eventSearch)).slice().sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));
    const visible = events.slice(0, state.eventLimit);
    const fragment = document.createDocumentFragment();
    visible.forEach((event) => {
      const item = element("article", "event-item");
      const terms = [event.type, event.status, event.reason].join(" ").toLowerCase();
      const severity = /fail|error|reject/.test(terms) ? "error" : /complete|verified|success/.test(terms) ? "complete" : /timeout|retry|cancel|drain/.test(terms) ? "warning" : "";
      const detail = element("div");
      const title = eventLabels[event.type] || event.type || "任务事件";
      detail.append(element("div", "event-title", `${title}${event.status && event.status !== "unknown" ? ` · ${stateLabel(event.status)}` : ""}`));
      if (event.reason) detail.append(element("p", "event-reason", event.reason));
      const context = element("div", "event-context");
      if (event.task_id) context.append(element("span", "", names.get(event.task_id) || event.task_id));
      if (event.agent_id) context.append(element("span", "", event.agent_id));
      if (event.task_id && Number.isInteger(event.chunk_index) && event.chunk_index >= 0) context.append(element("span", "", `块 #${event.chunk_index}`));
      if (context.childNodes.length) detail.append(context);
      const timestamp = element("time", "event-time", time(event.timestamp));
      if (event.timestamp) { timestamp.dateTime = event.timestamp; timestamp.title = time(event.timestamp, true); }
      item.append(element("span", `event-dot ${severity}`), detail, timestamp);
      fragment.append(item);
    });
    $("event-list").replaceChildren(fragment);
    $("event-empty").hidden = visible.length > 0;
    $("clear-event-filter").hidden = !state.eventTask;
    text("event-total", `${events.length} EVENTS`);
    $("more-events").hidden = events.length <= state.eventLimit;
  }

  function findTarget(taskId) { return taskId ? state.snapshot?.files.find((file) => file.task_id === taskId) : state.snapshot?.batch; }
  function requestControl(action, taskId = "") {
    const target = findTarget(taskId);
    if (!actionAllowed(target, action)) return;
    if (action === "cancel") {
      state.cancelTarget = taskId;
      text("cancel-title", taskId ? `取消“${target.name || "此文件"}”？` : "取消整个传输批次？");
      text("cancel-description", "停止分派新工作，并等待在途工作结束。已验证进度与恢复记录会保留，需显式恢复后才能继续。");
      $("cancel-dialog").returnValue = "";
      $("cancel-dialog").showModal();
      return;
    }
    void control(action, taskId);
  }

  async function control(action, taskId) {
    const target = findTarget(taskId);
    if (!actionAllowed(target, action)) { feedback("任务状态已经改变。请查看最新状态后再操作。", "warning"); return; }
    const body = { action, generation: target.generation };
    if (taskId) body.task_id = taskId;
    state.pending = true;
    updateControls();
    const name = taskId ? target.name || "此文件" : "整个批次";
    try {
      await request("/api/control", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf }, body: JSON.stringify(body) });
      const message = { pause: `已提交暂停：${name}。等待在途工作结束后进入暂停状态。`, resume: `已提交恢复：${name}。请以最新任务状态为准。`, cancel: `已提交取消：${name}。已验证进度保留，需显式恢复后继续。` }[action];
      feedback(message);
      await refresh(true);
    } catch (error) { if (error.stale) return;
      if (error.status === 401 || error.status === 403) showLogin("控制请求的访问校验失败，请重新登录。", true);
      const message = error.name === "AbortError" ? "控制请求超时。操作可能已被接收，请刷新确认当前状态。" : error.status === 409 ? `状态已发生变化，请依据最新状态重试。${error.message}` : error.message || "控制请求未完成，请刷新确认状态。";
      feedback(message, "error");
      notify(message, true);
      if (error.status !== 401 && error.status !== 403) await refresh(true);
    } finally { state.pending = false; updateControls(); }
  }

  function statusSummary() {
    const snapshot = state.snapshot;
    const pick = (source, fields) => Object.fromEntries(fields.filter((key) => source[key] !== undefined).map((key) => [key, source[key]]));
    return { generated_at: snapshot.generated_at, authenticated: snapshot.authenticated === true && state.online, connection_state: state.online ? snapshot.connection_state : "disconnected", batch: pick(snapshot.batch, ["id", "state", "desired", "in_flight", "completed_files", "total_files", "verified_bytes", "total_bytes", "progress", "throughput_mbps"]), files: snapshot.files.map((file) => pick(file, ["name", "state", "desired", "completed_chunks", "total_chunks", "verified_bytes", "total_bytes", "throughput_mbps", "retries", "retry_reason", "final_verified"])), agents: snapshot.agents.map((agent) => pick(agent, ["id", "state", "registered", "revoked", "in_flight", "capacity", "completed", "timeouts"])) };
  }

  $("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.loginPending) return;
    const token = $("console-token").value.trim();
    if (!token) return;
    state.loginPending = true;
    ++state.authEpoch;
    ++state.statusSequence;
    state.refreshing = false;
    $("login-button").disabled = true;
    text("login-message", "正在验证访问令牌…");
    $("login-message").className = "login-message";
    try {
      const session = await request("/api/session", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) });
      $("console-token").value = "";
      state.csrf = typeof session.csrf_token === "string" ? session.csrf_token : "";
      await refresh(true);
    } catch (error) { if (error.stale) return; showLogin(error.name === "AbortError" ? "连接超时，请重试。" : error.status === 401 ? "访问令牌不正确，请检查后重试。" : error.message || "暂时无法建立访问会话。", true); }
    finally { state.loginPending = false; $("login-button").disabled = false; }
  });
  $("refresh-button").addEventListener("click", () => { void refresh(true); });
  $("replay-refresh").addEventListener("click", async () => { clearReplay(); replay.previous = []; await loadReplays(); if ($("replay-run").value) await loadReplayPage(); });
  $("replay-run").addEventListener("change", () => { $("replay-task").value = ""; $("replay-kind").value = ""; replay.previous = []; void loadReplayPage(); });
  ["replay-task", "replay-kind"].forEach((id) => $(id).addEventListener("change", () => { replay.previous = []; void loadReplayPage(0, true); }));
  $("replay-next").addEventListener("click", () => { if (replay.page?.next_cursor == null) return; replay.previous.push(replay.cursor); void loadReplayPage(replay.page.next_cursor, true); });
  $("replay-prev").addEventListener("click", () => { if (!replay.previous.length) return; void loadReplayPage(replay.previous.pop(), true); });
  $("replay-position").addEventListener("input", (e) => { stopReplay(); replay.selected = Number(e.target.value); renderReplay(); });
  $("replay-play").addEventListener("click", () => { if (replay.timer !== null) { stopReplay(); return; } if (!replay.page?.events.length) return; if (replay.selected >= replay.page.events.length - 1) replay.selected = 0; text("replay-play", "暂停播放"); replay.timer = window.setInterval(() => { if (!replay.page || replay.selected >= replay.page.events.length - 1) { stopReplay(); return; } replay.selected++; renderReplay(); }, 500); });
  $("decision-agent").addEventListener("change", (e) => { features.historyAgent = e.target.value; if (state.snapshot) renderDecisions(); });
  $("preflight-run").addEventListener("click", async () => { try { text("preflight-state", "正在执行角色探测与空间检查…"); features.preflight = await featurePost("/api/preflight", {}); if (features.preflight) renderPreflight(); } catch {} });
  $("comparison-form").addEventListener("submit", async (e) => { e.preventDefault(); try { await featurePost("/api/comparisons", { scenario: $("comparison-scenario").value, seed: Number($("comparison-seed").value), repetitions: Number($("comparison-repetitions").value) }); await refreshFeatures(true); } catch {} });
  $("history-task").addEventListener("change", () => { features.versions = []; features.historyTask = ""; $("history-list").replaceChildren(); updateFeatureControls(); });
  $("history-load").addEventListener("click", async () => { try { features.historyTask = $("history-task").value; const v = await request(`/api/history/${encodeURIComponent(features.historyTask)}`); features.versions = Array.isArray(v) ? v : v.versions || []; renderHistory(); } catch (e) { if (e.stale) return; text("history-state", `版本历史不可用：${e.message}`); } });
  $("rollback-dialog").addEventListener("close", async () => { const target = features.rollback; features.rollback = null; if ($("rollback-dialog").returnValue !== "confirm" || !target) return; try { await featurePost(`/api/history/${encodeURIComponent(target.task)}/rollback`, target.request); const v = await request(`/api/history/${encodeURIComponent(target.task)}`); features.versions = Array.isArray(v) ? v : v.versions || []; renderHistory(); await refresh(true); } catch (e) { if (e.stale) return; text("history-state", `回滚未完成：${e.message}。请重新加载当前代际后再操作。`); } });
  ["pause", "resume", "cancel"].forEach((action) => { $(`batch-${action}`).addEventListener("click", () => requestControl(action)); });
  $("cancel-dialog").addEventListener("close", () => { if ($("cancel-dialog").returnValue === "confirm" && state.cancelTarget !== null) void control("cancel", state.cancelTarget); state.cancelTarget = null; });
  document.querySelectorAll("[data-filter]").forEach((button) => { button.addEventListener("click", () => { state.filter = button.dataset.filter; document.querySelectorAll("[data-filter]").forEach((item) => { const selected = item === button; item.classList.toggle("active", selected); item.setAttribute("aria-pressed", String(selected)); }); if (state.snapshot) renderFiles(); }); });
  $("file-search").addEventListener("input", (event) => { state.search = event.target.value.trim().toLocaleLowerCase(); if (state.snapshot) renderFiles(); });
  $("event-search").addEventListener("input", (event) => { state.eventSearch = event.target.value.trim().toLocaleLowerCase(); state.eventLimit = 40; if (state.snapshot) renderEvents(); });
  $("clear-event-filter").addEventListener("click", () => { state.eventTask = ""; if (state.snapshot) renderEvents(); });
  $("more-events").addEventListener("click", () => { state.eventLimit += 40; if (state.snapshot) renderEvents(); });
  $("copy-button").addEventListener("click", async () => {
    if (!state.snapshot) return;
    const summary = JSON.stringify(statusSummary(), null, 2);
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(summary);
      notify("状态摘要已复制，未包含访问令牌或密钥。");
    } catch {
      const input = element("textarea");
      input.value = summary;
      input.setAttribute("readonly", "");
      input.setAttribute("aria-label", "可复制的安全状态摘要");
      document.body.append(input);
      input.select();
      try { if (!document.execCommand("copy")) throw new Error("copy unavailable"); notify("状态摘要已复制，未包含访问令牌或密钥。"); }
      catch { notify("浏览器未允许复制。请使用支持剪贴板的本机浏览器。", true); }
      finally { input.remove(); }
    }
  });
  document.querySelectorAll(".nav-link").forEach((link) => { link.addEventListener("click", () => { document.querySelectorAll(".nav-link").forEach((item) => item.classList.toggle("active", item === link)); }); });
  document.addEventListener("keydown", (event) => {
    if ($("app-view").hidden || ["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName) || $("cancel-dialog").open) return;
    if (event.key === "/") { event.preventDefault(); $("file-search").focus(); }
    else if (event.key.toLowerCase() === "r" && !event.ctrlKey && !event.metaKey && !event.altKey) void refresh(true);
  });
  window.setInterval(() => { if (!$("app-view").hidden && !document.hidden && !state.loginPending) void refresh(); }, 2000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("app-view").hidden) void refresh(); });
  void refresh();
})();
