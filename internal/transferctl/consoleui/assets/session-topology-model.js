// Read-only projections of recorded observations. No transfer or trust decision
// is calculated here. The explicit projector indexes one immutable API snapshot.
export const MAX_VISIBLE_SYMBOLS = 192;
export const SYMBOL_WINDOW_MS = 2200;
const array = (value) => Array.isArray(value) ? value : [];
const finite = (value) => typeof value === "number" && Number.isFinite(value);
export function eventTime(value) {
  if (typeof value !== "string" || value.startsWith("0001-")) return null;
  const time = Date.parse(value); return Number.isFinite(time) ? time : null;
}
export function sessionExtent(snapshot) {
  const times = [snapshot?.started_at, snapshot?.ended_at, ...array(snapshot?.events).map((event) => event.timestamp), ...array(snapshot?.markers).map((event) => event.timestamp), ...array(snapshot?.agents).flatMap((agent) => array(agent.history).map((point) => point.timestamp))].map(eventTime).filter((time) => time !== null);
  if (!times.length) return null;
  let first = Infinity, last = -Infinity;
  for (const time of times) { first = Math.min(first, time); last = Math.max(last, time); }
  return { first, last: Math.max(first + 1, last) };
}
export function defaultReplaySpeed(snapshot) {
  const extent = sessionExtent(snapshot);
  return extent && extent.last - extent.first > 20000 ? 4 : 1;
}
export function resultKind(event) {
  if (event.type === "timeout") return "timeout";
  if (event.type !== "result") return null;
  return ["completed", "rejected", "failed", "stale", "unrouted", "timeout"].includes(event.status) ? event.status : null;
}
function sample(eligible, limit = MAX_VISIBLE_SYMBOLS) {
  const bounded = Math.max(0, Math.min(MAX_VISIBLE_SYMBOLS, Math.floor(limit)));
  const events = eligible.length <= bounded ? eligible : Array.from({ length: bounded }, (_, index) => eligible[Math.floor(index * eligible.length / bounded)]);
  return { total: eligible.length, shown: events.length, events };
}
export function selectSymbols(events, cursor, limit = MAX_VISIBLE_SYMBOLS) {
  return sample(array(events).filter((event) => {
    const time = eventTime(event.timestamp);
    return resultKind(event) !== null && time !== null && time <= cursor && time > cursor - SYMBOL_WINDOW_MS && event.agent_id && event.lane_id;
  }), limit);
}
function upper(values, cursor) {
  let left = 0, right = values.length;
  while (left < right) { const middle = (left + right) >>> 1; if (values[middle].time <= cursor) left = middle + 1; else right = middle; }
  return left;
}
const latest = (values, cursor) => values[upper(values, cursor) - 1];
const categories = ["completed", "rejected", "failed", "timeout", "stale", "unrouted"];
// These are display-only projections. Recorded counts and trust remain unchanged.
export function flowEdgeWidth(completed, largestCompleted) {
  if (!finite(completed) || !finite(largestCompleted) || completed <= 0 || largestCompleted <= 0) return 1.5;
  return 1.5 + 4.5 * Math.sqrt(Math.min(completed, largestCompleted) / largestCompleted);
}
export function displayFlowWidth(width, scale, presentation, zoom = 1) {
  const base = finite(width) ? Math.max(1.5, width) : 1.5;
  const geometryScale = finite(scale) ? Math.max(1, scale) : 1;
  const zoomScale = finite(zoom) && zoom > 0 ? zoom : 1;
  return Math.max(presentation ? 2 / zoomScale : 1.5, base * geometryScale);
}
export function gaugeFraction(value) { return finite(value) ? Math.min(1, Math.max(0, value)) : null; }
const sorted = (values) => values.sort((a, b) => a.time - b.time || (a.sequence || 0) - (b.sequence || 0) || (a.order || 0) - (b.order || 0));
function emptyView() { return { cursor: null, at_end: true, lanes: [], agents: [], events: [], symbols: { total: 0, shown: 0, events: [] }, scope: "No timed observations recorded" }; }

export function createFlowProjector(snapshot) {
  const extent = sessionExtent(snapshot);
  if (!extent) return { extent, at: emptyView, symbols: () => ({ total: 0, shown: 0, events: [] }), animations: () => ({ total: 0, shown: 0, events: [] }), edges: () => [] };
  const timed = sorted(array(snapshot.events).map((event) => ({ time: eventTime(event.timestamp), sequence: event.sequence, event })).filter((item) => item.time !== null));
  const animations = [];
  const outcomes = timed.filter(({ event }) => resultKind(event) !== null && event.agent_id && event.lane_id);
  const laneIndex = new Map(array(snapshot.lanes).map((lane) => [lane.id, { original: lane, completed: [], rejected: [], requeue: [], states: [], seen: new Set() }]));
  const agentIndex = new Map(array(snapshot.agents).map((agent) => [agent.id, { original: agent, history: sorted(array(agent.history).map((point) => ({ time: eventTime(point.timestamp), sequence: point.sequence, point })).filter((item) => item.time !== null && finite(item.point.security_trust) && finite(item.point.operational_reliability))), states: [], reasons: [], evidence: new Map() }]));
  const edgeIndex = new Map(), assignments = new Map();
  for (const item of timed) {
    const event = item.event, lane = laneIndex.get(event.lane_id), agent = agentIndex.get(event.agent_id);
    const assignmentKey = event.lane_id && Number.isInteger(event.chunk_index) && Number.isInteger(event.attempt) && event.attempt > 0
      ? `${event.lane_id}\u0000${event.chunk_index}\u0000${event.attempt}` : null;
    if (event.type === "assignment" && assignmentKey && event.agent_id) {
      // Only an earlier exact lane/chunk/attempt assignment can attribute an
      // otherwise anonymous lease timeout. Ambiguous assignments stay unknown.
      const previous = assignments.get(assignmentKey);
      assignments.set(assignmentKey, previous === undefined || previous === event.agent_id ? event.agent_id : null);
    }
    if (lane) {
      if (!lane.states.length) lane.states.push({ ...item, state: "active", reason: "", verified: false });
      if (event.type === "assignment" && event.attempt > 1) lane.requeue.push(item);
      if (event.type === "result" && event.status === "completed" && Number.isInteger(event.chunk_index) && !lane.seen.has(event.chunk_index)) { lane.seen.add(event.chunk_index); lane.completed.push(item); }
      if (event.type === "result" && event.status === "rejected") lane.rejected.push(item);
      if (event.type === "receiver_lane_paused") lane.states.push({ ...item, state: "paused", reason: event.reason || "", verified: false });
      if (event.type === "receiver_lane_resumed") lane.states.push({ ...item, state: "active", reason: event.reason || "", verified: false });
      if (event.type === "receiver_lane_final") lane.states.push({ ...item, state: event.status || "not recorded", reason: event.reason || "", verified: event.status === "verified" });
    }
    if (agent) {
      if (["agent_state_transition", "quarantine", "agent_trust_snapshot"].includes(event.type)) {
        if (event.status) agent.states.push({ ...item, state: event.status, order: 1 });
        if (event.reason) agent.reasons.push({ ...item, reason: event.reason });
      }
      const evidence = event.type === "timeout" ? "timeout" : event.type === "result" && event.status !== "completed" ? event.reason || event.status : null;
      if (evidence) { if (!agent.evidence.has(evidence)) agent.evidence.set(evidence, []); agent.evidence.get(evidence).push(item); }
    }
    const kind = resultKind(event), edgeAgent = event.agent_id || (event.type === "timeout" && assignmentKey ? assignments.get(assignmentKey) : null);
    // An animation is a visual echo of this exact observation, never a new
    // result or a claim about network packet timing. Keep raw events intact.
    if (event.type === "assignment" && event.agent_id && event.lane_id)
      animations.push({ ...item, event: { ...event, animation_kind: "assignment" } });
    else if (kind && edgeAgent && event.lane_id)
      animations.push({ ...item, event: { ...event, agent_id: edgeAgent, animation_kind: kind } });
    if (kind && edgeAgent && event.lane_id) {
      const key = `${edgeAgent}\u0000${event.lane_id}`;
      if (!edgeIndex.has(key)) edgeIndex.set(key, { key, agent_id: edgeAgent, lane_id: event.lane_id, ...Object.fromEntries(categories.map((category) => [category, []])) });
      edgeIndex.get(key)[kind].push(item);
    }
  }
  for (const agent of agentIndex.values()) {
    for (const item of agent.history) if (["healthy", "deprioritized", "quarantined", "probation"].includes(item.point.state)) agent.states.push({ time: item.time, sequence: item.sequence, state: item.point.state, order: 2 });
    sorted(agent.states);
  }
  const clamp = (cursor) => finite(cursor) ? Math.max(extent.first, Math.min(cursor, extent.last)) : extent.last;
  const symbols = (cursor) => {
    const time = clamp(cursor), first = upper(outcomes, time - SYMBOL_WINDOW_MS), last = upper(outcomes, time);
    return sample(outcomes.slice(first, last).map((item) => item.event));
  };
  // Each rendered batch contains observations of one kind on one edge.
  // Keep per-group time indexes so high-density replay never scans all events
  // on every frame. No result counter or recorded event is changed.
  const animationGroups = new Map();
  for (const item of animations) {
    const key = `${item.event.agent_id}\0${item.event.lane_id}\0${item.event.animation_kind}`;
    if (!animationGroups.has(key)) animationGroups.set(key, []);
    animationGroups.get(key).push(item);
  }
  const animationSymbols = (cursor, window = SYMBOL_WINDOW_MS, limit = MAX_VISIBLE_SYMBOLS) => {
    const time = clamp(cursor), duration = finite(window) ? Math.max(1, window) : SYMBOL_WINDOW_MS;
    const first = upper(animations, time - duration), last = upper(animations, time);
    const total = last - first, count = Math.min(total, Math.max(0, Math.min(MAX_VISIBLE_SYMBOLS, Math.floor(limit))));
    if (!count) return { total, shown: 0, represented: 0, events: [] };
    if (total <= count) return { total, shown: total, represented: total,
      events: animations.slice(first, last).map(({ event }) => ({ ...event, animation_count: 1 })) };
    const groups = [...animationGroups.values()].map((items) => {
      const begin = upper(items, time - duration), finish = upper(items, time);
      return { items, begin, size: finish - begin, slots: 1 };
    }).filter((group) => group.size);
    // Very large arbitrary topologies may exceed the display capacity even
    // with one batch per group; disclose represented/total instead of hiding it.
    const selected = groups.length <= count ? groups : groups.filter((_, index) =>
      Math.floor(index * count / groups.length) !== Math.floor((index - 1) * count / groups.length)).slice(0, count);
    let slots = selected.length;
    while (slots < count) {
      let chosen = null;
      for (const group of selected) if (group.slots < group.size && (!chosen || group.size / group.slots > chosen.size / chosen.slots)) chosen = group;
      if (!chosen) break;
      chosen.slots++; slots++;
    }
    const events = [];
    for (const group of selected) for (let index = 0; index < group.slots; index++) {
      const from = Math.floor(index * group.size / group.slots), to = Math.floor((index + 1) * group.size / group.slots);
      events.push({ ...group.items[group.begin + from].event, animation_count: to - from });
    }
    return { total, shown: events.length, represented: events.reduce((sum, event) => sum + event.animation_count, 0), events };
  };
  const edges = (cursor) => {
    const time = clamp(cursor), rows = [];
    for (const edge of edgeIndex.values()) {
      const counts = Object.fromEntries(categories.map((kind) => [kind, upper(edge[kind], time)]));
      const total = categories.reduce((sum, kind) => sum + counts[kind], 0);
      if (total) rows.push({ key: edge.key, agent_id: edge.agent_id, lane_id: edge.lane_id, ...counts, total,
        attempt_only: counts.completed === 0 && counts.rejected === 0 });
    }
    const largestCompleted = rows.reduce((maximum, row) => Math.max(maximum, row.completed), 0);
    for (const row of rows) row.width = flowEdgeWidth(row.completed, largestCompleted);
    return rows;
  };
  const at = (cursor = Infinity) => {
    const time = clamp(cursor), atEnd = time >= extent.last;
    const lanes = [...laneIndex.values()].map((lane) => {
      const original = lane.original, state = latest(lane.states, time), completed = upper(lane.completed, time);
      const row = { id: original.id, os: original.os || "", os_detail: original.os_detail || "", total: finite(original.total) ? original.total : 0, completed, rejected: upper(lane.rejected, time), failed: null, pending: Math.max(0, (original.total || 0) - completed), requeue: upper(lane.requeue, time), state: state?.state || "not recorded", reason: state?.reason || "", verified: state?.verified || false, final_hash: "" };
      if (atEnd) for (const key of ["total", "completed", "rejected", "failed", "pending", "requeue", "state", "reason", "verified", "final_hash"]) row[key] = original[key] ?? (typeof row[key] === "number" ? 0 : row[key]);
      return row;
    });
    const agents = [...agentIndex.values()].map((agent) => {
      const original = agent.original, trust = latest(agent.history, time)?.point, state = latest(agent.states, time), reason = latest(agent.reasons, time);
      const evidence = Object.fromEntries([...agent.evidence].map(([kind, values]) => [kind, upper(values, time)]).filter(([, count]) => count));
      return { id: original.id, state: atEnd ? original.state || "not recorded" : state?.state || "not recorded", security_trust: trust?.security_trust ?? null, operational_reliability: trust?.operational_reliability ?? null, trust_observed_at: trust?.timestamp || "", trust_source: trust?.source || "", reason: reason?.reason || "", evidence: atEnd ? { ...(original.evidence || {}) } : evidence };
    });
    return { cursor: time, at_end: atEnd, lanes, agents, events: timed.slice(0, upper(timed, time)).map((item) => item.event), symbols: symbols(time), edges: edges(time), scope: atEnd ? "Latest authoritative snapshot" : "Recorded observations at cursor; failed chunk totals are not reconstructed" };
  };
  return { extent, at, symbols, animations: animationSymbols, edges };
}
export function topologyState(snapshot, cursor = Infinity) { return createFlowProjector(snapshot).at(cursor); }
export function buildFlowEdges(snapshot, cursor = Infinity) { return createFlowProjector(snapshot).edges(cursor); }
export function projectFlowLayout(agents, lanes, width, height, presentation = false) {
  const scale = presentation ? Math.max(1.25, Math.min(1.6, width / 1200, height / 500)) : 1;
  const count = Math.max(agents.length, lanes.length, 1), labelHeight = presentation ? 54 : 40;
  const top = 40 * scale, bottomMargin = 36 * scale + labelHeight + 8;
  height = Math.max(height, Math.max(0, count - 1) * 108 * scale + top + bottomMargin);
  // All columns have identical outer margins and spacing. External labels are
  // centered below nodes, so no opaque label masks a source/transfer path.
  const labelWidth = Math.max(64, Math.min(presentation ? 184 : 160, (width - 16) / 3));
  const margin = Math.min(width / 3, Math.max(labelWidth / 2 + 8, Math.min(112, width * .1))), nodes = [];
  const add = (kind, id, x, y) => nodes.push({ kind, id, x, y, radius: 18 * scale, ring_radius: 27 * scale,
    label_x: x, label_y: y + 36 * scale, label_align: "middle", label_width: labelWidth, label_height: labelHeight });
  const bottom = Math.max(top, height - bottomMargin), middle = (top + bottom) / 2;
  add("sender", "sender", margin, middle);
  const spread = (index, total) => total <= 1 ? middle : top + index / (total - 1) * (bottom - top);
  array(agents).forEach((agent, index) => add("agent", agent.id, width / 2, spread(index, agents.length)));
  array(lanes).forEach((lane, index) => add("receiver", lane.id, width - margin, spread(index, lanes.length)));
  return { width, height, scale, presentation, nodes };
}
export function symbolPosition(kind, progress) {
  const t = Math.max(0, Math.min(1, progress));
  if (kind === "rejected") return { fraction: t < .55 ? .86 * (1 - (1 - t / .55) ** 2) : .86 - .64 * (t - .55) / .45, opacity: t < .85 ? 1 : Math.max(0, (1 - t) / .15), scale: 1 };
  if (kind === "assignment") return { fraction: t, opacity: .65, scale: .85 };
  if (["timeout", "failed", "stale", "unrouted"].includes(kind)) return { fraction: Math.min(.48, t * .65), opacity: Math.max(0, 1 - Math.max(0, t - .5) * 2) };
  return { fraction: t, opacity: 1, scale: t > .88 ? Math.max(.12, (1 - t) / .12) : 1 };
}
