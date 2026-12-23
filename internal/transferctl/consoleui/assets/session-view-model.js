// Pure session presentation helpers. No DOM, network, credential, or source mutations.
const list = (value) => Array.isArray(value) ? value : [];
const finite = (value) => typeof value === "number" && Number.isFinite(value);
const num = (value) => finite(value) ? value : 0;
const integer = (value) => finite(value) ? value.toLocaleString("en-US", { maximumFractionDigits: 0 }) : "—";
const trust = (value) => finite(value) ? value.toFixed(2) : "not recorded";
const stamp = (value) => {
  if (typeof value === "number") return Number.isFinite(value) && Number.isFinite(new Date(value).getTime()) ? value : null;
  if (typeof value !== "string" || !value || value.startsWith("0001-")) return null;
  const n = Date.parse(value); return Number.isFinite(n) ? n : null;
};
const clock = (value, full = false) => {
  const n = stamp(value); if (n === null) return "—";
  const iso = new Date(n).toISOString(), separator = iso.indexOf("T"), time = iso.slice(separator + 1, separator + 13);
  return full ? `${iso.slice(0, separator)} ${time} UTC` : time;
};
const elapsed = (value) => !finite(value) || value < 0 ? "—" : value < 1000 ? `${Math.round(value)} ms` : `${(value / 1000).toFixed(1)} s`;
const bytes = (value) => !finite(value) || value < 0 ? "—" : value >= 1048576 ? `${(value / 1048576).toFixed(1)} MiB` : `${(value / 1024).toFixed(1)} KiB`;
const shortID = (value) => typeof value === "string" && value ? value.length > 8 ? `${value.slice(0, 8)}…` : value : "—";
const reasonText = (value) => !value || value === "unknown" ? "not recorded" : String(value);
const outcome = (value) => {
  const key = typeof value === "string" ? value : value?.type === "timeout" ? "timeout" : value?.status || value?.type || "unrouted";
  return key.startsWith("rejected") ? "rejected" : key.startsWith("failed") ? "failed" : ["completed", "timeout", "stale", "unrouted"].includes(key) ? key : "unrouted";
};
const publicEvent = (event) => Object.fromEntries(["sequence", "timestamp", "lane_id", "agent_id", "chunk_index", "attempt", "type", "status", "reason", "duration_ms", "expired"].filter((key) => Object.hasOwn(event, key)).map((key) => [key, event[key]]));
function overviewTotals(data) {
  const lanes = list(data.lanes), agents = list(data.agents);
  const sum = (key) => lanes.every((lane) => finite(lane[key])) ? lanes.reduce((n, lane) => n + lane[key], 0) : null;
  return { verified: lanes.filter((x) => x.verified === true && x.state === "verified").length, receivers: lanes.length,
    completed: sum("completed"), total: sum("total"), rejected: sum("rejected"), failed: sum("failed"),
    quarantined: agents.filter((x) => x.state === "quarantined").length,
    duration: stamp(data.started_at) !== null && (stamp(data.ended_at) ?? stamp(data.observed_at)) !== null ? Math.max(0, (stamp(data.ended_at) ?? stamp(data.observed_at)) - stamp(data.started_at)) : null };
}
// Failed results are recorded upload outcomes, not terminal failed chunks.
// A future result establishes that this field was recorded, never its count
// before the cursor. The authoritative end-state chunk counts stay separate.
function recordedFailedResults(snapshot, cursor) {
  const failed = list(snapshot?.events).filter((event) => event.type === "result" && event.status === "failed");
  const known = failed.length > 0 || list(snapshot?.lanes).some((lane) => finite(lane.failed));
  const time = stamp(cursor);
  if (!known || time === null || failed.some((event) => stamp(event.timestamp) === null)) return null;
  return failed.filter((event) => stamp(event.timestamp) <= time).length;
}
function failedSummary(snapshot, projection) {
  if (projection?.at_end === false) {
    const count = recordedFailedResults(snapshot, projection.cursor);
    return finite(count) ? `${integer(count)} failed upload${count === 1 ? "" : "s"}` : "Failed uploads: not recorded";
  }
  const count = list(snapshot?.lanes).length ? overviewTotals(snapshot).failed : null;
  return finite(count) ? `${integer(count)} failed chunk${count === 1 ? "" : "s"}` : "Failed chunks: not recorded";
}
function filterEvents(index, filters) {
  const q = (filters.q || "").trim().toLowerCase(), chunk = filters.chunk === "" ? null : Number(filters.chunk);
  return index.filter(({ event, search, time }) => (!filters.lane || event.lane_id === filters.lane) && (!filters.agent || event.agent_id === filters.agent) &&
    (chunk === null || event.chunk_index === chunk) && (!filters.type || event.type === filters.type) && (!filters.reason || event.reason === filters.reason) &&
    (!q || search.includes(q)) && (filters.first === null || time !== null && time >= filters.first) && (filters.last === null || time !== null && time < filters.last)).map((x) => x.event);
}
function virtualWindow(count, scrollTop, height, rowHeight = 32, overscan = 8) {
  const start = Math.max(0, Math.floor(Math.max(0, scrollTop) / rowHeight) - overscan);
  const end = Math.min(count, start + Math.ceil(Math.max(height, rowHeight) / rowHeight) + overscan * 2);
  return { start: Math.min(start, count), end, before: Math.min(start, count) * rowHeight, after: Math.max(0, count - end) * rowHeight };
}
function recordedAt(history, time) {
  let found = null;
  for (const point of history) {
    const t = stamp(point.timestamp); if (t === null || t > time) continue;
    if (found === null || t >= stamp(found.timestamp)) found = point;
  }
  return found;
}
function filterURL(base, view, filters) {
  const url = new URL(base);
  ["view", "lane", "agent", "chunk", "type", "reason", "q", "from", "to"].forEach((key) => url.searchParams.delete(key));
  if (view !== "overview") url.searchParams.set("view", view);
  for (const key of ["lane", "agent", "chunk", "type", "reason", "q"]) if (filters[key] !== "") url.searchParams.set(key, filters[key]);
  const first = stamp(filters.first), last = stamp(filters.last);
  const valid = (filters.first === null || filters.first === undefined || first !== null) && (filters.last === null || filters.last === undefined || last !== null) && (first === null || last === null || first < last);
  if (valid && first !== null) url.searchParams.set("from", String(first));
  if (valid && last !== null) url.searchParams.set("to", String(last));
  return url.toString();
}

function buildEventIndex(events) {
  return list(events).map((event) => ({ event, time: stamp(event.timestamp), search: [event.sequence, event.timestamp, event.lane_id, event.agent_id, event.chunk_index, event.attempt, event.type, event.status, event.reason].join(" ").toLowerCase() }));
}
function secondTicks(first, last, target = 6) {
  if (!finite(first) || !finite(last) || stamp(first) === null || stamp(last) === null || last <= first) return [];
  const wanted = (last - first) / (finite(target) ? Math.max(1, Math.min(20, Math.floor(target))) : 6), steps = [1000, 2000, 5000, 10000, 15000, 30000, 60000, 120000, 300000, 600000, 1800000, 3600000];
  const step = steps.find((value) => value >= wanted) || Math.ceil(wanted / 3600000) * 3600000, ticks = [];
  for (let time = Math.ceil(first / step) * step; time <= last; time += step) ticks.push(time);
  return ticks;
}
function diagnosticGroups(diagnostics, events, markers = []) {
  // Presentation only: retain every rule hit and its original evidence anchor.
  // The server's rule decisions, messages, classifications and counts are never changed.
  const sourceEvents = list(events), bySequence = new Map(sourceEvents.map((event) => [event.sequence, event])), groups = new Map();
  const expiries = sourceEvents.filter((event) => event.expired === true && stamp(event.timestamp) !== null);
  const receiverEvents = [...sourceEvents, ...list(markers)].filter((event) => stamp(event.timestamp) !== null &&
    (event.reason === "receiver_unreachable" || event.type === "receiver_lane_paused" || event.type === "receiver_lane_resumed" || event.type === "receiver_lane_final"));
  for (const item of list(diagnostics)) {
    let first = null, last = null;
    if (item.code === "concentrated_expiry") {
      if (item.agent_id) {
        const times = expiries.filter((event) => event.agent_id === item.agent_id).map((event) => stamp(event.timestamp));
        if (times.length) { first = Math.min(...times); last = Math.max(...times) + 1; }
      } else {
        first = stamp(bySequence.get(item.sequence)?.timestamp);
        if (first !== null) last = first + 10001; // The existing rule includes an expiry exactly ten seconds later.
      }
    }
    const lanes = new Set(list(item.lane_ids)), applies = (event) => !lanes.size || lanes.has(event.lane_id);
    const relevant = receiverEvents.filter(applies), current = new Map();
    if (first !== null) for (const event of relevant) {
      const time = stamp(event.timestamp), prior = current.get(event.lane_id);
      if (time <= first && event.type.startsWith("receiver_lane_") && (!prior || time >= stamp(prior.timestamp))) current.set(event.lane_id, event);
    }
    const receiverContext = first !== null && (relevant.some((event) => {
      const time = stamp(event.timestamp); return time >= first && time < last &&
        (event.reason === "receiver_unreachable" || event.type === "receiver_lane_paused" || event.type === "receiver_lane_final" && event.status === "failed");
    }) || [...current.values()].some((event) => event.type === "receiver_lane_paused" || event.type === "receiver_lane_final" && event.status === "failed"));
    if (!groups.has(item.code)) groups.set(item.code, { code: item.code, count: 0, items: [] });
    const group = groups.get(item.code); group.count++; group.items.push({ ...item, evidence_first: first, evidence_last: last, receiver_context: receiverContext });
  }
  return [...groups.values()];
}
export { list, finite, num, integer, trust, stamp, clock, elapsed, bytes, shortID, reasonText, outcome, publicEvent, overviewTotals, recordedFailedResults, failedSummary, buildEventIndex, filterEvents, virtualWindow, recordedAt, filterURL, secondTicks, diagnosticGroups };
