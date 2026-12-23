import { loadCatalog, loadSiteConfig } from "/session-public-replay.js";
const $ = (id) => document.getElementById(id);
function node(tag, cls, value) { const result = document.createElement(tag); if (cls) result.className = cls; if (value !== undefined) result.textContent = value; return result; }
function recordingPreview() {
  // Structural thumbnail only: it carries no invented result or traffic data.
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  svg.classList.add("recording-preview"); svg.setAttribute("viewBox", "0 0 280 58"); svg.setAttribute("aria-hidden", "true");
  const add = (tag, values) => { const item = document.createElementNS(ns, tag); for (const [key, value] of Object.entries(values)) item.setAttribute(key, String(value)); svg.append(item); };
  const agents = [8, 22, 36, 50], receivers = [12, 29, 46];
  for (const y of agents) add("line", { x1: 20, y1: 29, x2: 116, y2: y, class: "preview-link" });
  for (const y of agents) for (const to of receivers) add("line", { x1: 124, y1: y, x2: 258, y2: to, class: "preview-link" });
  add("circle", { cx: 16, cy: 29, r: 6, class: "preview-node" });
  for (const y of agents) add("circle", { cx: 120, cy: y, r: 4, class: "preview-node" });
  for (const y of receivers) add("rect", { x: 258, y: y - 5, width: 10, height: 10, rx: 2, class: "preview-node" });
  return svg;
}
const theme = $("theme-choice");
const systemTheme = matchMedia("(prefers-color-scheme: dark)");
function applyTheme() { document.documentElement.dataset.theme = theme.value === "system" ? (systemTheme.matches ? "dark" : "light") : theme.value; }
theme.addEventListener("change", applyTheme); systemTheme.addEventListener("change", applyTheme); applyTheme();
try {
  const [catalog, config] = await Promise.all([loadCatalog(), loadSiteConfig()]);
  for (const name of ["report", "source"]) { const link = $(`${name}-link`), value = config[`${name}_url`]; if (value) { link.href = value; link.hidden = false; } }
  const entries = [...catalog.scenarios].sort((a, b) => (a.order ?? 4) - (b.order ?? 4) || a.id.localeCompare(b.id));
  for (const entry of entries) {
    const link = node("a", "recording-card"); link.href = `/replay.html?scenario=${encodeURIComponent(entry.id)}`;
    const heading = node("div", "recording-card-heading"); heading.append(node("p", "recording-date mono", entry.date));
    if (entry.kind === "debugging-case") heading.append(node("span", "recording-kind", "Debugging case"));
    link.dataset.recordingKind = entry.kind || "demo"; link.dataset.recordingOrder = String(entry.order ?? 4);
    link.append(heading, recordingPreview(), node("h2", "", entry.title), node("p", "recording-description", entry.description));
    const metadata = node("div", "recording-metadata");
    for (const receiver of entry.receivers) metadata.append(node("span", "", `${receiver.id} · ${receiver.os === "not_recorded" ? "OS not recorded" : receiver.os}`));
    const result = `${entry.verified}/${entry.total} verified${entry.result === "receiver_unreachable" ? " · r3 unreachable" : entry.result === "storage_limit" ? " · storage limit case" : entry.result === "recorded_failure" ? " · recorded failure" : ""}`;
    link.append(metadata, node("strong", "recording-result", result), node("span", "recording-open", "Open recording →"));
    $("recording-list").append(link);
  }
  $("catalog-status").textContent = catalog.scenarios.length ? `${catalog.scenarios.length} recorded sessions` : "No recordings are published.";
  window.transferReplayCatalogMetrics = () => ({ ready: true, recordings: catalog.scenarios.length, order: entries.map((entry) => entry.id), interactive_ms: performance.now() });
} catch (error) { $("catalog-status").textContent = "The recording index could not be verified. Try again later."; $("catalog-status").setAttribute("role", "alert"); }
