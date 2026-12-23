/* Local static replay acceptance. This script never launches a server or deploys. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { performance } = require("node:perf_hooks");

const required = (name) => { assert(process.env[name], `${name} is required`); return process.env[name]; };
const base = new URL(required("PUBLIC_REPLAY_URL"));
assert(["127.0.0.1", "localhost", "[::1]"].includes(base.hostname) && base.protocol === "http:" && !base.username && !base.password && !base.search && !base.hash, "Only the explicit local static server is allowed");
base.pathname = "/";
const site = path.resolve(required("PUBLIC_REPLAY_SITE")), output = path.resolve(required("PUBLIC_REPLAY_OUTPUT"));
assert(output !== site && !output.startsWith(site + path.sep), "Evidence must remain outside the public site");
assert(!fs.existsSync(output), "Preserve prior browser evidence; choose a fresh output directory");
fs.mkdirSync(output);
const oraclePath = path.resolve(required("PUBLIC_REPLAY_ORACLE"));
const oracle = JSON.parse(fs.readFileSync(oraclePath, "utf8"));
const playwright = require(required("TRANSFER_PLAYWRIGHT_PACKAGE"));
const origin = base.origin;
const digest = (value) => crypto.createHash("sha256").update(value).digest("hex");
const readJSON = (filename) => JSON.parse(fs.readFileSync(filename, "utf8"));
const utc = () => new Date().toISOString();
const result = { schema: "capstone-static-replay-browser-v1", started_utc: utc(), exit_code: 20,
  local_only: true, server_started: false, SSH: false, deployment: false, screenshots: [],
  accuracy: [], startup: [], views: [], responsive: [], negative_proofs: [], requests: [],
  mobile_layout: [], catalog_design: [],
  load_failures: [],
  page_errors: [], console_errors: [], expected_CSP_violations: [], expected_404_console_messages: [], external_requests: [],
  forbidden_requests: [], HTTP_errors: [], browser: null };

function inventory(root) {
  const files = {};
  function walk(directory) {
    for (const item of fs.readdirSync(directory, { withFileTypes: true })) {
      const filename = path.join(directory, item.name), info = fs.lstatSync(filename);
      assert(!info.isSymbolicLink(), "Public site contains a linked entry");
      if (info.isDirectory()) walk(filename);
      else { assert(info.isFile(), "Public site contains a non-regular entry"); const data = fs.readFileSync(filename); files[path.relative(root, filename).split(path.sep).join("/")] = { sha256: digest(data), bytes: data.length }; }
    }
  }
  walk(root); return files;
}
const before = inventory(site);
const catalog = readJSON(path.join(site, "data", "index.json"));
assert.equal(catalog.schema, "capstone-replay-index-v1");
assert.equal(catalog.scenarios.length, 4, "Four real local fixture recordings are required");
const fixtureRoot = path.join(__dirname, "../internal/transferctl/testdata/session");
const provenance = readJSON(path.join(fixtureRoot, "provenance.json"));
const fixtures = ["normal", "malicious", "blackhole", "before84"].map((name) => {
  const pin = provenance.fixtures.find((row) => row.id === name); assert(pin, `Missing pinned fixture ${name}`);
  const compressed = fs.readFileSync(path.join(fixtureRoot, name + ".events.jsonl.gz"));
  assert.equal(digest(compressed), pin.gzip_sha256);
  const events = zlib.gunzipSync(compressed); assert.equal(digest(events), pin.events_sha256); assert.equal(events.length, pin.events_bytes);
  const first = JSON.parse(events.toString("utf8").split("\n", 1)[0]);
  const id = new Date(first.timestamp).toISOString().slice(0, 19).replace(/[-:]/g, "") + "Z-" + pin.events_sha256.slice(0, 8);
  const entry = catalog.scenarios.find((row) => row.id === id); assert(entry, `Pinned ${name} recording is missing from catalog`);
  assert(oracle[name] && Array.isArray(oracle[name].lanes) && Array.isArray(oracle[name].agents), `Original SessionModel oracle is missing ${name}`);
  return { name, id, entry, original: oracle[name], snapshot: readJSON(path.join(site, "data", id, "snapshot.json")), source_sha256: pin.events_sha256 };
});
const lanes = (items) => items.map(({ id, state, completed, rejected, failed, pending, requeue, total }) => ({ id, state, completed, rejected, failed, pending, requeue, total })).sort((a, b) => a.id.localeCompare(b.id));
const agents = (items) => items.map(({ id, state }) => ({ id, state })).sort((a, b) => a.id.localeCompare(b.id));

async function waitUntil(page, predicate, label, timeout = 45000) {
  // Playwright's waitForFunction installs an eval-based polling helper. The
  // production CSP deliberately rejects it; evaluate the same predicate via
  // DevTools and keep the bounded polling loop in this test process instead.
  const deadline = performance.now() + timeout;
  try {
    do {
      if (await page.evaluate(predicate)) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    } while (performance.now() < deadline);
    throw new Error(`Predicate did not become true within ${timeout}ms`);
  } catch (error) { throw new Error(`${label}: ${error.message}`); }
}
async function frames(page) { await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))); }
async function overflow(page, label) {
  const size = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, width: document.documentElement.scrollWidth, body: document.body.scrollWidth }));
  if (size.width > size.viewport + 1 || size.body > size.viewport + 1) {
    const diagnostic = { label, ...size, utc: utc() };
    try {
      diagnostic.offending_elements = await page.evaluate(() => {
        const viewport = document.documentElement.clientWidth;
        return [...document.body.querySelectorAll("*")].filter((element) => {
          if (!element.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true })) return false;
          const box = element.getBoundingClientRect(); return box.width > 0 && (box.right > viewport + 1 || box.left < -1);
        }).map((element) => {
          const box = element.getBoundingClientRect(), css = getComputedStyle(element);
          return { tag: element.tagName, id: element.id, class: element.getAttribute("class"), text: element.textContent.slice(0, 180),
            left: box.left, right: box.right, width: box.width, min_width: css.minWidth, max_width: css.maxWidth, flex_wrap: css.flexWrap, overflow_wrap: css.overflowWrap };
        }).sort((a, b) => b.right - a.right).slice(0, 40);
      });
      const name = "overflow-" + label.replace(/[^a-z0-9_-]/gi, "-") + ".png";
      await page.screenshot({ path: path.join(output, name), fullPage: true, animations: "disabled" });
      const bytes = fs.readFileSync(path.join(output, name)); diagnostic.screenshot = { file: name, bytes: bytes.length, sha256: digest(bytes) };
    } catch (error) { diagnostic.capture_error = error.message; }
    (result.overflow_failures ||= []).push(diagnostic);
  }
  assert(size.width <= size.viewport + 1 && size.body <= size.viewport + 1, `${label}: horizontal page overflow ${JSON.stringify(size)}`);
  result.responsive.push({ label, ...size });
}
async function capture(page, name) {
  await page.mouse.move(12, 60); await page.evaluate(() => scrollTo(0, 0)); await frames(page);
  const filename = path.join(output, name); await page.screenshot({ path: filename, fullPage: true, animations: "disabled" });
  const data = fs.readFileSync(filename); result.screenshots.push({ file: name, bytes: data.length, sha256: digest(data), viewport: page.viewportSize() });
}
async function seekEnd(page) {
  await page.locator("#topology-time").evaluate((slider) => { slider.value = "1000"; slider.dispatchEvent(new Event("input", { bubbles: true })); });
  await waitUntil(page, () => window.transferSessionFlowMetrics?.().authoritative_at_end === true, "Replay end projection");
}
async function assertMobileLayout(page, fixture, label) {
  for (const position of [0, 500, 1000]) {
    await page.locator("#topology-time").evaluate((slider, value) => { slider.value = String(value); slider.dispatchEvent(new Event("input", { bubbles: true })); }, position);
    await frames(page); await page.mouse.move(2, 2); await page.keyboard.press("Escape");
    const measured = await page.evaluate(() => {
      const flow = window.transferSessionFlowMetrics(), stage = document.getElementById("topology-stage").getBoundingClientRect();
      const bounds = (element) => { const b = element.getBoundingClientRect(); return { left: b.left, right: b.right, top: b.top, bottom: b.bottom, width: b.width, height: b.height }; };
      const labels = [...document.querySelectorAll(".flow-node-label")].map((element) => ({ id: element.dataset.agentId || element.dataset.laneId || "sender", text: element.textContent, ...bounds(element) }));
      const overlaps = [];
      for (let a = 0; a < labels.length; a++) for (let b = a + 1; b < labels.length; b++) {
        if (Math.min(labels[a].right, labels[b].right) - Math.max(labels[a].left, labels[b].left) > .5 && Math.min(labels[a].bottom, labels[b].bottom) - Math.max(labels[a].top, labels[b].top) > .5) overlaps.push([labels[a].id, labels[b].id]);
      }
      const visibleNotes = [...document.querySelectorAll(".flow-edge-note")].filter((element) => element.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true })).map((element) => ({ text: element.textContent, ...bounds(element) }));
      return { renderer: flow.renderer, layout: flow.layout, labels, overlaps, visible_edge_labels: visibleNotes, stage: { left: stage.left, right: stage.right, top: stage.top, bottom: stage.bottom } };
    });
    assert.equal(measured.layout.compact, true, `${label}: compact flow layout missing`);
    const sender = measured.layout.nodes.find((node) => node.kind === "sender"), agentNodes = measured.layout.nodes.filter((node) => node.kind === "agent"), receiverNodes = measured.layout.nodes.filter((node) => node.kind === "receiver");
    assert.equal(agentNodes.length, 4); assert.equal(receiverNodes.length, 3); assert(agentNodes.every((node) => node.y > sender.y));
    assert.equal(new Set(agentNodes.map((node) => node.y)).size, 1); assert.equal(new Set(receiverNodes.map((node) => node.y)).size, 1);
    assert(receiverNodes.every((node) => node.y > agentNodes[0].y), `${label}: receivers are not below agents`);
    assert.equal(measured.labels.length, 8); assert.deepEqual(measured.overlaps, [], `${label}: node label bounding boxes intersect`);
    assert.equal(measured.visible_edge_labels.length, 0, `${label}: edge count labels are visible without interaction`);
    assert(measured.labels.every((box) => box.width > 0 && box.height > 0 && box.left >= measured.stage.left - 1 && box.right <= measured.stage.right + 1 && box.bottom <= measured.stage.bottom + 1), `${label}: labels are outside the compact flow`);
    await overflow(page, `${label}-position-${position}`);
    result.mobile_layout.push({ label, position, ...measured });
  }
  const cards = await page.locator(".receiver-row").evaluateAll((rows) => rows.map((row) => {
    const bounds = (element) => { const b = element.getBoundingClientRect(); return { left: b.left, right: b.right, width: b.width, height: b.height }; };
    return { id: row.dataset.laneId, state: row.dataset.state, display: getComputedStyle(row).display, ...bounds(row),
      state_visible: row.querySelector(".receiver-state").checkVisibility({ checkVisibilityCSS: true, checkOpacity: true }),
      cells: ["completed", "rejected", "failed"].map((kind) => { const cell = row.querySelector(`.receiver-${kind}`); return { kind, count: Number(cell.dataset.count), label: cell.dataset.label, visible: cell.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true }), text: cell.textContent, before: getComputedStyle(cell, "::before").content, ...bounds(cell) }; }) };
  }));
  const width = page.viewportSize().width;
  assert.equal(cards.length, 3);
  for (const card of cards) {
    const original = fixture.original.lanes.find((lane) => lane.id === card.id); assert(original);
    assert.equal(card.display, "grid"); assert.equal(card.state, original.state); assert(card.state_visible);
    assert(card.left >= 0 && card.right <= width + 1, `${label}: receiver card is clipped`);
    for (const cell of card.cells) { assert.equal(cell.count, original[cell.kind]); assert(cell.visible && cell.width > 0 && cell.height > 0 && cell.left >= card.left - 1 && cell.right <= card.right + 1, `${label}: ${card.id} ${cell.kind} is not fully visible`); assert.equal(cell.before.replaceAll('"', ""), cell.label); }
  }
  assert.equal(await page.locator("#session-id").innerText(), fixture.entry.title, `${label}: public mobile header does not show the scenario title`);
  // The count remains reachable on tap without putting a permanent badge over
  // the nodes. Exercise the shared SVG handler and restore the default mode.
  await page.locator("#topology-mode-2d").click(); await frames(page);
  const edge = page.locator(".flow-static-edge,.flow-attempt-edge").first();
  assert(await edge.count() > 0); await edge.dispatchEvent("click");
  assert.equal(await page.locator("#topology-tooltip").getAttribute("hidden"), null);
  assert((await page.locator("#topology-detail").innerText()).includes("→"));
  assert.equal((await page.evaluate(() => window.transferSessionViewMetrics())).view, "overview", `${label}: tapping an edge unexpectedly left the flow`);
  await page.keyboard.press("Escape"); await page.locator("#topology-mode-3d").click(); await frames(page);
  result.mobile_layout.push({ label, receiver_cards: cards, tap_reveals_observed_counts: true, scenario_header: fixture.entry.title });
}
async function assertReadOnly(page) {
  assert.equal(await page.locator("#login-view, #login-form, #logout-button, input[type=password]").count(), 0);
  const view = await page.evaluate(() => window.transferSessionViewMetrics?.());
  if (view) assert.equal(view.api_requests, 0, "Static renderer performed an API request");
}
async function verifyHeaders(response, label) {
  assert(response && response.ok(), `${label}: document did not load`);
  const headers = await response.allHeaders(), csp = headers["content-security-policy"];
  assert(csp && csp.includes("default-src 'self'") && csp.includes("script-src 'self'") && csp.includes("style-src 'self'") && !csp.includes("unsafe-"), `${label}: strict CSP is missing`);
  assert.equal(headers["x-content-type-options"], "nosniff"); assert.equal(headers["referrer-policy"], "no-referrer");
  assert(headers["permissions-policy"]?.includes("camera=()")); return csp;
}
async function loadFailureEvidence(page, fixture, original) {
  const item = { fixture: fixture.name, original_assertion: original.message, utc: utc() };
  try {
    item.observation = await page.evaluate(async () => {
      const text = (id) => document.getElementById(id)?.textContent?.slice(0, 2000) || "";
      const read = (name) => { try { return typeof window[name] === "function" ? window[name]() : { status: "NOT_AVAILABLE" }; } catch (error) { return { status: "UNAVAILABLE", error: error.message }; } };
      const value = { boot: text("boot-message"), error: text("session-error-detail"), integrity: text("integrity-toggle"),
        error_visible: !!document.getElementById("session-error") && !document.getElementById("session-error").hidden,
        public_proof: read("transferPublicReplayMetrics"), view: read("transferSessionViewMetrics"), flow: read("transferSessionFlowMetrics"),
        secure_context: isSecureContext, webcrypto_available: !!globalThis.crypto?.subtle };
      // The standardized P-256 base point is public curve data, not a user
      // identity or private material. Run only after failure for diagnosis.
      try {
        const generator = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        const point = Uint8Array.from(generator.match(/../g), (pair) => parseInt(pair, 16));
        const publicKey = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        const accepted = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, new Uint8Array(64), new Uint8Array(0));
        value.ECDSA_P256_probe = { status: "SUPPORTED", invalid_test_signature_rejected: accepted === false };
      } catch (error) { value.ECDSA_P256_probe = { status: "REJECTED", type: error.name, error: error.message }; }
      return value;
    });
  } catch (error) { item.observation = { status: "NOT_CHECKED", error: error.message }; }
  try {
    const filename = `load-failure-${fixture.name}-${result.load_failures.length + 1}.png`;
    await page.screenshot({ path: path.join(output, filename), fullPage: true, animations: "disabled" });
    const bytes = fs.readFileSync(path.join(output, filename)); item.screenshot = { file: filename, bytes: bytes.length, sha256: digest(bytes) };
  } catch (error) { item.screenshot = { status: "NOT_CAPTURED", error: error.message }; }
  result.load_failures.push(item);
}

let browser;
const contexts = new Set();
async function open(options = {}) {
  const context = await browser.newContext({ viewport: options.viewport || { width: 1600, height: 1000 },
    colorScheme: options.theme || "light", reducedMotion: options.reduced ? "reduce" : "no-preference", serviceWorkers: "block" });
  contexts.add(context);
  await context.route("**/*", async (route) => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== origin) { result.external_requests.push({ origin: url.origin, path: url.pathname }); await route.abort("blockedbyclient"); return; }
    if (options.siteConfig && url.pathname === "/config.json") { await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(options.siteConfig) }); return; }
    if (options.tamper && url.pathname === `/data/${options.fixture.id}/${options.tamper === "signature" ? "export-attestation.json" : "events.jsonl"}`) {
      const filename = path.join(site, "data", options.fixture.id, options.tamper === "signature" ? "export-attestation.json" : "events.jsonl");
      let data;
      if (options.tamper === "signature") { const attestation = readJSON(filename); attestation.signature = "00".repeat(64); data = JSON.stringify(attestation); }
      else {
        const rows = fs.readFileSync(filename, "utf8").trimEnd().split("\n"), item = JSON.parse(rows[Math.min(1, rows.length - 1)]);
        const payload = JSON.parse(item.payload); payload.duration_ms = (payload.duration_ms || 0) + 1; item.payload = JSON.stringify(payload);
        rows[Math.min(1, rows.length - 1)] = JSON.stringify(item); data = rows.join("\n") + "\n";
      }
      await route.fulfill({ status: 200, contentType: "application/json", body: data }); return;
    }
    await route.continue();
  });
  if (options.noWebGL) await context.addInitScript(() => {
    const original = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (kind, ...args) { return kind === "webgl" || kind === "webgl2" || kind === "experimental-webgl" ? null : original.call(this, kind, ...args); };
  });
  const page = await context.newPage(); page.__CSPProbe = false;
  page.on("request", (request) => {
    const url = new URL(request.url()); if (!["http:", "https:"].includes(url.protocol)) return;
    result.requests.push({ path: url.pathname, method: request.method() });
    if (request.method() !== "GET" || url.pathname.startsWith("/api/")) result.forbidden_requests.push({ path: url.pathname, method: request.method() });
  });
  page.on("response", (response) => { if (response.status() >= 400) result.HTTP_errors.push({ path: new URL(response.url()).pathname, status: response.status() }); });
  page.on("pageerror", (error) => result.page_errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    if (page.__CSPProbe && /inline script|script-src-elem/u.test(message.text())) result.expected_CSP_violations.push(message.text());
    else if (page.__expected404URL === message.location().url &&
      message.text() === "Failed to load resource: the server responded with a status of 404 (Not Found)") {
      result.expected_404_console_messages.push({ url: message.location().url, text: message.text() });
    } else result.console_errors.push(message.text());
  });
  const session = await context.newCDPSession(page); await session.send("Network.enable"); await session.send("Network.setCacheDisabled", { cacheDisabled: true });
  await page.goto("about:blank"); const blankStart = performance.now(); await frames(page);
  return { page, context, blank_ready_ms: performance.now() - blankStart,
    close: async () => { await context.close(); contexts.delete(context); } };
}
async function load(page, fixture, blankReady, measure = true) {
  const began = performance.now(), response = await page.goto(new URL(`/replay.html?scenario=${encodeURIComponent(fixture.id)}`, base).href, { waitUntil: "domcontentloaded" });
  const csp = await verifyHeaders(response, fixture.name);
  try { await waitUntil(page, () => window.transferPublicReplayMetrics?.().ready === true, fixture.name + " browser chain verification"); }
  catch (error) { await loadFailureEvidence(page, fixture, error); throw error; }
  const ready = performance.now() - began, proof = await page.evaluate(() => window.transferPublicReplayMetrics());
  assert.equal(proof.signature, "verified"); assert.equal(proof.at_export, "verified_at_export"); assert.equal(proof.derived_events, fixture.original.event_count);
  assert.equal(await page.locator("#recording-date").innerText(), `Recorded replay of a real run on ${fixture.entry.date}. Not live.`);
  assert.equal(await page.locator("#integrity-toggle").innerText(), "Derived chain verified in browser · MAC verified at export time");
  assert.equal(await page.locator("#session-id").innerText(), fixture.entry.title, "Public title is required at every viewport");
  const duration = Math.max(Date.parse(fixture.snapshot.ended_at), ...fixture.snapshot.events.map((event) => Date.parse(event.timestamp))) - Math.min(Date.parse(fixture.snapshot.started_at), ...fixture.snapshot.events.map((event) => Date.parse(event.timestamp)));
  assert.equal(Number(await page.locator("#topology-speed").inputValue()), duration > 20000 ? 4 : 1, "Duration-based replay default differs");
  await assertReadOnly(page);
  if (measure) {
    const timing = await page.evaluate(() => ({ paints: performance.getEntriesByType("paint").map(({ name, startTime }) => ({ name, ms: startTime })),
      resources: performance.getEntriesByType("resource").map(({ name, duration, transferSize }) => ({ path: new URL(name).pathname, duration_ms: duration, transfer_bytes: transferSize })) }));
    result.startup.push({ fixture: fixture.name, browser_cache_disabled: true, browser_process_already_running: true, blank_page_ready_ms: blankReady,
      navigation_to_verified_interactive_ms: ready, frontend_interactive_ms: proof.first_interactive_ms, ...timing,
      boundary: "Fresh incognito context, empty browser cache, blank-page compositor ready before first application request; elapsed starts immediately before application navigation. Browser process launch is excluded." });
    assert(ready < 2000, `${fixture.name}: cold-cache navigation to verified interaction ${ready.toFixed(1)}ms exceeds2000ms`);
  }
  return { proof, csp };
}
async function endParity(page, fixture, label) {
  const flow = await page.evaluate(() => window.transferSessionFlowMetrics()), view = await page.evaluate(() => window.transferSessionViewMetrics());
  assert(flow.authoritative_at_end); assert.deepEqual(lanes(flow.lanes), lanes(fixture.original.lanes), `${label}: lane totals differ from original SessionModel`);
  assert.deepEqual(agents(flow.agents), agents(fixture.original.agents), `${label}: agent state differs from original SessionModel`);
  assert.deepEqual(lanes(fixture.snapshot.lanes), lanes(fixture.original.lanes)); assert.equal(fixture.snapshot.attempts.length, fixture.original.attempt_count);
  assert.equal(view.loaded_event_count, fixture.original.event_count); assert.equal(view.api_requests, 0);
  for (const lane of fixture.original.lanes) {
    const row = page.locator(`#lane-list tr[data-lane-id="${lane.id}"]`);
    for (const key of ["state", "completed", "rejected", "failed", "pending", "requeue", "total"]) assert.equal(await row.getAttribute("data-" + key), String(lane[key]), `${label}: Receivers DOM ${lane.id} ${key}`);
    if (lane.reason) assert((await page.locator(`.flow-node-label[data-lane-id="${lane.id}"]`).getAttribute("title")).includes(lane.reason), `${label}: recorded lane reason is missing`);
  }
  result.accuracy.push({ fixture: fixture.name, mode: label, source_events_sha256: fixture.source_sha256, original_event_count: fixture.original.event_count,
    original_attempt_count: fixture.original.attempt_count, lanes: flow.lanes, agents: flow.agents, recorded_edges: flow.edges, source_links: flow.source_edges,
    derived_event_count: view.loaded_event_count, event_chain_and_statement_verified_in_browser: true, counts_match_original_SessionModel: true });
}
async function allViews(page, fixture) {
  for (const view of ["overview", "timeline", "agents", "inspector"]) {
    await page.locator(`[data-view="${view}"]`).click(); await frames(page);
    assert.equal(await page.locator(`#${view}-view`).getAttribute("hidden"), null);
    await overflow(page, fixture.name + "-" + view);
    if (view === "agents") { assert.equal(await page.locator(".agent-crosshair[visibility=visible]").count(), 0); assert.equal(await page.locator(".agent-row").count(), fixture.original.agents.length); }
    if (view === "timeline") { assert.equal(await page.locator(".event-track-row").count(), 4); const ticks = await page.locator("[data-tick-ms]").evaluateAll((rows) => rows.map((r) => Number(r.dataset.tickMs))); assert(ticks.every((tick) => tick % 1000 === 0)); }
    if (view === "inspector") { assert.equal((await page.evaluate(() => window.transferSessionViewMetrics())).filtered_event_count, fixture.original.event_count); assert(await page.locator("#event-list tr[data-sequence]").count() > 0); }
    result.views.push({ fixture: fixture.name, view, pass: true });
  }
  await page.keyboard.press("1"); await frames(page); assert.equal((await page.evaluate(() => window.transferSessionViewMetrics())).view, "overview");
}

(async () => {
  try {
    const launchStart = performance.now();
    browser = await playwright.chromium.launch({ channel: "chromium", headless: true, args: ["--no-proxy-server"] });
    result.browser = { channel: "chromium", version: browser.version(), headless: true, process_launch_ms: performance.now() - launchStart };
    for (const fixture of fixtures) {
      const opened = await open(); const { page } = opened;
      await load(page, fixture, opened.blank_ready_ms);
      const initial = await page.evaluate(() => window.transferSessionFlowMetrics());
      assert.equal(initial.renderer, "3d", "Actual default WebGL playback is required; fallback is tested separately");
      assert(initial.playing, `${fixture.name}: recording did not start automatic playback from the beginning`);
      await page.selectOption("#topology-speed", "16");
      await waitUntil(page, () => { const value = window.transferSessionFlowMetrics?.(); return value?.authoritative_at_end === true && value.playing === false; }, fixture.name + " actual16x playback end", 120000);
      await endParity(page, fixture, "autoplay16x"); await allViews(page, fixture);
      if (fixture.name === "malicious") {
        await page.locator("#presentation-button").click(); assert.equal(await page.locator("body").getAttribute("data-presentation"), "true");
        await overflow(page, "malicious-presentation"); await page.locator("#presentation-button").click();
        await page.locator("#integrity-toggle").click(); assert((await page.locator("#integrity-detail").innerText()).includes("not the original authenticated stream"));
        page.__CSPProbe = true;
        const probe = await page.evaluate(async () => {
          const violations = []; const listener = (event) => violations.push({ directive: event.effectiveDirective, blocked: event.blockedURI });
          document.addEventListener("securitypolicyviolation", listener);
          const script = document.createElement("script"); script.textContent = "window.__PUBLIC_REPLAY_CSP_PROBE_EXECUTED__ = true"; document.head.append(script);
          await new Promise((resolve) => setTimeout(resolve, 150)); script.remove(); document.removeEventListener("securitypolicyviolation", listener);
          return { executed: window.__PUBLIC_REPLAY_CSP_PROBE_EXECUTED__ === true, violations };
        });
        page.__CSPProbe = false; assert.equal(probe.executed, false); assert(probe.violations.some((row) => row.directive.startsWith("script-src")));
        result.CSP_inline_execution_probe = { ...probe, deliberately_injected_test_script: true, production_policy_not_relaxed: true };
      }
      await opened.close();
    }
    const malicious = fixtures.find((row) => row.name === "malicious");
    for (const viewport of [{ name: "desktop", width: 1600, height: 1000 }, { name: "mobile", width: 390, height: 844 }]) {
      for (const theme of ["light", "dark"]) {
        const opened = await open({ viewport: { width: viewport.width, height: viewport.height }, theme }), page = opened.page;
        const began = performance.now(), response = await page.goto(base.href, { waitUntil: "domcontentloaded" }); await verifyHeaders(response, "catalog");
        await waitUntil(page, () => window.transferReplayCatalogMetrics?.().ready === true, "Public catalog");
        const ready = performance.now() - began; assert(ready < 2000, `Catalog cold-cache interaction exceeds2000ms: ${ready}`);
        await page.selectOption("#theme-choice", theme); assert.equal(await page.locator("html").getAttribute("data-theme"), theme);
        assert.equal(await page.locator(".recording-card").count(), 4); await overflow(page, `catalog-${viewport.name}-${theme}`);
        const design = await page.evaluate(() => {
          const title = document.querySelector(".catalog-intro h1");
          return { title: title.textContent, title_px: parseFloat(getComputedStyle(title).fontSize), intro: document.querySelector(".catalog-intro").textContent,
            titles: [...document.querySelectorAll(".recording-card h2")].map((element) => element.textContent),
            orders: [...document.querySelectorAll(".recording-card")].map((element) => Number(element.dataset.recordingOrder)),
            debugging_cases: [...document.querySelectorAll(".recording-card")].filter((element) => element.textContent.includes("Debugging case")).map((element) => element.querySelector("h2").textContent) };
        });
        assert.equal(design.title, "Secure Chunk-Level Verification — Recorded Runs"); assert(design.title_px <= 28);
        assert(!design.intro.includes("RECORDED SESSIONS") && !design.intro.includes("Multi-receiver transfers, recorded for review."));
        assert(design.intro.includes("Ch'ng Shen Ming") && design.intro.includes("Sunway University"));
        assert.deepEqual(design.titles, ["Normal", "Malicious agent", "Receiver failure isolation", "Before the ledger budget fix"]);
        assert.deepEqual(design.orders, [0, 1, 2, 3]);
        assert.deepEqual(design.debugging_cases, ["Before the ledger budget fix"]); result.catalog_design.push({ viewport: viewport.name, theme, ...design });
        assert.equal(await page.locator("#report-link:visible,#source-link:visible").count(), 0, "Unconfigured project links must remain hidden");
        assert.equal(await page.locator('.catalog-project-links a[href="https://shenming.my"]').count(), 1);
        result.startup.push({ page: "catalog", viewport: viewport.name, theme, navigation_to_verified_interactive_ms: ready, browser_cache_disabled: true,
          boundary: "Fresh incognito context after blank-page readiness; browser process launch excluded; no prior application request." });
        await capture(page, `catalog-${viewport.name}-${theme}.png`);
        const link = page.locator(`.recording-card[href="/replay.html?scenario=${malicious.id}"]`); assert.equal(await link.count(), 1);
        await link.click(); await waitUntil(page, () => window.transferPublicReplayMetrics?.().ready === true, "Catalog opens verified replay");
        await page.selectOption("#theme-choice", theme); await seekEnd(page); await endParity(page, malicious, `screenshot-${viewport.name}-${theme}`);
        if (viewport.name === "mobile") await assertMobileLayout(page, malicious, `malicious-${theme}`);
        await overflow(page, `replay-${viewport.name}-${theme}`); await capture(page, `replay-${viewport.name}-${theme}.png`);
        if (viewport.name === "mobile") await allViews(page, malicious);
        await opened.close();
      }
    }
    {
      const siteConfig = { schema: "capstone-replay-site-config-v1", report_url: "https://shenming.my/report.pdf", source_url: "https://shenming.my/source" };
      const opened = await open({ siteConfig }), page = opened.page;
      await page.goto(base.href, { waitUntil: "domcontentloaded" }); await waitUntil(page, () => window.transferReplayCatalogMetrics?.().ready === true, "Configured project links");
      for (const name of ["report", "source"]) { const link = page.locator(`#${name}-link`); assert(await link.isVisible()); assert.equal(await link.getAttribute("href"), siteConfig[`${name}_url`]); }
      result.catalog_design.push({ project_link_configuration: "response-only mock", displayed: ["Report", "Source"], external_navigation_performed: false });
      await opened.close();
    }
    {
      const fixture = fixtures.find((row) => row.name === "malicious"), opened = await open({ viewport: { width: 1600, height: 1000 } }), page = opened.page;
      await load(page, fixture, opened.blank_ready_ms, false);
      await capture(page, "cp2-desktop-replay-heading.png");
      for (const position of [0, 500]) {
        await page.locator("#topology-time").evaluate((slider, value) => { slider.value = String(value); slider.dispatchEvent(new Event("input", { bubbles: true })); }, position);
        await frames(page);
        const flow = await page.evaluate(() => window.transferSessionFlowMetrics());
        const failed = fixture.snapshot.events.filter((event) => event.type === "result" && event.status === "failed" && Date.parse(event.timestamp) <= flow.cursor).length;
        const label = await page.locator('#summary-strip [data-key="failed"]').innerText();
        assert.equal(label, `${failed.toLocaleString("en-US")} failed result${failed === 1 ? "" : "s"}`);
        result.views.push({ fixture: fixture.name, cp2_cursor: position, failed_results: failed, label, pass: true });
      }
      await capture(page, "cp2-midpoint-status.png");
      const notFoundURL = new URL("/missing-cp2-review-path", base).href;
      page.__expected404URL = notFoundURL;
      const response = await page.goto(notFoundURL, { waitUntil: "domcontentloaded" });
      assert.equal(response.status(), 404, "Missing routes must return HTTP404, never a homepage fallback");
      const policy = (await response.allHeaders())["content-security-policy"];
      assert(policy.includes("default-src 'self'") && !policy.includes("unsafe-"));
      assert.equal(await page.locator('a[href="/"]').count(), 2);
      assert((await page.locator("main").innerText()).includes("not found"));
      await capture(page, "cp2-not-found.png");
      result.views.push({ view: "404", HTTP_status: response.status(), strict_CSP: true, pass: true });
      await opened.close();
    }
    const blackhole = fixtures.find((row) => row.name === "blackhole");
    for (const theme of ["light", "dark"]) {
      const opened = await open({ viewport: { width: 390, height: 844 }, theme }), page = opened.page;
      await load(page, blackhole, opened.blank_ready_ms, false); await page.selectOption("#theme-choice", theme);
      await seekEnd(page); await endParity(page, blackhole, `mobile-blackhole-${theme}`);
      await assertMobileLayout(page, blackhole, `blackhole-${theme}`);
      await overflow(page, `mobile-blackhole-${theme}`); await capture(page, `replay-mobile-blackhole-${theme}.png`);
      await opened.close();
    }
    for (const mode of ["noWebGL", "reduced"]) {
      const opened = await open({ [mode]: true }), page = opened.page;
      await load(page, malicious, opened.blank_ready_ms, false);
      const flow = await page.evaluate(() => window.transferSessionFlowMetrics()); assert.equal(flow.renderer, "2d"); assert(await page.locator("#topology-play").isEnabled(), "Replay remains available in equivalent 2D");
      if (mode === "reduced") { assert.equal(flow.reduced_motion, true); assert.equal(flow.data_animation_active, false); assert.equal(flow.symbols_shown, 0); }
      await seekEnd(page); await endParity(page, malicious, mode);
      result.views.push({ fixture: malicious.name, mode, equivalent_2d: true, data_motion_disabled: mode === "reduced" }); await opened.close();
    }
    for (const tamper of ["event", "signature"]) {
      const opened = await open({ tamper, fixture: malicious }), page = opened.page;
      await page.goto(new URL(`/replay.html?scenario=${malicious.id}`, base).href, { waitUntil: "domcontentloaded" });
      await page.locator("#session-error").waitFor({ state: "visible", timeout: 45000 });
      assert.equal(await page.locator("#integrity-toggle").innerText(), "Verification failed");
      assert.equal(await page.evaluate(() => window.transferPublicReplayMetrics?.().ready === true), false);
      assert.equal(await page.evaluate(() => window.transferSessionViewMetrics?.().ready === true), false);
      result.negative_proofs.push({ tamper, rejected: true, verified_badge_displayed: false, change_applied_only_to_intercepted_response: true }); await opened.close();
    }
    assert.equal(result.screenshots.length, 13); assert.equal(result.page_errors.length, 0); assert.equal(result.console_errors.length, 0);
    assert(result.expected_404_console_messages.length <= 1);
    assert.equal(result.external_requests.length, 0); assert.equal(result.forbidden_requests.length, 0);
    assert.deepEqual(result.HTTP_errors, [{ path: "/missing-cp2-review-path", status: 404 }]);
    result.site_files = Object.keys(before).length; result.total_site_bytes = Object.values(before).reduce((sum, row) => sum + row.bytes, 0);
    result.oracle_sha256 = digest(fs.readFileSync(oraclePath)); result.exit_code = 0;
  } catch (error) { result.error = { type: error.name, message: error.message, stack: error.stack }; }
  finally {
    for (const context of contexts) { try { await context.close(); } catch (error) { result.cleanup_error = error.message; result.exit_code = 20; } }
    if (browser) { try { await browser.close(); } catch (error) { result.cleanup_error = error.message; result.exit_code = 20; } }
    // Check the immutable public artifact even when an earlier assertion or
    // helper fails. An unreadable inventory is not reported as changed bytes.
    try {
      const after = inventory(site), changed = [...new Set([...Object.keys(before), ...Object.keys(after)])].filter((name) => JSON.stringify(before[name]) !== JSON.stringify(after[name]));
      result.public_site_unchanged = changed.length === 0;
      result.public_site_inventory = { status: changed.length ? "FAIL" : "PASS", members_before: Object.keys(before).length, members_after: Object.keys(after).length, changed_members: changed };
      if (changed.length) { result.exit_code = 20; result.artifact_integrity_error = "Browser tests changed the public site bytes"; }
    } catch (error) {
      result.public_site_inventory = { status: "NOT_CHECKED", error: error.message };
      result.exit_code = 20;
    }
    result.finished_utc = utc(); fs.writeFileSync(path.join(output, "browser-result.json"), JSON.stringify(result, null, 2) + "\n", { flag: "wx" });
    process.stdout.write(JSON.stringify({ exit_code: result.exit_code, screenshots: result.screenshots.length, accuracy_checks: result.accuracy.length,
      external_requests: result.external_requests.length, forbidden_requests: result.forbidden_requests.length, console_errors: result.console_errors.length,
      public_site_unchanged: result.public_site_unchanged ?? null, public_site_inventory: result.public_site_inventory.status, error: result.error?.message || null }) + "\n");
    process.exitCode = result.exit_code;
  }
})();
