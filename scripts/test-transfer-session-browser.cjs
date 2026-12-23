// Local, opt-in Chromium acceptance. Actual fixtures stay separate from the
// explicitly derived 20,000-row stress response. Never prints credentials.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { performance: nodePerformance } = require('node:perf_hooks');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const urls = JSON.parse(process.env.SESSION_BROWSER_URLS || '{}');
const output = process.env.SESSION_BROWSER_OUTPUT;
const token = fs.readFileSync(process.env.SESSION_BROWSER_TOKEN_FILE, 'utf8').trim();
const origins = new Set(Object.values(urls).map((url) => new URL(url).origin));
const axePath = path.join(__dirname, 'vendor', 'axe-core', 'axe.min.js');
const expectedAxeSHA = '20c09fe157a8a34a30e241aaa1fcdade657734f08ab379ecfbeb7d45cc46e878';
const axeBytes = fs.readFileSync(axePath);
assert.equal(crypto.createHash('sha256').update(axeBytes).digest('hex'), expectedAxeSHA, 'fixed vendored axe identity');
const external = [], errors = [], consoleErrors = [], posts = [], expectedAuth = [], screenshots = [], debugScreenshots = [];
const accuracy = [], accessibility = [], layout = [], flowChecks = [], keyboardChecks = [], stressChecks = [];
const intentionalLoadingFailures = [];
let browser, step = 'startup', ttiEvidence, playbackEvidence, previewEvidence;
const contexts = [];
const percentiles = (values) => {
  const sorted = values.slice().sort((a, b) => a - b);
  const rank = (p) => sorted.length ? sorted[Math.max(0, Math.ceil(sorted.length * p) - 1)] : null;
  return { samples: sorted.length, p95_ms: rank(.95), p99_ms: rank(.99), max_ms: sorted.at(-1) ?? null };
};
const stripCredentials = (value) => String(value).split(token).join('[REDACTED_TEST_LOGIN]');
const launchSessionBrowser = () => chromium.launch({ channel: 'chromium', headless: true, args: ['--enable-precise-memory-info'] });

async function waitFor(page, fn, argument, timeout = 30000, interval = 25) {
  const until = Date.now() + timeout;
  while (Date.now() < until) { if (await page.evaluate(fn, argument)) return; await page.waitForTimeout(interval); }
  throw new Error('Timed out waiting for public DOM/metrics at ' + step);
}
async function metrics(page) { return page.evaluate(() => window.transferSessionFlowMetrics()); }
async function viewMetrics(page) { return page.evaluate(() => window.transferSessionViewMetrics()); }
function attach(page) {
  page.on('pageerror', (error) => errors.push(stripCredentials(error.message)));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    let pathname = ''; try { pathname = new URL(message.location().url).pathname; } catch {}
    if (/Failed to load resource:.*401/u.test(message.text()) && ['/api/status','/api/session','/api/loading'].includes(pathname)) expectedAuth.push({ path: pathname, status: 401 });
    else if (page.__intentional503 === true && /Failed to load resource:.*503/u.test(message.text()) && pathname === '/api/status') intentionalLoadingFailures.push({ path: pathname, status: 503, explicit_mock: true });
    else consoleErrors.push(stripCredentials(message.text()));
  });
  page.on('request', (request) => { if (request.method() === 'POST') posts.push(new URL(request.url()).pathname); });
}
async function context(options = {}) {
  const value = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: 'en-US', timezoneId: 'UTC',
    colorScheme: 'light', reducedMotion: 'no-preference', ...options });
  contexts.push(value);
  await value.addInitScript(() => {
    window.__sessionBrowserLayout = { cls: 0, all_shift_score: 0, entries: [] };
    window.__sessionBrowserBoot = { frames: [], login_visible_before_app: false, first_operable_ms: null };
    window.__sessionBrowserLongTasks = [];
    new PerformanceObserver((records) => {
      for (const entry of records.getEntries()) window.__sessionBrowserLongTasks.push({ start_ms: entry.startTime, duration_ms: entry.duration, name: entry.name });
    }).observe({ type: 'longtask', buffered: true });
    const observeBoot = (time) => {
      const visible = (id) => { const node = document.getElementById(id); return !!node && !node.hidden && getComputedStyle(node).display !== 'none' && node.getBoundingClientRect().height > 0; };
      const login = visible('login-view'), app = visible('app-view');
      window.__sessionBrowserBoot.frames.push({ time, login, app });
      if (login && !app) window.__sessionBrowserBoot.login_visible_before_app = true;
      if (!app) requestAnimationFrame(observeBoot);
    };
    requestAnimationFrame(observeBoot);
    const observeOperable = () => {
      const app = document.getElementById('app-view'), play = document.getElementById('topology-play'),
        flow = window.transferSessionFlowMetrics?.(), view = window.transferSessionViewMetrics?.();
      const visible = (node) => node && !node.hidden && getComputedStyle(node).display !== 'none' && node.getBoundingClientRect().height > 0;
      if (visible(app) && view?.ready && flow?.lanes?.length === 3 && flow.frame_samples > 0
          && document.querySelectorAll('#lane-list tr[data-lane-id]').length === 3
          && document.querySelectorAll('#topology-node-list .flow-node-label[data-lane-id]').length === 3
          && visible(play) && !play.disabled && [...document.querySelectorAll('[data-view]')].filter(visible).length >= 4) {
        requestAnimationFrame(() => { window.__sessionBrowserBoot.first_operable_ms = performance.now(); });
      } else requestAnimationFrame(observeOperable);
    };
    requestAnimationFrame(observeOperable);
    new PerformanceObserver((records) => {
      for (const entry of records.getEntries()) {
        window.__sessionBrowserLayout.all_shift_score += entry.value;
        if (!entry.hadRecentInput) window.__sessionBrowserLayout.cls += entry.value;
        window.__sessionBrowserLayout.entries.push({ time: entry.startTime, value: entry.value, recent_input: entry.hadRecentInput,
          sources: entry.sources.map(({ node, previousRect, currentRect }) => ({ node: node ? { tag: node.tagName, id: node.id, classes: typeof node.className === 'string' ? node.className : node.className?.baseVal } : null,
            previous_rect: previousRect.toJSON(), current_rect: currentRect.toJSON() })) });
      }
    }).observe({ type: 'layout-shift', buffered: true });
  });
  await value.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (!origins.has(url.origin)) { external.push(url.origin + url.pathname); return route.abort(); }
    if (url.pathname === '/__session_browser_test__/axe.min.js') return route.fulfill({ status: 200, contentType: 'application/javascript', body: axeBytes });
    return route.continue();
  });
  value.on('page', attach);
  return value;
}
async function english(page) {
  assert.equal(await page.locator('html').getAttribute('lang'), 'en');
  const text = await page.locator('body').innerText();
  assert(!/[\u3400-\u9fff]/u.test(text), 'default visible text must be English');
  assert(!text.includes(token), 'credential in visible page');
}
async function snapshot(page) {
  const value = await page.evaluate(async () => { const response = await fetch('/api/status', { credentials: 'same-origin', cache: 'no-store' }); return { status: response.status, body: await response.json() }; });
  assert.equal(value.status, 200); assert(!JSON.stringify(value.body).includes(token));
  const { csrf_token, ...body } = value.body; assert.equal(typeof csrf_token, 'string'); return body;
}
async function loaded(page) {
  await page.locator('#app-view').waitFor({ state: 'visible' });
  await waitFor(page, () => typeof window.transferSessionFlowMetrics === 'function' && typeof window.transferSessionViewMetrics === 'function'
    && window.transferSessionFlowMetrics().lanes.length === 3 && document.querySelectorAll('#lane-list tr[data-lane-id]').length === 3);
  assert.equal(await page.locator('#console-token').inputValue(), ''); await english(page);
  assert.equal(await page.locator('[data-action="pause"], [data-action="retry"], [data-action="stop"], [data-action="isolate"]').count(), 0);
}
async function login(page, base, invalid = false) {
  const response = await page.goto(base, { waitUntil: 'domcontentloaded' }); assert.equal(response.status(), 200);
  const csp = response.headers()['content-security-policy'] || '';
  for (const part of ["default-src 'self'", "script-src 'self'", "connect-src 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"]) assert(csp.includes(part), 'missing CSP ' + part);
  assert(!csp.includes('unsafe-'), 'CSP was weakened');
  await page.locator('#login-view').waitFor({ state: 'visible' }); await english(page);
  if (invalid) {
    await axe(page, 'login');
    await page.locator('#console-token').fill('invalid-public-test-value');
    const denied = page.waitForResponse((item) => new URL(item.url()).pathname === '/api/session' && item.request().method() === 'POST');
    await page.locator('#login-button').click(); assert.equal((await denied).status(), 401);
    await waitFor(page, () => !document.querySelector('#login-button').disabled);
    assert.equal(await page.locator('#console-token').inputValue(), '');
  }
  await page.locator('#console-token').fill(token);
  const accepted = page.waitForResponse((item) => new URL(item.url()).pathname === '/api/session' && item.request().method() === 'POST');
  await page.locator('#login-button').click(); assert.equal((await accepted).status(), 200); await loaded(page);
  if (!debugScreenshots.length) {
    const filename = path.join(output, 'debug-first-authenticated-overview.png');
    await page.screenshot({ path: filename, fullPage: true, animations: 'disabled' });
    const data = fs.readFileSync(filename); debugScreenshots.push({ file: path.basename(filename), bytes: data.length, sha256: crypto.createHash('sha256').update(data).digest('hex'), token_input_cleared_before_capture: true });
  }
}
async function signout(page) { await page.locator('#logout-button').click(); await page.locator('#login-view').waitFor({ state: 'visible' }); }
async function axe(page, label) {
  if (!(await page.evaluate(() => typeof window.axe === 'object'))) await page.addScriptTag({ url: new URL('/__session_browser_test__/axe.min.js', page.url()).href });
  const result = await page.evaluate(async () => { const value = await axe.run(document); return { version: axe.version, violations: value.violations, passes: value.passes.map(({ id }) => id), incomplete: value.incomplete }; });
  assert.equal(result.version, '4.14.0');
  const bad = result.violations.filter((item) => ['serious','critical'].includes(item.impact));
  accessibility.push({ state: label, ...result, serious_critical_count: bad.length });
  assert.equal(bad.length, 0, label + ' axe serious/critical: ' + bad.map((item) => item.id + ':' + item.nodes.map((node) => node.target).join(',')).join(';'));
}
async function screenshot(page, name, fullPage = true) {
  await page.evaluate(() => scrollTo(0, 0)); await page.waitForTimeout(80);
  const filename = path.join(output, name); await page.screenshot({ path: filename, fullPage, animations: 'disabled' });
  const bytes = fs.readFileSync(filename); screenshots.push({ file: name, bytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex') });
}
async function seek(page, value) { await page.locator('#topology-time').evaluate((slider, target) => { slider.value = String(target); slider.dispatchEvent(new Event('input', { bubbles: true })); }, value); }
const laneProjection = ({ id, state, completed, rejected, failed, pending, requeue, total }) => ({ id, state, completed, rejected, failed, pending, requeue, total });
function expectedEdges(data) {
  const groups = new Map(), assigned = new Map(), events = data.events.slice().sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp) || a.sequence - b.sequence);
  for (const event of events) {
    const assignment = event.lane_id && Number.isInteger(event.chunk_index) && Number.isInteger(event.attempt) && event.attempt > 0 ? `${event.lane_id}\0${event.chunk_index}\0${event.attempt}` : null;
    if (event.type === 'assignment' && assignment && event.agent_id) {
      const previous = assigned.get(assignment); assigned.set(assignment, previous === undefined || previous === event.agent_id ? event.agent_id : null);
    }
    const category = event.type === 'timeout' ? 'timeout' : event.type === 'result' ? event.status : null;
    const agent = event.agent_id || (event.type === 'timeout' && assignment ? assigned.get(assignment) : null);
    if (!['completed','rejected','failed','timeout','stale','unrouted'].includes(category) || !agent || !event.lane_id) continue;
    const key = agent + '\0' + event.lane_id;
    if (!groups.has(key)) groups.set(key, { key, agent_id: agent, lane_id: event.lane_id, total: 0, completed: 0, rejected: 0, failed: 0, timeout: 0, stale: 0, unrouted: 0 });
    const value = groups.get(key); value.total++; value[category]++;
  }
  return [...groups.values()].sort((a, b) => a.key.localeCompare(b.key));
}
async function flowParity(page, data, fixture, renderer = '3d') {
  await page.locator('[data-view="overview"]').click(); await seek(page, 1000);
  await waitFor(page, () => window.transferSessionFlowMetrics().authoritative_at_end);
  const value = await metrics(page); assert.equal(value.renderer, renderer); assert.equal(value.camera_type, 'orthographic'); assert.equal(value.rotation_enabled, renderer === '3d');
  assert.deepEqual(value.lanes.map(laneProjection), data.lanes.map(laneProjection), fixture + ' Flow/API counts');
  assert.deepEqual(value.agents.map(({ id, state }) => ({ id, state })), data.agents.map(({ id, state }) => ({ id, state })), fixture + ' Flow/API states');
  const edgeProjection = ({ key, agent_id, lane_id, total, completed, rejected, failed, timeout, stale, unrouted }) => ({ key, agent_id, lane_id, total, completed, rejected, failed, timeout, stale, unrouted });
  assert.deepEqual(value.edges.map(edgeProjection).sort((a, b) => a.key.localeCompare(b.key)), expectedEdges(data), fixture + ' recorded result and lease-timeout edge grouping');
  assert.equal(value.source_edges, data.agents.length, 'source context must connect each agent once');
  assert.equal(value.source_edge_semantics, 'structural context, not result evidence');
  const sourceLinks = await page.locator('.flow-source-link').evaluateAll((links) => links.map((line) => ({ agent: line.dataset.agentId,
    width: getComputedStyle(line).strokeWidth, dash: getComputedStyle(line).strokeDasharray, opacity: Number(getComputedStyle(line).opacity),
    length: Math.hypot(line.x2.baseVal.value - line.x1.baseVal.value, line.y2.baseVal.value - line.y1.baseVal.value) })));
  assert.deepEqual(sourceLinks.map((line) => line.agent).sort(), data.agents.map((agent) => agent.id).sort());
  assert(sourceLinks.every((line) => line.width === '1px' && line.dash === 'none' && line.opacity > 0 && line.opacity < .5 && line.length > 0));
  assert((await page.locator('#topology-node-list').innerText()).includes('source'));
  const largestCompleted = Math.max(0, ...value.edges.map((edge) => edge.completed));
  for (const edge of value.edges) {
    assert.equal(edge.attempt_only, edge.completed === 0 && edge.rejected === 0);
    const expected = edge.completed > 0 && largestCompleted > 0 ? 1.5 + 4.5 * Math.sqrt(edge.completed / largestCompleted) : 1.5;
    assert(Math.abs(edge.width - expected) < 1e-8, 'edge width is not square-root mapped to recorded completed count');
    const rendered = value.rendered_edges.filter((item) => item.agent_id === edge.agent_id && item.lane_id === edge.lane_id);
    assert(rendered.length > 0);for (const item of rendered) assert(Math.abs(item.width - edge.display_width * value.camera_zoom) < .01, 'actual rendered edge width differs from observed-volume mapping');
    if (edge.attempt_only) {
      assert(rendered.every((item) => item.dashed === true && item.category === 'attempt_only'));
      const path = page.locator(`.flow-attempt-edge[data-agent-id="${edge.agent_id}"][data-lane-id="${edge.lane_id}"]`);
      assert.equal(await path.count(), 1); assert.equal(await path.getAttribute('stroke-dasharray'), '6 4');
      const tooltip = await path.locator('title').textContent();
      if (edge.timeout) assert(tooltip.includes(`${edge.timeout} ${edge.timeout === 1 ? 'timeout' : 'timeouts'}`));
      if (edge.stale) assert(tooltip.includes(`${edge.stale} stale ${edge.stale === 1 ? 'result' : 'results'}`));
    }
  }
  for (const agent of data.agents.filter((item) => Number.isFinite(item.security_trust))) {
    const ring = value.rendered_gauges.find((item) => item.kind === 'agent' && item.id === agent.id);assert(ring);
    assert(Math.abs(ring.arc_fraction - agent.security_trust) < 1e-5, 'actual ring arc fraction differs from recorded Security Trust');
    assert(Math.abs(ring.track_angle - Math.PI * 2) < 1e-5, 'trust base ring is incomplete');
    assert(ring.width >= 3.9 && ring.track_width >= 3.9 && ring.arc_color !== ring.track_color, 'trust ring lacks a visible neutral track/state arc');
  }
  for (const lane of data.lanes) {
    const row = page.locator(`#lane-list tr[data-lane-id="${lane.id}"]`);
    for (const name of ['state','completed','rejected','failed','pending','requeue','total']) assert.equal(await row.getAttribute('data-' + name), String(lane[name]), fixture + ' receiver table count');
    assert.equal(await row.locator('.receiver-state .state-pill').innerText(), lane.state);
    for (const name of ['completed','rejected','failed','requeue']) {
      assert.equal(await row.locator('.receiver-' + name).getAttribute('data-count'), String(lane[name]));
      assert.equal(await row.locator('.receiver-' + name).innerText(), lane[name] === null ? 'not recorded' : lane[name].toLocaleString('en-US'));
    }
    assert((await row.locator('.lane-os').innerText()).includes(lane.os || 'not recorded'));
    const node = page.locator(`#topology-node-list .flow-node-label[data-lane-id="${lane.id}"]`);
    for (const name of ['state','completed','rejected','failed','pending','requeue','total']) assert.equal(await node.getAttribute('data-' + name), String(lane[name]), fixture + ' Flow DOM count/state differs');
  }
  for (const agent of data.agents) {
    const node = page.locator(`#topology-node-list .flow-node-label[data-agent-id="${agent.id}"]`);
    assert.equal(await node.getAttribute('data-state'), agent.state);
    assert.equal(await node.locator('.flow-node-state').innerText(), agent.state);
  }
  const nodes = value.nodes || value.layout?.nodes; assert.equal(nodes.length, 8); assert.equal(new Set(nodes.map((node) => node.radius)).size, 1);
  assert.equal(await page.locator('.lane-card, .kpi-grid, .kpi-card').count(), 0, 'old duplicate card surfaces remain');
  flowChecks.push({ fixture, exact_api_and_table_counts: true, exact_recorded_edges: true, metrics: value }); return value;
}
async function cursorCoherence(page, fixture) {
  for (const cursor of [0, 500, 1000]) {
    const previous = (await metrics(page)).cursor; await seek(page, cursor);
    await waitFor(page, (prior) => window.transferSessionFlowMetrics().cursor !== prior, previous);
    await waitFor(page, () => window.transferSessionViewMetrics().overview_cursor === window.transferSessionFlowMetrics().cursor);
    const flow = await metrics(page), overview = await viewMetrics(page);
    assert.equal(flow.authoritative_at_end, cursor === 1000);
    assert.deepEqual(overview.overview_lanes.map(laneProjection), flow.lanes.map(laneProjection), fixture + ' overview/Flow cursor differs');
    for (const lane of flow.lanes) {
      const row = page.locator(`#lane-list tr[data-lane-id="${lane.id}"]`);
      for (const key of ['completed','rejected','failed','pending','requeue','total','state']) assert.equal(await row.getAttribute('data-' + key), String(lane[key]));
      if (lane.failed === null) assert.equal(await row.locator('.receiver-failed').innerText(), 'not recorded');
      const node = page.locator(`#topology-node-list .flow-node-label[data-lane-id="${lane.id}"]`);
      for (const key of ['completed','rejected','failed','pending','requeue','total','state']) assert.equal(await node.getAttribute('data-' + key), String(lane[key]));
    }
    const source = await snapshot(page), failedEvents = source.events.filter((event) => event.type === 'result' && event.status === 'failed');
    const recorded = failedEvents.length > 0 || source.lanes.some((lane) => Number.isFinite(lane.failed));
    const timed = failedEvents.every((event) => Number.isFinite(Date.parse(event.timestamp)));
    const failed = cursor === 1000 ? (flow.lanes.every((lane) => Number.isFinite(lane.failed)) ? flow.lanes.reduce((sum, lane) => sum + lane.failed, 0) : null)
      : recorded && timed ? failedEvents.filter((event) => Date.parse(event.timestamp) <= flow.cursor).length : null;
    const failedLabel = await page.locator('#summary-strip [data-key="failed"]').innerText();
    assert.equal(failedLabel, failed === null ? (cursor === 1000 ? 'Failed chunks: not recorded' : 'Failed uploads: not recorded')
      : cursor === 1000 ? `${failed.toLocaleString('en-US')} failed chunk${failed === 1 ? '' : 's'}` : `${failed.toLocaleString('en-US')} failed upload${failed === 1 ? '' : 's'}`);
    flowChecks.push({ fixture: fixture + '-cursor-' + cursor, exact_overview_table_flow_projection: true,
      historical_unknown_failed_kept_null: flow.lanes.some((lane) => lane.failed === null), cursor: flow.cursor });
  }
}
async function visibleFormatting(page, fixture) {
  const audit = await page.evaluate(() => {
    const text = [], forbiddenEffects = [], backgrounds = [];
    for (const item of document.querySelectorAll('body *')) {
      if (!item.getClientRects().length || item.closest('pre,code,title,script,style') || getComputedStyle(item).visibility === 'hidden') continue;
      const css = getComputedStyle(item);
      for (const node of item.childNodes) if (node.nodeType === Node.TEXT_NODE && node.textContent.trim()) text.push(node.textContent.trim());
      if (/gradient/u.test(css.backgroundImage) || css.backdropFilter !== 'none' || css.textShadow !== 'none') forbiddenEffects.push({ tag: item.tagName, class: item.className?.baseVal || item.className, background: css.backgroundImage, blur: css.backdropFilter, textShadow: css.textShadow });
    }
    for (const selector of ['body','.topbar','.sidebar','.workspace']) { const value = getComputedStyle(document.querySelector(selector)).backgroundColor; backgrounds.push({ selector, value }); }
    return { text, forbiddenEffects, backgrounds };
  });
  assert.deepEqual(audit.forbiddenEffects, [], 'gradient/glow/blur effect present');
  const bad = audit.text.filter((value) => /\b0\.\d{5,}\b/u.test(value) || /\b[0-9a-fA-F]{32,}\b/u.test(value) || /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:/u.test(value));
  assert.deepEqual(bad, [], 'ordinary visible UI has an unformatted value; JSON projections and hover titles are excluded');
  layout.push({ fixture, ordinary_values_formatted: true, sanitized_json_and_full_hover_title_exception: true, neutral_background_observations: audit.backgrounds });
}
async function labelGeometry(page) {
  const value = await page.evaluate(() => {
    const stage = document.querySelector('#topology-stage').getBoundingClientRect(), overlay = document.querySelector('#topology-node-list > svg'), physical = overlay.getBoundingClientRect();
    const layout = window.transferSessionFlowMetrics().layout, viewBox = overlay.viewBox.baseVal;
    return { stage: { x: stage.x, y: stage.y, width: stage.width, height: stage.height }, overlay: { width: physical.width, height: physical.height }, viewBox: { width: viewBox.width, height: viewBox.height },
      labels: [...overlay.querySelectorAll('.flow-node-label')].map((label) => { const rect = label.getBoundingClientRect(), kind = label.dataset.nodeKind,
        id = label.dataset.agentId || label.dataset.laneId || 'sender', node = layout.nodes.find((item) => item.kind === kind && item.id === id);
        return { kind, id, node, left: rect.left - stage.left, top: rect.top - stage.top, right: rect.right - stage.left, bottom: rect.bottom - stage.top, font: parseFloat(getComputedStyle(label).fontSize) }; }) };
  });
  layout.push({ flow_label_physical_geometry: value });
  assert.equal(value.labels.length, 8); assert(Math.abs(value.viewBox.width - value.overlay.width) <= 1 && Math.abs(value.viewBox.height - value.overlay.height) <= 1, 'label SVG is scaled rather than physical CSS text size');
  for (const label of value.labels) {
    assert(label.font >= 12); assert(label.left >= -1 && label.top >= -1 && label.right <= value.stage.width + 1 && label.bottom <= value.stage.height + 1, 'Flow label clipped: ' + label.id);
    assert(label.top >= label.node.y + label.node.radius + 5, 'label overlaps disc: ' + label.id);
  }
  const sender = value.labels.find((label) => label.kind === 'sender').node;
  const agent = value.labels.find((label) => label.kind === 'agent').node;
  const receiver = value.labels.find((label) => label.kind === 'receiver').node;
  // The stable scrollbar gutter is outside the graph's usable client width.
  assert(Math.abs(sender.x - (value.viewBox.width - receiver.x)) <= 1, 'Flow outer margins differ inside the usable graph width');
  assert(Math.abs((agent.x - sender.x) - (receiver.x - agent.x)) <= 1, 'Flow columns are not evenly spaced');
}
async function lineStyles(page, fixture) {
  const values = await page.locator('.trust-threshold,.quarantine-line,.transition-line,.timeline-mark').evaluateAll((items) => items.map((item) => {
    const css = getComputedStyle(item), bounds = item.getBoundingClientRect(); return { class: item.getAttribute('class'), stroke: css.stroke, width: parseFloat(css.strokeWidth), opacity: parseFloat(css.strokeOpacity), dash: css.strokeDasharray, height: bounds.height }; }));
  assert(values.length > 0, fixture + ' no actual evidence chart lines inspected');
  for (const value of values) { assert(value.stroke !== 'none' && value.width > 0 && value.opacity > 0, 'chart evidence line invisible: ' + value.class); if (value.class.includes('trust-threshold')) assert(!['none','0px'].includes(value.dash)); }
  accuracy.push({ fixture, actual_computed_line_styles: values });
}
async function agentCharts(page, data, fixture) {
  const rows = page.locator('#agent-list [data-agent-id]'); assert.equal(await rows.count(), data.agents.length);
  for (const agent of data.agents) {
    const row = page.locator(`#agent-list [data-agent-id="${agent.id}"]`), exact = agent.history.reduce((n, point) => n + Number(Number.isFinite(point.security_trust)) + Number(Number.isFinite(point.operational_reliability)), 0);
    const actual = await row.locator('.agent-chart svg').evaluate((chart) => ({
      width: chart.viewBox.baseVal.width, height: chart.viewBox.baseVal.height,
      permanent_markers: chart.querySelectorAll('path.trust-points').length,
      plot: { top: Number(chart.dataset.plotTop), bottom: Number(chart.dataset.plotBottom) },
      lines: [...chart.querySelectorAll('polyline[data-series]')].map((node) => ({ key: node.dataset.series,
        points: [...node.points].map((point) => [point.x, point.y]), dash: getComputedStyle(node).strokeDasharray })) }));
    assert(actual.height <= 120, 'Agent chart remained oversized');assert.equal(actual.permanent_markers, 0, 'permanent sample beads remain');
    const timestamps = data.agents.flatMap((item) => item.history.map((point) => Date.parse(point.timestamp))).filter(Number.isFinite),
      first = Math.min(...timestamps), end = Math.max(first + 1, ...timestamps);
    let validated = 0;
    for (const key of ['security_trust','operational_reliability']) {
      const samples = agent.history.filter((point) => Number.isFinite(Date.parse(point.timestamp)) && Number.isFinite(point[key])).slice().sort((a,b) => Date.parse(a.timestamp)-Date.parse(b.timestamp)),
        expected = samples.map((point) => [40 + (Date.parse(point.timestamp)-first)/(end-first)*(actual.width-58),
          actual.plot.top + (1-Math.min(1,Math.max(0,point[key])))*(actual.height-actual.plot.top-actual.plot.bottom)]),
        line = actual.lines.find((item) => item.key === key);
      if (expected.length > 1) {
        assert(line); assert.equal(line.points.length,expected.length);
        expected.forEach((point,index) => point.forEach((value,axis) => assert(Math.abs(line.points[index][axis]-value)<.001,'trust curve dropped/changed a recorded vertex')));
        if (key === 'operational_reliability') assert(!['none','0px'].includes(line.dash), 'O must remain distinguishable from coincident S');
      } else assert.equal(line, undefined);
      validated += expected.length;
    }
    assert.equal(validated, exact, 'chart added/dropped trust samples');
    if (exact) assert.equal(await row.locator('.trust-threshold').count(), 2);
  }
  assert.equal(await page.locator('#agent-chart-description').count(), 1, 'chart explanation must occur once');
  const first = page.locator('#agent-list .agent-chart svg').first(); const box = await first.boundingBox();
  if (box) { await page.mouse.move(box.x + box.width * .55, box.y + box.height * .5); assert.equal(await page.locator('.agent-crosshair[visibility="visible"]').count(), await page.locator('.agent-crosshair').count()); }
  await page.mouse.move(12, 60);
  assert.equal(await page.locator('.agent-crosshair[visibility="visible"]').count(), 0, 'no cursor may remain when no chart is hovered');
  await lineStyles(page, fixture); await visibleFormatting(page, fixture + '-agents');
}
async function receiverMiniatures(page, data, fixture) {
  await page.locator('[data-view="overview"]').click();
  for (const lane of data.lanes) {
    const toggle = page.locator(`#lane-list tr[data-lane-id="${lane.id}"] .receiver-expand`); await toggle.click();
    const group = page.locator(`#lane-list tr[data-lane-id="${lane.id}"]`).locator('..');
    const shapes = await group.locator('.receiver-mini .outcome-marker').evaluateAll((items) => items.map((item) => ({ category: item.dataset.category, count: Number(item.dataset.count), timestamp: item.dataset.timestamp, tag: item.tagName.toLowerCase() })));
    for (const item of shapes) { const bucket = data.timeline.find((row) => row.lane_id === lane.id && row.timestamp === item.timestamp); assert(bucket);
      const expected = Object.entries(bucket.counts).filter(([key]) => (key.startsWith('rejected') ? 'rejected' : key.startsWith('failed') ? 'failed' : key) === item.category).reduce((sum, [, count]) => sum + count, 0);
      assert.equal(item.count, expected); assert.equal(item.tag, item.category === 'rejected' ? 'path' : item.category === 'failed' ? 'rect' : 'circle'); }
    accuracy.push({ fixture, receiver_mini: lane.id, exact_noncompleted_shapes: shapes }); await axe(page, fixture + '-expanded-receiver-' + lane.id); await toggle.click();
  }
}
async function diagnostics(page, data) {
  assert.equal(data.diagnostic_rules.length, 5);
  const text = await page.locator('#diagnostic-summary').innerText(); assert(text.includes('5 checks') || text.includes('5 rules evaluated'));
  if (!data.diagnostics.length) assert(text.includes('none triggered'));
  const disclosure = page.locator('#diagnostic-findings');
  assert.equal(await disclosure.getAttribute('open'), null, 'diagnostics must default to one collapsed summary');
  const expected = new Map();for (const hit of data.diagnostics) expected.set(hit.code, (expected.get(hit.code) || 0) + 1);
  const groups = await page.locator('.diagnostic-group').evaluateAll((items) => items.map((item) => ({ code: item.dataset.ruleCode,
    count: Number(item.dataset.hitCount), title: item.querySelector('summary')?.textContent || '', hits: item.querySelectorAll('.diagnostic-hit').length })));
  assert.equal(groups.length, expected.size);assert.equal(new Set(groups.map((group) => group.code)).size, groups.length, 'a diagnostic rule appears twice');
  for (const group of groups) { assert.equal(group.count, expected.get(group.code));assert.equal(group.hits, group.count);assert(group.title.includes(String(group.count)), 'rule title lacks exact hit count'); }
  if (groups.length) {
    await disclosure.locator(':scope > summary').click();
    assert(await page.locator('#diagnostic-list > .diagnostic-group:visible').count() <= 3, 'default expanded diagnostics show more than three rules');
    const firstGroup = page.locator('#diagnostic-list > .diagnostic-group').first();await firstGroup.locator(':scope > summary').click();
    for (const hit of await firstGroup.locator('.diagnostic-hit').all()) {
      assert((await hit.innerText()).includes('View evidence'));
      if (await hit.getAttribute('data-receiver-context') === 'true') assert((await hit.innerText()).includes('may be caused by an unreachable Receiver rather than the agents'));
    }
    await firstGroup.locator(':scope > summary').click();await disclosure.locator(':scope > summary').click();
  }
  await page.locator('#diagnostic-rules summary').click(); assert.equal(await page.locator('#diagnostic-rule-list li').count(), 5);
  assert.deepEqual(await page.locator('#diagnostic-rule-list li').evaluateAll((items) => items.map((item) => item.dataset.ruleCode)), data.diagnostic_rules.map((item) => item.code));
  await page.locator('#diagnostic-rules summary').click();
}
async function timeline(page, data, fixture) {
  await page.locator('[data-view="timeline"]').click(); await page.locator('#timeline-zoom').selectOption('all');
  const tracks = await page.locator('#timeline-chart .event-track-row').evaluateAll((items) => items.map((item) => ({ track: item.dataset.track,
    top: item.getBoundingClientRect().top, height: item.getBoundingClientRect().height })));
  assert.equal(tracks.length, 4);assert.equal(new Set(tracks.map((track) => track.track)).size, 4);
  for (let index = 1; index < tracks.length; index++) assert(tracks[index].top >= tracks[index - 1].top + tracks[index - 1].height - .5, 'event tracks overlap');
  const ticks = await page.locator('#timeline-chart [data-tick-ms]').evaluateAll((items) => items.map((item) => ({ time: Number(item.dataset.tickMs), text: item.textContent })));
  assert(ticks.length >= 2);assert(ticks.every((tick) => tick.time % 1000 === 0 && !/\.\d/u.test(tick.text)), 'timeline ticks must be whole seconds');
  const marks = await page.locator('#timeline-chart [data-category][data-count]').evaluateAll((items) => items.map((item) => ({ lane: item.dataset.laneId,
    time: item.dataset.timestamp, category: item.dataset.category, count: Number(item.dataset.count), tag: item.tagName.toLowerCase(),
    width: item.getBoundingClientRect().width, height: item.getBoundingClientRect().height, role: item.getAttribute('role'), title: item.getAttribute('aria-label') })));
  assert(marks.length > 0); let rare = 0;
  for (const mark of marks) {
    const bucket = data.timeline.find((row) => row.lane_id === mark.lane && row.timestamp === mark.time); assert(bucket, 'timeline mark lacks source bucket');
    const wanted = Object.entries(bucket.counts).filter(([name]) => (name.startsWith('rejected') ? 'rejected' : name.startsWith('failed') ? 'failed' : name) === mark.category).reduce((sum, [, count]) => sum + count, 0);
    assert.equal(mark.count, wanted, 'visible marker changed original count'); assert.equal(mark.role, 'button'); assert(mark.title);
    if (mark.category !== 'completed') { rare++; assert(Math.max(mark.width, mark.height) >= 4, 'single rejection is invisible'); }
  }
  const chart = page.locator('#timeline-chart svg'), bounds = await chart.boundingBox(), fullDomain = (await viewMetrics(page)).timeline_effective_domain;
  await page.mouse.move(bounds.x + bounds.width * .6, bounds.y + bounds.height * .6); await page.mouse.wheel(0, -120);
  await waitFor(page, (full) => { const d = window.transferSessionViewMetrics().timeline_effective_domain; return d.last - d.first < full.last - full.first; }, fullDomain);
  const wheelDomain = (await viewMetrics(page)).timeline_effective_domain;
  await page.mouse.move(bounds.x + bounds.width * .35, bounds.y + bounds.height - 10); await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width * .75, bounds.y + bounds.height - 10, { steps: 8 }); await page.mouse.up();
  const dragDomain = (await viewMetrics(page)).timeline_effective_domain;
  assert(dragDomain.last - dragDomain.first < wheelDomain.last - wheelDomain.first, 'timeline drag did not select a narrower interval');
  await page.mouse.dblclick(bounds.x + bounds.width * .6, bounds.y + bounds.height - 10);
  await waitFor(page, (full) => { const d = window.transferSessionViewMetrics().timeline_effective_domain; return d.first === full.first && d.last === full.last; }, fullDomain);
  const target = page.locator('#timeline-chart [data-category][data-count]').first(); await target.hover();
  assert(!(await page.locator('#timeline-hover').innerText()).startsWith('Drag to select'));
  await target.focus(); await page.keyboard.press('Enter'); await page.locator('#inspector-view').waitFor({ state: 'visible' });
  assert((await page.locator('#event-time-filter').innerText()).includes('UTC'));
  assert(new URL(page.url()).searchParams.has('from') && new URL(page.url()).searchParams.has('to'));
  accuracy.push({ fixture, timeline_marks: marks.length, visible_noncompleted: rare, exact_counts_unchanged: true,
    interaction: { full: fullDomain, wheel: wheelDomain, drag: dragDomain, doubleclick_restored: true } }); return marks;
}
async function attemptDrawer(page, data, fixture) {
  await page.locator('[data-view="inspector"]').click(); await page.locator('#clear-filters').click();
  const rejected = data.events.find((event) => event.status === 'rejected' && event.reason === 'hash_mismatch' && Number.isInteger(event.chunk_index));
  const chosen = rejected || data.events.find((event) => Number.isInteger(event.chunk_index)); assert(chosen);
  await page.locator('#filter-chunk').fill(String(chosen.chunk_index));
  if (rejected) await page.locator('#filter-reason').selectOption('hash_mismatch');
  const row = page.locator('#event-list tr[data-sequence]').first(); await row.focus(); await page.keyboard.press('Enter');
  await page.locator('#chunk-history').waitFor({ state: 'visible' });
  const wanted = data.attempts.filter((item) => item.chunk_index === chosen.chunk_index);
  assert.equal(await page.locator('#attempt-list .attempt-row').count(), wanted.length, 'chunk history missing lane attempts');
  if (rejected) assert((await page.locator('#attempt-list').innerText()).includes('hash_mismatch'));
  const event = JSON.parse(await page.locator('#event-json').innerText()); assert.equal(event.chunk_index, chosen.chunk_index);
  assert(!JSON.stringify(event).includes(token)); assert.equal(await page.locator('#event-json').getAttribute('tabindex'), '0');
  await axe(page, fixture + '-events-detail'); return { rejected_chunk: rejected?.chunk_index, all_lane_attempts: wanted.length };
}
async function viewportAndStyle(page, fixture) {
  const settled = async () => waitFor(page, () => {
    const stage = document.querySelector('#topology-stage'), flow = window.transferSessionFlowMetrics();
    return flow.layout?.width === stage.clientWidth && flow.layout?.viewport_height === stage.clientHeight;
  });
  for (const theme of ['light','dark']) {
    await page.locator('#theme-choice').selectOption(theme); assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
    for (const viewport of [{ width: 768, height: 900 }, { width: 1280, height: 800 }, { width: 1920, height: 1080 }]) {
      await page.setViewportSize(viewport); await page.locator('[data-view="overview"]').click(); await settled();
      const measured = await page.evaluate(() => ({ overflow: document.documentElement.scrollWidth > innerWidth,
        header: document.querySelector('.topbar').getBoundingClientRect().height, sidebar: document.querySelector('.sidebar').getBoundingClientRect().width,
        small_text: [...document.querySelectorAll('body *')].filter((item) => item.childNodes.length && [...item.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim())
          && item.getClientRects().length && getComputedStyle(item).visibility !== 'hidden' && parseFloat(getComputedStyle(item).fontSize) < 12).map((item) => ({ tag: item.tagName, size: getComputedStyle(item).fontSize })) }));
      assert.equal(measured.overflow, false, theme + ' horizontal overflow'); assert(measured.header <= 56.5); assert(measured.sidebar <= 200.5); assert.deepEqual(measured.small_text, []);
      layout.push({ fixture, theme, viewport, ...measured });
    }
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  await settled();
}
async function keyboard(page) {
  await page.locator('body').click({ position: { x: 500, y: 58 } });
  for (const [key, view] of [['1','overview'], ['2','timeline'], ['3','agents'], ['4','inspector']]) { await page.keyboard.press(key); await page.locator('#' + view + '-view').waitFor({ state: 'visible' }); }
  await page.keyboard.press('/'); assert.equal(await page.locator('#filter-search').evaluate((item) => document.activeElement === item), true);
  await page.locator('#filter-search').blur(); await page.keyboard.press('1'); await seek(page, 0);
  const before = (await metrics(page)).cursor; await page.keyboard.press('ArrowRight'); assert((await metrics(page)).cursor > before);
  await page.keyboard.press('ArrowLeft'); assert((await metrics(page)).cursor <= before);
  await page.keyboard.press('Space'); assert.equal((await metrics(page)).playing, true); await page.keyboard.press('Space'); assert.equal((await metrics(page)).playing, false);
  await page.keyboard.press('?'); await page.locator('#shortcuts-dialog').waitFor({ state: 'visible' }); await axe(page, 'keyboard-shortcuts');
  await page.keyboard.press('Escape'); await page.locator('#shortcuts-dialog').waitFor({ state: 'hidden' });
  await page.locator('#integrity-toggle').focus(); await page.keyboard.press('Enter'); await page.locator('#integrity-panel').waitFor({ state: 'visible' });
  await axe(page, 'integrity-details'); await page.keyboard.press('Escape'); await page.locator('#integrity-panel').waitFor({ state: 'hidden' });
  await page.keyboard.press('Tab');
  const focus = await page.evaluate(() => { const item = document.activeElement, css = getComputedStyle(item); return { visible: item.matches(':focus-visible'), outline: css.outlineStyle, width: parseFloat(css.outlineWidth), shadow: css.boxShadow }; });
  assert(focus.visible && (focus.outline !== 'none' && focus.width > 0 || focus.shadow !== 'none'), 'keyboard focus lacks a visible indicator');
  keyboardChecks.push({ shortcuts_1_to_4: true, search: true, replay_step_and_space: true, escape_details: true, visible_focus: focus });
}
async function scenario(page, url, name) {
  step = name + ' real fixture'; await login(page, url); const data = await snapshot(page); await flowParity(page, data, name); await diagnostics(page, data);
  if (name === 'malicious') { assert(data.agents.some((agent) => agent.id === 'a4' && agent.state === 'quarantined')); }
  else assert(data.lanes.some((lane) => lane.id === 'r3' && lane.state === 'failed' && lane.reason === 'receiver_unreachable'));
  await cursorCoherence(page, name); await receiverMiniatures(page, data, name); await viewportAndStyle(page, name); await labelGeometry(page);
  await page.locator('#theme-choice').selectOption('light'); await visibleFormatting(page, name + '-light'); await screenshot(page, name + '-overview-light.png'); await axe(page, name + '-overview-light');
  await page.locator('#theme-choice').selectOption('dark'); await visibleFormatting(page, name + '-dark'); await screenshot(page, name + '-overview-dark.png'); await axe(page, name + '-overview-dark');
  if (name === 'blackhole' && data.diagnostics.length) {
    await page.locator('#diagnostic-findings > summary').click();
    await page.locator('#diagnostic-list > .diagnostic-group > summary').first().click();
    const filename = path.join(output, 'blackhole-diagnostics-expanded.png');
    await page.locator('#diagnostic-findings').screenshot({ path: filename, animations: 'disabled' });
    const bytes = fs.readFileSync(filename);screenshots.push({ file: path.basename(filename), bytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex') });
    await axe(page, 'blackhole-expanded-diagnostics');
    await page.locator('#diagnostic-list > .diagnostic-group > summary').first().click();await page.locator('#diagnostic-findings > summary').click();
  }
  await page.locator('#theme-choice').selectOption('light'); await timeline(page, data, name); await page.locator('[data-view="timeline"]').click();
  await lineStyles(page, name + '-timeline'); await visibleFormatting(page, name + '-timeline'); await screenshot(page, name + '-timeline.png'); await axe(page, name + '-timeline');
  await page.locator('[data-view="agents"]').click();
  if (name === 'malicious') { const a4 = await page.locator('#agent-list [data-agent-id="a4"]').innerText(); assert(a4.includes('quarantined') && a4.includes('security_evidence:hash_mismatch')); assert(!a4.includes('unknown')); }
  await agentCharts(page, data, name); await screenshot(page, name + '-agents.png'); await axe(page, name + '-agents');
  const history = await attemptDrawer(page, data, name); await screenshot(page, name + '-events-detail.png');
  await page.keyboard.press('Escape'); await page.locator('#chunk-history').waitFor({ state: 'hidden' });
  await page.locator('[data-view="overview"]').click(); await seek(page, 1000); await page.setViewportSize({ width: 1920, height: 1080 });
  await page.locator('#presentation-button').click(); assert.equal(await page.locator('.sidebar').isVisible(), false);
  assert.equal(await page.locator('.receivers-section').isVisible(), false); await screenshot(page, name + '-presentation-1920.png', false); await axe(page, name + '-presentation');
  await page.locator('#presentation-button').click(); await page.setViewportSize({ width: 1280, height: 800 });
  accuracy.push({ fixture: name, integrity: data.integrity, lanes: data.lanes, agents: data.agents, ...history }); return data;
}

async function main() {
  assert(output && token.length >= 32 && urls.normal && urls.before && urls.malicious && urls.blackhole && urls.performance && urls.tampered);
  for (const value of Object.values(urls)) assert(['127.0.0.1','[::1]'].includes(new URL(value).hostname), 'browser fixture is not loopback');
  // Full Chromium's new headless mode uses the available GPU. The separate
  // headless shell forces software rendering; its failed runs are retained.
  browser = await launchSessionBrowser();
  const c = await context(), page = await c.newPage();
  if (process.env.SESSION_BROWSER_PROBE === '1') {
    step = 'minimal real malicious WebGL probe'; await login(page, urls.malicious); const data = await snapshot(page);
    await flowParity(page, data, 'probe-malicious'); await labelGeometry(page); await screenshot(page, 'probe-malicious-overview.png');
    await page.locator('#topology-speed').selectOption('16'); await seek(page, 0); await page.locator('#topology-play').click();
    await waitFor(page, () => { const value = window.transferSessionFlowMetrics(); return !value.playing && value.authoritative_at_end; }, null, 45000);
    const descriptive = await metrics(page); await performanceSuite();
    const value = { schema: 'transferctl-session-browser-round4-probe-v1', acceptance_complete: false, descriptive_playback_metrics: descriptive, tti: ttiEvidence, playback: playbackEvidence, debugScreenshots, screenshots, errors, consoleErrors, external };
    assert.deepEqual(errors, []); assert.deepEqual(consoleErrors, []); assert.deepEqual(external, []);
    fs.writeFileSync(path.join(output, 'probe-result.json'), JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
    console.log('Minimal read-only real malicious WebGL probe PASS; full acceptance not executed.'); return;
  }
  assert.equal((await c.request.get(new URL('/api/status', urls.normal).href)).status(), 401);
  assert.equal((await c.request.get(new URL('/api/loading', urls.normal).href)).status(), 401);
  await login(page, urls.normal, true); const normal = await snapshot(page); assert.equal(normal.integrity.chain_status, 'verified'); assert(normal.lanes.every((lane) => lane.verified && lane.state === 'verified'));
  await flowParity(page, normal, 'normal'); await diagnostics(page, normal); await keyboard(page);
  await signout(page); assert.equal((await c.request.get(new URL('/api/status', urls.normal).href)).status(), 401);
  await login(page, urls.before); const before = await snapshot(page), codes = new Set(before.diagnostics.map((item) => item.code));
  assert(codes.has('receiver_write_failed') && codes.has('matching_failure_boundary')); assert(before.lanes.filter((lane) => lane.completed === 84).length >= 2);
  await flowParity(page, before, 'before84'); await timeline(page, before, 'before84'); await signout(page);
  const malicious = await scenario(page, urls.malicious, 'malicious'); await signout(page);
  await scenario(page, urls.blackhole, 'blackhole'); await signout(page);
  await login(page, urls.tampered); const tampered = await snapshot(page); assert.equal(tampered.integrity.chain_status, 'broken'); assert(tampered.integrity.first_break_line > 0);
  assert((await page.locator('#integrity-toggle').innerText()).toLowerCase().includes('broken'));
  await page.locator('#integrity-toggle').click(); assert((await page.locator('#chain-badge').innerText()).toLowerCase().includes('broken'));
  assert.equal(await page.locator('.integrity-badges .badge.good').count(), 0); await axe(page, 'broken-chain-details');
  await page.keyboard.press('Escape'); await signout(page);
  // Remaining suites are defined below; all share the original loopback/CSP,
  // privacy, evidence-accuracy, no-write, and authentication boundaries.
  await hiddenViewCacheSuite(); await fallbackSuite(); await loadingProgressSuite(); await loadingFailureSuite(); await sameHistorySessionCacheSuite(); await stressSuite(); await colorBlindSuite(malicious); await previewSuite(); await performanceSuite();
  assert.deepEqual(errors, []); assert.deepEqual(consoleErrors, []); assert.deepEqual(external, []);
  assert(posts.every((item) => ['/api/session','/api/logout'].includes(item)));
  const result = { schema: 'transferctl-session-browser-v4', completed_utc: new Date().toISOString(), default_language: 'en',
    started_from_real_replays: true, accuracy, flow_observations: flowChecks, screenshots, debug_screenshots: debugScreenshots, accessibility,
    layout, keyboard: keyboardChecks, tti: ttiEvidence, playback: playbackEvidence, stress_20000: stressChecks, preview: previewEvidence,
    vendored_axe: { version: '4.14.0', sha256: expectedAxeSHA },
    invalid_login_rejected: true, unauthenticated_data_rejected: true, logout_invalidates_session: true,
    deleted_event_visible_alarm: true, readonly_posts: [...new Set(posts)], expected_auth_responses: expectedAuth,
    injected_loading_failure_console_responses: intentionalLoadingFailures,
    external_request_count: external.length, page_errors: errors, console_errors: consoleErrors };
  const serialized = JSON.stringify(result, null, 2) + '\n'; assert(!serialized.includes(token));
  fs.writeFileSync(path.join(output, 'browser-result.json'), serialized, { flag: 'wx' });
  console.log('Session browser round4: real evidence, read-only/CSP/privacy, Flow, accessibility and measured performance PASS.');
}

// These suites use actual browser measurements, never estimates or thresholds
// derived from the implementation. Each failure is retained by the Go runner.

async function hiddenViewCacheSuite() {
  step = 'native hidden-view cache preserves focus and accessibility boundaries';
  const c = await context(), page = await c.newPage();await login(page, urls.malicious);
  await waitFor(page, () => document.querySelector('#agent-list button') && document.querySelector('#timeline-chart svg'));
  const boundaries = await page.evaluate(() => [...document.querySelectorAll('.view-panel[hidden]')].map((panel) => {
    const control = panel.querySelector('button,input,select,[tabindex]');control?.focus({ preventScroll: true });
    return { id: panel.id, content_visibility: getComputedStyle(panel).contentVisibility, height: panel.getBoundingClientRect().height,
      accepted_focus: panel.contains(document.activeElement), control_visible: control ? control.checkVisibility() : false };
  }));
  assert.equal(boundaries.length, 3);
  assert(boundaries.every((item) => item.content_visibility === 'hidden' && item.height === 0 && !item.accepted_focus && !item.control_visible));
  const cdp = await c.newCDPSession(page);await cdp.send('DOM.enable');
  const remote = await cdp.send('Runtime.evaluate', { expression: 'document.querySelector("#agent-list button")', returnByValue: false });
  assert(remote.result.objectId);
  const described = await cdp.send('DOM.describeNode', { objectId: remote.result.objectId });
  const ax = await cdp.send('Accessibility.getPartialAXTree', { backendNodeId: described.node.backendNodeId, fetchRelatives: false });
  assert(ax.nodes.some((node) => node.backendDOMNodeId === described.node.backendNodeId && node.ignored === true), 'hidden chart control entered the accessibility tree');
  await cdp.send('Runtime.releaseObject', { objectId: remote.result.objectId });await cdp.detach();
  flowChecks.push({ native_hidden_view_cache: boundaries, hidden_control_ignored_by_accessibility_tree: true, original_overscan_unchanged: 8 });
  await axe(page, 'native-hidden-view-cache');await c.close();
}

async function fallbackSuite() {
  step = 'WebGL and reduced-motion SVG fallback';
  for (const mode of ['webgl-unavailable','reduced-motion']) {
    const c = await context({ reducedMotion: mode === 'reduced-motion' ? 'reduce' : 'no-preference' });
    if (mode === 'webgl-unavailable') await c.addInitScript(() => { const getContext = HTMLCanvasElement.prototype.getContext; HTMLCanvasElement.prototype.getContext = function(kind, ...args) { return kind === 'webgl2' ? null : getContext.call(this, kind, ...args); }; });
    const page = await c.newPage(); await login(page, urls.malicious); const data = await snapshot(page);
    const value = await flowParity(page, data, mode, '2d');
    assert.equal(await page.locator('#topology-stage > svg.flow-svg').count(), 1, 'exactly one fallback graph');
    assert.equal(await page.locator('#topology-node-list > svg').count(), 1, 'one shared label/evidence overlay');
    const labels = await page.locator('#topology-node-list').innerText(); assert(labels.includes('a4') && labels.includes('quarantined'));
    if (mode === 'reduced-motion') { assert.equal(value.data_animation_active, false); assert.equal(value.symbols_shown, 0); assert.equal(await page.locator('#topology-stage canvas').count(), 0); }
    await seek(page, 0); assert.equal((await metrics(page)).authoritative_at_end, false); await seek(page, 1000); assert.equal((await metrics(page)).authoritative_at_end, true);
    await axe(page, mode + '-fallback'); await c.close();
  }
}

async function readIsolationReceipt(readyFile, deadline, observation) {
  while (Date.now() < deadline) {
    observation.read_attempts++;
    try {
      const bytes = fs.readFileSync(readyFile, 'utf8');
      observation.last_read_bytes = Buffer.byteLength(bytes);
      const receipt = JSON.parse(bytes);
      observation.complete_JSON_read = true;
      return receipt;
    } catch (error) {
      if (error.code === 'ENOENT') observation.missing_reads++;
      else if (error instanceof SyntaxError) observation.incomplete_JSON_reads++;
      else throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error('Fixture-loader receipt did not become complete valid JSON before the existing isolation deadline; read_attempts='
    + observation.read_attempts + ', missing_reads=' + observation.missing_reads + ', incomplete_JSON_reads=' + observation.incomplete_JSON_reads);
}

async function performanceSuite() {
  step = 'actual512 cold/warm first interactive';
  const failures = [];
  const check = (condition, message) => { if (!condition) failures.push(message); };
  // No other visible/hidden WebGL fixture, axe scan, recording or screenshot is
  // alive during this suite. Every observed frame interval is retained.
  for (const old of contexts.splice(0)) await old.close().catch(() => {});
  await browser.close();
  const barrier = process.env.SESSION_BROWSER_PERF_BARRIER_FILE, readyFile = process.env.SESSION_BROWSER_PERF_READY_FILE;
  assert(barrier && readyFile, 'explicit local fixture-loader isolation barrier required');
  const pendingBarrier = barrier + '.pending';assert(!fs.existsSync(barrier));
  fs.writeFileSync(pendingBarrier, JSON.stringify({ request: true }) + '\n', { flag: 'wx' });fs.renameSync(pendingBarrier, barrier);
  const barrierDeadline = Date.now() + 30000;
  const receiptObservation = { read_attempts: 0, missing_reads: 0, incomplete_JSON_reads: 0, last_read_bytes: null, complete_JSON_read: false,
    existing_deadline_ms: 30000, retry_interval_ms: 25, raw_receipt_contents_recorded: false };
  flowChecks.push({ fixture_loader_receipt_handoff: receiptObservation });
  const isolated = await readIsolationReceipt(readyFile, barrierDeadline, receiptObservation);
  assert(fs.existsSync(readyFile), 'other fixture loaders did not close before performance measurement');
  assert.equal(isolated.active_fixture, 'performance');assert.equal(isolated.closed_fixture_loaders.length, 5);
  browser = await launchSessionBrowser();
  const c = await context(), page = await c.newPage(), authStarted = nodePerformance.now();
  const response = await c.request.post(new URL('/api/session', urls.performance).href,
    { headers: { Origin: new URL(urls.performance).origin }, data: { token } });
  assert.equal(response.status(), 200); const authCompleted = nodePerformance.now();
  const navigationStarted = nodePerformance.now();
  await page.goto(urls.performance, { waitUntil: 'domcontentloaded' }); await loaded(page);
  await waitFor(page, () => window.__sessionBrowserBoot.first_operable_ms !== null);
  const coldDone = nodePerformance.now(), cold = await viewMetrics(page);
  const coldLayout = await page.evaluate(() => window.__sessionBrowserLayout);
  const browserTiming = () => ({ boot: window.__sessionBrowserBoot, long_tasks: window.__sessionBrowserLongTasks,
    resources: performance.getEntriesByType('resource').map((entry) => ({ path: new URL(entry.name).pathname, initiator: entry.initiatorType,
      start_ms: entry.startTime, duration_ms: entry.duration, request_start_ms: entry.requestStart, response_start_ms: entry.responseStart,
      response_end_ms: entry.responseEnd, transfer_size: entry.transferSize, encoded_body_size: entry.encodedBodySize, decoded_body_size: entry.decodedBodySize })),
    navigation: performance.getEntriesByType('navigation').map((entry) => ({ start_ms: entry.startTime, response_end_ms: entry.responseEnd,
      dom_content_loaded_ms: entry.domContentLoadedEventEnd, load_end_ms: entry.loadEventEnd })) });
  const coldBrowser = await page.evaluate(browserTiming), coldOperable = coldBrowser.boot.first_operable_ms;
  ttiEvidence = { fixture: 'actual-v3-512-three-lane', cold: { auth_preparation_ms: authCompleted - authStarted,
    auth_request_start_to_interactive_ms: navigationStarted - authStarted + coldOperable,
    auth_response_to_interactive_ms: navigationStarted - authCompleted + coldOperable,
    navigation_to_interactive_ms: coldOperable, assertion_drain_wall_ms: coldDone - navigationStarted, app_first_interactive_ms: cold.first_interactive_ms,
    browser_layout: coldLayout, ...coldBrowser }, boundary: 'Independent init-script per-rAF observation of visible app, three rendered Flow labels/table rows, actual Flow frame, enabled playback and usable navigation, followed by next RAF. Browser navigation start includes HTTP/assets/data/parse/shaders; auth-response boundary additionally includes command scheduling. No prewarm or prior snapshot request. Assertion-drain wall time is retained separately.' };
  Object.assign(ttiEvidence, { server_cache_state: 'Background loaders started at Go harness construction. This navigation is not a cold model parse; a separate single-model cold-startup test records initial verification.',
    interactive_target_ms: 1500, interactive_target_hard_gate: false, target_met: ttiEvidence.cold.navigation_to_interactive_ms < 1500 });
  check(!ttiEvidence.cold.boot.login_visible_before_app, 'Valid-cookie direct navigation displayed login before app');
  const warmStarted = nodePerformance.now(); await page.reload({ waitUntil: 'domcontentloaded' }); await loaded(page);
  await waitFor(page, () => window.__sessionBrowserBoot.first_operable_ms !== null);
  const warmBrowser = await page.evaluate(browserTiming);
  ttiEvidence.warm = { navigation_to_interactive_ms: warmBrowser.boot.first_operable_ms, assertion_drain_wall_ms: nodePerformance.now() - warmStarted,
    app_first_interactive_ms: (await viewMetrics(page)).first_interactive_ms, ...warmBrowser };
  check(!ttiEvidence.warm.boot.login_visible_before_app, 'Valid-cookie reload displayed login before app');
  const data = await snapshot(page); assert(data.lanes.every((lane) => lane.total === 512 && lane.state === 'verified'));
  await flowParity(page, data, 'actual512'); await page.locator('#topology-speed').selectOption('16');
  const cdp = await c.newCDPSession(page); await cdp.send('HeapProfiler.collectGarbage');
  const before = await metrics(page), cycles = [];
  const graphics = await page.evaluate(() => {
    const gl = document.querySelector('#topology-stage canvas')?.getContext('webgl2');
    if (!gl) return { available: false };
    const extension = gl.getExtension('WEBGL_debug_renderer_info');
    return { available: true, version: gl.getParameter(gl.VERSION),
      renderer: extension ? gl.getParameter(extension.UNMASKED_RENDERER_WEBGL) : 'not exposed' };
  });
  playbackEvidence = { fixture: 'actual-v3-512-three-lane', speed: 16, cycles, memory_before: before,
    browser: { channel: 'chromium', version: browser.version(), headless: true, graphics },
    background_loader_isolation: isolated,
    forced_gc_before_and_after: true, other_webgl_contexts_closed: true, fresh_browser_process_for_performance: true,
    parallel_axe_recording_or_screenshots: false,
    external_host_load: process.env.SESSION_BROWSER_PERFORMANCE_ENVIRONMENT || 'Not inferred by the browser; root records host workload scheduling separately.',
    render_duration_is_cpu_call_not_gpu_timer: true, heap_allowance_bytes: 32 * 1024 * 1024,
    frame_time_thresholds_ms: { p95: 20, p99: 34 }, lower_frames_discarded: false, failures };
  for (let index = 0; index < 4; index++) {
    step = 'isolated actual51216x playback cycle' + index;
    await seek(page, 0);
    await page.evaluate(() => { window.__flowBrowserFrames = []; window.__flowBrowserMeasuring = true;
      const frame = (time) => { if (!window.__flowBrowserMeasuring) return; window.__flowBrowserFrames.push(time); requestAnimationFrame(frame); }; requestAnimationFrame(frame); });
    await page.locator('#topology-play').click();
    await waitFor(page, () => { const value = window.transferSessionFlowMetrics(); return !value.playing && value.authoritative_at_end; }, null, 45000);
    const observed = await page.evaluate(() => { window.__flowBrowserMeasuring = false; const times = window.__flowBrowserFrames;
      const intervals = times.slice(1).map((time, index) => time - times[index]);
      return { timestamps_ms: times, intervals_ms: intervals, observed_fps: times.length > 1 ? (times.length - 1) * 1000 / (times.at(-1) - times[0]) : 0 }; });
    const own = await metrics(page), distribution = percentiles(observed.intervals_ms);cycles.push({ ...own, independent_raf: observed, frame_times: distribution });
    check(distribution.samples >= 20 && distribution.p95_ms <= 20 && distribution.p99_ms <= 34,
      '16x playback frame percentiles exceeded20/34ms: ' + JSON.stringify(distribution));
    assert(own.symbols_shown <= 200); assert.equal(own.replay_speed, 16);
  }
  const playbackLayout = await page.evaluate(() => window.__sessionBrowserLayout);
  check(playbackLayout.cls <= .01, 'actual512 navigation/replay cumulative layout shift >.01');
  await seek(page, 1000);
  const staticProjectionBeforeSwitches = (await metrics(page)).projection_count;
  const switched = await page.evaluate(async () => {
    const times = [], switches = [], started = performance.now();let recording = true;
    const frame = (time) => { if (recording) { times.push(time);requestAnimationFrame(frame); } };requestAnimationFrame(frame);
    for (let cycle = 0; cycle < 16; cycle++) for (const view of ['timeline','agents','inspector','overview']) {
      const before = performance.now();document.querySelector(`[data-view="${view}"]`).click();
      const synchronous = performance.now() - before;
      await new Promise(requestAnimationFrame);await new Promise(requestAnimationFrame);
      switches.push({ view, click_ms: before, synchronous_handler_ms: synchronous, next_two_frames_ms: performance.now() - before });
    }
    recording = false;return { timestamps_ms: times, intervals_ms: times.slice(1).map((time,index) => time - times[index]), switches,
      long_tasks: window.__sessionBrowserLongTasks.filter((task) => task.start_ms >= started) };
  });
  const staticProjectionAfterSwitches = (await metrics(page)).projection_count;
  assert.equal(staticProjectionAfterSwitches, staticProjectionBeforeSwitches, 'unchanged static view switches must retain the exact Flow projection');
  const switchPercentiles = percentiles(switched.intervals_ms);
  Object.assign(playbackEvidence, { static_projection_reuse: { before: staticProjectionBeforeSwitches, after: staticProjectionAfterSwitches } });
  Object.assign(playbackEvidence, { view_switch: { ...switched, frame_times: switchPercentiles }, view_switch_cycles: 16,
    percentile_sample_plan: 'Sixteen complete four-view cycles, two rAFs per click, all intervals retained; at least120 samples for a meaningful nearest-rank p99. No idle padding or slow-frame removal.' });
  check(switchPercentiles.samples >= 120 && switchPercentiles.p95_ms <= 20 && switchPercentiles.p99_ms <= 34,
    'view-switch frame percentiles exceeded20/34ms: ' + JSON.stringify(switchPercentiles));
  await cdp.send('HeapProfiler.collectGarbage'); const after = await metrics(page);
  check(Number.isFinite(before.heap_bytes) && Number.isFinite(after.heap_bytes), 'heap measurement unavailable');
  check(after.heap_bytes - before.heap_bytes <= 32 * 1024 * 1024, 'post-GC heap growth >32MiB');
  check(after.gpu_geometries <= before.gpu_geometries + 4 && after.gpu_textures <= before.gpu_textures + 1, 'renderer resource growth');
  const navigationLayout = await page.evaluate(() => window.__sessionBrowserLayout);
  Object.assign(playbackEvidence, { memory_after: after, layout_shift: playbackLayout,
    intentional_programmatic_navigation_layout: navigationLayout,
    layout_boundary: 'Navigation/loading/replay CLS is measured before explicit view changes, as in the original test. Programmatic clicks do not set hadRecentInput; their legitimate footer relocation is retained separately, not misclassified as an unsolicited shift.' });
  await cdp.detach(); await c.close();
  assert.deepEqual(failures, [], 'Strict measured performance requirements failed (all four cycles retained)');
}

async function loadingFailureSuite() {
  step = 'ready-progress then failed-status preserves an explicitly old snapshot';
  const c = await context(), page = await c.newPage();await login(page, urls.malicious);
  const before = await snapshot(page), lanes = before.lanes.map(laneProjection);let injected = 0;
  await c.route('**/api/loading', (route) => route.fulfill({ status: 200, contentType: 'application/json',
    body: JSON.stringify({ ready: true, refreshing: false, phase: 'ready', percent: 100, bytes_processed: 1, bytes_total: 1, generation: 1 }) }));
  page.__intentional503 = true;
  await c.route('**/api/status', (route) => { injected++;return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Session evidence unavailable' }) }); });
  await page.locator('#refresh-button').click();
  await waitFor(page, () => document.getElementById('refresh-status').textContent.includes('previous completed snapshot'));
  assert.equal(injected, 1);assert((await page.locator('#integrity-toggle').innerText()).includes('previous snapshot'));
  assert((await page.locator('#integrity-detail').textContent()).includes('displayed completed snapshot'));
  assert((await page.locator('#integrity-detail').textContent()).includes('Current evidence verification is unavailable'));
  assert.deepEqual((await viewMetrics(page)).overview_lanes, lanes);
  await c.unroute('**/api/status');await c.unroute('**/api/loading');
  await page.locator('#refresh-button').click();
  await waitFor(page, () => !document.getElementById('refresh-status').textContent.includes('Refresh failed'));
  const after = await snapshot(page);assert.deepEqual(after.lanes.map(laneProjection), lanes);
  accuracy.push({ fixture: 'explicit-progress-status-race', injected_status_503: true, old_snapshot_marked: true, old_counts_unchanged: true, retry_restored_snapshot: true });
  await c.close();
}

async function loadingProgressSuite() {
  step = 'explicit pending-verification progress presentation';
  const c = await context(), page = await c.newPage();let released = false, pendingPolls = 0;
  const auth = await c.request.post(new URL('/api/session', urls.malicious).href, { headers: { Origin: new URL(urls.malicious).origin }, data: { token } });assert.equal(auth.status(), 200);
  await c.route('**/api/loading', (route) => {
    if (released) return route.continue();pendingPolls++;
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ready: false, refreshing: true,
      phase: 'verifying_event_chain', percent: 63, bytes_processed: 630, bytes_total: 1000, generation: 0 }) });
  });
  await page.goto(urls.malicious, { waitUntil: 'domcontentloaded' });
  await waitFor(page, () => document.getElementById('boot-message').textContent.includes('63%'));
  assert.equal(await page.locator('#app-view').isVisible(), false);
  assert.equal(await page.locator('#integrity-toggle:visible').count(), 0, 'unverified initial evidence exposed an integrity badge');
  assert(!await page.locator('body').innerText().then((text) => /chain verified|MAC verified/u.test(text)));
  released = true;await loaded(page);
  assert(pendingPolls >= 1);assert((await page.locator('#integrity-toggle').innerText()).includes('Chain verified'));
  accuracy.push({ fixture: 'explicit-presentation-only-progress-mock', progress_percent: 63, pending_polls: pendingPolls,
    verified_before_ready: false, original_real_snapshot_after_release: true, not_a_cold_performance_measurement: true });
  await c.close();
}

async function stressSuite() {
  step = 'explicit derived20000 virtual-row/search stress';
  const c = await context();
  const auth = await c.request.post(new URL('/api/session', urls.malicious).href, { headers: { Origin: new URL(urls.malicious).origin }, data: { token } }); assert.equal(auth.status(), 200);
  const originalResponse = await c.request.get(new URL('/api/status', urls.malicious).href); assert.equal(originalResponse.status(), 200);
  const original = await originalResponse.json(), originals = original.events;
  const events = Array.from({ length: 20000 }, (_, index) => ({ ...originals[index % originals.length], sequence: index + 1 }));
  const synthetic = { ...original, events, warnings: ['Synthetic derived20000 UI stress response, not original authenticated evidence.'],
    integrity: { ...original.integrity, chain_status: 'not_checked', mac_status: 'not_provided', lines: 20000, truncated: false } };
  let statusRequests = 0;
  await c.route('**/api/status', (route) => { statusRequests++; return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(synthetic) }); });
  const page = await c.newPage(); await page.goto(urls.malicious, { waitUntil: 'domcontentloaded' }); await loaded(page);
  await page.locator('[data-view="inspector"]').click(); await page.locator('#clear-filters').click();
  const count = await viewMetrics(page); assert.equal(count.loaded_event_count, 20000); assert.equal(count.filtered_event_count, 20000);
  assert(await page.locator('#event-list tr[data-sequence]').count() <= Math.ceil((await page.locator('#event-scroll').boundingBox()).height / 32) + 16);
  await page.locator('#event-scroll').evaluate((item) => { item.scrollTop = item.scrollHeight; item.dispatchEvent(new Event('scroll')); });
  await waitFor(page, () => [...document.querySelectorAll('#event-list tr[data-sequence]')].some((row) => row.dataset.sequence === '20000'));
  const wanted = events.filter((event) => String(event.reason || '').toLowerCase().includes('hash_mismatch')).length;
  const measured = await page.evaluate(async (expected) => {
    const input = document.querySelector('#filter-search'), started = performance.now(); input.value = 'hash_mismatch'; input.dispatchEvent(new Event('input', { bubbles: true }));
    while (window.transferSessionViewMetrics().filtered_event_count !== expected) {
      if (performance.now() - started > 5000) throw new Error('stress search did not reach exact source count'); await new Promise(requestAnimationFrame);
    }
    await new Promise(requestAnimationFrame);
    return { wall_input_to_next_painted_frame_ms: performance.now() - started, metrics: window.transferSessionViewMetrics() };
  }, wanted);
  stressChecks.push({ source: 'explicit synthetic derivation from actual malicious API projection; no original chain/MAC claim', rows: 20000,
    query: 'hash_mismatch', expected: wanted, observed: measured.metrics.filtered_event_count, ...measured });
  assert(measured.wall_input_to_next_painted_frame_ms < 100, '20000-row search latency >=100ms: ' + measured.wall_input_to_next_painted_frame_ms);
  assert(measured.metrics.filter_duration_ms < 100);
  assert.equal(new URL(page.url()).searchParams.get('q'), 'hash_mismatch');
  await page.locator('#clear-filters').click(); const requestsBefore = statusRequests;
  const rootIdentity = await page.evaluate(() => { window.__sessionRootIdentity = document.querySelector('#app-view'); return window.transferSessionViewMetrics().full_render_count; });
  const frameIntervals = await page.evaluate(async () => {
    const times = []; let recording = true; const frame = (time) => { if (recording) { times.push(time); requestAnimationFrame(frame); } }; requestAnimationFrame(frame);
    for (const view of ['overview','timeline','agents','inspector','overview']) { document.querySelector(`[data-view="${view}"]`).click(); await new Promise(requestAnimationFrame); }
    recording = false; return times.slice(1).map((time, index) => time - times[index]);
  });
  assert.equal(statusRequests, requestsBefore, 'view switches re-requested loaded replay data');
  assert.equal(await page.evaluate(() => window.__sessionRootIdentity === document.querySelector('#app-view')), true);
  assert.equal((await viewMetrics(page)).full_render_count, rootIdentity, 'view switch rebuilt whole session');
  const cls = await page.evaluate(() => window.__sessionBrowserLayout); assert(cls.cls <= .01);
  stressChecks.push({ view_switch_frame_intervals_ms: frameIntervals, same_root_preserved: true, extra_status_requests: 0, layout_shift: cls });
  await cacheInvalidationRegressions(page, synthetic, events, () => statusRequests);
  await axe(page, 'derived20000-overview'); await page.locator('[data-view="inspector"]').click(); await axe(page, 'derived20000-events');
  await c.close();
}

async function colorBlindSuite() {
  step = 'actual Chromium red-green color deficiency emulation';
  const c = await context(), page = await c.newPage(); await login(page, urls.malicious); const cdp = await c.newCDPSession(page);
  for (const type of ['protanopia','deuteranopia']) {
    await cdp.send('Emulation.setEmulatedVisionDeficiency', { type }); await page.locator('[data-view="timeline"]').click(); await page.locator('#timeline-zoom').selectOption('all');
    const shape = await page.locator('#timeline-chart .outcome-marker').evaluateAll((nodes) => nodes.map((node) => ({ category: node.dataset.category, tag: node.tagName.toLowerCase(), label: node.getAttribute('aria-label') })));
    assert(shape.some((mark) => mark.category === 'rejected' && mark.tag === 'path'));
    assert(shape.every((mark) => mark.label && mark.label.includes(mark.category)), 'outcomes depend only on color');
    await screenshot(page, 'malicious-' + type + '-timeline.png');
    accuracy.push({ color_vision_emulation: type, actual_cdp_emulation: true, textual_and_shape_semantics: shape });
  }
  await cdp.send('Emulation.setEmulatedVisionDeficiency', { type: 'none' }); await cdp.detach(); await c.close();
}

async function previewSuite() {
  step = 'local authenticated replay recording';
  const videoDirectory = path.join(output, 'raw-preview'); fs.mkdirSync(videoDirectory);
  const c = await context({ viewport: { width: 1920, height: 1080 }, recordVideo: { dir: videoDirectory, size: { width: 1280, height: 720 } } });
  const auth = await c.request.post(new URL('/api/session', urls.malicious).href, { headers: { Origin: new URL(urls.malicious).origin }, data: { token } }); assert.equal(auth.status(), 200);
  const page = await c.newPage(), video = page.video(); await page.goto(urls.malicious, { waitUntil: 'domcontentloaded' }); await loaded(page);
  await page.locator('#presentation-button').click(); await page.locator('#topology-speed').selectOption('1'); await seek(page, 0); await page.locator('#topology-play').click();
  await waitFor(page, () => { const value = window.transferSessionFlowMetrics(); return !value.playing && value.authoritative_at_end; }, null, 25000);
  await page.waitForTimeout(600); await c.close(); const raw = await video.path();
  // Conversion is an independent artifact step after these fixture readers and
  // Chromium have exited. It cannot block or contend with measured playback.
  const bytes = fs.readFileSync(raw);assert(bytes.length > 0);
  previewEvidence = { schema: 'session-browser-recording-v2', file: path.relative(output, raw).split(path.sep).join('/'),
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length,
    authenticated_public_replay: true, conversion_pending: true,
    conversion_boundary: 'Run encode-session-preview.py separately after the browser and all fixture loaders close. Raw record is never used as frame-time evidence.' };
  fs.writeFileSync(path.join(output, 'preview-recording.json'), JSON.stringify(previewEvidence, null, 2) + '\n', { flag: 'wx' });
}

main().catch((error) => {
  const failure = { step, error: stripCredentials(error.stack || error.message), debugScreenshots, partial: { accessibility, accuracy, screenshots, previewEvidence, flowChecks, layout, keyboardChecks, stressChecks, ttiEvidence, playbackEvidence, errors, consoleErrors, external, posts, expectedAuth } };
  const text = JSON.stringify(failure, null, 2); assert(!text.includes(token));
  if (output) fs.writeFileSync(path.join(output, 'browser-failure.json'), text + '\n', { flag: 'wx' });
  console.error(step + ': ' + stripCredentials(error.message)); process.exitCode = 1;
}).finally(async () => { for (const c of contexts) await c.close().catch(() => {}); if (browser) await browser.close(); });

async function cacheInvalidationRegressions(page, synthetic, events, statusRequests) {
  assert.equal(events.length, 20000);
  const initialViewport = page.viewportSize();
  assert(initialViewport && initialViewport.width > 0 && initialViewport.height > 0);
  const requestsBefore = statusRequests();
  const expectedLanes = synthetic.lanes.map(laneProjection);
  const frames = () => page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const view = async (name) => {
    await page.locator(`[data-view="${name}"]`).click();
    await page.locator(`#${name}-view`).waitFor({ state: 'visible' });
    await frames();
  };
  const clear = async () => {
    await view('inspector');
    if (await page.locator('#chunk-history').isVisible()) await page.locator('#close-history').click();
    await page.locator('#clear-filters').click();
    await waitFor(page, () => window.transferSessionViewMetrics().filtered_event_count === 20000);
  };
  const lastInViewport = async (sequence) => {
    await waitFor(page, (target) => {
      const viewport = document.querySelector('#event-scroll');
      const row = document.querySelector(`#event-list tr[data-sequence="${target}"]`);
      if (!row) return false;
      const frame = viewport.getBoundingClientRect(), bounds = row.getBoundingClientRect();
      return bounds.top < frame.bottom && bounds.bottom > frame.top && bounds.bottom <= frame.bottom + 1;
    }, sequence);
    await frames();
  };
  const bottom = async (sequence) => {
    await page.locator('#event-scroll').evaluate((viewport) => {
      viewport.scrollTop = viewport.scrollHeight;
      viewport.dispatchEvent(new Event('scroll'));
    });
    await lastInViewport(sequence);
  };
  const virtualState = async () => {
    await frames();
    return page.locator('#event-scroll').evaluate((viewport) => ({
    scrollTop: viewport.scrollTop, clientHeight: viewport.clientHeight,
    rows: [...document.querySelectorAll('#event-list tr[data-sequence]')].map((row) => ({
      sequence: Number(row.dataset.sequence), selected: row.getAttribute('aria-selected') === 'true'
    })), metrics: window.transferSessionViewMetrics()
    }));
  };
  const assertBounded = (current, expectedCount, lastSequence, sourceEvents = events) => {
    assert.equal(current.metrics.loaded_event_count, 20000);
    assert.equal(current.metrics.filtered_event_count, expectedCount);
    assert(current.clientHeight > 0);
    assert(current.rows.length > 0 && current.rows.length <= Math.ceil(current.clientHeight / 32) + 16,
      'virtual DOM range used stale hidden/fallback height');
    assert(current.rows.some((row) => row.sequence === lastSequence), 'virtual last source row is missing');
    // The public virtual-row contract is 32px rows and eight rows of overscan
    // on each side. Check the actual range too: merely dispatching a fresh
    // scroll before inspecting it would mask a stale-height cache on re-entry.
    assert.equal(sourceEvents.length, expectedCount);
    const start = Math.max(0, Math.floor(current.scrollTop / 32) - 8);
    const end = Math.min(expectedCount, start + Math.ceil(current.clientHeight / 32) + 16);
    assert.deepEqual(current.rows.map((row) => row.sequence), sourceEvents.slice(start, end).map((event) => event.sequence),
      'virtual range does not match the actual visible height and scroll position');
  };
  const chartGeometry = (selector, containerSelector) => page.locator(selector).first().evaluate((chart, parentSelector) => ({
    width: chart.viewBox.baseVal.width, height: chart.viewBox.baseVal.height,
    containerWidth: chart.closest(parentSelector).clientWidth
  }), containerSelector);

  // 1. Scrolling and selected-row state must survive hidden-view transitions.
  step = 'presentation-cache regression: last row and selection survive switching';
  await clear();
  const finalSequence = events.at(-1).sequence;
  await bottom(finalSequence);
  await page.locator(`#event-list tr[data-sequence="${finalSequence}"]`).click();
  await waitFor(page, (sequence) => document.getElementById('chunk-history').dataset.sequence === String(sequence), finalSequence);
  const scrolled = await virtualState();
  assertBounded(scrolled, 20000, finalSequence);
  assert.deepEqual(scrolled.rows.filter((row) => row.selected).map((row) => row.sequence), [finalSequence]);
  await view('timeline');
  await view('inspector');
  const returned = await virtualState();
  assertBounded(returned, 20000, finalSequence);
  assert(Math.abs(returned.scrollTop - scrolled.scrollTop) <= 1, 'switching reset the last visible scroll position');
  assert.deepEqual(returned.rows.filter((row) => row.selected).map((row) => row.sequence), [finalSequence],
    'unchanged cached rows lost the selected event');
  assert.equal(await page.locator('#chunk-history').getAttribute('data-sequence'), String(finalSequence));
  assert(await page.locator('#chunk-history').isVisible());
  accuracy.push({ fixture: 'derived20000-cache-regression', case: 'scroll-bottom-switch-return',
    expected_events: 20000, observed_events: returned.metrics.filtered_event_count,
    last_sequence: finalSequence, last_row_present_and_visible: true, selected_sequence: finalSequence,
    scroll_position_preserved: true, virtual_rows: returned.rows.length });
  await page.locator('#close-history').click();

  // 2. Hidden charts and Events must invalidate geometry after a real resize.
  step = 'presentation-cache regression: hidden viewport resize invalidates geometry';
  await view('timeline');
  const timelineBefore = await chartGeometry('#timeline-chart svg', '#timeline-chart');
  await view('agents');
  const agentsBefore = await chartGeometry('#agent-list .agent-chart svg', '.agent-chart');
  await view('overview');
  await seek(page, 1000);
  assert.deepEqual((await viewMetrics(page)).overview_lanes, expectedLanes);
  const resizedViewport = {
    width: initialViewport.width >= 1200 ? initialViewport.width - 180 : initialViewport.width + 180,
    height: initialViewport.height + 384
  };
  await page.setViewportSize(resizedViewport);
  await frames();
  await view('timeline');
  const timelineAfter = await chartGeometry('#timeline-chart svg', '#timeline-chart');
  assert(Math.abs(timelineAfter.width - timelineBefore.width) > 1, 'hidden Timeline reused the old SVG width');
  assert(Math.abs(timelineAfter.width - timelineAfter.containerWidth) <= 1, 'Timeline viewBox does not match its resized container');
  await view('agents');
  const agentsAfter = await chartGeometry('#agent-list .agent-chart svg', '.agent-chart');
  assert(Math.abs(agentsAfter.width - agentsBefore.width) > 1, 'hidden Agents reused the old SVG width');
  assert(Math.abs(agentsAfter.width - agentsAfter.containerWidth) <= 1, 'Agents viewBox does not match its resized container');
  await view('inspector');
  // Do not synthesize scroll here: that would repair the very stale hidden
  // height/cache branch this case is intended to catch.
  await lastInViewport(finalSequence);
  const resized = await virtualState();
  assertBounded(resized, 20000, finalSequence);
  assert.deepEqual(resized.metrics.overview_lanes, expectedLanes, 'viewport resize changed recorded lane counts');
  accuracy.push({ fixture: 'derived20000-cache-regression', case: 'resize-while-hidden',
    viewport_before: initialViewport, viewport_after: resizedViewport,
    timeline_before: timelineBefore, timeline_after: timelineAfter,
    agents_before: agentsBefore, agents_after: agentsAfter,
    observed_events: resized.metrics.filtered_event_count, last_sequence: finalSequence,
    virtual_rows: resized.rows.length, lane_counts_unchanged: true });
  await page.setViewportSize(initialViewport);
  await frames();

  // Layout controls also invalidate an active chart without a window resize.
  for (const name of ['agents', 'timeline']) {
    await view(name);
    const selector = name === 'agents' ? '#agent-list .agent-chart svg' : '#timeline-chart svg';
    const parent = name === 'agents' ? '.agent-chart' : '#timeline-chart';
    const before = await chartGeometry(selector, parent);
    await page.locator('#nav-toggle').click();await frames();
    const collapsed = await chartGeometry(selector, parent);
    assert(Math.abs(collapsed.width - before.width) > 1, 'active chart retained expanded-navigation width');
    assert(Math.abs(collapsed.width - collapsed.containerWidth) <= 1, 'active chart did not resize with navigation');
    await page.locator('#nav-toggle').click();await frames();
    await page.locator('#presentation-button').click();await frames();
    const presentation = await chartGeometry(selector, parent);
    assert(Math.abs(presentation.width - presentation.containerWidth) <= 1, 'active chart retained pre-presentation width');
    assert.deepEqual((await viewMetrics(page)).overview_lanes, expectedLanes);
    await page.locator('#presentation-button').click();await frames();
    accuracy.push({ fixture: 'derived20000-cache-regression', case: name + '-active-layout-controls',
      before, collapsed, presentation, lane_counts_unchanged: true });
  }

  // 3. A filter applied while Events is hidden must replace its cached rows.
  step = 'presentation-cache regression: Overview filter opens exact Events results';
  await clear();
  await view('overview');
  await seek(page, 1000);
  const rejected = events.filter((event) => event.status === 'rejected');
  assert(rejected.length > 0, 'malicious stress fixture must contain rejections');
  // This fixture's rejected search is deliberately unambiguous. Verify the
  // premise against its public fields rather than accepting a guessed count.
  for (const event of events) {
    const publicText = [event.sequence, event.timestamp, event.lane_id, event.agent_id,
      event.chunk_index, event.attempt, event.type, event.status, event.reason].join(' ').toLowerCase();
    assert.equal(publicText.includes('rejected'), event.status === 'rejected');
  }
  await page.locator('#summary-strip [data-key="rejected"]').click();
  await page.locator('#inspector-view').waitFor({ state: 'visible' });
  await waitFor(page, (count) => window.transferSessionViewMetrics().filtered_event_count === count, rejected.length);
  assert.equal(new URL(page.url()).searchParams.get('q'), 'rejected');
  for (const id of ['filter-lane', 'filter-agent', 'filter-chunk', 'filter-type', 'filter-reason'])
    assert.equal(await page.locator('#' + id).inputValue(), '');
  const lastRejected = rejected.at(-1).sequence;
  await bottom(lastRejected);
  const filtered = await virtualState(), expectedSequences = new Set(rejected.map((event) => event.sequence));
  assertBounded(filtered, rejected.length, lastRejected, rejected);
  assert(filtered.rows.every((row) => expectedSequences.has(row.sequence)), 'cached unfiltered rows leaked into filtered Events');
  assert.equal(filtered.rows.filter((row) => row.selected).length, 0, 'new filter retained an old selected row');
  await page.locator(`#event-list tr[data-sequence="${lastRejected}"]`).click();
  await waitFor(page, (sequence) => document.getElementById('chunk-history').dataset.sequence === String(sequence), lastRejected);
  const selected = await virtualState();
  assert.deepEqual(selected.rows.filter((row) => row.selected).map((row) => row.sequence), [lastRejected]);
  assert.deepEqual(selected.metrics.overview_lanes, expectedLanes);
  accuracy.push({ fixture: 'derived20000-cache-regression', case: 'hidden-filter-jump',
    query: 'rejected', expected_events: rejected.length, observed_events: filtered.metrics.filtered_event_count,
    virtual_last_sequence: lastRejected, selected_sequence: lastRejected,
    every_virtual_row_matches_source_filter: true, lane_counts_unchanged: true });
  await page.locator('#close-history').click();
  await page.locator('#clear-filters').click();
  assert.equal((await viewMetrics(page)).filtered_event_count, 20000);
  await view('overview');
  await seek(page, 1000);
  assert.deepEqual((await viewMetrics(page)).overview_lanes, expectedLanes);
  assert.equal(statusRequests(), requestsBefore, 'presentation cache tests re-requested the loaded snapshot');
}

async function sameHistorySessionCacheSuite() {
  step = 'new session identity with identical real recorded agent history';
  const c = await context(), page = await c.newPage();
  let routeInstalled = false;
  try {
    await login(page, urls.malicious);
    const original = await snapshot(page);
    const expectedLanes = original.lanes.map(laneProjection);
    const validTime = (value) => typeof value === 'string' && !value.startsWith('0001-') && Number.isFinite(Date.parse(value));
    const timed = original.agents.flatMap((agent) => agent.history.filter((point) => validTime(point.timestamp)).map((point) => Date.parse(point.timestamp)));
    assert(timed.length > 0, 'malicious source must contain exact recorded history');
    const first = Math.min(...timed), end = Math.max(first + 1, ...timed);
    const recorded = original.agents.map((agent) => ({ id: agent.id,
      history: agent.history.filter((point) => validTime(point.timestamp))
        .slice().sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
    })).filter((agent) => agent.history.length > 0);
    assert(recorded.length > 0);
    const sourceIdentity = crypto.createHash('sha256').update(JSON.stringify({
      events: original.events, agents: original.agents.map(({ id, history, transitions }) => ({ id, history, transitions }))
    })).digest('hex');
    const frames = () => page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const charts = () => page.locator('#agent-list [data-agent-id]').evaluateAll((rows) => rows.map((row) => {
      const chart = row.querySelector('.agent-chart svg');
      if (!chart) return null;
      return { id: row.dataset.agentId, width: chart.viewBox.baseVal.width, height: chart.viewBox.baseVal.height,
        plot: { left: Number(chart.dataset.plotLeft), right: Number(chart.dataset.plotRight),
          top: Number(chart.dataset.plotTop), bottom: Number(chart.dataset.plotBottom) },
        crosshair: chart.querySelector('.agent-crosshair')?.getAttribute('visibility'),
        caption: row.querySelector('.agent-hover')?.textContent || '',
        points: [...chart.querySelectorAll('.trust-hover-point')].map((point) => ({
          key: point.dataset.series, visible: point.getAttribute('visibility'),
          x: point.cx.baseVal.value, y: point.cy.baseVal.value
        }))
      };
    }).filter(Boolean));
    const hideHover = async () => {
      await page.mouse.move(12, 60); // Outside the chart, no click/control request.
      await frames();
      const values = await charts();
      assert(values.every((chart) => chart.crosshair === 'hidden'
        && chart.points.every((point) => point.visible === 'hidden')),
      'precondition: prior hover must be hidden so stale visible DOM cannot mask an empty registry');
    };
    const checkExactHover = async (stage) => {
      await page.locator('[data-view="agents"]').click();
      await page.locator('#agents-view').waitFor({ state: 'visible' });
      await frames();
      // The fixed 56px header can cover a minimally scrolled SVG. Center it
      // before computing a real pointer target, rather than hovering the header.
      await page.locator('#agent-list .agent-chart svg').first().evaluate((chart) => chart.scrollIntoView({ block: 'center', inline: 'nearest' }));
      await frames();
      const target = await page.locator('#agent-list .agent-chart svg').first().evaluate((chart) => {
        // Move one CSS-viewBox unit beyond plot-right, within the SVG's right
        // margin. The actual pointer handler clamps to the exact final time;
        // this avoids subpixel rounding selecting the preceding observation.
        const point = new DOMPoint(chart.viewBox.baseVal.width - Number(chart.dataset.plotRight) + 1,
          Number(chart.dataset.plotTop) + 8).matrixTransform(chart.getScreenCTM());
        return { x: point.x, y: point.y };
      });
      // A replaced SVG can reach layout before Chromium commits its hit-test
      // tree. Keep sending real pointer moves; an empty registry still fails.
      const deadline = Date.now() + 3000;let hovered = false;
      while (Date.now() < deadline) {
        await page.mouse.move(target.x - 1, target.y);await page.mouse.move(target.x, target.y);
        hovered = await page.evaluate((count) => document.querySelectorAll('#agent-list .agent-crosshair[visibility="visible"]').length === count, recorded.length);
        if (hovered) break;await page.waitForTimeout(25);
      }
      assert(hovered, stage + ': exact hover unavailable: ' + JSON.stringify({ target, charts: await charts(), metrics: await viewMetrics(page) }));
      await frames();
      const actual = await charts();
      assert.equal(actual.length, recorded.length);
      const checked = [];
      for (const agent of recorded) {
        const last = agent.history.at(-1), chart = actual.find((item) => item.id === agent.id);
        assert(chart && chart.crosshair === 'visible', stage + ': crosshair registry missing ' + agent.id);
        const lastClock = new Date(last.timestamp).toISOString().slice(11, 23);
        assert(chart.caption.includes('last recorded ' + lastClock), stage + ': stale/missing history timestamp');
        const pointDetails = [];
        for (const [key, label] of [['security_trust', 'S'], ['operational_reliability', 'O']]) {
          const mark = chart.points.find((item) => item.key === key);
          assert(mark, stage + ': missing hover series');
          const value = last[key];
          if (Number.isFinite(value)) {
            assert.equal(mark.visible, 'visible');
            const expectedX = chart.plot.left + (Date.parse(last.timestamp) - first) / (end - first)
              * (chart.width - chart.plot.left - chart.plot.right);
            const expectedY = chart.plot.top + (1 - Math.min(1, Math.max(0, value)))
              * (chart.height - chart.plot.top - chart.plot.bottom);
            assert(Math.abs(mark.x - expectedX) < .001 && Math.abs(mark.y - expectedY) < .001,
              stage + ': hover point changed the exact recorded coordinate');
            assert(chart.caption.includes(`${label} ${value.toFixed(2)}`), stage + ': hover value is not the recorded S/O');
            pointDetails.push({ key, value, exact_coordinate_checked: true });
          } else {
            assert.equal(mark.visible, 'hidden', stage + ': missing observation was invented');
            assert(chart.caption.includes(`${label} not recorded`));
          }
        }
        checked.push({ agent_id: agent.id, recorded_samples: agent.history.length,
          single_sample_history: agent.history.length === 1, last_recorded_timestamp: last.timestamp,
          crosshair_registered: true, series: pointDetails });
      }
      assert.deepEqual((await viewMetrics(page)).overview_lanes, expectedLanes, stage + ': recorded counts changed');
      return checked;
    };

    const before = await checkExactHover('original');
    await hideHover();
    const mockID = original.session_id + '-presentation-cache-regression';
    const mock = { ...original, session_id: mockID,
      warnings: [...original.warnings, 'Presentation-only same-history session-identity mock; not a new authenticated evidence stream.'],
      integrity: { ...original.integrity, chain_status: 'not_checked', mac_status: 'not_provided' }
    };
    assert.equal(crypto.createHash('sha256').update(JSON.stringify({
      events: mock.events, agents: mock.agents.map(({ id, history, transitions }) => ({ id, history, transitions }))
    })).digest('hex'), sourceIdentity, 'mock must retain every original event/history byte value');
    let responses = 0;
    await c.route('**/api/status', (route) => { responses++; return route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify(mock)
    }); });
    routeInstalled = true;
    await page.locator('#refresh-button').click();
    await waitFor(page, (id) => document.getElementById('session-id').title === id, mockID);
    assert.equal(responses, 1);
    assert(!(await page.locator('#integrity-toggle').innerText()).includes('verified'),
      'presentation identity mock must not claim original chain/MAC verification');
    const afterMock = await checkExactHover('new-identity-same-history mock');
    await hideHover();

    await c.unroute('**/api/status'); routeInstalled = false;
    await page.locator('#refresh-button').click();
    await waitFor(page, (id) => document.getElementById('session-id').title === id, original.session_id);
    const afterRestore = await checkExactHover('original restored');
    accuracy.push({ fixture: 'explicit-presentation-only-new-session-same-history-mock',
      original_public_events_and_histories_sha256: sourceIdentity,
      identity_only_mock: true, mock_chain_and_MAC_claimed_verified: false,
      source_events_or_history_rewritten: false, snapshot_counts_unchanged: true,
      before, after_mock: afterMock, after_route_restored: afterRestore,
      crosshairs_hidden_between_refreshes_to_reject_stale_DOM: true,
      original_route_restored: true, not_a_real_new_session_or_performance_measurement: true });
  } finally {
    if (routeInstalled) await c.unroute('**/api/status');
    await c.close();
  }
}
