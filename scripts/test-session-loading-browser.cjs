// Real local512 cold startup. Only the independent ephemeral test token is read.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { performance: wall } = require('node:perf_hooks');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const base = process.env.SESSION_BROWSER_COLD_URL;
const output = process.env.SESSION_BROWSER_OUTPUT;
const token = fs.readFileSync(process.env.SESSION_BROWSER_TOKEN_FILE, 'utf8').trim();
const origin = new URL(base).origin;
const failures = [], pageErrors = [], external = [], loading = [];
let browser;
async function main() {
  assert(['127.0.0.1', '[::1]'].includes(new URL(base).hostname));
  browser = await chromium.launch({ channel: 'chromium', headless: true, args: ['--enable-precise-memory-info'] });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: 'en-US', timezoneId: 'UTC', reducedMotion: 'no-preference' });
  // Observe cold navigation without pausing every local asset through CDP.
  // The handler's self-only CSP remains enforced; unexpected requests still fail.
  context.on('request', (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) external.push(url.origin + url.pathname);
  });
  await context.addInitScript(() => {
    window.__coldSession = { skeleton_ms: null, interactive_ms: null, frames: [], premature_verified: false };
    const visible = (node) => !!node && !node.hidden && getComputedStyle(node).display !== 'none' && node.getBoundingClientRect().height > 0;
    const frame = (time) => {
      const boot = document.getElementById('boot-loading'), app = document.getElementById('app-view');
      const loading = visible(boot);
      const labels = [...document.querySelectorAll('.integrity-badges .good, #integrity-toggle')].filter(visible);
      if (loading && labels.some((node) => /chain verified|MAC verified|已验证/iu.test(node.textContent))) window.__coldSession.premature_verified = true;
      if (loading && window.__coldSession.skeleton_ms === null) window.__coldSession.skeleton_ms = time;
      const view = window.transferSessionViewMetrics?.(), flow = window.transferSessionFlowMetrics?.();
      const interactive = visible(app) && view?.ready && flow?.lanes?.length === 3 && flow.frame_samples > 0
        && document.querySelectorAll('#lane-list tr[data-lane-id]').length === 3;
      window.__coldSession.frames.push({ time_ms: time, loading, phase: boot?.textContent?.trim() || '', interactive });
      if (interactive) window.__coldSession.interactive_ms = time;
      else requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  });
  const auth = await context.request.post(new URL('/api/session', base).href, { headers: { Origin: origin }, data: { token } });
  assert.equal(auth.status(), 200);
  const page = await context.newPage();
  page.on('pageerror', (error) => pageErrors.push(String(error.message).split(token).join('[redacted]')));
  page.on('response', async (response) => {
    if (new URL(response.url()).pathname !== '/api/loading' || response.status() !== 200) return;
    try { const value = await response.json(); loading.push({ observed_ms: wall.now(), ready: value.ready, refreshing: value.refreshing,
      phase: value.phase, percent: value.percent, bytes_processed: value.bytes_processed, bytes_total: value.bytes_total }); } catch {}
  });
  // Separate a fresh browser's blank-tab/compositor readiness from app navigation.
  // No application asset/status request or source Snapshot is made here.
  const blankReadyStart = wall.now();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const blankPageReadyMs = wall.now() - blankReadyStart;
  const navigationStart = wall.now();
  await page.goto(base, { waitUntil: 'domcontentloaded' });
  const deadline = Date.now() + 45000;
  while (Date.now() < deadline && !await page.evaluate(() => window.__coldSession.interactive_ms !== null)) await page.waitForTimeout(25);
  const boot = await page.evaluate(() => window.__coldSession);
  const navigationTimeOrigin = await page.evaluate(() => performance.timeOrigin);
  const interactiveObservedWall = wall.now();
  assert(boot.interactive_ms !== null, 'cold512 never became interactive');
  if (!(boot.skeleton_ms !== null && boot.skeleton_ms < 500)) failures.push('first visible skeleton >=500ms: ' + boot.skeleton_ms);
  if (boot.premature_verified) failures.push('verified label appeared while initial evidence was loading');
  const snapshots = [];
  for (let i = 0; i < 3; i++) {
    const start = wall.now();const response = await context.request.get(new URL('/api/status', base).href);
    assert.equal(response.status(), 200);const value = await response.json();
    assert.equal(value.integrity.chain_status, 'verified');assert(value.lanes.length === 3 && value.lanes.every((lane) => lane.total === 512 && lane.state === 'verified'));
    assert(!JSON.stringify(value).includes(token));
    snapshots.push({ elapsed_ms: wall.now() - start, observed_at: value.observed_at, chain_status: value.integrity.chain_status,
      lanes: value.lanes.map(({ id, state, completed, total }) => ({ id, state, completed, total })) });
  }
  assert.deepEqual(pageErrors, []);assert.deepEqual(external, []);
  const graphics = await page.evaluate(() => { const gl = document.querySelector('#topology-stage canvas')?.getContext('webgl2');
    if (!gl) return { available: false };const extension = gl.getExtension('WEBGL_debug_renderer_info');
    return { available: true, version: gl.getParameter(gl.VERSION), renderer: extension ? gl.getParameter(extension.UNMASKED_RENDERER_WEBGL) : 'not exposed' }; });
  const result = { schema: 'session-round4b-cold-browser-v1', completed_utc: new Date().toISOString(), browser: browser.version(), browser_channel: 'chromium', graphics,
    fixture: 'actual-v3-merkle-512-three-lane', startup_model_created_utc: process.env.SESSION_BROWSER_COLD_STARTED_UTC,
    network_observation: 'Passive request listener; no CDP pause/continue on local navigation or assets. Strict self-only CSP and zero-external assertion remain.',
    boundary: 'One fresh512 model/loader/server starts before Node/browser. No prior Snapshot/status warmup; separate from full browser suite. Browser launch time is included in model creation→interaction and separately reported by Go.',
    blank_page_compositor_ready_ms: blankPageReadyMs,
    application_requested_only_after_blank_page_readiness: true,
    navigation_wall_drain_ms: interactiveObservedWall - navigationStart, boot,
    resource_timings: await page.evaluate(() => performance.getEntriesByType('resource').map(({name,startTime,responseStart,responseEnd,duration}) => ({path: new URL(name).pathname,startTime,responseStart,responseEnd,duration}))),
    navigation_timings: await page.evaluate(() => performance.getEntriesByType('navigation').map((entry) => entry.toJSON())),
    paint_timings: await page.evaluate(() => performance.getEntriesByType('paint').map((entry) => entry.toJSON())),
    loading_observations: loading, cached_status_requests: snapshots,
    browser_navigation_time_origin_ms: navigationTimeOrigin,
    model_to_interactive_ms: navigationTimeOrigin + boot.interactive_ms - Date.parse(process.env.SESSION_BROWSER_COLD_STARTED_UTC),
    model_to_interactive_boundary: 'Host UTC at fresh model construction to browser navigation timeOrigin plus first interactive rAF; includes Node/Chromium startup. Navigation-only timing is separate.',
    interactive_target_ms: 1500, interactive_target_hard_gate: false, interactive_target_met: boot.interactive_ms < 1500,
    skeleton_hard_limit_ms: 500, failures, page_errors: pageErrors, external, local_only: true, SSH: false };
  const serialized = JSON.stringify(result, null, 2) + '\n';assert(!serialized.includes(token));
  fs.writeFileSync(path.join(output, 'cold-startup-result.json'), serialized, { flag: 'wx' });
  assert.deepEqual(failures, []);console.log('Cold512 skeleton/progress, integrity-before-ready and cached status checks PASS; data-interaction target is reported without a hard gate.');
}
main().catch((error) => {
  const value = { schema: 'session-round4b-cold-browser-failure-v1', error: String(error.stack || error).split(token).join('[redacted]'), failures, loading, pageErrors, external };
  fs.writeFileSync(path.join(output, 'cold-startup-failure.json'), JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });process.exitCode = 1;
}).finally(async () => { if (browser) await browser.close(); });
