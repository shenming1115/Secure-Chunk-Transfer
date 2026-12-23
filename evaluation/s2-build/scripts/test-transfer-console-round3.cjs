// Fresh opt-in localhost process evidence. Uses existing Playwright, no downloads,
// HAR, trace, private request bodies, cookies or CSRF tokens in saved artifacts.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const base = process.env.TRANSFER_CONSOLE_URL;
const deniedBase = process.env.TRANSFER_CONSOLE_DENIED_URL;
const output = process.env.TRANSFER_CONSOLE_OUTPUT;
const token = fs.readFileSync(process.env.TRANSFER_CONSOLE_TOKEN_FILE, 'utf8').trim();
const fixture = JSON.parse(fs.readFileSync(process.env.TRANSFER_CONSOLE_FIXTURE_FILE, 'utf8'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const evidence = { schema_version: 'native-console-round3-browser/v1', snapshots: [], preflights: [], downloads: [], checks: [] };
let browser;
const stop = setInterval(async () => { if (browser && fs.existsSync(path.join(output, 'browser-stop.request'))) { clearInterval(stop); await browser.close(); } }, 100);

async function wait(label, fn, timeout = 20000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) { const result = await fn(); if (result) return result; await sleep(120); }
  throw new Error(`Deadline waiting for ${label}`);
}
async function api(page, url, body, csrf) {
  return page.evaluate(async ({ url, body, csrf }) => {
    const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store', ...(body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}) }, body: JSON.stringify(body) }) });
    let value; try { value = await response.json(); } catch { value = null; }
    return { status: response.status, value };
  }, { url, body, csrf });
}
async function snapshot(page, label) {
  const r = await api(page, '/api/status'); assert.equal(r.status, 200);
  const { csrf_token, ...value } = r.value;
  if (label) evidence.snapshots.push({ label, observed_at: new Date().toISOString(), ...value });
  return { value, csrf: csrf_token };
}
async function login(page, url) {
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.locator('#console-token').fill(token);
  const ready = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/session');
  await page.locator('#login-button').click(); assert.equal((await ready).status(), 200);
  await page.locator('#app-view').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#console-token').inputValue(), '');
}
async function preflight(page, label) {
  await page.locator('#preflight-run').waitFor({ state: 'visible' });
  await wait('preflight button enabled', () => page.locator('#preflight-run').isEnabled());
  const done = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/preflight' && r.request().method() === 'POST');
  await page.locator('#preflight-run').click(); const response = await done;
  assert.equal(response.status(), 200); const value = await response.json();
  evidence.preflights.push({ label, ...value });
  await page.waitForFunction((status) => document.querySelector('#preflight-state').textContent.includes(status), value.status);
  return value;
}
async function signal(name) {
  fs.writeFileSync(path.join(output, `${name}.request`), 'browser requests owned fixture action\n', { mode: 0o600 });
  await wait(`${name}.ready`, () => fs.existsSync(path.join(output, `${name}.ready`)), 25000);
}
async function screenshot(page, name) { await page.screenshot({ path: path.join(output, name), fullPage: true }); }

async function main() {
  assert(base && deniedBase && token && output);
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, reducedMotion: 'reduce', acceptDownloads: true });
  await context.route('**/*', (route) => new URL(route.request().url()).origin === new URL(base).origin ? route.continue() : route.abort());
  const page = await context.newPage(); const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const unauth = await context.request.get(`${base}/api/features`); assert.equal(unauth.status(), 401);
  await login(page, base);
  const actual = await wait('actual published decision', async () => {
    const s = await snapshot(page);
    return s.value.decisions.find((d) => d.outcome === 'published' && d.selected_agent && d.task_id === fixture.task_id) ? s : false;
  });
  const published = actual.value.decisions.filter((d) => d.outcome === 'published');
  assert(published.length > 0);
  published.forEach((d) => { const selected = d.candidates.find((c) => c.selected); assert(selected?.eligible); assert(selected.rank > 0); assert.equal(selected.agent_id, d.selected_agent); });
  assert(published[0].candidates.some((c) => c.verified_samples === 0 && c.verified_throughput_mbps === null), 'first decision must keep missing measured throughput unknown');
  evidence.decisions = actual.value.decisions;
  await page.locator('#decision-list button').filter({ hasText: published.at(-1).selected_agent }).first().click();
  await page.locator('#decision-agent').selectOption(published.at(-1).selected_agent);
  assert((await page.locator('#decision-detail table').count()) > 0);
  assert((await page.locator('#decision-history table').count()) > 0);
  await snapshot(page, 'actual-selection-boundary');
  await screenshot(page, '01-actual-decisions.png');
  // Existing controls remain real: pause drains leases before preflight and
  // resume later admits the remainder of this signed transfer.
  if (actual.value.batch.can_pause) {
    await page.locator('#batch-pause').click();
    await wait('actual drained pause', async () => { const s = await snapshot(page); return s.value.batch.state === 'paused' && s.value.batch.in_flight === 0 ? s : false; });
    await snapshot(page, 'drained-before-preflight');
  }
  const noCSRF = await api(page, '/api/preflight', {}); assert.equal(noCSRF.status, 403);
  const ready = await preflight(page, 'fresh-authenticated-agent-ready');
  assert.equal(ready.status, 'ready', JSON.stringify(ready)); assert.equal(ready.ready, true);
  assert(ready.agents.some((a) => a.authenticated && a.compatible && a.route_status === 'pass'));
  assert(ready.checks.some((c) => c.id === 'agent_routes' && c.status === 'pass'));
  await screenshot(page, '02-preflight-ready.png');

  const deniedContext = await browser.newContext({ viewport: { width: 1440, height: 1100 }, reducedMotion: 'reduce' });
  await deniedContext.route('**/*', (route) => new URL(route.request().url()).origin === new URL(deniedBase).origin ? route.continue() : route.abort());
  const deniedPage = await deniedContext.newPage(); await login(deniedPage, deniedBase);
  const denied = await preflight(deniedPage, 'real-broker-acl-denied');
  assert.equal(denied.ready, false); assert.equal(denied.status, 'blocked');
  assert(denied.checks.some((c) => c.code === 'broker_acl_denied' && c.status === 'fail'));
  await screenshot(deniedPage, '03-preflight-acl-denied.png'); await deniedContext.close();
  const paused = await snapshot(page);
  if (paused.value.batch.can_resume) { await page.locator('#batch-resume').click(); }
  await wait('independent second version completion', async () => {
    const s = await snapshot(page); return s.value.batch.state === 'completed' && s.value.files.every((f) => f.final_verified) ? s : false;
  }, 55000);
  await snapshot(page, 'second-version-independently-verified');
  await signal('second-verified');
  const network = await api(page, '/api/network'); assert.equal(network.status, 200);
  assert(network.value.snapshot.global.measured.verified_samples > 0);
  assert(network.value.snapshot.global.measured.verified_representation_bytes > 0);
  const limiters = [network.value.sender_limiter, ...Object.values(network.value.sender_task_limiters || {})].filter(Boolean);
  assert(limiters.reduce((n,l) => n+l.waited_requests,0) > 0);
  assert(limiters.reduce((n,l) => n+l.wait_nanoseconds,0) > 0);
  assert.equal(network.value.sender_limiter.rate_bytes_per_second, 65536);
  assert(network.value.snapshot.global.window >= network.value.snapshot.global.minimum);
  assert(network.value.snapshot.global.window <= network.value.snapshot.global.maximum);
  evidence.network = network.value;
  assert.equal(await page.locator('#network input, #network button').count(), 0, 'immutable QoS config must not show fake mutation controls');
  await page.locator('#refresh-button').click();
  await wait('adaptive viewer rendered', async () => (await page.locator('#network-details table').count()) >= 1);
  await screenshot(page, '04-adaptive-measurements.png');

  await page.locator('#comparison-scenario').selectOption('normal');
  const created = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/comparisons' && r.request().method() === 'POST');
  await page.locator('#comparison-start').click(); const start = await created; assert.equal(start.status(), 202); const job = await start.json();
  const report = await wait('three actual secure comparison modes', async () => {
    const r = await api(page, `/api/comparisons/${job.id}`); assert.equal(r.status, 200);
    return ['queued', 'running'].includes(r.value.state) ? false : r.value;
  }, 95000);
  assert.equal(report.state, 'completed', JSON.stringify(report.attempts.map((a) => ({ mode: a.mode, state: a.state, reason: a.reason }))));
  assert.equal(report.attempts.length, 3); assert.equal(report.summaries.length, 3);
  assert.deepEqual(report.attempts.map((a) => a.mode).sort(), ['fixed-concurrency', 'round-robin-fixed', 'safe-network-adaptive']);
  report.attempts.forEach((a) => { assert(a.final_hash_verified && a.independent_receiver_attestation && a.audit_authenticated); assert.equal(a.source_sha256, report.fingerprints.source_sha256); });
  report.summaries.forEach((s) => { assert.equal(s.completion_numerator, 1); assert.equal(s.completion_denominator, 1); });
  evidence.comparison = report;
  await page.locator('#refresh-button').click();
  const card = page.locator('.comparison-card').filter({ hasText: job.id });
  await wait('completed comparison card', async () => (await card.textContent()).includes('completed'));
  for (const format of ['json', 'csv', 'md']) {
    const downloaded = page.waitForEvent('download'); await card.locator(`a[href$="format=${format}"]`).click();
    const d = await downloaded; const name = `comparison-${job.id}.${format}`;
    assert.equal(d.suggestedFilename(), name); await d.saveAs(path.join(output, name));
    const text = fs.readFileSync(path.join(output, name), 'utf8'); assert(text.includes('round-robin-fixed')); assert(text.includes('safe-network-adaptive'));
    if (format === 'json') assert.equal(JSON.parse(text).id, job.id);
    evidence.downloads.push({ name, bytes: Buffer.byteLength(text), format });
  }
  await screenshot(page, '05-three-modes-and-reports.png');
  await wait('next comparison button enabled', () => page.locator('#comparison-start').isEnabled());
  await page.locator('#comparison-scenario').selectOption('slow-honest'); await page.locator('#comparison-repetitions').fill('3');
  const next = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/comparisons' && r.request().method() === 'POST');
  await page.locator('#comparison-start').click(); const cancellable = await (await next).json();
  const cancelCard = page.locator('.comparison-card').filter({ hasText: cancellable.id });
  await cancelCard.locator('button').click();
  const cancelled = await wait('cancelled comparison retained denominator', async () => { const r = await api(page, `/api/comparisons/${cancellable.id}`); return ['queued', 'running'].includes(r.value.state) ? false : r.value; }, 20000);
  assert.equal(cancelled.state, 'aborted'); assert.equal(cancelled.attempts.length, 9);
  assert(cancelled.summaries.reduce((n,s) => n+s.not_started+s.aborted,0) > 0);
  const cancelStatus = await snapshot(page); const again = await api(page, `/api/comparisons/${cancellable.id}/cancel`, {}, cancelStatus.csrf); assert.equal(again.status, 200);
  const unchanged = await api(page, `/api/comparisons/${cancellable.id}`); assert.deepEqual(unchanged.value, cancelled);
  evidence.cancelled_comparison = cancelled;

  await page.locator('#history-task').selectOption(fixture.task_id);
  const listing = page.waitForResponse((r) => new URL(r.url()).pathname === `/api/history/${fixture.task_id}`);
  await page.locator('#history-load').click(); const versions = await (await listing).json();
  const current = versions.find((v) => v.current), earlier = versions.find((v) => v.hash === fixture.first_blake3 && !v.current);
  assert(current && earlier); assert.equal(current.hash, fixture.second_blake3); assert(versions.every((v) => !('mac' in v) && !('root_id' in v)));
  evidence.versions_before = versions;
  const rollbackBody = { version_id: earlier.id, expected_generation: current.generation, expected_current_hash: current.hash };
  const authState = await snapshot(page);
  assert.equal((await api(page, `/api/history/${fixture.task_id}/rollback`, rollbackBody)).status, 403);
  const rolled = page.waitForResponse((r) => new URL(r.url()).pathname === `/api/history/${fixture.task_id}/rollback`);
  await page.locator(`[data-rollback-version="${earlier.id}"]`).click(); await page.locator('#rollback-dialog button[value="confirm"]').click();
  const restoredResponse = await rolled; assert.equal(restoredResponse.status(), 200); const restored = await restoredResponse.json();
  assert.equal(restored.hash, fixture.first_blake3); assert(restored.generation > current.generation); assert.equal(restored.source_kind, 'rollback'); assert.equal(restored.restored_from, earlier.id);
  const stale = await api(page, `/api/history/${fixture.task_id}/rollback`, rollbackBody, authState.csrf); assert.equal(stale.status, 409);
  const after = await api(page, `/api/history/${fixture.task_id}`); assert.equal(after.status, 200);
  assert.equal(after.value.find((v) => v.current).generation, restored.generation);
  evidence.rollback = { result: restored, repeated_stale_status: stale.status }; evidence.versions_after = after.value;
  await wait('rollback current version rendered', async () => (await page.locator('#history-list').textContent()).includes('rollback'));
  await screenshot(page, '06-real-version-rollback.png');
  await signal('agent-stop');
  const unknown = await preflight(page, 'owned-agent-stopped');
  assert.equal(unknown.ready, false); assert(unknown.checks.some((c) => c.id === 'agent_availability' && c.status === 'unknown'));
  await screenshot(page, '07-preflight-agent-unknown.png');
  assert.deepEqual(errors, []);
  evidence.passed = true;
  evidence.checks = ['session-and-CSRF', 'actual-selection-time-decisions', 'ready-authenticated-routes', 'real-broker-acl-denial', 'stopped-agent-unknown', 'immutable-adaptive-viewer', 'three-real-secure-modes', 'json-csv-md-downloads', 'comparison-cancel-and-terminal-idempotence', 'two-verified-versions', 'live-rollback-and-stale-CAS-rejection'];
  fs.writeFileSync(path.join(output, 'round3-browser-result.json'), `${JSON.stringify(evidence,null,2)}\n`, { mode: 0o600 });
  await browser.close(); clearInterval(stop);
  console.log('Round-three native console real browser checks passed. No performance superiority claim.');
}
main().catch(async (error) => {
  clearInterval(stop); evidence.passed = false; evidence.failure = error.message;
  fs.writeFileSync(path.join(output, 'round3-browser-result.json'), `${JSON.stringify(evidence,null,2)}\n`, { mode: 0o600 });
  console.error(error.stack || error.message); if (browser) await browser.close(); process.exitCode = 1;
});
