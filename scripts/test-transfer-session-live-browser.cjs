// Runs only against loopback handlers while a real local three-lane test writes
// its event log. The replay handler must return 503 until the writer is closed.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const live = process.env.SESSION_BROWSER_LIVE_URL;
const replay = process.env.SESSION_BROWSER_LIVE_REPLAY_URL;
const output = process.env.SESSION_BROWSER_OUTPUT;
const token = fs.readFileSync(process.env.SESSION_BROWSER_TOKEN_FILE, 'utf8').trim();
const origins = new Set([new URL(live).origin, new URL(replay).origin]);
const errors = [], external = [], observations = [], posts = [], incrementalUpdates = [];
let browser;

function semantic(body) {
  return {
    verified: body.verified, lane_count: body.lane_count,
    lanes: body.lanes.map(({ id, state, reason, completed, rejected, failed, pending, requeue, total, verified, final_hash }) => ({ id, state, reason, completed, rejected, failed, pending, requeue, total, verified, final_hash })),
    timeline: body.timeline, events: body.events, attempts: body.attempts,
    agents: body.agents.map(({ id, state, security_trust, operational_reliability, history, transitions, evidence }) => ({ id, state, security_trust, operational_reliability, history, transitions, evidence })),
  };
}

async function waitForPublic(page, predicate, argument) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) { if (await page.evaluate(predicate, argument)) return; await page.waitForTimeout(100); }
  throw new Error('Timed out reading the public evidence-size update');
}
async function main() {
  assert(output && token.length >= 32);
  for (const address of [live, replay]) assert(['127.0.0.1', '[::1]'].includes(new URL(address).hostname), 'live browser requires explicit loopback handlers');
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, locale: 'en-US', timezoneId: 'UTC', reducedMotion: 'reduce' });
  await context.route('**/*', (route) => {
    if (origins.has(new URL(route.request().url()).origin)) return route.continue();
    external.push(route.request().url()); return route.abort();
  });
  const page = await context.newPage();
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('request', (request) => { if (request.method() === 'POST') posts.push(new URL(request.url()).pathname); });
  await page.goto(live, { waitUntil: 'networkidle' });
  assert.equal(await page.locator('html').getAttribute('lang'), 'en');
  await page.locator('#console-token').fill(token);
  await page.locator('#login-button').click();
  await page.locator('#app-view').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#console-token').inputValue(), '');
  await waitForPublic(page, () => typeof window.transferSessionViewMetrics === 'function' && typeof window.transferSessionFlowMetrics === 'function');
  const initialRenderCount = await page.evaluate(() => {
    window.__liveBrowserStableRoots = { app: document.querySelector('#app-view'), flow: document.querySelector('#topology-panel'), receivers: document.querySelector('#lane-list') };
    return window.transferSessionViewMetrics().full_render_count;
  });
  // Separate authenticated cookie jars prevent one console's same-name cookie
  // from replacing the other's on the shared loopback host.
  const replayContext = await browser.newContext();
  const replayLogin = await replayContext.request.post(new URL('/api/session', replay).href, { headers: { Origin: new URL(replay).origin }, data: { token } });
  assert.equal(replayLogin.status(), 200, 'replay authentication failed');
  const firstStatus = await context.request.get(new URL('/api/status', live).href);
  assert.equal(firstStatus.status(), 200);
  const first = await firstStatus.json();
  assert.equal(first.mode, 'live');
  assert(first.events.length === 0 || first.lanes.some((lane) => !['verified', 'failed'].includes(lane.state)), 'browser attached after session completion');
  // The Go parent waits for this public, credential-free handshake before it
  // launches the real sender/receivers/agents/coordinator.
  fs.writeFileSync(path.join(output, 'live-browser-ready.json'), JSON.stringify({ ready: true, observed_at: new Date().toISOString() }) + '\n', { flag: 'wx' });

  let previousLines = first.integrity.lines, finalBody, replayBody;
  const deadline = Date.now() + 180000;
  while (Date.now() < deadline) {
    // Wait for a response issued by the page's actual two-second live refresh,
    // rather than driving refresh manually from the test.
    const response = await page.waitForResponse((item) => new URL(item.url()).pathname === '/api/status' && item.request().method() === 'GET', { timeout: 15000 });
    assert.equal(response.status(), 200, 'live refresh response failed');
    const body = await response.json();
    await waitForPublic(page, (expected) => document.querySelector('#evidence-size').textContent.startsWith(expected), body.integrity.lines.toLocaleString('en-US'));
    await waitForPublic(page, (expected) => window.transferSessionViewMetrics().loaded_event_count === expected, body.events.length);
    const incremental = await page.evaluate(() => ({ metrics: window.transferSessionViewMetrics(),
      same_app: window.__liveBrowserStableRoots.app === document.querySelector('#app-view'),
      same_flow: window.__liveBrowserStableRoots.flow === document.querySelector('#topology-panel'),
      same_receivers: window.__liveBrowserStableRoots.receivers === document.querySelector('#lane-list') }));
    assert(incremental.same_app && incremental.same_flow && incremental.same_receivers, 'live refresh replaced stable page/view roots');
    // One initial empty -> first actual session identity transition may rebuild
    // keyed content. Ordinary append refreshes must preserve the page roots.
    assert(incremental.metrics.full_render_count <= initialRenderCount + 1, 'live append repeatedly rebuilt the entire session');
    incrementalUpdates.push({ lines: body.integrity.lines, ...incremental });
    assert.equal(body.mode, 'live');
    assert.equal(JSON.stringify(body).includes(token), false, 'token leaked in live response');
    assert.equal(new Set(body.events.map((event) => event.sequence)).size, body.events.length, 'duplicate event sequence during live refresh');
    assert(body.integrity.lines >= previousLines, 'event count decreased without rotation');
    if (body.integrity.lines > previousLines) observations.push({ observed_at: body.observed_at, lines: body.integrity.lines, events: body.events.length, completed: body.lanes.reduce((sum, lane) => sum + lane.completed, 0), lanes: body.lanes.map(({ id, state, completed, rejected, failed, pending, requeue }) => ({ id, state, completed, rejected, failed, pending, requeue })) });
    previousLines = body.integrity.lines;
    assert.equal(await page.locator('#refresh-status.error-text').count(), 0, 'live UI reported a refresh error');
    const ready = await replayContext.request.get(new URL('/api/status', replay).href);
    if (ready.status() === 503) continue;
    assert.equal(ready.status(), 200);
    replayBody = await ready.json();
    if (!body.events.some((event) => event.type === 'multi_receiver_final') || body.integrity.lines !== replayBody.integrity.lines) continue;
    finalBody = body; break;
  }
  assert(finalBody && replayBody, 'real local live run did not reach closed final replay within 180 seconds');
  assert(observations.length >= 3, 'live run did not expose at least three distinct growing observations');
  assert.equal(finalBody.lanes.length, 3);
  assert(finalBody.lanes.every((lane) => lane.verified && lane.state === 'verified'), 'real malicious local run expected three verified lanes');
  assert(finalBody.agents.some((agent) => agent.id === 'a4' && agent.state === 'quarantined'), 'real malicious local run did not quarantine a4');
  assert.deepEqual(semantic(finalBody), semantic(replayBody), 'final live statistics and attempt history differ from replay');
  const finalFlow = await page.evaluate(() => window.transferSessionFlowMetrics());
  const laneProjection = ({ id, state, completed, rejected, failed, pending, requeue, total }) => ({ id, state, completed, rejected, failed, pending, requeue, total });
  assert.deepEqual(finalFlow.lanes.map(laneProjection), finalBody.lanes.map(laneProjection), 'live Flow counters differ from the final authoritative API');
  assert.equal(errors.length, 0, 'browser JavaScript errors');
  assert.equal(external.length, 0, 'external network attempt');
  assert(posts.every((route) => route === '/api/session' || route === '/api/logout'));
  const result = { schema: 'transferctl-session-live-browser-v1', actual_growing_log: true, browser_version: browser.version(), completed_utc: new Date().toISOString(), automatic_refresh: true, distinct_growth_observations: observations.length, observations, incremental_updates: incrementalUpdates, initial_full_render_count: initialRenderCount, stable_view_roots_preserved: true, final_flow_equals_api: true, final: semantic(finalBody), final_integrity: finalBody.integrity, final_live_equals_replay: true, duplicate_event_sequences: false, external_requests: external.length, page_errors: errors, readonly_posts: [...new Set(posts)] };
  const serialized = JSON.stringify(result, null, 2) + '\n';
  assert.equal(serialized.includes(token), false);
  fs.writeFileSync(path.join(output, 'live-browser-result.json'), serialized, { flag: 'wx' });
  console.log('Session live browser: actual three-lane growth, automatic refresh, no duplicate counts and final replay equality PASS.');
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; }).finally(async () => { if (browser) await browser.close(); });
