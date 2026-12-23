// Same-scale localhost acceptance fixture. Uses an existing private console
// credential, one loopback origin, no browser downloads, traces or HAR files.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const base = process.env.TRANSFER_CONSOLE_URL;
const output = process.env.TRANSFER_CONSOLE_OUTPUT;
const token = fs.readFileSync(process.env.TRANSFER_CONSOLE_TOKEN_FILE, 'utf8').trim();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const startedAt = Date.now();
const snapshots = [], commands = [], samples = [], stages = [], errors = [];
let browser, page, finalDeadlineStartedAt;
const stopWatch = setInterval(async () => {
  if (browser && fs.existsSync(path.join(output, 'browser-stop.request'))) {
    clearInterval(stopWatch);
    await browser.close();
  }
}, 100);

function saveEvidence() {
  for (const [name, value] of Object.entries({
    'browser-public-snapshots.json': snapshots,
    'browser-controls.json': commands,
    'browser-status-samples.json': samples,
    'browser-stage-timings.json': { started_at: new Date(startedAt).toISOString(), final_completion_deadline_ms: 65000, final_completion_wait_started_at: finalDeadlineStartedAt ? new Date(finalDeadlineStartedAt).toISOString() : null, stages },
  })) fs.writeFileSync(path.join(output, name), JSON.stringify(value, null, 2));
}

async function snapshot() {
  const value = await page.evaluate(async () => {
    const response = await fetch('/api/status', { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) throw new Error(`status HTTP ${response.status}`);
    return response.json();
  });
  const { csrf_token, ...publicValue } = value;
  return { privateCSRF: csrf_token, publicValue };
}

async function waitStatus(label, predicate, timeout = 15000) {
  const waitStarted = Date.now(), deadline = waitStarted + timeout;
  let lastObserved;
  while (Date.now() < deadline) {
    const value = await snapshot();
    lastObserved = value.publicValue;
    samples.push({ label, observed_at: new Date().toISOString(), ...value.publicValue });
    if (predicate(value.publicValue)) {
      snapshots.push({ label, observed_at: new Date().toISOString(), ...value.publicValue });
      stages.push({ label, reached: true, observed_at: new Date().toISOString(), elapsed_from_browser_start_ms: Date.now() - startedAt, wait_ms: Date.now() - waitStarted, timeout_ms: timeout });
      saveEvidence();
      return value;
    }
    await sleep(100);
  }
  if (lastObserved) snapshots.push({ label: `${label}-deadline`, observed_at: new Date().toISOString(), ...lastObserved });
  stages.push({ label, reached: false, observed_at: new Date().toISOString(), elapsed_from_browser_start_ms: Date.now() - startedAt, wait_ms: Date.now() - waitStarted, timeout_ms: timeout });
  saveEvidence();
  throw new Error(`Deadline waiting for ${label}`);
}

async function refresh() {
  await page.locator('#refresh-button').click();
  await page.locator('#refresh-button:enabled').waitFor({ state: 'attached' });
}

async function control(action, generation, csrf, task_id = '') {
  return page.evaluate(async (body) => {
    const response = await fetch('/api/control', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(body.csrf ? { 'X-CSRF-Token': body.csrf } : {}) },
      body: JSON.stringify({ action: body.action, generation: body.generation, ...(body.task_id ? { task_id: body.task_id } : {}) }),
    });
    return response.status;
  }, { action, generation, csrf, task_id });
}

async function saveScreen(name) { await page.screenshot({ path: path.join(output, name), fullPage: true }); }
async function waitSignal(name, timeout) {
  const deadline = Date.now() + timeout;
  while (!fs.existsSync(path.join(output, name))) {
    if (Date.now() > deadline) throw new Error(`Go fixture did not reach ${name}`);
    await sleep(100);
  }
}

async function main() {
  assert(base && output && token);
  assert.equal(new URL(base).hostname, '127.0.0.1');
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' });
  await context.route('**/*', (route) => new URL(route.request().url()).origin === new URL(base).origin ? route.continue() : route.abort());
  page = await context.newPage();
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('response', async (response) => {
    if (new URL(response.url()).pathname !== '/api/control') return;
    let body, result;
    try { body = JSON.parse(response.request().postData() || '{}'); } catch { body = {}; }
    try { result = await response.json(); } catch { result = {}; }
    commands.push({ action: body.action, task_id: body.task_id || '', generation: body.generation, status: response.status(), error: typeof result.error === 'string' ? result.error : '', observed_at: new Date().toISOString() });
  });
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.locator('#login-view').waitFor({ state: 'visible' });
  await saveScreen('01-login.png');
  await page.locator('#console-token').fill('invalid-fixture-token');
  const rejected = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/session');
  await page.locator('#login-button').click();
  assert.equal((await rejected).status(), 401);
  await page.locator('#login-button:enabled').waitFor({ state: 'attached' });
  await page.locator('#console-token').fill(token);
  const authenticated = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/session');
  await page.locator('#login-button').click();
  assert.equal((await authenticated).status(), 200);
  await page.locator('#app-view').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#console-token').inputValue(), '');
  let state = await waitStatus('running-real-work', (s) => s.authenticated && s.connection_state === 'connected' && s.batch.state === 'running' && s.batch.in_flight > 0);
  assert.equal(state.publicValue.batch.total_files, 2);
  assert.equal(state.publicValue.files.reduce((n, file) => n + file.total_chunks, 0), 128);
  await saveScreen('02-running.png');
  assert.equal(await control('pause', state.publicValue.batch.generation, ''), 403);

  const beforeDoubleClick = commands.length;
  await page.locator('#batch-pause').evaluate((button) => { button.click(); button.click(); });
  state = await waitStatus('batch-paused-and-drained', (s) => s.batch.state === 'paused' && s.batch.in_flight === 0);
  await sleep(350);
  const stable = await snapshot();
  assert.equal(stable.publicValue.batch.in_flight, 0);
  assert.equal(stable.publicValue.batch.verified_bytes, state.publicValue.batch.verified_bytes);
  assert.equal(commands.slice(beforeDoubleClick).filter((c) => c.action === 'pause' && c.status === 200).length, 1);
  await refresh();
  assert.equal(await page.locator('#batch-pause').isDisabled(), true);
  await saveScreen('03-paused.png');
  fs.writeFileSync(path.join(output, 'owner-restart.request'), 'paused\n', { flag: 'wx' });
  await waitSignal('owner-restart.ready', 20000);
  state = await waitStatus('paused-owner-restarted', (s) => s.connection_state === 'connected' && s.batch.state === 'paused' && s.batch.in_flight === 0);
  await refresh();
  await page.locator('#batch-resume').click();
  state = await waitStatus('resumed', (s) => s.batch.state === 'running' && s.batch.in_flight > 0);

  await refresh();
  const target = state.publicValue.files.find((file) => file.can_pause && file.state === 'running');
  assert(target);
  const row = page.locator(`#file-list tr[data-task-id="${target.task_id}"]`);
  await row.locator('[data-file-action="pause"]').click();
  await waitStatus('file-paused', (s) => s.files.some((file) => file.task_id === target.task_id && file.state === 'paused' && file.in_flight === 0));
  await refresh();
  await row.locator('[data-file-action="resume"]').click();
  await waitStatus('file-resumed', (s) => s.files.some((file) => file.task_id === target.task_id && file.state === 'running'));
  state = await waitStatus('authenticated-generation-before-concurrent-actions', (s) => s.authenticated && s.connection_state === 'connected' && s.batch.generation > 0 && s.batch.can_pause && s.batch.can_cancel);
  const statuses = await Promise.all([
    control('pause', state.publicValue.batch.generation, state.privateCSRF),
    control('cancel', state.publicValue.batch.generation, state.privateCSRF),
  ]);
  assert.deepEqual(statuses.sort((a, b) => a - b), [200, 409]);
  await waitStatus('concurrent-command-drained', (s) => ['paused', 'cancelled'].includes(s.batch.state) && s.batch.in_flight === 0);
  await refresh();
  await page.locator('#batch-resume').click();
  await waitStatus('race-explicit-resume', (s) => s.batch.state === 'running' && s.batch.in_flight > 0);

  await refresh();
  await page.locator('#batch-cancel').click();
  await page.locator('#cancel-dialog').waitFor({ state: 'visible' });
  await page.locator('#confirm-cancel').click();
  state = await waitStatus('cancelled-and-drained', (s) => s.batch.state === 'cancelled' && s.batch.in_flight === 0);
  await sleep(350);
  assert.equal((await snapshot()).publicValue.batch.verified_bytes, state.publicValue.batch.verified_bytes);
  await refresh();
  await saveScreen('04-cancelled.png');
  await page.locator('#batch-resume').click();
  await waitStatus('cancel-explicit-resume', (s) => s.batch.state === 'running');
  finalDeadlineStartedAt = Date.now();
  saveEvidence();
  state = await waitStatus('completed', (s) => s.authenticated && s.batch.state === 'completed' && s.batch.completed_files === s.batch.total_files && s.batch.in_flight === 0, 65000);
  await refresh();
  for (const action of ['pause', 'resume', 'cancel']) assert.equal(await page.locator(`#batch-${action}`).isDisabled(), true);
  const terminal = await control('resume', state.publicValue.batch.generation, state.privateCSRF);
  assert([409, 503].includes(terminal));
  await saveScreen('05-completed.png');
  await page.setViewportSize({ width: 430, height: 900 });
  await saveScreen('06-mobile-completed.png');
  fs.writeFileSync(path.join(output, 'receiver-offline.request'), 'completed truth check\n', { flag: 'wx' });
  await waitSignal('receiver-offline.ready', 20000);
  await waitStatus('completed-record-receiver-offline', (s) => s.batch.state === 'completed' && s.authenticated === false);
  await refresh();
  assert.equal(await page.locator('#batch-progress').getAttribute('value'), null);
  for (const action of ['pause', 'resume', 'cancel']) assert.equal(await page.locator(`#batch-${action}`).isDisabled(), true);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await saveScreen('07-completed-receiver-offline.png');
  assert.equal(errors.length, 0, `Browser errors: ${errors.join('; ')}`);
  saveEvidence();
  fs.writeFileSync(path.join(output, 'browser-result.json'), JSON.stringify({ passed: true, total_chunks: 128, logical_bytes: 4194304, final_completion_deadline_ms: 65000, final_completion_wait_ms: stages.find((s) => s.label === 'completed').wait_ms, invalid_login_rejected: true, csrf_rejected: true, pause_drained: true, duplicate_click_single_request: true, owner_crash_restart_preserved_pause: true, per_file_buttons: true, concurrent_generation_statuses: statuses, cancelled_then_explicit_resume: true, authenticated_completion_observed: true, independent_completion_gate: 'Go verifies exact disk bytes and signed Receiver attestation before receiver-offline.ready', terminal_controls_disabled: true, terminal_control_http_status: terminal, receiver_offline_requires_reverification: true, page_errors: errors, screenshots: 7 }, null, 2));
  console.log('Same-scale 128-chunk browser flow passed within original 65-second final deadline.');
}

main().catch(async (error) => {
  saveEvidence();
  if (page) {
    try { if (await page.locator('#console-token').isVisible()) await page.locator('#console-token').fill('', { timeout: 1000 }); await saveScreen('failure.png'); } catch { /* retain existing public screenshots */ }
  }
  fs.writeFileSync(path.join(output, 'browser-failure.json'), JSON.stringify({ passed: false, error: error.message, total_chunks: 128, logical_bytes: 4194304, final_completion_deadline_ms: 65000 }, null, 2));
  console.error(error.message);
  process.exitCode = 1;
}).finally(async () => { clearInterval(stopWatch); if (browser) await browser.close(); });
