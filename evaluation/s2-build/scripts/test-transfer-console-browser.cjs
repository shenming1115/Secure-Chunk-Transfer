// Opt-in localhost browser fixture; no browser download, trace, HAR or key output.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);

const base = process.env.TRANSFER_CONSOLE_URL;
const output = process.env.TRANSFER_CONSOLE_OUTPUT;
const token = fs.readFileSync(process.env.TRANSFER_CONSOLE_TOKEN_FILE, 'utf8').trim();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const snapshots = [];
const commands = [];
let browser;
let page;
const stopWatch = setInterval(async () => {
  if (browser && fs.existsSync(path.join(output, 'browser-stop.request'))) {
    clearInterval(stopWatch);
    await browser.close();
  }
}, 100);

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
  const deadline = Date.now() + timeout;
  let lastObserved;
  while (Date.now() < deadline) {
    const value = await snapshot();
    lastObserved = value.publicValue;
    if (predicate(value.publicValue)) {
      snapshots.push({ label, observed_at: new Date().toISOString(), ...value.publicValue });
      return value;
    }
    await sleep(100);
  }
  if (lastObserved) snapshots.push({ label: `${label}-deadline`, observed_at: new Date().toISOString(), ...lastObserved });
  throw new Error(`Deadline waiting for ${label}`);
}

async function refresh() {
  await page.locator('#refresh-button').click();
  await page.waitForFunction(() => !document.querySelector('#refresh-button').disabled);
}

async function control(action, generation, csrf, task_id = '') {
  const value = await page.evaluate(async (body) => {
    const response = await fetch('/api/control', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(body.csrf ? { 'X-CSRF-Token': body.csrf } : {}) },
      body: JSON.stringify({ action: body.action, generation: body.generation, ...(body.task_id ? { task_id: body.task_id } : {}) }),
    });
    let result;
    try { result = await response.json(); } catch { result = {}; }
    return { status: response.status, error: typeof result.error === 'string' ? result.error : '' };
  }, { action, generation, csrf, task_id });
  if (value.status >= 400) console.log(`Control ${action} HTTP ${value.status}: ${value.error}`);
  return value.status;
}

async function saveScreen(name) {
  await page.screenshot({ path: path.join(output, name), fullPage: true });
}

async function main() {
  assert(base && output && token);
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' });
  await context.route('**/*', (route) => new URL(route.request().url()).origin === new URL(base).origin ? route.continue() : route.abort());
  page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('response', async (response) => {
    if (new URL(response.url()).pathname !== '/api/control') return;
    let body;
    try { body = JSON.parse(response.request().postData() || '{}'); } catch { body = {}; }
    let result;
    try { result = await response.json(); } catch { result = {}; }
    commands.push({ action: body.action, task_id: body.task_id || '', generation: body.generation, status: response.status(), error: typeof result.error === 'string' ? result.error : '', observed_at: new Date().toISOString() });
  });
  await page.goto(base, { waitUntil: 'networkidle' });
  console.log('Console page loaded.');
  await page.locator('#login-view').waitFor({ state: 'visible' });
  await saveScreen('01-login.png');
  await page.locator('#console-token').fill('invalid-fixture-token');
  const rejected = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/session');
  await page.locator('#login-button').click();
  assert.equal((await rejected).status(), 401);
  await page.waitForFunction(() => !document.querySelector('#login-button').disabled);
  console.log('Invalid login rejected.');
  await page.locator('#console-token').fill(token);
  const authenticated = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/session');
  await page.locator('#login-button').click();
  assert.equal((await authenticated).status(), 200);
  console.log('Valid login accepted.');
  await page.locator('#app-view').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#console-token').inputValue(), '');
  let state = await waitStatus('running-real-work', (value) => value.connection_state === 'connected' && value.batch.state === 'running' && value.batch.in_flight > 0);
  console.log('Authenticated dashboard observes real running work.');
  await saveScreen('02-running.png');
  assert.equal(await control('pause', state.publicValue.batch.generation, ''), 403);

  const beforeDoubleClick = commands.length;
  await page.locator('#batch-pause').evaluate((button) => { button.click(); button.click(); });
  state = await waitStatus('batch-paused-and-drained', (value) => value.batch.state === 'paused' && value.batch.in_flight === 0);
  await sleep(350);
  const stable = await snapshot();
  assert.equal(stable.publicValue.batch.in_flight, 0);
  assert.equal(stable.publicValue.batch.verified_bytes, state.publicValue.batch.verified_bytes);
  assert.equal(commands.slice(beforeDoubleClick).filter((item) => item.action === 'pause' && item.status === 200).length, 1);
  await refresh();
  assert.equal(await page.locator('#batch-pause').isDisabled(), true);
  await saveScreen('03-paused.png');

  // The Go fixture restarts the scheduler owner while the browser remains open.
  fs.writeFileSync(path.join(output, 'owner-restart.request'), 'paused\n', { flag: 'wx' });
  const deadline = Date.now() + 20000;
  while (!fs.existsSync(path.join(output, 'owner-restart.ready'))) {
    if (Date.now() > deadline) throw new Error('Owner restart fixture did not finish');
    await sleep(100);
  }
  state = await waitStatus('paused-owner-restarted', (value) => value.connection_state === 'connected' && value.batch.state === 'paused' && value.batch.in_flight === 0);
  await refresh();
  await page.locator('#batch-resume').click();
  state = await waitStatus('resumed', (value) => value.batch.state === 'running' && value.batch.in_flight > 0);

  // Per-file buttons use opaque task IDs and share the same admission controls.
  await refresh();
  const target = state.publicValue.files.find((file) => file.can_pause && file.state === 'running');
  assert(target);
  const row = page.locator(`#file-list tr[data-task-id="${target.task_id}"]`);
  await row.locator('[data-file-action="pause"]').click();
  await waitStatus('file-paused', (value) => value.files.some((file) => file.task_id === target.task_id && file.state === 'paused' && file.in_flight === 0));
  await refresh();
  await row.locator('[data-file-action="resume"]').click();
  await waitStatus('file-resumed', (value) => value.files.some((file) => file.task_id === target.task_id && file.state === 'running'));
  state = await waitStatus('authenticated-generation-before-concurrent-actions', (value) => value.authenticated && value.connection_state === 'connected' && value.batch.generation > 0 && value.batch.can_pause && value.batch.can_cancel);

  // Two different actions race with the same generation: only one can win.
  const statuses = await Promise.all([
    control('pause', state.publicValue.batch.generation, state.privateCSRF),
    control('cancel', state.publicValue.batch.generation, state.privateCSRF),
  ]);
  assert.deepEqual(statuses.sort((a, b) => a - b), [200, 409]);
  await waitStatus('concurrent-command-drained', (value) => ['paused', 'cancelled'].includes(value.batch.state) && value.batch.in_flight === 0);
  await refresh();
  await page.locator('#batch-resume').click();
  await waitStatus('race-explicit-resume', (value) => value.batch.state === 'running' && value.batch.in_flight > 0);

  await refresh();
  await page.locator('#batch-cancel').click();
  await page.locator('#cancel-dialog').waitFor({ state: 'visible' });
  await page.locator('#confirm-cancel').click();
  state = await waitStatus('cancelled-and-drained', (value) => value.batch.state === 'cancelled' && value.batch.in_flight === 0);
  await sleep(350);
  assert.equal((await snapshot()).publicValue.batch.verified_bytes, state.publicValue.batch.verified_bytes);
  await refresh();
  await saveScreen('04-cancelled.png');
  await page.locator('#batch-resume').click();
  await waitStatus('cancel-explicit-resume', (value) => value.batch.state === 'running');
  state = await waitStatus('completed', (value) => value.batch.state === 'completed' && value.batch.completed_files === value.batch.total_files && value.batch.in_flight === 0, 65000);
  await refresh();
  for (const action of ['pause', 'resume', 'cancel']) assert.equal(await page.locator(`#batch-${action}`).isDisabled(), true);
  const terminal = await control('resume', state.publicValue.batch.generation, state.privateCSRF);
  assert([409, 503].includes(terminal));
  await saveScreen('05-completed.png');
  await page.setViewportSize({ width: 430, height: 900 });
  await saveScreen('06-mobile-completed.png');
  fs.writeFileSync(path.join(output, 'receiver-offline.request'), 'completed truth check\n', { flag: 'wx' });
  const offlineDeadline = Date.now() + 15000;
  while (!fs.existsSync(path.join(output, 'receiver-offline.ready'))) {
    if (Date.now() > offlineDeadline) throw new Error('Receiver-offline fixture did not finish');
    await sleep(100);
  }
  await waitStatus('completed-record-receiver-offline', (value) => value.batch.state === 'completed' && value.authenticated === false);
  await refresh();
  assert.equal((await page.locator('#batch-state').innerText()).trim(), '已记录完成');
  assert.equal((await page.locator('#batch-verified').innerText()).trim(), '完成记录待校验');
  assert.equal((await page.locator('#batch-percent').innerText()).trim(), '待核验');
  assert.equal(await page.locator('.percent-sign').isHidden(), true);
  assert.equal(await page.locator('#batch-progress').getAttribute('value'), null);
  assert.match(await page.locator('#batch-state').getAttribute('class'), /verification_pending/);
  assert.equal((await page.locator('#metric-completed-note').innerText()).trim(), '以最终校验结果为准');
  for (const action of ['pause', 'resume', 'cancel']) assert.equal(await page.locator(`#batch-${action}`).isDisabled(), true);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await saveScreen('07-completed-receiver-offline.png');
  assert.equal(errors.length, 0, `Browser errors: ${errors.join('; ')}`);
  fs.writeFileSync(path.join(output, 'browser-public-snapshots.json'), JSON.stringify(snapshots, null, 2));
  fs.writeFileSync(path.join(output, 'browser-controls.json'), JSON.stringify(commands, null, 2));
  fs.writeFileSync(path.join(output, 'browser-result.json'), JSON.stringify({ passed: true, headless: true, downloads: false, desktop_automation: false, login: true, invalid_login_rejected: true, csrf_rejected: true, pause_drained: true, duplicate_click_single_request: true, owner_restart_preserved_pause: true, per_file_buttons: true, concurrent_generation_statuses: statuses, cancelled_then_explicit_resume: true, completion_verified: true, terminal_controls_disabled: true, terminal_control_http_status: terminal, receiver_offline_completed_record_requires_reverification: true, page_errors: errors, screenshots: 7 }, null, 2));
  console.log('Browser controls and screenshots passed.');
}

main().catch(async (error) => {
  fs.writeFileSync(path.join(output, 'browser-public-snapshots.json'), JSON.stringify(snapshots, null, 2));
  fs.writeFileSync(path.join(output, 'browser-controls.json'), JSON.stringify(commands, null, 2));
  if (page) {
    try {
      if (await page.locator('#console-token').isVisible()) await page.locator('#console-token').fill('', { timeout: 1000 });
      await saveScreen('failure.png');
    } catch { /* retain existing public screenshots */ }
  }
  fs.writeFileSync(path.join(output, 'browser-failure.json'), JSON.stringify({ passed: false, error: error.message }, null, 2));
  console.error(error.message);
  process.exitCode = 1;
}).finally(async () => { clearInterval(stopWatch); if (browser) await browser.close(); });
