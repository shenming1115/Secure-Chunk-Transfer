// Actual native Go console handler + embedded UI, existing authenticated archive.
// No network outside this loopback origin, new transfer events, or credentials.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const base = process.env.TRANSFER_CONSOLE_URL;
const output = process.env.TRANSFER_CONSOLE_OUTPUT;
const token = fs.readFileSync(process.env.TRANSFER_REPLAY_TOKEN_FILE, 'utf8').trim();
const evidence = { schema_version: 'native-historical-replay-browser/v1', checks: [], passed: false };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let browser;
async function wait(label, fn, timeout = 15000) { const until = Date.now() + timeout; while (Date.now() < until) { const value = await fn(); if (value) return value; await sleep(80); } throw new Error(`Deadline waiting for ${label}`); }
async function api(page, route, body, csrf) { return page.evaluate(async ({ route, body, csrf }) => { const r = await fetch(route, { credentials: 'same-origin', cache: 'no-store', ...(body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}) }, body: JSON.stringify(body) }) }); return { status: r.status, value: await r.json() }; }, { route, body, csrf }); }
function privateFree(value) { const text = JSON.stringify(value); for (const bad of [token, 'audit_mac', 'previous_event_hash', 'capability', 'private_key', 'signature', 'source_root', 'destination_root']) assert(!text.includes(bad), `Public response leaked ${bad === token ? 'credential' : bad}`); assert(!/[A-Z]:\\/.test(text), 'Public response leaked Windows absolute path'); }
async function main() {
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 }, reducedMotion: 'reduce' });
  await context.route('**/*', (route) => new URL(route.request().url()).origin === new URL(base).origin ? route.continue() : route.abort());
  const page = await context.newPage(); const errors = []; page.on('pageerror', (e) => errors.push(e.message));
  assert.equal((await context.request.get(`${base}/api/replays`)).status(), 401);
  assert.equal((await context.request.get(`${base}/api/replays`, { headers: { Origin: 'http://untrusted.example' } })).status(), 403);
  assert.equal((await context.request.get(`${base}/api/replays`, { headers: { Host: 'untrusted.example' } })).status(), 403);
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.locator('#console-token').fill(token); await page.locator('#login-button').click(); await page.locator('#app-view').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#console-token').inputValue(), '');
  const status = await api(page, '/api/status'); assert.equal(status.status, 200); const csrf = status.value.csrf_token;
  assert.equal((await api(page, '/api/replays', {})).status, 403);
  assert.equal((await api(page, '/api/replays', {}, csrf)).status, 405);
  const catalog = await api(page, '/api/replays'); assert.equal(catalog.status, 200); privateFree(catalog.value);
  const run = catalog.value.find((item) => item.state === 'available'); assert(run, 'Actual historical archive must authenticate');
  assert.equal((await api(page, `/api/replays/${run.id}?path=C:/private`)).status, 400);
  assert.equal((await api(page, '/api/replays/not-a-known-opaque-id')).status, 400);
  assert.equal((await api(page, `/api/replays/${run.id}?cursor=0&cursor=1`)).status, 400);
  await wait('replay catalog rendered', async () => page.locator(`#replay-run option[value="${run.id}"]`).count());
  await page.locator('#replay-run').selectOption(run.id);
  await wait('actual audit timeline rendered', async () => (await page.locator('#replay-list button').count()) > 0);
  const first = await api(page, `/api/replays/${run.id}`); assert.equal(first.status, 200); privateFree(first.value); evidence.original_run = first.value.run; evidence.original_page = first.value;
  assert.equal(first.value.events[0].sequence, 1); assert.equal(first.value.events[0].chunk_index, null);
  assert.equal(first.value.run.digest, run.digest);
  const diagnosis = first.value.diagnosis;
  assert.equal(diagnosis.root_cause, 'unknown');
  assert.equal(diagnosis.observed_through, first.value.run.audit_lines);
  assert.equal(diagnosis.audit_digest, first.value.run.digest);
  assert.equal(diagnosis.completeness, first.value.run.completeness);
  assert.equal(diagnosis.scope, 'entire_available_authenticated_audit');
  assert.deepEqual(diagnosis.stages.map((stage) => stage.category), ['waiting_agent', 'persistence', 'network_retry', 'receiver_confirmation']);
  assert(diagnosis.limits.some((limit) => limit.includes('not establish causation')));
  const diagnosisAPI = await api(page, `/api/replays/${run.id}/diagnosis?digest=${first.value.run.digest}`);
  assert.equal(diagnosisAPI.status, 200); assert.deepEqual(diagnosisAPI.value, diagnosis); privateFree(diagnosisAPI.value);
  assert.equal((await api(page, `/api/replays/${run.id}/diagnosis?path=C:/private`)).status, 400);
  await wait('diagnosis rendered', async () => (await page.locator('[data-diagnostic-root="unknown"]').count()) === 1);
  for (const stage of diagnosis.stages) {
    assert.equal(await page.locator(`[data-diagnostic-category="${stage.category}"]`).getAttribute('data-diagnostic-count'), String(stage.observations));
    if (stage.latest) {
      assert(stage.latest.sequence <= diagnosis.observed_through);
      assert.match(stage.latest.event_hash, /^[a-f0-9]{64}$/);
      assert.equal(stage.latest.source, 'events.jsonl');
      assert(stage.latest.source_code.startsWith('internal/batch/'));
    } else assert.equal(stage.state, 'unknown');
  }
  for (const category of (process.env.TRANSFER_REPLAY_REQUIRE_DIAGNOSTIC_CATEGORIES || '').split(',').filter(Boolean)) {
    assert(diagnosis.stages.find((stage) => stage.category === category)?.observations > 0, `Actual audit missing required diagnostic category ${category}`);
  }
  evidence.diagnosis = diagnosis;
  evidence.checks.push('diagnosis-root-cause-unknown-with-authenticated-source-references', 'diagnosis-API-matches-full-audit-UI-counts');
  const unknownVerification = first.value.events.filter((event) => event.type === 'batch_result' && event.kind === 'observation');
  if (unknownVerification.length) {
    assert(unknownVerification.every((event) => event.chunk_index !== null));
    assert.equal(first.value.facts.verified_transitions, 0);
    assert.equal(first.value.facts.unsuccessful_results, 0);
    evidence.checks.push('historical-missing-verification-transition-is-unknown-with-no-false-failure-count');
  }
  const allocation = first.value.events.find((event) => event.kind === 'allocation'); assert(allocation, 'Actual archive must contain published assignment');
  if (process.env.TRANSFER_REPLAY_REQUIRE_FAILURE_CHAIN === '1') {
    const rejection = first.value.events.find((event) => event.kind === 'rejection');
    const retry = first.value.events.find((event) => event.kind === 'allocation' && event.attempt > 1);
    const resume = first.value.events.find((event) => event.kind === 'resume');
    assert(rejection && retry && resume, 'Real process archive must contain authenticated rejection, retry publication and resume');
    assert(first.value.facts.authenticated_rejections >= 1 && first.value.facts.retry_publications >= 1 && first.value.facts.resume_observations >= 1);
    assert(first.value.facts.verified_transitions >= 1);
    assert.equal(first.value.run.completeness, 'terminal_event_observed');
    if (rejection.source_classification !== 'authenticated_integrity_failure') assert.equal(rejection.agent_id, undefined, 'Unknown upload source must not name an Agent');
    assert.notEqual(rejection.reason, 'unknown');
    await page.locator(`[data-replay-sequence="${rejection.sequence}"]`).click();
    assert((await page.locator('#replay-detail').textContent()).includes(rejection.reason));
    assert((await page.locator('#replay-detail').textContent()).includes(rejection.source_classification));
    await page.locator('#replay').scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(output, '00a-real-authenticated-rejection.png'), fullPage: true });
    await page.locator('#replay-kind').selectOption('rejection');
    await wait('real rejection-only UI', async () => (await page.locator('#replay-list').textContent()).includes('认证拒绝'));
    await page.locator('#replay-kind').selectOption('');
    await wait('real full chain restored', async () => (await page.locator('#replay-list button').count()) === first.value.events.length);
    await page.locator(`[data-replay-sequence="${resume.sequence}"]`).click();
    assert((await page.locator('#replay-detail').textContent()).includes('恢复'));
    await page.locator(`[data-replay-sequence="${retry.sequence}"]`).click();
    assert((await page.locator('#replay-list').textContent()).includes('重试'));
    await page.locator('#replay').scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(output, '00-real-rejection-retry-resume-chain.png'), fullPage: true });
    evidence.failure_chain = { rejection, retry, resume, facts: first.value.facts };
    evidence.checks.push('actual-authenticated-rejection-with-bounded-reason-and-source-attribution', 'actual-retry-publication-and-resume-observation', 'real-completed-transfer-observed-after-recovery');
  }
  await page.locator(`[data-replay-sequence="${allocation.sequence}"]`).click();
  const allocationSignals = allocation.diagnostic_signals || [];
  assert.equal(await page.locator('#replay-diagnosis .diagnostic-signal').count(), allocationSignals.length);
  for (const signal of allocationSignals) {
    const shown = page.locator(`[data-diagnostic-sequence="${signal.sequence}"][data-diagnostic-code="${signal.code}"]`);
    assert.equal(await shown.count(), 1);
    const visibleSignal = await shown.textContent();
    assert(visibleSignal.includes(signal.event_hash)); assert(visibleSignal.includes(signal.source_code));
    assert(visibleSignal.includes(signal.meaning));
    if (signal.timings_us) assert(visibleSignal.includes('not pure disk latency'));
  }
  evidence.checks.push('selected-event-diagnostic-signals-and-whole-function-timing-limits-rendered');
  assert((await page.locator('#replay-detail').textContent()).includes('task_published'));
  if (allocation.decision) {
    assert.equal(allocation.decision.outcome, 'published');
    const selected = allocation.decision.candidates.find((candidate) => candidate.selected); assert(selected?.eligible); assert.equal(selected.agent_id, allocation.decision.selected_agent);
    assert((await page.locator('#replay-detail').textContent()).includes(allocation.decision.selected_agent));
    evidence.checks.push('actual-captured-decision-with-selected-eligible-agent');
  } else {
    assert((await page.locator('#replay-detail').textContent()).includes('未知'));
    evidence.checks.push('historical-missing-capture-explicitly-unknown');
  }
  await page.locator('#replay').scrollIntoViewIfNeeded(); await page.screenshot({ path: path.join(output, '01-actual-allocation-and-decision.png'), fullPage: true });
  await page.locator('#replay-task').selectOption(allocation.task_id);
  const taskPage = await api(page, `/api/replays/${run.id}?task=${allocation.task_id}`); assert(taskPage.value.events.every((event) => event.task_id === allocation.task_id));
  await wait('task filter rendered', async () => {
    const sequences = await page.locator('#replay-list button').evaluateAll((rows) => rows.map((row) => Number(row.dataset.replaySequence)));
    return sequences.join(',') === taskPage.value.events.map((event) => event.sequence).join(',');
  });
  await page.locator('#replay-kind').selectOption('allocation');
  await wait('allocation-only timeline', async () => (await page.locator('#replay-list').textContent()).includes('块分配') && !(await page.locator('#replay-list').textContent()).includes('验证成功'));
  const filtered = await api(page, `/api/replays/${run.id}?task=${allocation.task_id}&kind=allocation`); assert(filtered.value.events.every((event) => event.kind === 'allocation')); privateFree(filtered.value);
  assert.deepEqual(filtered.value.diagnosis, diagnosis, 'Task/type filters must not reinterpret the full-audit diagnosis');
  await page.locator('#replay-position').evaluate((input) => { input.value = input.max; input.dispatchEvent(new Event('input', { bubbles: true })); });
  const last = filtered.value.events.at(-1); assert((await page.locator('#replay-position-note').textContent()).includes(String(last.sequence)));
  await page.locator('#replay-play').click(); await sleep(1100); assert.equal(await page.locator('#replay-play').textContent(), '暂停播放'); await page.locator('#replay-play').click(); const paused = await page.locator('#replay-position').inputValue(); await sleep(700); assert.equal(await page.locator('#replay-position').inputValue(), paused);
  await page.locator('#replay-position').evaluate((input) => { input.value = String(Math.max(0, Number(input.max) - 1)); input.dispatchEvent(new Event('input', { bubbles: true })); });
  await page.locator('#replay-play').click(); await wait('page playback ends', async () => (await page.locator('#replay-play').textContent()) === '播放本页');
  await page.locator('#replay-kind').selectOption(''); await page.locator('#replay-task').selectOption('');
  await wait('first page restored', async () => (await page.locator('#replay-list button').count()) === first.value.events.length && (await page.locator('#replay-position-note').textContent()).includes('序号 1 /'));
  if (first.value.next_cursor !== null) {
    await page.locator('#replay-next').click(); await wait('second actual page', async () => (await page.locator('#replay-position-note').textContent()).includes(`序号 ${first.value.next_cursor + 1} /`));
    await page.locator('#replay-prev').click(); await wait('previous actual page', async () => (await page.locator('#replay-position-note').textContent()).includes('序号 1 /')); evidence.checks.push('actual-multipage-next-and-back');
  } else evidence.checks.push('short-real-archive-has-no-fabricated-next-page');
  // Delay existing authenticated responses; no transfer observation is invented.
  // Old session responses must not restore evidence after auth loss or dismiss
  // a newer login. Only the HTTP auth error is deliberately injected here.
  for (const staleKind of ['success-after-auth-loss', '401-after-new-login']) {
    let releaseResponse; let held = false; let released = false; let intercepted = false;
    const gate = new Promise((resolve) => { releaseResponse = resolve; });
    const replayPattern = `${base}/api/replays/${run.id}?*`;
    const replayHold = async (route) => {
      if (intercepted) { await route.continue(); return; }
      intercepted = true;
      const actual = await route.fetch(); held = true;
      await gate;
      if (staleKind === '401-after-new-login') await route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'Sign in required' }) });
      else await route.fulfill({ response: actual });
      released = true;
    };
    await page.route(replayPattern, replayHold);
    await page.locator('#replay-run').selectOption(run.id);
    await wait('old replay response held', () => held);
    const oldRequestFinished = page.waitForEvent('requestfinished', { predicate: (request) => request.url().startsWith(`${base}/api/replays/${run.id}?`), timeout: 8000 });
    const expireOnce = async (route) => { await page.unroute(`${base}/api/status`, expireOnce); await route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'Sign in required' }) }); };
    await page.route(`${base}/api/status`, expireOnce);
    await page.evaluate(() => document.getElementById('refresh-button').click());
    await page.locator('#login-view').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#replay-diagnosis').textContent(), '');
    if (staleKind === 'success-after-auth-loss') {
      releaseResponse(); await wait('stale actual response released', () => released); await oldRequestFinished; await page.evaluate(() => Promise.resolve());
      assert.equal(await page.locator('#login-view').isVisible(), true);
      assert.equal(await page.locator('#replay-diagnosis').textContent(), '');
    }
    await page.locator('#console-token').fill(token); await page.locator('#login-button').click();
    await page.locator('#app-view').waitFor({ state: 'visible' });
    if (staleKind === '401-after-new-login') { releaseResponse(); await wait('stale auth error released', () => released); await oldRequestFinished; await page.evaluate(() => Promise.resolve()); assert.equal(await page.locator('#app-view').isVisible(), true); }
    await page.unroute(replayPattern, replayHold);
    await wait('replay catalog restored after login', async () => page.locator(`#replay-run option[value="${run.id}"]`).count());
    await page.locator('#replay-run').selectOption(run.id);
    await wait('fresh diagnosis restored', async () => page.locator('[data-diagnostic-root="unknown"]').count());
  }
  evidence.checks.push('stale-authenticated-replay-success-cannot-restore-diagnosis-after-auth-loss', 'stale-replay-401-cannot-dismiss-new-session');
  assert.equal(await page.locator('#replay [data-action], #replay [data-rollback-version]').count(), 0);
  assert.equal(await page.locator('#batch-pause').isEnabled(), false);
  assert.equal(await page.locator('#batch-resume').isEnabled(), false);
  assert.equal(await page.locator('#batch-cancel').isEnabled(), false);
  // Remove one whole line only from the fixture's disposable private copy.
  fs.writeFileSync(path.join(output, 'trim-tail.request'), 'Trim only disposable copied evidence for digest conflict check.\n', { mode: 0o600 });
  await wait('fixture copy shortened', () => fs.existsSync(path.join(output, 'trim-tail.ready')));
  const changed = await api(page, `/api/replays/${run.id}?digest=${first.value.run.digest}`); assert.equal(changed.status, 409); assert.equal(changed.value.error, 'replay_artifact_changed'); evidence.changed_status = changed.status;
  await page.locator('#replay-kind').selectOption('allocation'); await wait('UI stops changed archive', async () => (await page.locator('#replay-state').textContent()).includes('replay_artifact_changed'));
  assert.equal(await page.locator('#replay-list button').count(), 0); assert.equal(await page.locator('#replay-play').isEnabled(), false);
  assert.equal(await page.locator('#replay-diagnosis').textContent(), '', 'Archive-change failure must clear old diagnosis');
  await page.locator('#replay-refresh').click(); await wait('changed copied archive explicitly reloaded', async () => (await page.locator('#replay-list button').count()) > 0);
  const shortened = await api(page, `/api/replays/${run.id}`); assert.equal(shortened.status, 200); assert.equal(shortened.value.run.audit_lines, first.value.run.audit_lines - 1); assert.notEqual(shortened.value.run.digest, first.value.run.digest);
  assert.equal(shortened.value.run.completeness, 'verified_prefix_terminal_unknown'); evidence.shortened_copy = shortened.value.run; privateFree(shortened.value);
  assert.equal(shortened.value.diagnosis.root_cause, 'unknown');
  assert.equal(shortened.value.diagnosis.completeness, 'verified_prefix_terminal_unknown');
  assert.equal((await api(page, `/api/replays/${run.id}/diagnosis?digest=${first.value.run.digest}`)).status, 409);
  const visible = await page.locator('body').innerText(); assert(!visible.includes(token)); assert(!visible.includes('audit_mac')); assert(!visible.includes('capability')); assert(!/[A-Z]:\\/.test(visible));
  await page.screenshot({ path: path.join(output, '02-explicit-authenticated-prefix.png'), fullPage: true });
  assert.deepEqual(errors, []); evidence.passed = true;
  evidence.checks.push('session-host-origin-and-CSRF', 'opaque-id-and-query-schema', 'actual-task-and-kind-filters', 'seek-play-pause-end', 'no-live-or-rollback-replay-controls', 'changed-copy-digest-conflict-stops-UI', 'whole-line-tail-removal-is-only-prefix', 'public-DTO-and-DOM-redaction', 'no-browser-script-errors');
  fs.writeFileSync(path.join(output, 'replay-browser-result.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 }); await browser.close();
  console.log('Historical replay native browser checks passed using real archived audit evidence.');
}
main().catch(async (error) => { evidence.failure = error.message; fs.writeFileSync(path.join(output, 'replay-browser-result.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 }); console.error(error.stack || error.message); if (browser) await browser.close(); process.exitCode = 1; });
