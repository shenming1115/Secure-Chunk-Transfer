'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const source = process.env.SESSION_VIEW_MODEL || path.join(__dirname, '..', 'internal', 'transferctl', 'consoleui', 'assets', 'session-view-model.js');
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

(async () => {
  const model = await import('data:text/javascript;base64,' + Buffer.from(fs.readFileSync(source, 'utf8')).toString('base64'));
  test('trust values use two decimals, retain zero, and never invent a missing value', () => {
    assert.equal(model.trust(.2333333333333334), '0.23'); assert.equal(model.trust(0), '0.00'); assert.equal(model.trust(1), '1.00');
    assert.equal(model.trust(null), 'not recorded'); assert.equal(model.trust(undefined), 'not recorded');
  });
  test('UTC clocks and durations are formatted for display while full time remains available', () => {
    const value = '2026-10-20T10:11:12.345Z';
    assert.equal(model.clock(value), '10:11:12.345'); assert(model.clock(value, true).includes('2026-10-20'));
    assert(model.clock(value, true).includes('UTC'));
    assert.equal(model.elapsed(850), '850 ms'); assert.equal(model.elapsed(12400), '12.4 s');
  });
  test('out-of-range timestamps never throw or produce NaN display text', () => {
    for (const value of [1e300, -1e300, 8640000000000001, Infinity, NaN]) {
      assert.equal(model.stamp(value), null);
      assert.doesNotThrow(() => model.clock(value)); assert(!model.clock(value).includes('NaN'));
    }
  });
  test('IDs are compact and bytes use binary units', () => {
    const value = '0123456789abcdef0123456789abcdef';
    assert(model.shortID(value).startsWith('01234567')); assert(!model.shortID(value).includes(value));
    assert.equal(model.shortID('short'), 'short'); assert(/KiB/u.test(model.bytes(1024))); assert(/MiB/u.test(model.bytes(1 << 20)));
  });
  test('reasons and outcome categories preserve recorded evidence semantics', () => {
    assert.equal(model.reasonText('security_evidence:hash_mismatch'), 'security_evidence:hash_mismatch');
    assert.equal(model.reasonText(''), 'not recorded'); assert.equal(model.reasonText(null), 'not recorded');
    assert.equal(model.outcome({ type: 'timeout', status: 'failed' }), 'timeout');
    assert.equal(model.outcome({ type: 'result', status: 'stale' }), 'stale');
    assert.equal(model.outcome({ type: 'result', status: 'failed' }), 'failed');
  });
  const start = Date.parse('2026-10-20T10:00:00Z');
  const events = Array.from({ length: 20000 }, (_, index) => ({ sequence: index + 1,
    timestamp: new Date(start + index * 10).toISOString(), type: 'result', lane_id: 'r' + (index % 3 + 1),
    agent_id: 'a' + (index % 4 + 1), chunk_index: index % 128, attempt: index % 3 + 1,
    status: index % 7 === 0 ? 'rejected' : 'completed', reason: index % 7 === 0 ? 'hash_mismatch' : '', duration_ms: index % 700 }));
  const original = JSON.stringify(events), index = model.buildEventIndex(events);
  const empty = { lane: '', agent: '', chunk: '', type: '', reason: '', q: '', first: null, last: null };
  test('20,000 rows stay exact when all filters are empty', () => {
    assert.equal(index.length, 20000); const rows = model.filterEvents(index, empty);
    assert.equal(rows.length, 20000); assert.equal(rows[0].sequence, 1); assert.equal(rows.at(-1).sequence, 20000);
  });
  test('combined lane, agent, chunk, type and reason filters match independent source selection', () => {
    const filters = { ...empty, lane: 'r2', agent: 'a1', chunk: '4', type: 'result', reason: 'hash_mismatch' };
    const wanted = events.filter((event) => event.lane_id === 'r2' && event.agent_id === 'a1'
      && event.chunk_index === 4 && event.type === 'result' && event.reason === 'hash_mismatch');
    assert(wanted.length > 0); assert.deepEqual(model.filterEvents(index, filters), wanted);
  });
  test('search and half-open time ranges have exact counts without changing original observations', () => {
    const wanted = events.filter((event) => event.reason === 'hash_mismatch');
    assert.deepEqual(model.filterEvents(index, { ...empty, q: 'hash_mismatch' }), wanted);
    const bounded = model.filterEvents(index, { ...empty, first: start + 100, last: start + 200 });
    assert.deepEqual(bounded.map((event) => event.sequence), Array.from({ length: 10 }, (_, i) => i + 11));
    assert.equal(JSON.stringify(events), original);
  });
  test('virtual scrolling preserves total height and bounds DOM rows at start, middle and end', () => {
    for (const scroll of [0, 32 * 10000, 32 * 20000]) {
      const value = model.virtualWindow(20000, scroll, 640);
      assert(value.start >= 0 && value.start <= value.end && value.end <= 20000);
      assert(value.end - value.start <= 20 + 16);
      assert.equal(value.before, value.start * 32); assert.equal(value.after, (20000 - value.end) * 32);
      assert.equal(value.before + (value.end - value.start) * 32 + value.after, 20000 * 32);
    }
    assert.equal(model.virtualWindow(20000, 0, 640).start, 0);
    assert.equal(model.virtualWindow(20000, 32 * 20000, 640).end, 20000);
  });
  test('empty virtual lists contain no fabricated event rows', () => {
    const value = model.virtualWindow(0, 0, 640); assert.equal(value.start, 0); assert.equal(value.end, 0); assert.equal(value.before + value.after, 0);
  });
  test('recorded history uses only the actual preceding observation and preserves exact zero', () => {
    const values = [{ timestamp: new Date(start + 10).toISOString(), security_trust: 0 },
      { timestamp: new Date(start + 20).toISOString(), security_trust: .8 }];
    assert.equal(model.recordedAt(values, start + 5), null);
    assert.equal(model.recordedAt(values, start + 15).security_trust, 0);
    assert.equal(model.recordedAt(values, start + 20).security_trust, .8);
  });
  test('URL state round-trips public filters without dropping unrelated existing query parameters', () => {
    const url = new URL(model.filterURL('http://127.0.0.1:8788/?existing=public', 'inspector',
      { ...empty, lane: 'r2', agent: 'a4', chunk: '12', q: 'hash mismatch' }));
    assert.equal(url.searchParams.get('existing'), 'public'); assert.equal(url.searchParams.get('view'), 'inspector');
    assert.equal(url.searchParams.get('lane'), 'r2'); assert.equal(url.searchParams.get('agent'), 'a4');
    assert.equal(url.searchParams.get('chunk'), '12'); assert.equal(url.searchParams.get('q'), 'hash mismatch');
  });
  test('invalid, overflow and inverted time bounds are removed from shareable URLs', () => {
    for (const [first, last] of [[1e300, 2e300], [start + 20, start + 10], [NaN, start], [start, Infinity]]) {
      const url = new URL(model.filterURL('http://127.0.0.1:8788/?public=keep&from=old&to=old', 'inspector', { ...empty, first, last }));
      assert.equal(url.searchParams.get('public'), 'keep'); assert.equal(url.searchParams.has('from'), false); assert.equal(url.searchParams.has('to'), false);
    }
  });
  test('event JSON is explicitly a sanitized API projection and excludes unrecognized private fields', () => {
    const value = model.publicEvent({ ...events[0], private_key: 'synthetic-not-a-real-key', transfer_secret: 'synthetic',
      token: 'synthetic', metrics: { unreviewed: 'not an API projection field' } });
    assert.equal(value.sequence, 1); assert.equal(value.reason, 'hash_mismatch');
    for (const name of ['private_key', 'transfer_secret', 'token', 'metrics']) assert(!(name in value));
  });
  test('overview preserves unknown historical failures and distinguishes exact recorded zero', () => {
    const lane = { id: 'r1', total: 128, completed: 20, rejected: 1, failed: null, requeue: 0, state: 'active', verified: false };
    assert.equal(model.overviewTotals({ lanes: [lane], agents: [] }).failed, null);
    assert.equal(model.overviewTotals({ lanes: [{ ...lane, failed: 0 }], agents: [] }).failed, 0);
    assert.equal(model.overviewTotals({ lanes: [lane, { ...lane, id: 'r2', failed: 3 }], agents: [] }).failed, null);
  });
  test('timeline ticks use integer-second nice intervals even after fractional drag and wheel zoom', () => {
    for (const [first, last] of [[start + 666.666, start + 31666.666], [start, start + 300000], [start + 123.5, start + 1900.5]]) {
      const ticks = model.secondTicks(first, last);
      assert(ticks.length > 0 && ticks.length <= 7);
      ticks.forEach((time) => { assert.equal(time % 1000, 0); assert(time >= first && time <= last); });
      if (ticks.length > 1) { const step = ticks[1] - ticks[0]; assert(step >= 1000); ticks.slice(1).forEach((time, index) => assert.equal(time - ticks[index], step)); }
    }
    for (const range of [[NaN, start], [start, start], [start + 1000, start], [1e300, 2e300]]) assert.deepEqual(model.secondTicks(...range), []);
  });
  const expiryEvent = (sequence, offset, agent = 'a1', lane = 'r3') => ({ sequence, timestamp: new Date(start + offset).toISOString(),
    type: 'timeout', expired: true, status: 'failed', agent_id: agent, lane_id: lane });
  const expiryHit = (sequence, agent = '') => ({ code: 'concentrated_expiry', message: 'Lease expiries may concentrate. Consider inspecting the evidence.',
    sequence, agent_id: agent, lane_ids: ['r3'] });
  test('diagnostic grouping keeps every original hit and evidence anchor while presenting one entry per rule', () => {
    const raw = [expiryHit(1, 'a1'), expiryHit(2, 'a2'), expiryHit(1), { code: 'receiver_write_failed', sequence: 5, lane_ids: ['r1'], message: 'Receiver storage may reject writes. Consider checking its budget.' }];
    const source = JSON.stringify(raw), grouped = model.diagnosticGroups(raw, [expiryEvent(1, 1000), expiryEvent(2, 2000, 'a2')]);
    assert.equal(grouped.length, 2); assert.equal(grouped[0].count, 3); assert.equal(grouped[1].count, 1);
    assert.deepEqual(grouped.flatMap((group) => group.items.map((item) => [item.code, item.sequence, item.message])), raw.map((item) => [item.code, item.sequence, item.message]));
    assert.equal(JSON.stringify(raw), source); assert.equal(raw.some((item) => 'receiver_context' in item), false);
  });
  test('lease wording context includes unreachable or paused Receiver evidence inside the same interval only', () => {
    const events = [expiryEvent(1, 1000), expiryEvent(2, 2000), expiryEvent(3, 3000)];
    const marker = { sequence: 4, timestamp: new Date(start + 2500).toISOString(), lane_id: 'r3', type: 'receiver_lane_paused', reason: 'receiver_unreachable' };
    const before = JSON.stringify(events), result = model.diagnosticGroups([expiryHit(1)], events, [marker])[0].items[0];
    assert.equal(result.receiver_context, true); assert.equal(result.evidence_first, start + 1000); assert.equal(result.evidence_last, start + 11001);
    assert.equal(JSON.stringify(events), before);
    const otherLane = { ...marker, lane_id: 'r2' }, late = { ...marker, timestamp: new Date(start + 12000).toISOString() };
    assert.equal(model.diagnosticGroups([expiryHit(1)], events, [otherLane])[0].items[0].receiver_context, false);
    assert.equal(model.diagnosticGroups([expiryHit(1)], events, [late])[0].items[0].receiver_context, false);
    assert.equal(model.diagnosticGroups([expiryHit(1)], events)[0].items[0].receiver_context, false);
  });
  test('agent expiry context uses the exact recorded agent span and respects a resumed Receiver', () => {
    const events = [expiryEvent(1, 2000), expiryEvent(2, 4000), expiryEvent(3, 7000, 'a2')], pause = { sequence: 4, timestamp: new Date(start + 1000).toISOString(), lane_id: 'r3', type: 'receiver_lane_paused' };
    const hit = expiryHit(1, 'a1'), item = model.diagnosticGroups([hit], events, [pause])[0].items[0];
    assert.equal(item.evidence_first, start + 2000); assert.equal(item.evidence_last, start + 4001); assert.equal(item.receiver_context, true);
    const resumed = { ...pause, sequence: 5, timestamp: new Date(start + 1500).toISOString(), type: 'receiver_lane_resumed' };
    assert.equal(model.diagnosticGroups([hit], events, [pause, resumed])[0].items[0].receiver_context, false);
    assert.equal(model.diagnosticGroups([{ ...hit, code: 'prolonged_deprioritization' }], events, [pause])[0].items[0].receiver_context, false);
  });
  test('historical status bar shows recorded failed results, not future terminal chunk totals', () => {
    const cursor = start + 1000, failure = { type: 'result', status: 'failed', timestamp: new Date(start + 2000).toISOString() };
    const source = { lanes: [{ failed: 128 }], events: [failure] }, projection = { at_end: false, cursor };
    assert.equal(model.recordedFailedResults(source, cursor), 0);
    assert.equal(model.failedSummary(source, projection), '0 failed uploads');
    assert.equal(model.failedSummary(source, { ...projection, cursor: start + 2000 }), '1 failed upload');
    assert.equal(model.failedSummary(source, { at_end: true }), '128 failed chunks');
    assert.equal(model.failedSummary({ lanes: [{ failed: 0 }], events: [] }, projection), '0 failed uploads');
    assert.equal(model.failedSummary({ lanes: [{}], events: [] }, projection), 'Failed uploads: not recorded');
    assert.equal(model.failedSummary({ lanes: [], events: [] }, { at_end: true }), 'Failed chunks: not recorded');
    assert.equal(model.failedSummary({ lanes: [{}], events: [{ ...failure, timestamp: null }] }, projection), 'Failed uploads: not recorded');
    assert.equal(model.recordedFailedResults({ lanes: [{ failed: 0 }], events: [{ ...failure, type: 'timeout' }] }, start + 3000), 0);
  });
  test('public replay scenario title is used at desktop and mobile widths', () => {
    const source = fs.readFileSync(path.join(path.dirname(process.env.SESSION_VIEW_MODEL || path.join(__dirname, '..', 'internal', 'transferctl', 'consoleui', 'assets', 'session-view-model.js')), 'session.js'), 'utf8');
    const identity = source.split('function renderSessionIdentity(data) {', 2)[1].split('function scheduleChartPreparation', 1)[0];
    assert(identity.includes('document.body.dataset.recordingTitle'));
    assert(!identity.includes('matchMedia'));
  });
  test('failure labels preserve the upload/chunk distinction and exact singular units', () => {
    assert.equal(model.failedSummary({ lanes: [{ failed: 1 }], events: [] }, { at_end: true }), '1 failed chunk');
    assert.equal(model.failedSummary({ lanes: [{ failed: 0 }], events: [] }, { at_end: true }), '0 failed chunks');
    const event = { type: 'result', status: 'failed', timestamp: new Date(start).toISOString() };
    const data = { lanes: [{ failed: 1 }], events: [event, { ...event, sequence: 2 }] }, before = JSON.stringify(data);
    assert.equal(model.failedSummary(data, { at_end: false, cursor: start }), '2 failed uploads');
    assert.equal(model.failedSummary(data, { at_end: true }), '1 failed chunk');
    assert.equal(JSON.stringify(data), before);
  });
  for (const { name, fn } of tests) { fn(); console.log('PASS ' + name); }
  console.log(`Session view model: ${tests.length} PASS, 0 FAIL.`);
})().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
