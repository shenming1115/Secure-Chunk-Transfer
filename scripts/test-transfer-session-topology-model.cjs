'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { pathToFileURL } = require('node:url');
const source = process.env.SESSION_TOPOLOGY_MODEL || path.join(__dirname, '..', 'internal', 'transferctl', 'consoleui', 'assets', 'session-topology-model.js');
const tests = [];
function test(name, fn) { tests.push({ name, fn }); }
const at = (second) => `2026-10-20T00:00:${String(second).padStart(2, '0')}.000Z`;
function fixture() {
  return { started_at: at(0), ended_at: at(10), lanes: [{ id: 'r1', os: 'linux', total: 2, completed: 1, rejected: 1, failed: 1, pending: 0, requeue: 2, state: 'failed', reason: 'chunks_exhausted_attempts', verified: false }], agents: [{ id: 'a1', state: 'quarantined', security_trust: .2, operational_reliability: .8, history: [{ timestamp: at(1), security_trust: 1, operational_reliability: .9, source: 'assignment_decision', sequence: 1 }, { timestamp: at(8), security_trust: .2, operational_reliability: .8, source: 'state_transition', sequence: 5 }], evidence: { hash_mismatch: 1 }, transitions: [] }], events: [
    { sequence: 1, timestamp: at(1), type: 'assignment', lane_id: 'r1', agent_id: 'a1', chunk_index: 0, attempt: 1 },
    { sequence: 2, timestamp: at(2), type: 'result', status: 'completed', lane_id: 'r1', agent_id: 'a1', chunk_index: 0, attempt: 1 },
    { sequence: 3, timestamp: at(3), type: 'result', status: 'rejected', reason: 'hash_mismatch', lane_id: 'r1', agent_id: 'a1', chunk_index: 1, attempt: 1 },
    { sequence: 4, timestamp: at(4), type: 'timeout', status: 'failed', lane_id: 'r1', agent_id: 'a1', chunk_index: 1, attempt: 2 },
    { sequence: 5, timestamp: at(8), type: 'agent_state_transition', status: 'quarantined', reason: 'security_evidence:hash_mismatch', agent_id: 'a1' },
    { sequence: 6, timestamp: at(10), type: 'receiver_lane_final', status: 'failed', reason: 'chunks_exhausted_attempts', lane_id: 'r1' },
  ] };
}

(async () => {
  // Data URL imports only the local, dependency-free pure model, not vendor code.
  const code = fs.readFileSync(source, 'utf8');
  const model = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
  const rendererCode = fs.readFileSync(path.join(path.dirname(source), 'session-topology.js'), 'utf8')
    .replace(/^import .*;\r?$/gmu, '').replace(/^export /gmu, '') + '\nglobalThis.FlowConstructor = SessionTopology;';
  function mockFlow() {
    const stage = { clientWidth: 1200, clientHeight: 448, dataset: {} }, frames = new Map(), paints = [], microtasks = [], document = { hidden: false, body: { dataset: {} }, getElementById: () => stage };
    let nextFrame = 1;
    const context = { document, queueMicrotask: (callback) => microtasks.push(callback), projectFlowLayout: model.projectFlowLayout, createFlowProjector: model.createFlowProjector, defaultReplaySpeed: model.defaultReplaySpeed, performance: { now: () => 0 }, short: (value) => value,
      requestAnimationFrame: (callback) => { const id = nextFrame++; frames.set(id, callback); return id; },
      cancelAnimationFrame: (id) => frames.delete(id) };
    vm.runInNewContext(rendererCode, context, { filename: 'session-topology.js' });
    const flow = Object.create(context.FlowConstructor.prototype);
    Object.assign(flow, { visible: true, frame: 0, lastFrame: 0, dirty: false, layoutDirty: false, layoutBuilds: 0,
      projected: { agents: ['a1','a2','a3','a4'].map((id) => ({ id })), lanes: ['r1','r2','r3'].map((id) => ({ id })) },
      paint: (timestamp) => paints.push(timestamp) });
    flow.ensureLayout(); flow.labelMap = new Map([['preserved', {}]]);
    return { flow, stage, document, frames, paints, flushMicrotasks: () => { while (microtasks.length) microtasks.shift()(); }, flush: () => { const callbacks = [...frames.values()]; frames.clear(); callbacks.forEach((callback) => callback(16)); } };
  }
  test('history never consumes future checkpoints, transitions or trust observations', () => {
    const snapshot = fixture(), view = model.topologyState(snapshot, Date.parse(at(3)));
    assert.equal(view.at_end, false); assert.equal(view.lanes[0].state, 'active'); assert.equal(view.lanes[0].completed, 1); assert.equal(view.lanes[0].rejected, 1); assert.equal(view.lanes[0].failed, null);
    assert.equal(view.agents[0].state, 'not recorded'); assert.equal(view.agents[0].security_trust, 1); assert.equal(view.agents[0].operational_reliability, .9); assert.equal(view.agents[0].trust_observed_at, at(1));
    assert.equal(view.events.some((event) => event.sequence >= 4), false);
  });
  test('recorded trust state is exact, temporal, and never overrides a later transition', () => {
    const snapshot = fixture(); snapshot.agents[0].history[0].state = 'healthy';
    snapshot.agents[0].history[1].state = 'deprioritized';
    assert.equal(model.topologyState(snapshot, Date.parse(at(3))).agents[0].state, 'healthy');
    assert.equal(model.topologyState(snapshot, Date.parse(at(0))).agents[0].state, 'not recorded');
    snapshot.events[4].timestamp = at(9);
    assert.equal(model.topologyState(snapshot, Date.parse(at(9))).agents[0].state, 'quarantined');
    assert.equal(model.topologyState(snapshot, Date.parse(at(8))).agents[0].state, 'deprioritized');
  });
  test('failed, stale, and timeout outcome categories retain distinct semantics', () => {
    assert.equal(model.resultKind({ type: 'result', status: 'failed' }), 'failed');
    assert.equal(model.resultKind({ type: 'result', status: 'stale' }), 'stale');
    assert.equal(model.resultKind({ type: 'timeout', status: 'failed' }), 'timeout');
    assert.equal(model.symbolPosition('failed', 1).opacity, 0);
  });
  test('unknown or missing result status never invents timeout symbols', () => {
    const base = fixture().events[1];
    const events = [{ ...base, status: 'unrecognized' }, { ...base, status: '' }, { ...base, status: undefined }];
    for (const event of events) assert.equal(model.resultKind(event), null);
    assert.deepEqual(model.selectSymbols(events, Date.parse(at(2))), { total: 0, shown: 0, events: [] });
    assert.equal(events.length, 3, 'raw observations must remain intact');
  });
  test('end state uses exact authoritative API counts without synthesizing events', () => {
    const snapshot = fixture(), view = model.topologyState(snapshot);
    for (const key of ['total', 'completed', 'rejected', 'failed', 'pending', 'requeue', 'state', 'reason']) assert.equal(view.lanes[0][key], snapshot.lanes[0][key]);
    assert.equal(view.agents[0].state, snapshot.agents[0].state); assert.equal(view.events.length, snapshot.events.length);
  });
  test('duplicate completed observations do not add completed chunks twice', () => {
    const snapshot = fixture(); snapshot.events.splice(2, 0, { ...snapshot.events[1], sequence: 22, timestamp: at(2) });
    assert.equal(model.topologyState(snapshot, Date.parse(at(3))).lanes[0].completed, 1);
  });
  test('an expired or stale result never becomes a completed chunk', () => {
    const snapshot = fixture(); snapshot.events[1] = { ...snapshot.events[1], status: 'stale', expired: true };
    assert.equal(model.topologyState(snapshot, Date.parse(at(3))).lanes[0].completed, 0);
  });
  test('missing trust stays unknown; exact zero is not treated as missing', () => {
    const snapshot = fixture(); snapshot.agents[0].history = [];
    assert.equal(model.topologyState(snapshot).agents[0].security_trust, null);
    snapshot.agents[0].history = [{ timestamp: at(1), security_trust: 0, operational_reliability: 0, source: 'recorded' }];
    assert.equal(model.topologyState(snapshot).agents[0].security_trust, 0);
  });
  test('outcome symbols are one per eligible recorded event and exclude assignments', () => {
    const events = fixture().events, symbols = model.selectSymbols(events, Date.parse(at(4)));
    assert.equal(symbols.total, 3); assert.equal(symbols.shown, 3); assert.deepEqual(symbols.events.map((event) => event.sequence), [2, 3, 4]);
    assert.equal(new Set(symbols.events.map((event) => event.sequence)).size, symbols.shown);
  });
  test('bounded symbol sampling is deterministic and never changes counters', () => {
    const event = fixture().events[1], events = Array.from({ length: 1000 }, (_, index) => ({ ...event, sequence: index + 1 }));
    const a = model.selectSymbols(events, Date.parse(at(2))), b = model.selectSymbols(events, Date.parse(at(2)));
    assert.equal(a.total, 1000); assert.equal(a.shown, model.MAX_VISIBLE_SYMBOLS); assert.deepEqual(a.events, b.events); assert.equal(new Set(a.events.map((item) => item.sequence)).size, a.shown); assert.equal(events.length, 1000);
  });
  test('rejected symbols stop before the receiver and fade; timeouts fade midway', () => {
    assert(model.symbolPosition('rejected', .58).fraction < 1); assert(model.symbolPosition('rejected', 1).fraction < 1); assert.equal(model.symbolPosition('rejected', 1).opacity, 0);
    assert(model.symbolPosition('timeout', 1).fraction <= .5); assert.equal(model.symbolPosition('timeout', 1).opacity, 0); assert.equal(model.symbolPosition('completed', 1).fraction, 1);
  });
  test('empty evidence has no fabricated nodes, particles or cursor', () => {
    assert.deepEqual(model.topologyState({}), { cursor: null, at_end: true, lanes: [], agents: [], events: [], symbols: { total: 0, shown: 0, events: [] }, scope: 'No timed observations recorded' });
  });
  test('structured reasons and authoritative failing lane remain unchanged', () => {
    const view = model.topologyState(fixture()); assert.equal(view.agents[0].reason, 'security_evidence:hash_mismatch'); assert.equal(view.lanes[0].reason, 'chunks_exhausted_attempts');
  });
  test('flow edges include only recorded outcome pairs and retain exact category counts', () => {
    const snapshot = fixture(); snapshot.events.push(
      { ...snapshot.events[1], sequence: 20, status: 'failed' },
      { ...snapshot.events[1], sequence: 21, status: 'stale' },
      { ...snapshot.events[1], sequence: 22, agent_id: 'a2', lane_id: 'r2' });
    const edges = model.buildFlowEdges(snapshot);
    assert.equal(edges.length, 2);
    const first = edges.find((edge) => edge.agent_id === 'a1' && edge.lane_id === 'r1');
    assert.equal(first.key, 'a1\0r1');
    assert.deepEqual(Object.fromEntries(['completed','rejected','failed','timeout','stale','unrouted'].map((key) => [key, first[key]])),
      { completed: 1, rejected: 1, failed: 1, timeout: 1, stale: 1, unrouted: 0 });
    assert.equal(first.total, 5); assert.equal(first.attempt_only, false);
    assert.equal(edges.find((edge) => edge.agent_id === 'a2').total, 1);
  });
  test('assignments and unknown outcomes never invent flow edges; recorded lease timeout does', () => {
    const snapshot = fixture(); snapshot.events = [snapshot.events[0], snapshot.events[3],
      { ...snapshot.events[1], status: 'unknown' }, { ...snapshot.events[1], status: undefined }];
    const edges = model.buildFlowEdges(snapshot);
    assert.equal(edges.length, 1); assert.equal(edges[0].agent_id, 'a1'); assert.equal(edges[0].lane_id, 'r1');
    assert.equal(edges[0].timeout, 1); assert.equal(edges[0].failed, 0); assert.equal(edges[0].total, 1); assert.equal(edges[0].attempt_only, true);
    snapshot.events = snapshot.events.filter((event) => event.type !== 'timeout');
    assert.deepEqual(model.buildFlowEdges(snapshot), []);
  });
  test('anonymous lease expiry uses only the earlier exact assignment and keeps stale separate', () => {
    const snapshot = fixture(); snapshot.events = [];
    for (let chunk = 0; chunk < 3; chunk++) snapshot.events.push(
      { sequence: chunk + 1, timestamp: at(1), type: 'assignment', lane_id: 'r3', agent_id: 'a2', chunk_index: chunk, attempt: 1 },
      { sequence: chunk + 4, timestamp: at(2), type: 'timeout', status: 'failed', lane_id: 'r3', chunk_index: chunk, attempt: 1 });
    snapshot.events.push({ sequence: 7, timestamp: at(3), type: 'result', status: 'stale', lane_id: 'r3', agent_id: 'a2', chunk_index: 0, attempt: 1 });
    const original = JSON.stringify(snapshot.events), edge = model.buildFlowEdges(snapshot)[0];
    assert.equal(edge.agent_id, 'a2'); assert.equal(edge.lane_id, 'r3'); assert.equal(edge.timeout, 3);
    assert.equal(edge.stale, 1); assert.equal(edge.failed, 0); assert.equal(edge.completed, 0); assert.equal(edge.rejected, 0);
    assert.equal(edge.total, 4); assert.equal(edge.attempt_only, true); assert.equal(edge.width, 1.5);
    assert.equal(JSON.stringify(snapshot.events), original, 'edge attribution must not rewrite or fabricate events');
    assert.deepEqual(model.buildFlowEdges(snapshot, Date.parse(at(1))), []);
    assert.equal(model.buildFlowEdges(snapshot, Date.parse(at(2)))[0].stale, 0);
    const { flow } = mockFlow();
    assert.equal(flow.edgeDescription(edge), 'a2 → r3 · 3 upload timeouts · 1 stale result');
    assert.deepEqual(Array.from(flow.segments(edge)), [], 'attempt-only paths must not become colored result segments');
  });
  test('future, conflicting, missing or mismatched assignments cannot attribute anonymous expiry', () => {
    const assignment = { sequence: 1, timestamp: at(1), type: 'assignment', lane_id: 'r3', agent_id: 'a2', chunk_index: 0, attempt: 1 };
    const expiry = { sequence: 3, timestamp: at(3), type: 'timeout', status: 'failed', lane_id: 'r3', chunk_index: 0, attempt: 1 };
    for (const events of [
      [expiry], [{ ...assignment, timestamp: at(4) }, expiry],
      [assignment, { ...assignment, sequence: 2, agent_id: 'a3' }, expiry],
      [{ ...assignment, chunk_index: 1 }, expiry], [{ ...assignment, attempt: 2 }, expiry],
      [{ ...assignment, lane_id: 'r2' }, expiry],
    ]) assert.deepEqual(model.buildFlowEdges({ ...fixture(), events }), []);
  });
  test('source context has one complete straight connection per agent, separate from outcomes', () => {
    const { flow } = mockFlow(), links = flow.sourceConnections(), sourceNode = flow.byNode.get('sender:sender');
    assert.equal(links.length, 4); assert.equal(new Set(links.map((link) => link.agent_id)).size, 4);
    for (const link of links) {
      const agent = flow.byNode.get('agent:' + link.agent_id), gap = 31 * flow.layout.scale;
      assert(Math.abs(Math.hypot(link.a.x - sourceNode.x, link.a.y - sourceNode.y) - gap) < 1e-8);
      assert(Math.abs(Math.hypot(link.b.x - agent.x, link.b.y - agent.y) - gap) < 1e-8);
      assert(Math.abs(Math.hypot(link.b.x - link.a.x, link.b.y - link.a.y) - (Math.hypot(agent.x - sourceNode.x, agent.y - sourceNode.y) - 2 * gap)) < 1e-8);
    }
    assert.equal(flow.projected.edges, undefined, 'source context must not create a result edge');
    const css = fs.readFileSync(path.join(path.dirname(source), 'session-topology.css'), 'utf8');
    assert(/\.flow-source-link\{[^}]*stroke-width:1;[^}]*opacity:\.3;[^}]*pointer-events:none/u.test(css));
    assert(rendererCode.includes('structural context, not result evidence'));
  });
  test('flow edges honor replay cursor and never apply future evidence', () => {
    const snapshot = fixture(), edges = model.buildFlowEdges(snapshot, Date.parse(at(2)));
    assert.equal(edges.length, 1); assert.equal(edges[0].completed, 1); assert.equal(edges[0].rejected, 0);
    assert.deepEqual(model.buildFlowEdges(snapshot, Date.parse(at(0))), []);
  });
  test('flow edge width is bounded while recorded totals remain exact', () => {
    const snapshot = fixture(); snapshot.events = Array.from({ length: 20000 }, (_, index) => ({ ...snapshot.events[1], sequence: index + 1 }));
    const edge = model.buildFlowEdges(snapshot)[0];
    assert.equal(edge.total, 20000); assert.equal(edge.completed, 20000); assert(edge.width >= 1.5 && edge.width <= 6);
  });
  test('completed-volume widths have visible square-root contrast without changing counts', () => {
    assert.equal(model.flowEdgeWidth(0, 100), 1.5);
    assert.equal(model.flowEdgeWidth(100, 100), 6);
    assert.equal(model.flowEdgeWidth(25, 100), 3.75);
    assert(model.flowEdgeWidth(1, 100) < model.flowEdgeWidth(25, 100));
    assert(model.flowEdgeWidth(25, 100) < model.flowEdgeWidth(100, 100));
    assert.equal(model.flowEdgeWidth(null, 100), 1.5);
    const snapshot = fixture(); snapshot.events = [
      ...Array.from({ length: 100 }, (_, index) => ({ ...snapshot.events[1], sequence: index + 1, agent_id: 'a1' })),
      ...Array.from({ length: 25 }, (_, index) => ({ ...snapshot.events[1], sequence: 101 + index, agent_id: 'a2' })),
      { ...snapshot.events[2], sequence: 126, agent_id: 'a3' },
    ];
    const edges = model.buildFlowEdges(snapshot);
    assert.deepEqual(edges.map(({ agent_id, completed, rejected, width }) => ({ agent_id, completed, rejected, width })), [
      { agent_id: 'a1', completed: 100, rejected: 0, width: 6 },
      { agent_id: 'a2', completed: 25, rejected: 0, width: 3.75 },
      { agent_id: 'a3', completed: 0, rejected: 1, width: 1.5 },
    ]);
    assert.equal(snapshot.events.length, 126);
  });
  test('gauge arc fraction exactly preserves 0.23, zero, one and unknown trust', () => {
    assert.equal(model.gaugeFraction(.23), .23);
    assert.equal(model.gaugeFraction(0), 0); assert.equal(model.gaugeFraction(1), 1);
    assert.equal(model.gaugeFraction(null), null); assert.equal(model.gaugeFraction(undefined), null);
    assert.equal(model.gaugeFraction(NaN), null); assert.equal(model.gaugeFraction(Infinity), null);
    assert.equal(model.gaugeFraction(-.01), 0); assert.equal(model.gaugeFraction(1.01), 1);
    assert.equal(model.gaugeFraction(.23) * 360, 82.8);
  });
  test('presentation edges remain at least two physical pixels at every allowed zoom', () => {
    for (const zoom of [.75, .8, 1, 1.25, 1.5, 1.75]) {
      for (const scale of [1.25, 1.4, 1.6]) {
        for (const width of [1.5, 2, 3.75, 6]) {
          assert(model.displayFlowWidth(width, scale, true, zoom) * zoom >= 2 - 1e-12);
        }
      }
    }
    assert.equal(model.displayFlowWidth(6, 1, false, 1), 6);
    assert.equal(model.displayFlowWidth(1.5, 1, false, 1), 1.5);
  });
  test('fixed flow layout uses equal flat nodes, symmetric columns and centered external labels', () => {
    const agents = ['a1','a2','a3','a4'].map((id) => ({ id })), lanes = ['r1','r2','r3'].map((id) => ({ id }));
    const value = model.projectFlowLayout(agents, lanes, 1200, 480), nodes = Array.isArray(value) ? value : value.nodes;
    assert.equal(nodes.length, 8); assert.equal(new Set(nodes.map((node) => node.radius)).size, 1);
    for (const node of nodes) {
      assert.equal(node.x, node.kind === 'sender' ? 112 : node.kind === 'agent' ? 600 : 1088);
      assert(node.y >= 40 && node.y <= value.height - 84); assert.equal(node.radius, 18);
      assert(Math.hypot(node.label_x - node.x, node.label_y - node.y) > node.radius, 'label anchor overlaps node');
      assert.equal(node.label_x, node.x); assert(node.label_y > node.y + node.radius);
      assert(node.label_x - node.label_width / 2 >= 0 && node.label_x + node.label_width / 2 <= value.width);
      assert(node.label_y + node.label_height <= value.height);
    }
    const sender = nodes.find((node) => node.kind === 'sender'), agent = nodes.find((node) => node.kind === 'agent'), receiver = nodes.find((node) => node.kind === 'receiver');
    assert.equal(sender.x, value.width - receiver.x); assert.equal(agent.x - sender.x, receiver.x - agent.x);
    for (const kind of ['agent','receiver']) {
      const column = nodes.filter((node) => node.kind === kind).map((node) => node.y).sort((a, b) => a - b);
      const gaps = column.slice(1).map((y, index) => y - column[index]);
      assert(gaps.every((gap) => Math.abs(gap - gaps[0]) < 0.001), 'column spacing differs');
    }
  });
  test('presentation geometry scales with viewport and remains inside the first-screen stage', () => {
    const agents = ['a1','a2','a3','a4'].map((id) => ({ id })), lanes = ['r1','r2','r3'].map((id) => ({ id }));
    const ordinary = model.projectFlowLayout(agents, lanes, 1200, 480), value = model.projectFlowLayout(agents, lanes, 1880, 800, true);
    assert(value.scale >= 1.25 && value.scale <= 1.6); assert.equal(value.height, 800);
    assert(value.nodes.every((node) => node.radius > ordinary.nodes[0].radius));
    for (const node of value.nodes) {
      assert(node.x - node.ring_radius >= 0 && node.x + node.ring_radius <= value.width);
      assert(node.label_y + node.label_height <= value.height);
    }
  });
  test('narrow Flow columns keep all label boxes within the available width', () => {
    const agents = ['a1','a2','a3','a4'].map((id) => ({ id })), lanes = ['r1','r2','r3'].map((id) => ({ id }));
    for (const width of [280, 320, 480, 720]) {
      const value = model.projectFlowLayout(agents, lanes, width, 448);
      assert.equal(value.height, 448);
      for (const node of value.nodes) {
        assert(node.label_x - node.label_width / 2 >= 0 && node.label_x + node.label_width / 2 <= width);
        assert(node.label_y + node.label_height <= value.height);
      }
    }
  });
  test('physical Flow stage selectors are valid and cover the minimum model height', () => {
    const css = fs.readFileSync(path.join(path.dirname(source), 'session-topology.css'), 'utf8');
    assert(!/^\s*\+/mu.test(css), 'invalid patch-prefix selectors would make the browser ignore stage sizing');
    assert(css.includes(':root{--flow-ring-track:#d4d5da}'));
    assert(/\.flow-stage\{[^}]*height:clamp\(448px,50vh,620px\)/u.test(css), 'desktop Flow has a physical minimum of448px');
    assert(css.includes('body[data-presentation=true] .flow-stage{height:calc(100dvh - 380px);min-height:580px}'));
    const agents = ['a1','a2','a3','a4'].map((id) => ({ id })), lanes = ['r1','r2','r3'].map((id) => ({ id }));
    for (const width of [280, 320, 480, 720, 1200]) {
      const ordinary = model.projectFlowLayout(agents, lanes, width, 448);
      const presentation = model.projectFlowLayout(agents, lanes, width, 600, true);
      assert.equal(ordinary.height, 448); assert.equal(presentation.height, 600);
      for (const value of [ordinary, presentation]) for (const node of value.nodes) {
        assert(node.label_y + node.label_height <= value.height);
      }
    }
  });
  test('unchanged actual layout key preserves cached labels despite a stale resize hint', () => {
    const { flow, stage } = mockFlow(), layout = flow.layout, labels = flow.labelMap, byNode = flow.byNode;
    assert.equal(flow.layoutBuilds, 1);
    flow.layoutDirty = true; flow.ensureLayout();
    assert.equal(flow.layout, layout); assert.equal(flow.labelMap, labels); assert.equal(flow.byNode, byNode);
    assert.equal(flow.layoutBuilds, 1); assert.equal(flow.layoutDirty, false);
    stage.clientWidth = 1100; flow.ensureLayout();
    assert.notEqual(flow.layout, layout); assert.equal(flow.labelMap, null);
    assert.equal(flow.layoutBuilds, 2); assert.equal(flow.layout.width, 1100);
  });
  test('ResizeObserver ignores hidden, zero-sized and unchanged stage observations', () => {
    const { flow, stage, document, frames } = mockFlow();
    flow.handleResize(); assert.equal(frames.size, 0); assert.equal(flow.dirty, false);
    flow.visible = false; stage.clientWidth = 1100; flow.handleResize(); assert.equal(frames.size, 0);
    flow.visible = true; document.hidden = true; flow.handleResize(); assert.equal(frames.size, 0);
    document.hidden = false; stage.clientWidth = 0; flow.handleResize(); assert.equal(frames.size, 0);
    stage.clientWidth = 1100; stage.clientHeight = 0; flow.handleResize(); assert.equal(frames.size, 0);
    stage.clientHeight = 448; flow.handleResize(); flow.handleResize();
    assert.equal(frames.size, 1); assert.equal(flow.dirty, true); assert.equal(flow.layoutDirty, true);
  });
  test('visibility and resize paints coalesce into one RAF while hidden views cancel queued work', () => {
    const { flow, frames, paints, flush } = mockFlow(), labels = flow.labelMap;
    flow.visible = false; flow.setVisible(true); flow.handleResize(); flow.requestPaint();
    assert.equal(paints.length, 0, 'view switch must not synchronously repaint WebGL and SVG labels');
    assert.equal(frames.size, 1); assert.equal(flow.layoutDirty, false); assert.equal(flow.labelMap, labels);
    flush(); assert.equal(paints.length, 1); assert.equal(flow.frame, 0);
    flow.requestPaint(); assert.equal(frames.size, 1); flow.setVisible(false);
    assert.equal(frames.size, 0); assert.equal(flow.frame, 0);
    flow.requestPaint(); assert.equal(frames.size, 0, 'hidden view must not queue render work');
    flow.setVisible(true); flush(); assert.equal(paints.length, 2);
  });
  test('empty flow evidence creates no phantom result edges', () => {
    assert.deepEqual(model.buildFlowEdges({}), []);
  });
  test('replay defaults to4x only above20seconds and preserves explicit speed choices', () => {
    assert.equal(model.defaultReplaySpeed({}), 1);
    assert.equal(model.defaultReplaySpeed({ started_at: at(0), ended_at: at(20) }), 1);
    assert.equal(model.defaultReplaySpeed({ started_at: at(0), ended_at: at(21) }), 4);
    assert.equal(model.defaultReplaySpeed({ started_at: at(0), ended_at: '2026-10-20T00:00:20.001Z' }), 4);
    assert.equal(model.defaultReplaySpeed({ started_at: at(0), ended_at: '2026-10-20T00:00:19.999Z' }), 1);
    const { flow, stage } = mockFlow(), long = { ...fixture(), session_id: 'long', ended_at: at(21) };
    flow.updateSnapshot(long); assert.equal(flow.speed, 4); assert.equal(stage.value, '4');
    flow.speed = 16; flow.speedUserSelected = true;
    flow.updateSnapshot({ ...long, ended_at: at(22) }); assert.equal(flow.speed, 16);
    flow.updateSnapshot({ ...fixture(), session_id: 'short' }); assert.equal(flow.speed, 1); assert.equal(stage.value, '1');
  });

  test('recorded assignments have independent bounded symbols without changing outcome counts', () => {
    const snapshot = fixture(), before = JSON.stringify(snapshot), projector = model.createFlowProjector(snapshot);
    const symbols = projector.animations(Date.parse(at(4)), 5000);
    assert.deepEqual(symbols.events.map(({ animation_kind }) => animation_kind), ['assignment','completed','rejected','timeout']);
    assert.equal(symbols.total, 4); assert.equal(symbols.shown, 4);
    assert.equal(projector.edges(Date.parse(at(4)))[0].total, 3);
    assert.equal(JSON.stringify(snapshot), before, 'visual echo cannot mutate recorded events');
  });
  test('animation sampling is deterministic, at most192, and never creates a future observation', () => {
    const snapshot = fixture(); snapshot.events = Array.from({ length: 3000 }, (_, sequence) => ({ ...snapshot.events[0], sequence, timestamp: at(1) }));
    const projector = model.createFlowProjector(snapshot), cursor = Date.parse(at(2)), first = projector.animations(cursor), again = projector.animations(cursor);
    assert.equal(first.shown, model.MAX_VISIBLE_SYMBOLS); assert.equal(first.total, 3000); assert.deepEqual(first, again);
    assert.equal(new Set(first.events.map(({ sequence }) => sequence)).size, first.shown);
    assert.equal(projector.animations(Date.parse(at(0))).shown, 0); assert.equal(projector.edges(cursor).length, 0);
  });
  test('anonymous expiry animation uses only the exact prior assignment and preserves raw event', () => {
    const snapshot = fixture(); snapshot.events = [snapshot.events[0], { sequence: 2, timestamp: at(2), type: 'timeout', lane_id: 'r1', chunk_index: 0, attempt: 1 }];
    const before = JSON.stringify(snapshot.events), symbols = model.createFlowProjector(snapshot).animations(Date.parse(at(2)));
    assert.equal(symbols.events[1].agent_id, 'a1'); assert.equal(symbols.events[1].animation_kind, 'timeout');
    assert.equal(JSON.stringify(snapshot.events), before);
    snapshot.events[0].attempt = 2;
    assert.equal(model.createFlowProjector(snapshot).animations(Date.parse(at(2))).events.some(({ animation_kind }) => animation_kind === 'timeout'), false);
  });
  test('rejected blocks visibly reverse direction and completed blocks are absorbed', () => {
    assert(model.symbolPosition('rejected', .9).fraction < model.symbolPosition('rejected', .55).fraction);
    assert(model.symbolPosition('completed', .99).scale < model.symbolPosition('completed', .5).scale);
    assert.equal(model.symbolPosition('assignment', .5).fraction, .5);
  });
  test('2D and reduced-motion keep the same user-operable playback clock', () => {
    const { flow } = mockFlow(); Object.assign(flow, { extent: { first: 0, last: 1000 }, cursor: 0, mode: '2d', reduced: { matches: true }, playing: false });
    flow.togglePlay(); assert.equal(flow.playing, true); flow.togglePlay(); assert.equal(flow.playing, false);
  });
  test('sustained frame degradation falls back without classifying a single slow frame', () => {
    const { flow } = mockFlow(); Object.assign(flow, { mode: '3d', fallbackSamples: 0, badFrameStreak: 0, disposeGPU: () => {} });
    flow.monitorFrame(90); flow.monitorFrame(16); assert.equal(flow.badFrameStreak, 0); assert.equal(flow.mode, '3d');
    for (let i = 0; i < 23; i++) flow.monitorFrame(60);
    assert.equal(flow.mode, '2d'); assert.equal(flow.fallback, 'Sustained low frame rate · animated 2D'); assert.equal(flow.dirty, true);
  });
  test('outcome flow descriptions always carry unambiguous units', () => {
    const { flow } = mockFlow(); const description = flow.edgeDescription({ agent_id: 'a1', lane_id: 'r3', completed: 2, rejected: 1, failed: 2, timeout: 1, stale: 1, unrouted: 0 });
    for (const text of ['2 completed chunks','1 rejected chunk','2 failed uploads','1 upload timeout','1 stale result']) assert(description.includes(text), text);
  });


  test('public static replay starts its shared clock in2D and reduced motion without changing the transport', () => {
    const { flow, document, flushMicrotasks } = mockFlow(); document.body.dataset.recordingTitle = 'A recorded run';
    Object.assign(flow, { mode: '2d', reduced: { matches: true } }); flow.updateSnapshot({ ...fixture(), session_id: 'public' });
    flow.playing = false; // The byte-identical legacy adapter assigns this.
    flushMicrotasks(); assert.equal(flow.playing, true); assert.equal(flow.follow, false); assert.equal(flow.cursor, flow.extent.first);
  });
  test('a playing Flow can keep a clock while the GPU view is hidden', () => {
    const { flow, frames } = mockFlow(); flow.playing = true; flow.setVisible(false);
    assert.equal(frames.size, 1); assert.equal(flow.visible, false);
  });

  test('high-density batches cover every observation without inflating outcome counts', () => {
    const snapshot = fixture(); snapshot.events = Array.from({ length: 3000 }, (_, sequence) => ({ ...snapshot.events[0], sequence, timestamp: at(1) }));
    const before = JSON.stringify(snapshot), projector = model.createFlowProjector(snapshot), batch = projector.animations(Date.parse(at(2)));
    assert.equal(batch.shown, 192); assert.equal(batch.represented, 3000);
    assert.equal(batch.events.reduce((sum, event) => sum + event.animation_count, 0), 3000);
    assert(batch.events.every((event) => event.animation_count >= 1 && event.type === 'assignment'));
    assert.equal(projector.edges(Date.parse(at(2))).length, 0);
    assert.equal(JSON.stringify(snapshot), before);
  });
  test('an unreachable Receiver is amber while failed upload symbols retain gray', () => {
    const { flow } = mockFlow();flow.palette={failed:'#916000',timeout:'#62666d',paused:'#62666d'};
    flow.projected={agents:[],lanes:[{id:'r3',state:'failed',reason:'receiver_unreachable'}]};
    assert.equal(flow.nodeColor({kind:'receiver',id:'r3'}),'#916000');assert.equal(flow.symbolColor('failed'),'#62666d');assert.equal(flow.symbolColor('timeout'),'#62666d');
  });
  for (const { name, fn } of tests) { fn(); console.log(`PASS ${name}`); }
  console.log(`Topology model: ${tests.length} PASS, 0 FAIL.`);
})().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
