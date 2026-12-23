/* Offline public recording verification. Ephemeral test keys stay in memory. */
const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const path = require("node:path");
const { webcrypto } = require("node:crypto");
const vm = require("node:vm");
globalThis.crypto = webcrypto;
const text = new TextEncoder();
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const hash = async (bytes) => hex(await crypto.subtle.digest("SHA-256", typeof bytes === "string" ? text.encode(bytes) : bytes));
let count = 0;
async function test(name, check) { await check(); count++; process.stdout.write(`PASS ${name}\n`); }
async function build(keys, claimsPatch = {}, providedEvents = null) {
  const events = providedEvents || [
    { sequence: 1, timestamp: "2026-10-21T00:00:00Z", agent_id: "a1", lane_id: "r1", type: "assignment", status: "assigned", chunk_index: 0, attempt: 1 },
    { sequence: 2, timestamp: "2026-10-21T00:00:01Z", agent_id: "a1", lane_id: "r1", type: "result", status: "completed", chunk_index: 0, attempt: 1 }
  ];
  const snapshot = { mode: "replay", events };
  const snapshotBytes = text.encode(JSON.stringify(snapshot));
  const records = [];
  let previous = "";
  for (let index = 0; index < events.length; index++) {
    const payload = JSON.stringify(events[index]);
    const event_hash = await hash(`capstone-public-event-v1\n${previous}\n${payload}`);
    records.push({ sequence: index + 1, previous_hash: previous, payload, event_hash }); previous = event_hash;
  }
  const claims = { schema: "capstone-replay-claims-v1", algorithm: "ECDSA_P256_SHA256", original_chain: "verified", original_mac: "verified_at_export",
    event_count: events.length, derived_event_count: events.length, first_hash: "ab".repeat(32), last_hash: "cd".repeat(32),
    derived_first_hash: records[0].event_hash, derived_last_hash: previous, snapshot_sha256: await hash(snapshotBytes),
    verified_at: "2026-10-21T00:01:00Z", provenance: "self_signed_export_statement_not_independent_identity", ...claimsPatch };
  const statement = JSON.stringify(claims);
  const attestation = { schema: "capstone-replay-attestation-v1", algorithm: "ECDSA_P256_SHA256", statement,
    public_key: hex(await crypto.subtle.exportKey("raw", keys.publicKey)), signature: hex(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, text.encode(statement))) };
  return { snapshotBytes, records, chain: records.map((record) => JSON.stringify(record)).join("\n") + "\n", attestation };
}
async function main() {
  const source = await readFile(path.join(__dirname, "../internal/transferctl/consoleui/assets/session-public-replay.js"), "utf8");
  const { verifyPublicReplay, validateCatalog, validateSiteConfig } = await import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const good = await build(keys);
  await test("valid derived chain and signed export statement", async () => { const result = await verifyPublicReplay(good.snapshotBytes, good.chain, good.attestation); assert.equal(result.derived_events, 2); assert.equal(result.attestation_signature, "verified"); assert.equal(result.claims.original_mac, "verified_at_export"); });
  await test("tampered event fails", async () => { const records = structuredClone(good.records); records[1].payload = records[1].payload.replace("completed", "rejected"); await assert.rejects(verifyPublicReplay(good.snapshotBytes, records.map((r) => JSON.stringify(r)).join("\n") + "\n", good.attestation), /chain break/); });
  await test("deleted event fails", async () => { await assert.rejects(verifyPublicReplay(good.snapshotBytes, JSON.stringify(good.records[0]) + "\n", good.attestation), /count/); });
  await test("partial final line fails", async () => { await assert.rejects(verifyPublicReplay(good.snapshotBytes, good.chain.slice(0, -1), good.attestation), /Incomplete/); });
  await test("snapshot tampering fails", async () => { await assert.rejects(verifyPublicReplay(text.encode(new TextDecoder().decode(good.snapshotBytes).replace("completed", "rejected")), good.chain, good.attestation), /differs/); });
  await test("bad statement signature fails", async () => { await assert.rejects(verifyPublicReplay(good.snapshotBytes, good.chain, { ...good.attestation, signature: "00".repeat(64) }), /signature/); });
  await test("MAC failure statement cannot be called verified", async () => { const bad = await build(keys, { original_mac: "failed" }); await assert.rejects(verifyPublicReplay(bad.snapshotBytes, bad.chain, bad.attestation), /not successful/); });
  await test("replacement derived boundary fails", async () => { const bad = await build(keys, { derived_last_hash: "00".repeat(32) }); await assert.rejects(verifyPublicReplay(bad.snapshotBytes, bad.chain, bad.attestation), /boundary/); });
  await test("unexpected envelope algorithm rejected", async () => { await assert.rejects(verifyPublicReplay(good.snapshotBytes, good.chain, { ...good.attestation, algorithm: "unexpected" }), /algorithm/); });
  await test("signed algorithm mismatch rejected", async () => { const bad = await build(keys, { algorithm: "unexpected" }); await assert.rejects(verifyPublicReplay(bad.snapshotBytes, bad.chain, bad.attestation), /not successful/); });
  const manyEvents = Array.from({ length: 130 }, (_, index) => ({ sequence: index + 1, timestamp: "2026-10-21T00:00:00Z", agent_id: "a1", lane_id: "r1", type: "result", status: "completed", chunk_index: index, attempt: 1 }));
  const many = await build(keys, {}, manyEvents);
  await test("bounded digest batches validate all130 rows across both boundaries", async () => {
    const progress = [], result = await verifyPublicReplay(many.snapshotBytes, many.chain, many.attestation, (value) => progress.push(value));
    assert.equal(result.derived_events,130); assert.equal(progress.at(-1),100);
    assert(progress.every((value,index) => index === 0 || value >= progress[index-1]));
  });
  await test("tampered first row of the second digest batch is rejected at65", async () => {
    const rows = structuredClone(many.records); rows[64].event_hash = "00".repeat(32);
    await assert.rejects(verifyPublicReplay(many.snapshotBytes,rows.map(JSON.stringify).join("\n")+"\n",many.attestation),/chain break at event 65/);
  });
  await test("earlier invalid hash is reported before a later malformed JSON row", async () => {
    const rows = good.records.map(record => JSON.stringify(record));
    rows[0] = JSON.stringify({...good.records[0],event_hash:"00".repeat(32)});rows[1]="{broken";
    await assert.rejects(verifyPublicReplay(good.snapshotBytes,rows.join("\n")+"\n",good.attestation),/chain break at event 1/);
  });
  await test("last batch failure never reports a verified result", async () => {
    const rows=structuredClone(many.records),progress=[];rows[129].payload=rows[129].payload.replace('completed','rejected');
    await assert.rejects(verifyPublicReplay(many.snapshotBytes,rows.map(JSON.stringify).join("\n")+"\n",many.attestation,value=>progress.push(value)),/chain break at event 130/);
    assert(progress.every(value=>value<100));
  });
  const catalog = { schema: "capstone-replay-index-v1", scenarios: [{ id: "recording-normal", title: "Normal", description: "Recorded run", date: "2026-10-21", receivers: ["r1", "r2", "r3"].map((id) => ({ id, os: "not_recorded" })), verified: 3, total: 3, result: "all_verified" }] };
  await test("catalog keeps missing OS explicit", () => { assert.equal(validateCatalog(catalog).scenarios[0].receivers[2].os, "not_recorded"); });
  await test("duplicate scenario rejected", () => { assert.throws(() => validateCatalog({ ...catalog, scenarios: [catalog.scenarios[0], catalog.scenarios[0]] }), /duplicate/); });
  await test("path traversal scenario rejected", () => { assert.throws(() => validateCatalog({ ...catalog, scenarios: [{ ...catalog.scenarios[0], id: "../outside" }] }), /ID/); });
  await test("unknown catalog fields rejected", () => { assert.throws(() => validateCatalog({ ...catalog, private: true }), /schema/); });
  const presentation = { ...catalog.scenarios[0], kind: "demo", order: 0 };
  await test("explicit narrative metadata preserves exact counts", () => { const row = validateCatalog({ ...catalog, scenarios: [presentation] }).scenarios[0]; assert.equal(row.kind, "demo"); assert.equal(row.order, 0); assert.equal(row.verified, 3); });
  await test("debugging case metadata is supported", () => { assert.equal(validateCatalog({ ...catalog, scenarios: [{ ...presentation, kind: "debugging-case", order: 3 }] }).scenarios[0].kind, "debugging-case"); });
  await test("unknown kind rejected", () => { assert.throws(() => validateCatalog({ ...catalog, scenarios: [{ ...presentation, kind: "private" }] }), /metadata/); });
  await test("out of range narrative order rejected", () => { assert.throws(() => validateCatalog({ ...catalog, scenarios: [{ ...presentation, order: 4 }] }), /metadata/); });
  await test("partial presentation metadata rejected", () => { const { order, ...partial } = presentation; assert.throws(() => validateCatalog({ ...catalog, scenarios: [partial] }), /metadata/); });
  const config = { schema: "capstone-replay-site-config-v1", report_url: "", source_url: "" };
  await test("empty optional project links accepted", () => { assert.deepEqual(validateSiteConfig(config), config); });
  await test("public HTTPS project links accepted", () => { assert.equal(validateSiteConfig({ ...config, report_url: "https://shenming.my/report.pdf", source_url: "https://github.com/example/project" }).source_url, "https://github.com/example/project"); });
  await test("unknown project configuration rejected", () => { assert.throws(() => validateSiteConfig({ ...config, private: "data" }), /schema/); });
  await test("incomplete project configuration rejected", () => { assert.throws(() => validateSiteConfig({ schema: config.schema, report_url: "" }), /configuration/); });
  for (const invalid of ["http://shenming.my/report.pdf", "https://127.0.0.1/report.pdf", "https://[::1]/", "https://user@shenming.my/", "https://shenming.my:8443/", "https://shenming.my:443/", "https://shenming.my/?value=hidden", "https://shenming.my/#private", "javascript:alert(1)"]) {
    await test("unsafe optional project link rejected: " + invalid.split(":")[0], () => { assert.throws(() => validateSiteConfig({ ...config, report_url: invalid })); });
  }
  const topology = await readFile(path.join(__dirname, "../internal/transferctl/consoleui/assets/session-topology.js"), "utf8");
  const bounded = topology.match(/export function compactFlowLayout\([\s\S]*?\n\}/g);
  assert.equal(bounded.length, 1);
  const layoutFunction = vm.runInNewContext(`(${bounded[0].replace("export function", "function")})`);
  for (const width of [310, 390, 620]) await test(`compact flow has three separated rows at ${width}px`, () => {
    const layout = layoutFunction([1, 2, 3, 4].map((n) => ({ id: `a${n}` })), [1, 2, 3].map((n) => ({ id: `r${n}` })), width, 448);
    assert.equal(layout.nodes.length, 8); assert(layout.compact);
    const sender = layout.nodes.find((n) => n.kind === "sender"), agents = layout.nodes.filter((n) => n.kind === "agent"), lanes = layout.nodes.filter((n) => n.kind === "receiver");
    assert(agents.every((n) => n.y > sender.y)); assert(lanes.every((n) => n.y > agents[0].y));
    for (const node of layout.nodes) assert(node.x - node.label_width / 2 >= 0 && node.x + node.label_width / 2 <= width && node.label_y + node.label_height <= layout.height);
    for (let a = 0; a < layout.nodes.length; a++) for (let b = a + 1; b < layout.nodes.length; b++) {
      const left = layout.nodes[a], right = layout.nodes[b];
      const xOverlap = Math.min(left.x + left.label_width / 2, right.x + right.label_width / 2) - Math.max(left.x - left.label_width / 2, right.x - right.label_width / 2);
      const yOverlap = Math.min(left.label_y + left.label_height, right.label_y + right.label_height) - Math.max(left.label_y, right.label_y);
      assert(xOverlap <= 0 || yOverlap <= 0);
    }
  });
  process.stdout.write(JSON.stringify({ tests: count, PASS: count, FAIL: 0, real_keys_read: false, network: false }) + "\n");
}
main().catch((error) => { process.stderr.write(String(error.stack) + "\n"); process.exitCode = 1; });
