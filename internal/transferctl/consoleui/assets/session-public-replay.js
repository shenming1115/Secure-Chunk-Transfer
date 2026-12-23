/* Public recorded packages only. No account or remote control interface. */
const encoder = new TextEncoder();
const HEX = /^[0-9a-f]+$/;
const ID = /^[A-Za-z0-9_-]{1,96}$/;
const MAX_BYTES = 48 * 1024 * 1024;
function need(ok, message) { if (!ok) throw new Error(message); }
function bytesFromHex(value, size) {
  need(typeof value === "string" && value.length === size * 2 && HEX.test(value), "Invalid public proof encoding");
  return Uint8Array.from(value.match(/../g), (pair) => parseInt(pair, 16));
}
async function hash(value) { return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", typeof value === "string" ? encoder.encode(value) : value)), (n) => n.toString(16).padStart(2, "0")).join(""); }
async function read(path) {
  const response = await fetch(path, { method: "GET", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", cache: "no-store" });
  need(response.ok, "Recorded package could not be read");
  const length = Number(response.headers.get("Content-Length") || 0);
  need(length <= MAX_BYTES, "Recorded package exceeds the browser read limit");
  const data = new Uint8Array(await response.arrayBuffer());
  need(data.byteLength <= MAX_BYTES, "Recorded package exceeds the browser read limit");
  return { data, text: new TextDecoder("utf-8", { fatal: true }).decode(data) };
}
function object(value, fields, label) {
  need(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).every((key) => fields.includes(key)), `Invalid ${label} schema`);
}
export function validateCatalog(value) {
  object(value, ["schema", "scenarios"], "recording index");
  need(value.schema === "capstone-replay-index-v1" && Array.isArray(value.scenarios) && value.scenarios.length <= 32, "Invalid recording index");
  const seen = new Set();
  for (const row of value.scenarios) {
    object(row, ["id", "title", "description", "date", "receivers", "verified", "total", "result", "kind", "order"], "recording entry");
    need(typeof row.id === "string" && ID.test(row.id) && !seen.has(row.id), "Invalid or duplicate recording ID"); seen.add(row.id);
    need(typeof row.title === "string" && row.title.length > 0 && row.title.length <= 160 && typeof row.description === "string" && row.description.length <= 600 && /^\d{4}-\d{2}-\d{2}$/.test(row.date), "Invalid recording label");
    need(Number.isInteger(row.verified) && Number.isInteger(row.total) && row.total === 3 && row.verified >= 0 && row.verified <= row.total, "Invalid recording result");
    need(["all_verified", "receiver_unreachable", "storage_limit", "recorded_failure"].includes(row.result), "Invalid recording outcome");
    need((row.kind === undefined && row.order === undefined) || (["demo", "debugging-case"].includes(row.kind) && Number.isInteger(row.order) && row.order >= 0 && row.order <= 3 && (row.kind === "debugging-case") === (row.order === 3)), "Invalid recording presentation metadata");
    need(Array.isArray(row.receivers) && row.receivers.length === 3 && new Set(row.receivers.map((r) => r.id)).size === 3, "Invalid recording Receiver list");
    for (const receiver of row.receivers) { object(receiver, ["id", "os"], "Receiver"); need(["r1", "r2", "r3"].includes(receiver.id) && ["linux", "windows", "not_recorded"].includes(receiver.os), "Invalid recording Receiver metadata"); }
  }
  return value;
}
export async function loadCatalog() { return validateCatalog(JSON.parse((await read("/data/index.json")).text)); }
export function validateSiteConfig(value) {
  object(value, ["schema", "report_url", "source_url"], "site configuration");
  need(Object.keys(value).length === 3 && value.schema === "capstone-replay-site-config-v1", "Invalid site configuration");
  for (const field of ["report_url", "source_url"]) {
    const text = value[field]; need(typeof text === "string" && text.length <= 400, "Invalid project link");
    if (!text) continue;
    const url = new URL(text), authority = text.split("://")[1]?.split(/[/?#]/, 1)[0];
    need(url.protocol === "https:" && !url.username && !url.password && !url.port && !url.hash && !url.search &&
      authority === url.hostname && /^[\x21-\x7e]+$/.test(text) && !text.includes("\\") && url.hostname.length <= 253 &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(url.hostname),
      "Project links must use a plain secure public domain");
  }
  return value;
}
export async function loadSiteConfig() { return validateSiteConfig(JSON.parse((await read("/config.json")).text)); }
export async function verifyPublicReplay(snapshotBytes, chainText, attestation, progress = () => {}) {
  object(attestation, ["schema", "algorithm", "statement", "public_key", "signature"], "export statement");
  need(attestation.schema === "capstone-replay-attestation-v1" && attestation.algorithm === "ECDSA_P256_SHA256" && typeof attestation.statement === "string", "Invalid export statement algorithm or schema");
  need(typeof attestation.public_key === "string" && attestation.public_key.startsWith("04"), "Invalid public proof encoding");
  const publicKey = await crypto.subtle.importKey("raw", bytesFromHex(attestation.public_key, 65), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  need(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, bytesFromHex(attestation.signature, 64), encoder.encode(attestation.statement)), "Export statement signature did not verify");
  const claims = JSON.parse(attestation.statement);
  need(claims.schema === "capstone-replay-claims-v1" && claims.algorithm === "ECDSA_P256_SHA256" && claims.original_chain === "verified" && claims.original_mac === "verified_at_export" && claims.provenance === "self_signed_export_statement_not_independent_identity", "Export-time verification was not successful");
  need(claims.snapshot_sha256 === await hash(snapshotBytes), "Recorded view differs from its export statement");
  const snapshot = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(snapshotBytes));
  need(Array.isArray(snapshot.events) && chainText.endsWith("\n"), "Incomplete derived event stream");
  const lines = chainText.slice(0, -1).split("\n");
  need(lines.length <= 20000 && lines.length === snapshot.events.length && lines.length === claims.derived_event_count, "Derived event count differs from its export statement");
  let previous = "", first = "";
  // Queue at most64 digest jobs. Each hashes the exact recorded previous_hash;
  // below, validation is still strictly in sequence against the independently
  // computed prior digest. Rejected jobs are retained and thrown in that same
  // order, so a later malformed row cannot conceal an earlier chain break.
  for (let offset = 0; offset < lines.length; offset += 64) {
    const pending = lines.slice(offset, offset + 64).map(async (line) => {
      try {
        const event = JSON.parse(line);
        return { event, expected: await hash(`capstone-public-event-v1\n${event?.previous_hash}\n${event?.payload}`) };
      } catch (error) { return { error }; }
    });
    for (let local = 0; local < pending.length; local++) {
      const index = offset + local, outcome = await pending[local];
      if (outcome.error) throw outcome.error;
      const { event, expected } = outcome;
      object(event, ["sequence", "previous_hash", "payload", "event_hash"], "derived event");
      need(event.sequence === index + 1 && event.previous_hash === previous && typeof event.payload === "string", `Derived chain break at event ${index + 1}`);
      need(event.event_hash === expected && JSON.stringify(JSON.parse(event.payload)) === JSON.stringify(snapshot.events[index]), `Derived chain break at event ${index + 1}`);
      if (!first) first = expected; previous = expected;
    }
    progress(Math.floor((offset + pending.length) / lines.length * 100));
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  need(first === claims.derived_first_hash && previous === claims.derived_last_hash, "Derived chain boundary differs from its export statement");
  need(snapshot.mode === "replay" && (!snapshot.receiver_status || snapshot.receiver_status.length === 0), "Public recordings cannot contain active connections");
  progress(100);
  return { snapshot, claims, derived_events: lines.length, attestation_signature: "verified", provenance: "self-signed export statement; not an independently trusted identity" };
}
export async function loadPublicReplay(id, progress) {
  need(typeof id === "string" && ID.test(id), "Choose a recording from the scenario list");
  const catalog = await loadCatalog(), entry = catalog.scenarios.find((row) => row.id === id);
  need(entry, "Recording is not listed in the public index");
  const prefix = `/data/${encodeURIComponent(id)}/`;
  const [snapshot, chain, attestation] = await Promise.all([read(prefix + "snapshot.json"), read(prefix + "events.jsonl"), read(prefix + "export-attestation.json")]);
  return { ...(await verifyPublicReplay(snapshot.data, chain.text, JSON.parse(attestation.text), progress)), entry };
}
