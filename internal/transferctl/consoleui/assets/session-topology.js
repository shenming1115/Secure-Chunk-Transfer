import * as THREE from "/vendor/three/three.module.js";
import { createFlowProjector, defaultReplaySpeed, projectFlowLayout, displayFlowWidth, gaugeFraction, eventTime, resultKind, symbolPosition, SYMBOL_WINDOW_MS, MAX_VISIBLE_SYMBOLS } from "/session-topology-model.js";
import { trust, clock as time, shortID as short } from "/session-view-model.js";

const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const animationKinds = ["assignment", "completed", "rejected", "failed", "timeout", "stale", "unrouted"];
const kinds = ["completed", "rejected", "failed", "timeout", "stale", "unrouted"];
const finite = (value) => typeof value === "number" && Number.isFinite(value);
function svg(tag, attrs = {}, text) { const item = document.createElementNS(NS, tag); for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, String(value)); if (text !== undefined) item.textContent = String(text); return item; }
function html(tag, cls, text) { const item = document.createElement(tag); if (cls) item.className = cls; if (text !== undefined) item.textContent = String(text); return item; }
function text(element, value) { if (element.textContent !== String(value)) element.textContent = String(value); }
function percentile(values, fraction) { if (!values.length) return 0; const copy = [...values].sort((a, b) => a - b); return copy[Math.min(copy.length - 1, Math.floor(copy.length * fraction))]; }
// The compact projection changes geometry only. It uses the same exact event
// projector, edge counts, trust values and evidence selections as the desktop.
export function compactFlowLayout(agents, lanes, width, height, presentation = false) {
  const scale = .8, nodes = [], canvasHeight = Math.max(448, height);
  const add = (kind, id, x, y, labelWidth) => nodes.push({ kind, id, x, y,
    radius: 18 * scale, ring_radius: 27 * scale, label_x: x, label_y: y + 26,
    label_align: "middle", label_width: labelWidth, label_height: 58 });
  const row = (items, kind, y) => items.forEach((item, index) => {
    const slot = (width - 16) / Math.max(items.length, 1);
    add(kind, item.id, 8 + slot * (index + .5), y, Math.min(kind === "agent" ? 80 : 104, slot - 4));
  });
  add("sender", "sender", width / 2, 34, Math.min(104, width - 16));
  row(agents, "agent", 178); row(lanes, "receiver", canvasHeight - 112);
  return { width, height: canvasHeight, scale, presentation, compact: true, nodes };
}
export function semanticPalette() { const style = getComputedStyle(document.documentElement); return Object.fromEntries([...kinds, "quarantined", "deprioritized", "paused"].map((key) => [key, style.getPropertyValue(`--status-${key}`).trim()])); }
function matrix(pool, index, x, y, sx = 1, sy = 1, angle = 0, z = 0) {
  const data = pool.mesh.instanceMatrix.array, offset = index * 16, c = Math.cos(angle), s = Math.sin(angle);
  data[offset] = c * sx; data[offset + 1] = s * sx; data[offset + 2] = 0; data[offset + 3] = 0;
  data[offset + 4] = -s * sy; data[offset + 5] = c * sy; data[offset + 6] = 0; data[offset + 7] = 0;
  data[offset + 8] = 0; data[offset + 9] = 0; data[offset + 10] = 1; data[offset + 11] = 0;
  data[offset + 12] = x; data[offset + 13] = y; data[offset + 14] = z; data[offset + 15] = 1;
}

export class SessionTopology {
  constructor(onSelect, onProjection = null) {
    this.onSelect = onSelect; this.onProjection = onProjection; this.snapshot = null; this.projector = null; this.projected = null; this.extent = null;
    this.cursor = null; this.follow = true; this.playing = false; this.speed = 1; this.speedUserSelected = false; this.visible = true;
    this.reduced = matchMedia("(prefers-reduced-motion: reduce)"); this.systemTheme = matchMedia("(prefers-color-scheme: dark)");
    this.mode = this.reduced.matches || new URLSearchParams(location.search).get("renderer") === "2d" ? "2d" : "3d";
    this.rotationX = .42; this.rotationY = -.08; this.badFrameStreak = 0; this.fallbackSamples = 0; this.visualColors = new Map(); this.nodeEffects = new Map(); this.observedStates = new Map(); this.symbolPositions = []; this.svgSymbols = [];
    this.themeChoice = "light"; this.zoom = 1; this.panX = 0; this.panY = 0; this.frame = 0; this.lastFrame = 0;
    this.frames = []; this.renderTimes = []; this.frameCosts = []; this.projectionCount = 0; this.sceneRebuilds = 0; this.labelUpdates = 0; this.layoutBuilds = 0; this.labelCacheBuilds = 0;
    this.dirty = true; this.layoutDirty = true; this.lastProjection = 0; this.selection = null; this.activeSymbols = { total: 0, shown: 0, events: [] };
    this.setup(); this.applyTheme();
    this.resizeObserver = new ResizeObserver(() => this.handleResize()); this.resizeObserver.observe($("topology-stage"));
    this.reduced.addEventListener("change", () => { if (this.reduced.matches) { this.mode = "2d"; this.disposeGPU(); } this.dirty = true; this.paint(); });
    this.systemTheme.addEventListener("change", () => { if (this.themeChoice === "system") this.applyTheme(); });
    document.addEventListener("visibilitychange", () => { this.lastFrame = 0; if (document.hidden) this.stopFrame(); else this.requestPaint(); });
    window.transferSessionFlowMetrics = () => this.metrics(); window.transferSessionTopologyMetrics = window.transferSessionFlowMetrics;
  }
  setup() {
    $("topology-mode-3d").addEventListener("click", () => { if (!this.reduced.matches) { this.mode = "3d"; this.fallback = ""; this.dirty = true; this.paint(); } });
    $("topology-mode-2d").addEventListener("click", () => { this.mode = "2d"; this.disposeGPU(); this.dirty = true; this.paint(); });
    $("topology-play").addEventListener("click", () => this.togglePlay());
    $("topology-speed").addEventListener("change", () => { this.speed = Number($("topology-speed").value); this.speedUserSelected = true; this.lastFrame = 0; });
    $("topology-time").addEventListener("input", () => { if (!this.extent) return; this.cursor = this.extent.first + Number($("topology-time").value) / 1000 * (this.extent.last - this.extent.first); this.follow = false; this.playing = false; this.dirty = true; this.paint(); });
    $("topology-follow").addEventListener("click", () => { this.follow = true; this.playing = false; this.cursor = this.extent?.last ?? null; this.dirty = true; this.paint(); });
    $("topology-reset").addEventListener("click", () => { this.zoom = 1; this.panX = 0; this.panY = 0; this.rotationX = .42; this.rotationY = -.08; this.dirty = true; this.paint(); });
    $("topology-zoom-in").addEventListener("click", () => this.setZoom(this.zoom + .1)); $("topology-zoom-out").addEventListener("click", () => this.setZoom(this.zoom - .1));
    $("theme-choice").addEventListener("change", () => { this.themeChoice = $("theme-choice").value; this.applyTheme(); });
    $("presentation-button").addEventListener("click", () => { const enabled = document.body.dataset.presentation !== "true"; document.body.dataset.presentation = String(enabled); $("presentation-button").setAttribute("aria-pressed", String(enabled)); text($("presentation-button"), enabled ? "Exit presentation" : "Presentation"); this.layoutDirty = true; this.dirty = true; this.paint(); });
    $("topology-inspect").addEventListener("click", () => { if (this.selection) this.onSelect(this.selection); });
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") $("topology-tooltip").hidden = true; });
    const stage = $("topology-stage");
    stage.addEventListener("pointerdown", (event) => { if (event.button !== 0 || event.target.closest("button") || this.layout?.compact) return; this.drag = { x: event.clientX, y: event.clientY, originX: event.clientX, originY: event.clientY }; stage.setPointerCapture(event.pointerId); });
    stage.addEventListener("pointermove", (event) => { if (this.drag) { if (this.mode === "3d") { this.rotationY = Math.max(-.35, Math.min(.35, this.rotationY + (event.clientX - this.drag.x) * .003)); this.rotationX = Math.max(-.4, Math.min(.6, this.rotationX + (event.clientY - this.drag.y) * .003)); } else { this.panX += event.clientX - this.drag.x; this.panY += event.clientY - this.drag.y; } this.drag.x = event.clientX; this.drag.y = event.clientY; this.dirty = true; this.paint(); } else if (this.renderer) this.pick(event, false); });
    stage.addEventListener("pointerup", (event) => { const drag = this.drag; this.drag = null; if (event.target.closest("button")) return; if ((this.layout?.compact || drag && Math.hypot(event.clientX - drag.originX, event.clientY - drag.originY) < 5) && this.renderer) this.pick(event, true); });
    stage.addEventListener("wheel", (event) => { if (event.ctrlKey || event.shiftKey || this.layout?.compact) return; event.preventDefault(); this.setZoom(this.zoom - Math.sign(event.deltaY) * .1); }, { passive: false });
  }
  setZoom(value) { this.zoom = this.layout?.compact ? 1 : Math.max(.75, Math.min(1.75, value)); this.dirty = true; this.paint(); }
  inspectFlow(selection) { if (this.layout?.compact && selection.kind === "edge") this.describe(selection); else this.onSelect(selection); }
  togglePlay() { if (!this.extent) return; if (!this.playing && this.cursor >= this.extent.last) this.cursor = this.extent.first; if (!this.playing) { this.frames = []; this.renderTimes = []; this.frameCosts = []; } this.playing = !this.playing; this.follow = false; this.lastFrame = 0; this.dirty = true; this.paint(); }
  step(direction) { if (!this.extent) return; this.cursor = Math.max(this.extent.first, Math.min(this.extent.last, (this.cursor ?? this.extent.first) + Math.sign(direction) * 1000)); this.follow = false; this.playing = false; this.dirty = true; this.paint(); }
  applyTheme() { document.documentElement.dataset.theme = this.themeChoice === "system" ? this.systemTheme.matches ? "dark" : "light" : this.themeChoice; this.palette = semanticPalette(); const style = getComputedStyle(document.documentElement); this.surface = style.getPropertyValue("--surface").trim(); this.line = style.getPropertyValue("--line").trim(); this.ringTrack = style.getPropertyValue("--flow-ring-track").trim(); this.accent = style.getPropertyValue("--accent").trim(); this.outline = document.documentElement.dataset.theme === "dark" ? "#929299" : "#85858d"; this.dirty = true; this.paint(); }
  update(snapshot) { this.updateSnapshot(snapshot); }
  updateSnapshot(snapshot) {
    const changed = !this.snapshot || this.snapshot.session_id !== snapshot.session_id;
    this.snapshot = snapshot; this.projector = createFlowProjector(snapshot); this.extent = this.projector.extent; this.lastSnapshotAt = performance.now();
    if (changed) { this.cursor = this.extent?.last ?? null; this.follow = true; this.playing = false; this.layoutDirty = true; this.speedUserSelected = false; }
    if (!this.speedUserSelected) { this.speed = defaultReplaySpeed(snapshot); $("topology-speed").value = String(this.speed); }
    if (this.follow) this.cursor = this.extent?.last ?? null;
    this.dirty = true; this.paint();
    // The existing static transport intentionally stays byte-identical. Its
    // legacy autoplay condition excluded SVG/reduced motion. Start its shared
    // replay clock after that synchronous adapter has installed the snapshot.
    if (changed && document.body.dataset.recordingTitle) queueMicrotask(() => {
      if (this.snapshot !== snapshot || !this.extent) return;
      this.cursor = this.extent.first; this.follow = false; this.playing = true; this.lastFrame = 0; this.dirty = true; this.paint();
    });
  }
  setVisible(visible) { if (visible === this.visible) return; this.visible = visible; this.lastFrame = 0; if (!visible) { this.stopFrame(); if (this.playing) this.requestPaint(); } else this.requestPaint(); }
  handleResize() {
    if (!this.visible || document.hidden) return;
    const stage = $("topology-stage"), width = stage.clientWidth, height = stage.clientHeight;
    if (width < 1 || height < 1 || this.layout?.width === width && this.layout?.viewport_height === height) return;
    this.layoutDirty = true; this.dirty = true; this.requestPaint();
  }
  requestPaint() {
    if (this.frame || (!this.visible && !this.playing) || document.hidden) return;
    this.frame = requestAnimationFrame((timestamp) => { this.frame = 0; this.paint(timestamp); });
  }
  reset() { this.stopFrame(); this.disposeGPU(); this.snapshot = null; this.projector = null; this.projected = null; this.extent = null; this.cursor = null; this.playing = false; this.selection = null; this.notifiedCursor = null; this.notifiedSnapshot = null; this.labelMap = null; this.edgeLabels = null; this.overlay = null; this.sourceLayer = null; this.attemptLayer = null; $("topology-stage").querySelectorAll("canvas,.flow-svg").forEach((element) => element.remove()); $("topology-node-list").replaceChildren(); $("topology-tooltip").hidden = true; }
  stopFrame() { if (this.frame) cancelAnimationFrame(this.frame); this.frame = 0; }
  paint(timestamp = performance.now()) {
    if (!this.snapshot || document.hidden) { this.stopFrame(); return; }
    const frameStart = performance.now(), previousFrame = this.lastFrame;
    if (this.playing && this.extent && previousFrame) {
      this.cursor = Math.min(this.extent.last, this.cursor + Math.max(0, timestamp - previousFrame) * this.speed);
      if (this.cursor >= this.extent.last) { this.playing = false; this.dirty = true; }
      if (timestamp - this.lastProjection >= 80) this.dirty = true;
    }
    this.lastFrame = timestamp;
    // Other views share the clock, but hidden Flow never renders GPU/DOM work.
    if (!this.visible) {
      this.activeSymbols = { total: 0, shown: 0, events: [] }; this.symbolPositions = [];
      if (this.dirty && this.projector) {
        this.projected = this.projector.at(this.cursor ?? Infinity); this.lastProjection = timestamp; this.projectionCount++; this.dirty = false;
        if (typeof this.onProjection === "function") this.onProjection(this.projected);
      }
      if (this.playing) this.requestPaint();
      return;
    }
    const stage = $("topology-stage"), width = stage.clientWidth, height = stage.clientHeight;
    if (width < 1 || height < 1) { this.stopFrame(); return; }
    if (this.layout && (this.layout.width !== width || this.layout.viewport_height !== height || this.layout.presentation !== (document.body.dataset.presentation === "true"))) { this.layoutDirty = true; this.dirty = true; }
    if (this.dirty || !this.projected) {
      this.projected = this.projector.at(this.cursor ?? Infinity); this.lastProjection = timestamp; this.projectionCount++; this.dirty = false;
      this.ensureLayout();
      if (this.layout.compact && this.mode === "3d") { this.mode = "2d"; this.fallback = "Compact layout · animated 2D"; this.disposeGPU(); }
      if (this.mode === "3d" && !this.reduced.matches) this.ensureGPU();
      if (this.renderer && this.mode === "3d") this.updateGPU(); else this.drawSVG();
      this.updateLabels(); this.updateControls();
      if (this.notifiedCursor !== this.projected.cursor || this.notifiedSnapshot !== this.snapshot) { this.notifiedCursor = this.projected.cursor; this.notifiedSnapshot = this.snapshot; if (typeof this.onProjection === "function") this.onProjection(this.projected); }
    }
    const moving = !this.reduced.matches && (this.playing || this.snapshot.mode === "live" && this.follow && timestamp - this.lastSnapshotAt < SYMBOL_WINDOW_MS);
    const cursor = this.projected.cursor + (this.snapshot.mode === "live" && this.follow ? Math.min(SYMBOL_WINDOW_MS, timestamp - this.lastSnapshotAt) : 0);
    this.animationDuration = SYMBOL_WINDOW_MS * (this.snapshot.mode === "live" ? 1 : Math.max(1, Math.min(16, this.speed)));
    this.activeSymbols = moving ? this.projector.animations(cursor, this.animationDuration) : { total: 0, shown: 0, events: [] };
    text($("topology-sampling"), moving ? `${this.activeSymbols.shown} blocks · ${this.activeSymbols.represented ?? this.activeSymbols.total}/${this.activeSymbols.total} recorded events` : this.reduced.matches ? "Motion reduced · counts and states update" : "Recorded flow");
    const start = performance.now();
    if (this.renderer && this.mode === "3d") {
      try { this.moveSymbols(cursor); this.animateNodeColors(timestamp); this.renderer.render(this.scene, this.camera); }
      catch { this.mode = "2d"; this.fallback = "WebGL render failed · animated 2D"; this.disposeGPU(); this.drawSVG(); this.updateLabels(); this.updateControls(); this.moveSVGSymbols(cursor); }
    } else this.moveSVGSymbols(cursor);
    this.updateAssignmentPaths(); this.updateEffects(timestamp);
    const end = performance.now(); this.frames.push(end); this.renderTimes.push(end - start); this.frameCosts.push(end - frameStart);
    if (this.frames.length > 1800) { this.frames.shift(); this.renderTimes.shift(); this.frameCosts.shift(); }
    if (moving && previousFrame && this.mode === "3d") this.monitorFrame(timestamp - previousFrame);
    if (this.extent) { $("topology-time").value = String(Math.round(((this.cursor ?? this.extent.last) - this.extent.first) / (this.extent.last - this.extent.first) * 1000)); text($("topology-cursor"), time(this.cursor)); $("topology-cursor").title = time(this.cursor,true); }
    if (this.playing || moving || this.nodeEffects.size || [...this.visualColors.values()].some((value) => value.from)) this.requestPaint(); else this.stopFrame();
  }
  ensureLayout() {
    const stage = $("topology-stage"), width = Math.max(1, stage.clientWidth), viewportHeight = Math.max(320, stage.clientHeight);
    const presentation = document.body.dataset.presentation === "true";
    const key = JSON.stringify([width, viewportHeight, presentation, this.projected.agents.map((agent) => agent.id), this.projected.lanes.map((lane) => lane.id)]);
    if (key !== this.layoutKey) { this.layout = (width <= 620 ? compactFlowLayout : projectFlowLayout)(this.projected.agents, this.projected.lanes, width, viewportHeight, presentation); this.layout.viewport_height = viewportHeight; if (this.layout.compact) { this.zoom = 1; this.panX = this.panY = 0; } stage.dataset.layout = this.layout.compact ? "vertical" : "columns"; this.byNode = new Map(this.layout.nodes.map((node) => [`${node.kind}:${node.id}`, node])); this.layoutKey = key; this.labelMap = null; this.layoutBuilds++; }
    this.layoutDirty = false;
  }
  project(point) {
    if (this.renderer && this.world && this.camera && this.mode === "3d") {
      const value = new THREE.Vector3(point.x, this.layout.height - point.y, point.z || 6);
      value.applyMatrix4(this.world.matrixWorld).project(this.camera);
      return { x: (value.x + 1) / 2 * this.layout.width, y: (1 - value.y) / 2 * this.layout.height };
    }
    return { x: this.layout.width / 2 + (point.x - this.layout.width / 2) * this.zoom + this.panX, y: this.layout.height / 2 + (point.y - this.layout.height / 2) * this.zoom + this.panY };
  }
  nodeColor(node) { const state = node.kind === "agent" ? this.projected.agents.find((agent) => agent.id === node.id)?.state : this.projected.lanes.find((lane) => lane.id === node.id)?.state; return state === "failed" && node.kind === "receiver" ? this.palette.failed : state === "verified" || state === "healthy" ? this.palette.completed : state === "probation" ? this.palette.paused : this.palette[state] || this.outline; }
  symbolColor(kind) {
    return ["failed", "timeout", "stale", "unrouted"].includes(kind) ? this.palette.timeout : kind === "assignment" ? this.outline : this.palette[kind] || this.outline;
  }
  edgeWidth(edge) { return displayFlowWidth(edge.width, this.layout.scale, this.layout.presentation, this.zoom); }
  ensureGPU() {
    if (this.renderer) return;
    const canvas = html("canvas", "flow-canvas"); canvas.setAttribute("aria-label", "Observed transfer flows; keyboard evidence links are available on every node and edge");
    let context; try { context = canvas.getContext("webgl2", { antialias: false, alpha: true, powerPreference: "low-power" }); } catch { context = null; }
    if (!context) { this.mode = "2d"; this.fallback = "WebGL unavailable · equivalent SVG"; return; }
    try { this.renderer = new THREE.WebGLRenderer({ canvas, context, antialias: false, alpha: true }); } catch { this.mode = "2d"; this.fallback = "WebGL unavailable · equivalent SVG"; return; }
    this.renderer.setPixelRatio(1); this.renderer.setClearColor(0x000000, 0); this.scene = new THREE.Scene(); this.world = new THREE.Group(); this.scene.add(this.world);
    this.camera = new THREE.OrthographicCamera(-this.layout.width / 2, this.layout.width / 2, this.layout.height / 2, -this.layout.height / 2, .1, 4000); this.camera.position.z = 2000;
    this.scene.remove(this.world); this.pivot = new THREE.Group(); this.scene.add(this.pivot); this.pivot.add(this.world);
    this.scene.add(new THREE.AmbientLight(0xffffff, 2)); const keyLight = new THREE.DirectionalLight(0xffffff, 2); keyLight.position.set(-200, 500, 1000); this.scene.add(keyLight);
    this.raycaster = new THREE.Raycaster(); this.pointer = new THREE.Vector2(); this.pools = {}; this.symbolPools = {}; this.gpuCapacity = 0;
    $("topology-stage").querySelectorAll(".flow-svg").forEach((item) => item.remove()); $("topology-stage").prepend(canvas);
    this.contextLost = (event) => { event.preventDefault(); this.mode = "2d"; this.fallback = "WebGL context lost · equivalent SVG"; this.disposeGPU(); this.dirty = true; this.paint(); }; canvas.addEventListener("webglcontextlost", this.contextLost);
  }
  pool(name, geometry, material, capacity) {
    const mesh = new THREE.InstancedMesh(geometry, material, capacity); mesh.count = 0; mesh.frustumCulled = false; mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage); this.world.add(mesh); const pool = { mesh, selections: [] }; this.pools[name] = pool; return pool;
  }
  clearWorld() { if (!this.world) return; this.world.traverse((item) => { if (item.isInstancedMesh) item.dispose(); item.geometry?.dispose(); const materials = Array.isArray(item.material) ? item.material : item.material ? [item.material] : []; materials.forEach((material) => material.dispose()); }); this.world.clear(); this.pools = {}; this.symbolPools = {}; this.arcMesh = null; }
  buildGPU() {
    this.clearWorld(); this.sceneRebuilds++;
    const capacity = this.layout.nodes.length; this.gpuCapacity = capacity;
    const pedestal = new THREE.CylinderGeometry(18, 20, 12, 24); pedestal.rotateX(Math.PI / 2);
    this.pool("pedestals", pedestal, new THREE.MeshLambertMaterial({ color: this.surface }), capacity);
    this.pool("nodes", new THREE.CircleGeometry(18, 40), new THREE.MeshLambertMaterial({ color: "#ffffff" }), capacity);
    this.pool("outlines", new THREE.RingGeometry(20, 22, 40), new THREE.MeshBasicMaterial({ color: "#ffffff", side: THREE.DoubleSide }), capacity);
    this.pool("ringbase", new THREE.RingGeometry(25, 29, 64), new THREE.MeshBasicMaterial({ color: this.ringTrack, side: THREE.DoubleSide }), capacity);
    const edgeCapacity = Math.max(1, this.projected.agents.length * this.projected.lanes.length);
    for (const kind of kinds) for (const dim of [false, true]) this.pool(`edge-${dim ? "dim-" : ""}${kind}`, new THREE.PlaneGeometry(1, 1), new THREE.MeshBasicMaterial({ color: this.palette[kind], transparent: true, opacity: dim ? .2 : .7 }), edgeCapacity);
    // All exact-length ring arcs share one mutable, colored buffer and draw call.
    const arcCount = this.projected.agents.length + this.projected.lanes.length, vertices = arcCount * 48 * 6;
    const geometry = new THREE.BufferGeometry(); geometry.setAttribute("position", new THREE.BufferAttribute(new Float32Array(vertices * 3), 3).setUsage(THREE.DynamicDrawUsage)); geometry.setAttribute("color", new THREE.BufferAttribute(new Float32Array(vertices * 3), 3).setUsage(THREE.DynamicDrawUsage));
    this.arcMesh = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({ vertexColors: true, side: THREE.DoubleSide })); this.arcMesh.frustumCulled = false; this.world.add(this.arcMesh);
    for (const kind of animationKinds) {
      const shape = kind === "assignment" ? new THREE.RingGeometry(2.5, 3.3, 4) : new THREE.BoxGeometry(5, 5, 2.5);
      if (kind === "rejected") shape.rotateZ(Math.PI / 4);
      shape.setAttribute("instanceAlpha", new THREE.InstancedBufferAttribute(new Float32Array(MAX_VISIBLE_SYMBOLS), 1).setUsage(THREE.DynamicDrawUsage));
      const material = new THREE.ShaderMaterial({ uniforms: { color: { value: new THREE.Color(this.symbolColor(kind)) } }, transparent: true, depthWrite: false,
        vertexShader: "attribute float instanceAlpha; varying float vAlpha; void main(){vAlpha=instanceAlpha;gl_Position=projectionMatrix*modelViewMatrix*instanceMatrix*vec4(position,1.0);}",
        fragmentShader: "uniform vec3 color; varying float vAlpha; void main(){gl_FragColor=vec4(color,vAlpha);\n#include <colorspace_fragment>\n}" });
      this.symbolPools[kind] = this.pool(`symbol-${kind}`, shape, material, MAX_VISIBLE_SYMBOLS);
    }
  }
  edgePoints(edge) { const a = this.byNode.get(`agent:${edge.agent_id}`), b = this.byNode.get(`receiver:${edge.lane_id}`); if (!a || !b) return null; const dx = b.x - a.x, dy = b.y - a.y, length = Math.hypot(dx, dy), gap = 31 * this.layout.scale; return { a: { x: a.x + dx / length * gap, y: a.y + dy / length * gap }, b: { x: b.x - dx / length * gap, y: b.y - dy / length * gap } }; }
  sourceConnections() {
    const source = this.byNode.get("sender:sender"); if (!source) return [];
    return this.layout.nodes.filter((node) => node.kind === "agent").map((agent) => {
      const dx = agent.x - source.x, dy = agent.y - source.y, length = Math.hypot(dx, dy), gap = 31 * this.layout.scale;
      return { agent_id: agent.id, a: { x: source.x + dx / length * gap, y: source.y + dy / length * gap }, b: { x: agent.x - dx / length * gap, y: agent.y - dy / length * gap } };
    });
  }
  segments(edge) { const points = this.edgePoints(edge); if (!points || edge.attempt_only) return []; let offset = 0; return kinds.filter((kind) => edge[kind] > 0).map((kind) => { const from = offset / edge.total; offset += edge[kind]; return { kind, a: { x: points.a.x + (points.b.x - points.a.x) * from, y: points.a.y + (points.b.y - points.a.y) * from }, b: { x: points.a.x + (points.b.x - points.a.x) * offset / edge.total, y: points.a.y + (points.b.y - points.a.y) * offset / edge.total } }; }); }
  updateGPU() {
    if (!this.arcMesh || this.gpuCapacity !== this.layout.nodes.length) this.buildGPU();
    const width = this.layout.width, height = this.layout.height;
    if (this.canvasWidth !== width || this.canvasHeight !== height) { this.renderer.setSize(width, height, false); this.camera.left = -width / 2; this.camera.right = width / 2; this.camera.top = height / 2; this.camera.bottom = -height / 2; this.camera.updateProjectionMatrix(); this.canvasWidth = width; this.canvasHeight = height; }
    this.pivot.scale.setScalar(this.zoom); this.pivot.rotation.set(this.rotationX, this.rotationY, 0); this.pivot.position.set(this.panX, -this.panY, 0); this.world.position.set(-width / 2, -height / 2, 0);
    for (const pool of Object.values(this.pools)) { pool.mesh.count = 0; pool.selections = []; }
    const nodePool = this.pools.nodes, outlinePool = this.pools.outlines, ringPool = this.pools.ringbase;
    nodePool.mesh.material.color.set("#ffffff"); this.pools.pedestals.mesh.material.color.set(this.surface); ringPool.mesh.material.color.set(this.ringTrack);
    const scale = this.layout.scale;
    this.layout.nodes.forEach((node, index) => { matrix(this.pools.pedestals, index, node.x, height - node.y, scale, scale, 0, -1); matrix(nodePool, index, node.x, height - node.y, scale, scale, 0, 5.6); matrix(outlinePool, index, node.x, height - node.y, scale, scale, 0, 5.8); outlinePool.mesh.setColorAt(index, new THREE.Color(this.nodeColor(node))); nodePool.selections.push(node.kind === "sender" ? { kind: "source" } : { kind: node.kind === "receiver" ? "lane" : "agent", id: node.id }); if (node.kind !== "sender") { matrix(ringPool, ringPool.mesh.count++, node.x, height - node.y, scale, scale, 0, 6); } });
    this.pools.pedestals.mesh.count = nodePool.mesh.count = outlinePool.mesh.count = this.layout.nodes.length; if (outlinePool.mesh.instanceColor) outlinePool.mesh.instanceColor.needsUpdate = true;
    this.projected.edges.forEach((edge) => this.segments(edge).forEach((segment) => { const dim = this.projected.agents.find((agent) => agent.id === edge.agent_id)?.state === "quarantined", pool = this.pools[`edge-${dim ? "dim-" : ""}${segment.kind}`], dx = segment.b.x - segment.a.x, dy = segment.a.y - segment.b.y; matrix(pool, pool.mesh.count++, (segment.a.x + segment.b.x) / 2, height - (segment.a.y + segment.b.y) / 2, Math.hypot(dx, dy), this.edgeWidth(edge), Math.atan2(dy, dx), 0); pool.selections.push({ kind: "edge", agent_id: edge.agent_id, lane_id: edge.lane_id }); pool.mesh.material.color.set(this.palette[segment.kind]); }));
    this.updateArcs(); for (const pool of Object.values(this.pools)) pool.mesh.instanceMatrix.needsUpdate = true;
    for (const kind of animationKinds) this.symbolPools[kind].mesh.material.uniforms.color.value.set(this.symbolColor(kind));
    this.scene.updateMatrixWorld(true);
    // Precompile all event materials, including currently empty instance
    // pools, so the first rejection/timeout does not compile a shader while
    // the recorded playback clock is already moving. This is GPU preparation,
    // not a synthetic event or a change to the recorded counters.
    if (!this.shaderWarmup) {
      const renderer = this.renderer;
      this.shaderWarmup = renderer.compileAsync(this.scene, this.camera).catch(() => {
        if (this.renderer !== renderer) return;
        this.mode = "2d"; this.fallback = "WebGL shader preparation failed · animated 2D";
        this.disposeGPU(); this.dirty = true; this.requestPaint();
      });
    }
  }
  updateArcs() {
    const positions = this.arcMesh.geometry.attributes.position.array, colors = this.arcMesh.geometry.attributes.color.array; let offset = 0;
    for (const node of this.layout.nodes) {
      if (node.kind === "sender") continue;
      const observed = node.kind === "agent" ? this.projected.agents.find((agent) => agent.id === node.id) : this.projected.lanes.find((lane) => lane.id === node.id);
      const value = node.kind === "agent" ? observed.security_trust : observed.total > 0 ? observed.completed / observed.total : 0, ratio = gaugeFraction(value) ?? 0;
      const color = new THREE.Color(node.kind === "agent" ? this.nodeColor(node) : this.palette.completed);
      for (let segment = 0; segment < 48; segment++) {
        const a = Math.PI / 2 - segment / 48 * ratio * Math.PI * 2, b = Math.PI / 2 - (segment + 1) / 48 * ratio * Math.PI * 2;
        for (const [angle, radius] of [[a,25],[a,29],[b,29],[a,25],[b,29],[b,25]]) { positions[offset] = node.x + Math.cos(angle) * radius * this.layout.scale; positions[offset + 1] = this.layout.height - node.y + Math.sin(angle) * radius * this.layout.scale; positions[offset + 2] = 6.2; colors[offset] = color.r; colors[offset + 1] = color.g; colors[offset + 2] = color.b; offset += 3; }
      }
    }
    this.arcMesh.geometry.attributes.position.needsUpdate = true; this.arcMesh.geometry.attributes.color.needsUpdate = true;
  }
  moveSymbols(cursor) {
    for (const pool of Object.values(this.symbolPools)) { pool.mesh.count = 0; pool.selections = []; }
    this.symbolPositions = [];
    for (const event of this.activeSymbols.events) {
      const kind = event.animation_kind || resultKind(event), pool = this.symbolPools[kind], points = this.edgePoints(event);
      if (!pool || !points) continue;
      const age = (cursor - eventTime(event.timestamp)) / this.animationDuration; if (age < 0 || age >= 1) continue;
      const progress = symbolPosition(kind, age), index = pool.mesh.count++, size = progress.scale ?? 1;
      const x = points.a.x + (points.b.x - points.a.x) * progress.fraction, y = points.a.y + (points.b.y - points.a.y) * progress.fraction;
      matrix(pool, index, x, this.layout.height - y, size, size, kind === "rejected" ? Math.PI / 4 : 0, 9);
      pool.mesh.geometry.attributes.instanceAlpha.array[index] = progress.opacity;
      pool.selections.push({ kind: "event", event }); const point = this.project({ x, y, z: 9 });
      this.symbolPositions.push({ sequence: event.sequence, kind, x: point.x, y: point.y, opacity: progress.opacity, progress: age });
    }
    for (const pool of Object.values(this.symbolPools)) { pool.mesh.instanceMatrix.needsUpdate = true; pool.mesh.geometry.attributes.instanceAlpha.needsUpdate = true; }
  }
  drawSVG() {
    const chart = svg("svg", { class: "flow-svg", width: this.layout.width, height: this.layout.height, viewBox: `0 0 ${this.layout.width} ${this.layout.height}`, role: "img", "aria-label": "Equivalent SVG of recorded transfer flows" });
    const transform = `translate(${this.layout.width / 2 + this.panX} ${this.layout.height / 2 + this.panY}) scale(${this.zoom}) translate(${-this.layout.width / 2} ${-this.layout.height / 2})`, group = svg("g", { transform }); chart.append(group);
    // Source context and unsuccessful-only paths use the common SVG overlay,
    // including in GPU mode. They never become recorded result segments.
    this.projected.edges.forEach((edge) => this.segments(edge).forEach((segment) => { const line = svg("line", { x1: segment.a.x, y1: segment.a.y, x2: segment.b.x, y2: segment.b.y, stroke: this.palette[segment.kind], "stroke-width": this.edgeWidth(edge), class: "flow-static-edge", "data-agent-id": edge.agent_id, "data-lane-id": edge.lane_id, opacity: this.projected.agents.find((agent) => agent.id === edge.agent_id)?.state === "quarantined" ? .2 : .7 }); line.append(svg("title", {}, this.edgeDescription(edge))); line.addEventListener("mouseenter", () => this.describe({ kind: "edge", agent_id: edge.agent_id, lane_id: edge.lane_id })); line.addEventListener("click", () => this.inspectFlow({ kind: "edge", agent_id: edge.agent_id, lane_id: edge.lane_id })); group.append(line); }));
    for (const node of this.layout.nodes) {
      const observed = node.kind === "agent" ? this.projected.agents.find((agent) => agent.id === node.id) : this.projected.lanes.find((lane) => lane.id === node.id), state = observed?.state || "";
      const selection = node.kind === "sender" ? { kind: "source" } : { kind: node.kind === "receiver" ? "lane" : "agent", id: node.id };
      const element = svg("g", { class: `flow-svg-node ${state === "failed" ? "failed-node" : ""}`, "data-node-kind": node.kind, "data-node-id": node.id }); element.append(svg("circle", { cx: node.x, cy: node.y, r: node.radius, class: `node-disc ${state}`, "stroke-width": 2 * this.layout.scale }));
      element.addEventListener("mouseenter", () => this.describe(selection)); element.addEventListener("click", () => this.onSelect(selection));
      if (node.kind !== "sender") {
        const radius = node.ring_radius, thickness = 4 * this.layout.scale;
        element.append(svg("circle", { cx: node.x, cy: node.y, r: radius, class: "node-ring-base", "stroke-width": thickness }));
        const ratio = gaugeFraction(node.kind === "agent" ? observed.security_trust : observed.total > 0 ? observed.completed / observed.total : 0), circumference = 2 * Math.PI * radius;
        if (ratio !== null) {
          const arc = svg("circle", { cx: node.x, cy: node.y, r: radius, class: node.kind === "agent" ? "trust-ring" : "progress-ring", stroke: node.kind === "agent" ? this.nodeColor(node) : this.palette.completed, "stroke-width": thickness, "stroke-dasharray": `${ratio * circumference} ${circumference}`, "data-value": ratio, transform: `rotate(-90 ${node.x} ${node.y})` });
          arc.append(svg("title", {}, node.kind === "agent" ? `Security Trust ${trust(observed.security_trust)}` : `${observed.completed}/${observed.total} completed chunks`)); element.append(arc);
        }
      }
      group.append(element);
    }
    this.svgSymbolGroup = svg("g", { class: "flow-symbols", "aria-hidden": "true" }); group.append(this.svgSymbolGroup); this.svgSymbols = [];
    $("topology-stage").querySelectorAll("canvas,.flow-svg").forEach((item) => item.remove()); $("topology-stage").prepend(chart); $("topology-stage").dataset.renderer = "2d";
  }
  updateLabels() {
    if (!this.labelMap) {
      this.labelCacheBuilds++;
      this.overlay = svg("svg", { width: this.layout.width, height: this.layout.height, viewBox: `0 0 ${this.layout.width} ${this.layout.height}`, role: "group", "aria-label": "Flow nodes and keyboard evidence links" }); this.labelMap = new Map(); this.edgeLabels = new Map();
      this.sourceLayer = svg("g", { class: "flow-source-links", "aria-hidden": "true" }); this.attemptLayer = svg("g", { class: "flow-attempt-links" }); this.assignmentLayer = svg("g", { class: "flow-assignment-links" }); this.overlay.append(this.sourceLayer, this.attemptLayer, this.assignmentLayer);
      for (const node of this.layout.nodes) { const host = svg("foreignObject", { width: 160, height: 44, class: "flow-label-host" }), button = html("button", "flow-node-label"), name = html("span", "flow-node-name"), state = html("span", "flow-node-state"); button.append(name,state); button.dataset.nodeKind = node.kind; if (node.kind === "agent") button.dataset.agentId = node.id; if (node.kind === "receiver") button.dataset.laneId = node.id; const selection = node.kind === "sender" ? { kind: "source" } : { kind: node.kind === "receiver" ? "lane" : "agent", id: node.id }; button.addEventListener("focus", () => this.describe(selection)); button.addEventListener("mouseenter", () => this.describe(selection)); button.addEventListener("click", () => this.onSelect(selection)); host.append(button); this.overlay.append(host); this.labelMap.set(`${node.kind}:${node.id}`, { host, button, name, state }); }
      $("topology-node-list").replaceChildren(this.overlay);
    }
    // These faint source links explain the topology, not an audited download
    // count. Full solid lines are deliberately not animated or faded midway.
    this.sourceLayer.replaceChildren(...this.sourceConnections().map((connection) => {
      const a = this.project(connection.a), b = this.project(connection.b);
      return svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "flow-source-link", "data-agent-id": connection.agent_id });
    }));
    this.attemptLayer.replaceChildren(...this.projected.edges.filter((edge) => edge.attempt_only).map((edge) => {
      const points = this.edgePoints(edge); if (!points) return svg("g");
      const a = this.project(points.a), b = this.project(points.b), line = svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y,
        stroke: this.outline, "stroke-width": this.edgeWidth(edge) * this.zoom, "stroke-dasharray": "6 4", class: "flow-attempt-edge",
        "data-agent-id": edge.agent_id, "data-lane-id": edge.lane_id });
      const selection = { kind: "edge", agent_id: edge.agent_id, lane_id: edge.lane_id };
      line.append(svg("title", {}, this.edgeDescription(edge))); line.addEventListener("mouseenter", () => this.describe(selection)); line.addEventListener("click", () => this.inspectFlow(selection)); return line;
    }));
    this.overlay.querySelectorAll(".flow-state-icon,.flow-paused-ring").forEach((item) => item.remove());
    for (const node of this.layout.nodes) { const record = this.labelMap.get(`${node.kind}:${node.id}`), point = this.project(node), observed = node.kind === "agent" ? this.projected.agents.find((agent) => agent.id === node.id) : this.projected.lanes.find((lane) => lane.id === node.id), state = observed?.state || "";
      record.host.setAttribute("width",node.label_width); record.host.setAttribute("height",node.label_height); record.host.setAttribute("x",point.x - node.label_width / 2); record.host.setAttribute("y",point.y + (this.layout.compact ? 26 : 36 * this.layout.scale) * this.zoom);
      if (node.kind === "agent" && !this.layout.compact) { record.host.setAttribute("x", point.x + 34 * this.layout.scale * this.zoom); record.host.setAttribute("y", point.y - node.label_height / 2); }
      text(record.name,node.kind === "sender" ? "Sender" : node.kind === "receiver" && state === "failed" && observed.os ? `${short(node.id)} · ${observed.os}` : short(node.id));
      text(record.state,node.kind === "sender" ? "source" : node.kind === "receiver" ? state === "failed" ? observed.reason || "failed" : observed.os || "OS not recorded" : state === "not recorded" ? "not recorded" : state);
      record.state.className = `flow-node-state ${state}`;
      record.button.title = `${node.id}${node.kind === "agent" ? ` · Security Trust ${trust(observed.security_trust)} · Operational Reliability ${trust(observed.operational_reliability)}` : ""}${observed?.os_detail ? ` · ${observed.os_detail}` : ""}${observed?.reason ? ` · ${observed.reason}` : ""}`;
      record.button.dataset.state = state;
      if (node.kind === "agent") { record.button.dataset.agentState = state; record.button.dataset.securityTrust = String(observed.security_trust); }
      if (node.kind === "receiver") for (const key of ["total","completed","rejected","failed","pending","requeue"]) record.button.dataset[key] = String(observed[key]);
      const stateKey = `${node.kind}:${node.id}`, previousState = this.observedStates.get(stateKey);
      if (state === "verified" && previousState && previousState !== state && !this.reduced.matches) this.nodeEffects.set(stateKey, { node, started: performance.now() });
      this.observedStates.set(stateKey, state);
      if (state === "quarantined") { const icon = svg("g", { class: "flow-state-icon", transform: `translate(${point.x} ${point.y}) scale(${this.layout.scale * this.zoom})` }); icon.append(svg("circle", { r: 7 }),svg("line", { x1: -5, y1: 5, x2: 5, y2: -5 })); this.overlay.append(icon); }
      if (state === "paused") this.overlay.append(svg("circle", { class: "flow-paused-ring", cx: point.x, cy: point.y, r: 21 * this.layout.scale * this.zoom }));
    }
    this.resolveLabelCollisions();
    const present = new Set();
    for (const edge of this.projected.edges) { present.add(edge.key); let record = this.edgeLabels.get(edge.key); if (!record) { const host = svg("foreignObject", { width: 152, height: 32, class: "flow-edge-host" }), button = html("button", "flow-edge-note"); button.dataset.agentId = edge.agent_id; button.dataset.laneId = edge.lane_id; const selection = { kind: "edge", agent_id: edge.agent_id, lane_id: edge.lane_id }; button.addEventListener("focus", () => this.describe(selection)); button.addEventListener("mouseenter", () => this.describe(selection)); button.addEventListener("click", () => this.onSelect(selection)); host.append(button); this.overlay.append(host); record = {host,button};this.edgeLabels.set(edge.key,record); } const points = this.edgePoints(edge); if (!points) continue; const midpoint = this.project({ x:(points.a.x+points.b.x)/2, y:(points.a.y+points.b.y)/2 }); record.host.setAttribute("x",this.layout.compact ? (this.layout.width-152)/2 : midpoint.x-76);record.host.setAttribute("y",this.layout.compact ? 112 : midpoint.y-12);const problem=edge.rejected||edge.failed;record.button.className=`flow-edge-note ${problem ? edge.rejected ? "rejected" : "failed" : "flow-edge-access"}`;text(record.button,problem?[edge.rejected ? `${edge.rejected} rejected ${edge.rejected === 1 ? "chunk" : "chunks"}` : "",edge.failed ? `${edge.failed} failed ${edge.failed === 1 ? "upload" : "uploads"}` : ""].filter(Boolean).join(" · "):`Inspect ${short(edge.agent_id)} → ${short(edge.lane_id)}`);record.button.setAttribute("aria-label",`${record.button.textContent} · Inspect observed flow ${edge.agent_id} to ${edge.lane_id}`);record.button.title=this.edgeDescription(edge); }
    for(const [key,record] of this.edgeLabels)if(!present.has(key)){record.host.remove();this.edgeLabels.delete(key);}
    this.labelUpdates++; $("topology-stage").dataset.renderer = this.mode;
  }
  updateControls() {
    for (const id of ["topology-zoom-in", "topology-zoom-out"]) $(id).disabled = this.layout.compact === true;
    $("topology-mode-3d").setAttribute("aria-pressed",String(this.mode === "3d"));$("topology-mode-2d").setAttribute("aria-pressed",String(this.mode === "2d"));$("topology-mode-3d").disabled=this.reduced.matches;
    $("topology-play").disabled=!this.extent;text($("topology-play"),this.playing?"Pause":"Play");$("topology-play").setAttribute("aria-pressed",String(this.playing));$("topology-time").disabled=!this.extent;
    $("topology-follow").hidden=this.snapshot.mode!=="live";$("topology-follow").setAttribute("aria-pressed",String(this.follow));text($("topology-state"),this.fallback||(this.reduced.matches?"Reduced motion · counts and states update":this.snapshot.mode==="live"&&this.follow?"Latest observations":"Recorded flow"));
    text($("topology-scope"),(this.projected.at_end?"Full session · authoritative totals. ":"Recorded at cursor. ")+"Blocks replay recorded events; counters follow event timestamps.");text($("topology-motion"),this.reduced.matches?"Reduced motion · counts and states update":this.fallback||(this.mode === "3d" ? "Drag to rotate · scroll to zoom · Reset view" : "Animated 2D · drag to pan · scroll to zoom"));
  }
  edgeDescription(edge) {
    const names = { completed: ["completed chunk", "completed chunks"], rejected: ["rejected chunk", "rejected chunks"], failed: ["failed upload", "failed uploads"], timeout: ["upload timeout", "upload timeouts"], stale: ["stale result", "stale results"], unrouted: ["unrouted result", "unrouted results"] };
    const counts = kinds.filter((kind) => edge[kind] > 0).map((kind) => `${edge[kind]} ${names[kind][edge[kind] === 1 ? 0 : 1]}`);
    return `${short(edge.agent_id)} → ${short(edge.lane_id)} · ${counts.join(" · ") || "no recorded outcomes"}`;
  }
  describe(selection) { this.selection=selection;let description="Sender: source for recorded assignments.";if(selection.kind==="agent"){const agent=this.projected.agents.find((item)=>item.id===selection.id);description=`${short(agent.id)} · ${agent.state} · S ${trust(agent.security_trust)} · O ${trust(agent.operational_reliability)}${agent.reason?` · ${agent.reason}`:""}`;}else if(selection.kind==="lane"){const lane=this.projected.lanes.find((item)=>item.id===selection.id);description=`${short(lane.id)} · ${lane.os||"OS not recorded"} · ${lane.state} · ${lane.completed}/${lane.total} completed${lane.reason?` · ${lane.reason}`:""}`;}else if(selection.kind==="edge"){const edge=this.projected.edges.find((item)=>item.agent_id===selection.agent_id&&item.lane_id===selection.lane_id);if(edge)description=this.edgeDescription(edge);}else if(selection.kind==="event"){const event=selection.event;description=`${event.animation_count > 1 ? `Batch of ${event.animation_count} recorded ${event.animation_kind} events · representative: ` : ""}${time(eventTime(event.timestamp))} · ${short(event.agent_id)} → ${short(event.lane_id)} · chunk ${event.chunk_index ?? "not recorded"} · ${event.status||event.type}${event.reason?` · ${event.reason}`:""}`;}text($("topology-detail"),description);$("topology-tooltip").hidden=false; }
  pick(event,inspect) {const bounds=this.renderer.domElement.getBoundingClientRect();this.pointer.set((event.clientX-bounds.left)/bounds.width*2-1,-(event.clientY-bounds.top)/bounds.height*2+1);this.raycaster.setFromCamera(this.pointer,this.camera);const meshPools=Object.values(this.pools).filter((pool)=>pool.selections.length);const hit=this.raycaster.intersectObjects(meshPools.map((pool)=>pool.mesh),false)[0];if(!hit||hit.instanceId===undefined)return;const pool=meshPools.find((pool)=>pool.mesh===hit.object),selection=pool?.selections[hit.instanceId];if(selection){this.describe(selection);if(inspect)this.inspectFlow(selection);}}
  renderedGauges() {
    if (!this.layout || !this.projected) return [];
    const nodes = this.layout.nodes.filter((node) => node.kind !== "sender");
    if (this.renderer && this.arcMesh) {
      const positions = this.arcMesh.geometry.attributes.position.array, colors = this.arcMesh.geometry.attributes.color.array;
      const track = this.pools.ringbase, trackGeometry = track.mesh.geometry.parameters, worldScale = this.pivot?.scale.x ?? this.world.scale.x;
      return nodes.map((node, index) => {
        const start = index * 48 * 18, centerY = this.layout.height - node.y;
        let angle = 0;
        for (let segment = 0; segment < 48; segment++) {
          const offset = start + segment * 18;
          const a = Math.atan2(positions[offset + 1] - centerY, positions[offset] - node.x);
          const b = Math.atan2(positions[offset + 16] - centerY, positions[offset + 15] - node.x);
          angle += Math.atan2(Math.sin(a - b), Math.cos(a - b));
        }
        const inner = Math.hypot(positions[start] - node.x, positions[start + 1] - centerY);
        const outer = Math.hypot(positions[start + 3] - node.x, positions[start + 4] - centerY);
        const matrixOffset = index * 16, matrixData = track.mesh.instanceMatrix.array;
        const trackScale = Math.hypot(matrixData[matrixOffset + 4], matrixData[matrixOffset + 5]) * worldScale;
        const nodeIndex = this.layout.nodes.indexOf(node), nodeData = this.pools.nodes.mesh.instanceMatrix.array;
        const nodeScale = Math.hypot(nodeData[nodeIndex * 16], nodeData[nodeIndex * 16 + 1]) * worldScale;
        return { id: node.id, kind: node.kind, renderer: "3d", arc_angle: angle, arc_fraction: angle / (Math.PI * 2),
          track_angle: trackGeometry.thetaLength, radius: (inner + outer) / 2 * worldScale,
          width: (outer - inner) * worldScale, track_width: (trackGeometry.outerRadius - trackGeometry.innerRadius) * trackScale,
          node_radius: this.pools.nodes.mesh.geometry.parameters.radius * nodeScale,
          arc_color: `#${new THREE.Color().fromArray(colors, start).getHexString()}`,
          track_color: `#${track.mesh.material.color.getHexString()}` };
      });
    }
    const elements = [...$("topology-stage").querySelectorAll(".flow-svg-node")];
    return nodes.map((node) => {
      const element = elements.find((item) => item.dataset.nodeId === node.id && item.dataset.nodeKind === node.kind);
      const track = element?.querySelector(".node-ring-base"), arc = element?.querySelector(".trust-ring,.progress-ring");
      if (!track) return { id: node.id, kind: node.kind, renderer: "not rendered" };
      const radius = Number(track.getAttribute("r")), transform = track.getScreenCTM(), scale = transform ? Math.hypot(transform.a, transform.b) : 1;
      const dash = arc ? Number(arc.getAttribute("stroke-dasharray").split(/\s+/)[0]) : 0, angle = dash / (radius * Math.PI * 2) * Math.PI * 2;
      return { id: node.id, kind: node.kind, renderer: "2d", arc_angle: angle, arc_fraction: angle / (Math.PI * 2), track_angle: Math.PI * 2,
        radius: radius * scale, width: parseFloat(getComputedStyle(arc || track).strokeWidth) * scale,
        track_width: parseFloat(getComputedStyle(track).strokeWidth) * scale,
        node_radius: Number(element.querySelector(".node-disc").getAttribute("r")) * scale,
        arc_color: arc ? getComputedStyle(arc).stroke : "none", track_color: getComputedStyle(track).stroke };
    });
  }
  renderedEdges() {
    const attempts = [...(this.attemptLayer?.querySelectorAll(".flow-attempt-edge") || [])].map((element) => {
      const transform = element.getScreenCTM(), scale = transform ? Math.hypot(transform.a, transform.b) : 1;
      return { agent_id: element.dataset.agentId, lane_id: element.dataset.laneId, category: "attempt_only", dashed: true,
        width: parseFloat(getComputedStyle(element).strokeWidth) * scale };
    });
    if (this.renderer) return [...kinds.flatMap((kind) => [false, true].flatMap((dim) => {
      const pool = this.pools[`edge-${dim ? "dim-" : ""}${kind}`];
      return pool ? pool.selections.map((selection, index) => { const values = pool.mesh.instanceMatrix.array, offset = index * 16;
        return { agent_id: selection.agent_id, lane_id: selection.lane_id, category: kind,
          width: Math.hypot(values[offset + 4], values[offset + 5]) * (this.pivot?.scale.x ?? this.world.scale.x) }; }) : [];
    })), ...attempts];
    return [...$("topology-stage").querySelectorAll(".flow-static-edge")].map((element) => {
      const transform = element.getScreenCTM(), scale = transform ? Math.hypot(transform.a, transform.b) : 1;
      return { agent_id: element.dataset.agentId, lane_id: element.dataset.laneId,
        width: parseFloat(getComputedStyle(element).strokeWidth) * scale };
    }).concat(attempts);
  }
  disposeGPU(){if(!this.renderer)return;const renderer=this.renderer;this.renderer=null;renderer.domElement.removeEventListener("webglcontextlost",this.contextLost);this.clearWorld();renderer.dispose();renderer.forceContextLoss();renderer.domElement.remove();this.scene=null;this.world=null;this.pivot=null;this.canvasWidth=null;this.shaderWarmup=null;}
  renderedNodeColors() {
    if (!this.layout) return [];
    if (this.renderer && this.pools.outlines.mesh.instanceColor) return this.layout.nodes.map((node, index) => ({
      id: node.id, kind: node.kind,
      color: `#${new THREE.Color().fromArray(this.pools.outlines.mesh.instanceColor.array, index * 3).getHexString()}` }));
    return [...$("topology-stage").querySelectorAll(".flow-svg-node")].map((element) => ({
      id: element.dataset.nodeId, kind: element.dataset.nodeKind,
      color: getComputedStyle(element.querySelector(".node-disc")).stroke }));
  }
  metrics(){const span=this.frames.length>1?this.frames.at(-1)-this.frames[0]:0,intervals=this.frames.slice(1).map((value,index)=>value-this.frames[index]);return {renderer:this.mode,symbol_colors:Object.fromEntries(animationKinds.map((kind)=>[kind,this.renderer?`#${this.symbolPools[kind].mesh.material.uniforms.color.value.getHexString()}`:this.symbolColor(kind)])),rendered_nodes:this.renderedNodeColors(),camera_type:"orthographic",rotation_enabled:this.mode === "3d",three_revision:THREE.REVISION,reduced_motion:this.reduced.matches,animation_active:!!this.frame,playing:this.playing,replay_speed:this.speed,cursor:this.projected?.cursor??null,authoritative_at_end:this.projected?.at_end??false,camera_zoom:this.zoom,pan_x:this.panX,pan_y:this.panY,rotation_x:this.mode === "3d" ? this.rotationX : 0,rotation_y:this.mode === "3d" ? this.rotationY : 0,semantic_colors:semanticPalette(),frame_samples:this.frames.length,frame_intervals_ms:intervals,frame_interval_p95_ms:percentile(intervals,.95),frame_interval_p99_ms:percentile(intervals,.99),observed_fps:span>0?(this.frames.length-1)*1000/span:0,render_mean_ms:this.renderTimes.length?this.renderTimes.reduce((a,b)=>a+b,0)/this.renderTimes.length:0,render_p95_ms:percentile(this.renderTimes,.95),render_max_ms:this.renderTimes.length?Math.max(...this.renderTimes):0,frame_cpu_p95_ms:percentile(this.frameCosts,.95),frame_cpu_p99_ms:percentile(this.frameCosts,.99),gpu_geometries:this.renderer?.info.memory.geometries??0,gpu_textures:this.renderer?.info.memory.textures??0,draw_calls:this.renderer?.info.render.calls??0,heap_bytes:performance.memory?.usedJSHeapSize??null,render_width:this.canvasWidth??this.layout?.width??0,render_height:this.canvasHeight??this.layout?.height??0,pixel_ratio:1,projection_count:this.projectionCount,scene_rebuilds:this.sceneRebuilds,layout_builds:this.layoutBuilds,label_cache_builds:this.labelCacheBuilds,label_updates:this.labelUpdates,layout:this.layout?{...this.layout,nodes:this.layout.nodes.map((node)=>({...node,screen_x:this.project(node).x,screen_y:this.project(node).y,screen_radius:node.ring_radius*this.zoom}))}:null,edges:this.projected?.edges.map((edge)=>({...edge,display_width:this.layout?this.edgeWidth(edge):edge.width}))??[],gauges:this.layout?this.layout.nodes.filter((node)=>node.kind!=="sender").map((node)=>{const observed=node.kind==="agent"?this.projected.agents.find((agent)=>agent.id===node.id):this.projected.lanes.find((lane)=>lane.id===node.id);return {kind:node.kind,id:node.id,fraction:gaugeFraction(node.kind==="agent"?observed.security_trust:observed.total>0?observed.completed/observed.total:0),radius:node.ring_radius,thickness:4*this.layout.scale,color:node.kind==="agent"?this.nodeColor(node):this.palette.completed,track:this.ringTrack};}):[],source_edges:this.sourceLayer?.childElementCount??0,source_edge_semantics:"structural context, not result evidence",rendered_gauges:this.renderedGauges(),rendered_edges:this.renderedEdges(),lanes:this.projected?.lanes.map(({id,state,completed,rejected,failed,pending,requeue,total})=>({id,state,completed,rejected,failed,pending,requeue,total}))??[],agents:this.projected?.agents.map(({id,state,security_trust,operational_reliability})=>({id,state,security_trust,operational_reliability}))??[],symbols_shown:this.activeSymbols.shown,symbols_total:this.activeSymbols.total,symbols_represented:this.activeSymbols.represented??this.activeSymbols.total,data_animation_active:!this.reduced.matches&&this.visible&&(this.playing||this.snapshot?.mode==="live"&&this.follow),symbol_positions:this.symbolPositions||[],animation_kinds:[...new Set((this.symbolPositions||[]).map((item)=>item.kind))],assignment_symbols:(this.symbolPositions||[]).filter((item)=>item.kind==="assignment").length,fallback_reason:this.fallback||"",fallback_threshold_ms:50,fallback_sustained_frames:12,fallback_samples:this.fallbackSamples,bad_frame_streak:this.badFrameStreak};}
  moveSVGSymbols(cursor) {
    if (!this.svgSymbolGroup) return;
    this.symbolPositions = [];
    for (let index = 0; index < this.activeSymbols.events.length; index++) {
      const event = this.activeSymbols.events[index], points = this.edgePoints(event), kind = event.animation_kind || resultKind(event);
      if (!points || !kind) continue;
      const age = (cursor - eventTime(event.timestamp)) / this.animationDuration;
      if (age < 0 || age >= 1) continue;
      let node = this.svgSymbols[index];
      if (!node) { node = svg("rect", { width: 6, height: 6, rx: 1, class: "flow-block-symbol" }); node.addEventListener("mouseenter", () => this.describe({ kind: "event", event: node.observedEvent })); node.addEventListener("click", () => this.onSelect({ kind: "event", event: node.observedEvent })); this.svgSymbolGroup.append(node); this.svgSymbols[index] = node; }
      const value = symbolPosition(kind, age), x = points.a.x + (points.b.x - points.a.x) * value.fraction, y = points.a.y + (points.b.y - points.a.y) * value.fraction;
      node.observedEvent = event; node.hidden = false; node.removeAttribute("display"); node.dataset.kind = kind; node.dataset.sequence = String(event.sequence);
      node.setAttribute("x", x - 3); node.setAttribute("y", y - 3); node.setAttribute("opacity", value.opacity);
      node.setAttribute("fill", kind === "assignment" ? this.surface : this.symbolColor(kind)); node.setAttribute("stroke", this.symbolColor(kind));
      const size = value.scale ?? 1; node.setAttribute("transform", `translate(${x} ${y}) rotate(${kind === "rejected" ? 45 : 0}) scale(${size}) translate(${-x} ${-y})`);
      const point = this.project({ x, y }); this.symbolPositions.push({ sequence: event.sequence, kind, x: point.x, y: point.y, opacity: value.opacity, progress: age });
    }
    for (let index = this.activeSymbols.events.length; index < this.svgSymbols.length; index++) this.svgSymbols[index].setAttribute("display", "none");
  }
  resolveLabelCollisions() {
    const rows = [...this.labelMap.values()].map((record) => ({ record, x: Number(record.host.getAttribute("x")), y: Number(record.host.getAttribute("y")), w: Number(record.host.getAttribute("width")), h: Number(record.host.getAttribute("height")) }));
    rows.sort((a,b) => a.y - b.y || a.x - b.x);
    const placed = [], gap = this.layout.compact ? 2 : 5;
    for (const row of rows) {
      row.x = Math.max(2, Math.min(this.layout.width - row.w - 2, row.x)); row.y = Math.max(2, Math.min(this.layout.height - row.h - 2, row.y));
      for (let pass = 0; pass < 12; pass++) {
        const hit = placed.find((other) => row.x < other.x + other.w + gap && row.x + row.w + gap > other.x && row.y < other.y + other.h + gap && row.y + row.h + gap > other.y);
        if (!hit) break;
        const below = hit.y + hit.h + gap;
        row.y = below + row.h < this.layout.height ? below : Math.max(2, hit.y - row.h - gap);
      }
      row.record.host.setAttribute("x", row.x); row.record.host.setAttribute("y", row.y); placed.push(row);
    }
  }
  animateNodeColors(timestamp) {
    const pool = this.pools.outlines; if (!pool) return;
    let changed = false;
    this.layout.nodes.forEach((node,index) => {
      const key = `${node.kind}:${node.id}`, target = this.nodeColor(node); let record = this.visualColors.get(key);
      if (!record) { record = { color: new THREE.Color(target), target, time: timestamp }; this.visualColors.set(key, record); }
      if (record.target !== target) { record.from = record.color.clone(); record.target = target; record.time = timestamp; }
      if (record.from) { const progress = this.reduced.matches ? 1 : Math.min(1, (timestamp - record.time) / 240); record.color.copy(record.from).lerp(new THREE.Color(target), progress); if (progress === 1) record.from = null; }
      pool.mesh.setColorAt(index, record.color); this.pools.nodes.mesh.setColorAt(index, new THREE.Color(this.surface).lerp(record.color, .22)); changed = true;
    });
    if (changed && pool.mesh.instanceColor) pool.mesh.instanceColor.needsUpdate = true;
    if (changed && this.pools.nodes.mesh.instanceColor) this.pools.nodes.mesh.instanceColor.needsUpdate = true;
  }
  updateEffects(timestamp) {
    this.overlay?.querySelectorAll(".flow-verified-pulse").forEach((node) => node.remove());
    for (const [key, effect] of this.nodeEffects) {
      const progress = (timestamp - effect.started) / 650;
      if (progress >= 1 || this.reduced.matches) { this.nodeEffects.delete(key); continue; }
      const point = this.project(effect.node), circle = svg("circle", { class: "flow-verified-pulse", cx: point.x, cy: point.y, r: (30 + 9 * progress) * this.layout.scale, opacity: 1 - progress, fill: "none", stroke: this.palette.completed, "stroke-width": 2 });
      this.overlay?.append(circle);
    }
  }
  monitorFrame(interval) {
    // A sustained half-second-or-longer rendering problem, not one incidental
    // long task, triggers equivalent 2D. Hidden views are never sampled.
    this.fallbackSamples++;
    this.badFrameStreak = interval > 50 ? this.badFrameStreak + 1 : 0;
    if (this.fallbackSamples >= 24 && this.badFrameStreak >= 12) {
      this.mode = "2d"; this.fallback = "Sustained low frame rate · animated 2D"; this.disposeGPU(); this.dirty = true;
    }
  }

  updateAssignmentPaths() {
    if (!this.assignmentLayer) return;
    const pending = new Map();
    for (const event of this.activeSymbols.events) {
      if (event.animation_kind !== "assignment") continue;
      if (this.projected.edges.some((edge) => edge.agent_id === event.agent_id && edge.lane_id === event.lane_id)) continue;
      pending.set(`${event.agent_id}\0${event.lane_id}`, event);
    }
    const key = JSON.stringify([[...pending.keys()], this.zoom, this.panX, this.panY, this.rotationX, this.rotationY]);
    if (key === this.assignmentPathKey) return;
    this.assignmentPathKey = key;
    this.assignmentLayer.replaceChildren(...[...pending.values()].map((event) => {
      const points = this.edgePoints(event); if (!points) return svg("g");
      const a = this.project(points.a), b = this.project(points.b), line = svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "flow-assignment-path", "stroke-dasharray": "4 5", "data-agent-id": event.agent_id, "data-lane-id": event.lane_id });
      line.append(svg("title", {}, `${event.agent_id} → ${event.lane_id} · recorded assignment`));
      line.addEventListener("mouseenter", () => this.describe({ kind: "event", event })); line.addEventListener("click", () => this.onSelect({ kind: "event", event })); return line;
    }));
  }

}
