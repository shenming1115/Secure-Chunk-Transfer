package consoleui

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionAssetsAreEmbeddedAndReadOnly(t *testing.T) {
	for _, test := range []struct{ path, contentType, marker string }{
		{"/", "text/html; charset=utf-8", "Overview"},
		{"/session.css", "text/css; charset=utf-8", "@media"},
		{"/session.js", "text/javascript; charset=utf-8", "/api/status"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			SessionHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType || !strings.Contains(response.Body.String(), test.marker) {
				t.Fatalf("invalid session asset response: %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("missing private asset headers")
			}
			response = httptest.NewRecorder()
			SessionHandler().ServeHTTP(response, httptest.NewRequest(http.MethodHead, test.path, nil))
			if response.Code != http.StatusOK || response.Body.Len() != 0 {
				t.Fatal("HEAD sent a document body")
			}
		})
	}
	for _, path := range []string{"/api/control", "/api/status", "/session.html", "/assets/session.js", "/assets/../session.js", "/unknown"} {
		response := httptest.NewRecorder()
		SessionHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("unexpected static path %q served", path)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		response := httptest.NewRecorder()
		SessionHandler().ServeHTTP(response, httptest.NewRequest(method, "/", nil))
		if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("static handler accepted %s", method)
		}
	}
}

func TestSessionDocumentHasNoExternalResourcesOrControlInterface(t *testing.T) {
	document, err := sessionAssets.ReadFile("assets/session.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(document)
	for _, required := range []string{`src="/session.js"`, `href="/session.css"`, `type="password"`, `<form id="login-form" method="post" action="/api/session">`, `id="integrity-banner"`, `id="timeline-chart"`, `id="agent-list"`, `id="event-list"`} {
		if !strings.Contains(text, required) {
			t.Fatalf("missing session document boundary %q", required)
		}
	}
	for _, forbidden := range []string{"https://", "http://", "<script>", "onclick=", "style=", "/api/control", "cdn."} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("document contains forbidden resource or control %q", forbidden)
		}
	}
	script, err := sessionAssets.ReadFile("assets/session.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "sessionStorage", "eval(", "/api/control", "console.log", "navigator.sendBeacon"} {
		if strings.Contains(string(script), forbidden) {
			t.Fatalf("viewer introduces unsafe rendering, persistence or control: %q", forbidden)
		}
	}
	if strings.Count(string(script), `method: "POST"`) != 2 || !strings.Contains(string(script), `request("/api/logout"`) || !strings.Contains(string(script), `request("/api/session"`) {
		t.Fatal("only login and logout may issue POST requests")
	}
}

// Round four replaces the visual language. Keep the earlier English, accurate
// counts, OS fallback, reason fallback and full-height navigation guarantees.
func TestSessionDefaultLanguageAndRoundTwoDisplayBoundaries(t *testing.T) {
	document, err := sessionAssets.ReadFile("assets/session.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := sessionAssets.ReadFile("assets/session.js")
	if err != nil {
		t.Fatal(err)
	}
	helpers, err := sessionAssets.ReadFile("assets/session-view-model.js")
	if err != nil {
		t.Fatal(err)
	}
	style, err := sessionAssets.ReadFile("assets/session.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{`<html lang="en"`, `>Overview<`, `>Timeline<`, `>Agents<`, `>Events<`, `id="diagnostic-summary"`, `id="diagnostic-rule-list"`, `class="sidebar-content"`, `id="nav-toggle"`, `id="integrity-toggle"`, `id="integrity-panel"`} {
		if !strings.Contains(string(document), required) {
			t.Fatalf("missing English/inspection document boundary %q", required)
		}
	}
	for _, text := range [][]byte{document, script, helpers} {
		for _, character := range string(text) {
			if character >= 0x3400 && character <= 0x9fff {
				t.Fatal("default viewer contains untranslated visible Chinese")
			}
		}
	}
	for _, required := range []string{`rules evaluated,`, `"none triggered"`, `data.diagnostic_rules`, `lane.os_detail`, `["linux", "windows"].includes(lane.os)`, `known ? lane.os : "not recorded"`, `if (!known) { text(os, "not recorded"); return; }`, `"data-count"`, `"data-category"`, `Object.entries(bucket.counts || {})`} {
		if !strings.Contains(string(script), required) {
			t.Fatalf("missing exact-count or English fallback boundary %q", required)
		}
	}
	if !strings.Contains(string(helpers), `value === "unknown" ? "not recorded"`) {
		t.Fatal("missing reason fallback without fabricated unknown reason")
	}
	for _, required := range []string{`.sidebar{position:fixed;`, `top:56px;bottom:0;`, `--nav-width:176px`, `.sidebar-content{`, `height:100%`, `:focus-visible`} {
		if !strings.Contains(string(style), required) {
			t.Fatalf("missing viewport navigation/focus boundary %q", required)
		}
	}
}

func TestSessionTopologyAssetsAndVendorPins(t *testing.T) {
	for _, test := range []struct{ path, contentType, marker string }{
		{"/session-topology.js", "text/javascript; charset=utf-8", "SessionTopology"},
		{"/session-topology-model.js", "text/javascript; charset=utf-8", "topologyState"},
		{"/session-topology.css", "text/css; charset=utf-8", "prefers-reduced-motion"},
		{"/vendor/three/three.module.js", "text/javascript; charset=utf-8", "WebGLRenderer"},
		{"/vendor/three/three.core.js", "text/javascript; charset=utf-8", "InstancedMesh"},
		{"/vendor/three/LICENSE", "text/plain; charset=utf-8", "MIT License"},
	} {
		response := httptest.NewRecorder()
		SessionHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType || !strings.Contains(response.Body.String(), test.marker) {
			t.Fatalf("topology asset unavailable: %s", test.path)
		}
	}
	for name, want := range map[string]string{
		"three.module.js": "9052042d676cb0fdc1ddfefe193053f34b7ac0513a616fdac4535d49987812ea",
		"three.core.js":   "9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6",
		"LICENSE":         "8b378ebe60e2fe500158cb0ac71cb5e8b7d92953c2abcc63a0eb90499653b5bc",
	} {
		data, err := sessionAssets.ReadFile("assets/vendor/three/" + name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			t.Fatalf("unreviewed upstream vendor bytes: %s", name)
		}
	}
	for _, path := range []string{"/vendor/", "/vendor/three/", "/vendor/three/package.json", "/vendor/three/SHA256SUMS", "/vendor/three/../session.js", "/session-topology-model.js/extra"} {
		response := httptest.NewRecorder()
		SessionHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("unexpected vendor/static path served: %s", path)
		}
	}
	for _, name := range []string{"session-topology.js", "session-topology-model.js"} {
		data, err := sessionAssets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "localStorage", "sessionStorage", "/api/control", "fetch(", "new Worker", "navigator.sendBeacon"} {
			if strings.Contains(string(data), forbidden) {
				t.Fatalf("topology introduces network/control/unsafe rendering %q in %s", forbidden, name)
			}
		}
	}
}

func TestSessionTopologyPresentationKeepsReadOnlyAndExactEvidenceCopy(t *testing.T) {
	document, err := sessionAssets.ReadFile("assets/session.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{`type="module" src="/session.js"`, `href="/session-topology.css"`, `id="topology-panel"`, `id="topology-mode-3d"`, `id="topology-mode-2d"`, `id="theme-choice"`, `id="presentation-button"`, `id="topology-time"`, `value="1">1×`, `value="4">4×`, `value="16">16×`, `id="summary-strip"`, `id="event-scroll"`, `id="event-json"`, `id="shortcuts-dialog"`} {
		if !strings.Contains(string(document), required) {
			t.Fatalf("missing read-only flow/inspection boundary %q", required)
		}
	}
	for _, forbidden := range []string{`class="summary-grid"`, `class="lane-grid"`, `class="eyebrow"`, `class="topology-summary"`} {
		if strings.Contains(string(document), forbidden) {
			t.Fatalf("duplicate or decorative summary returned: %q", forbidden)
		}
	}
	script, err := sessionAssets.ReadFile("assets/session.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "Chain verified · MAC not checked") || !strings.Contains(string(script), "not checked — no secret supplied") {
		t.Fatal("missing clear unverified-MAC statement")
	}
	if !strings.Contains(string(script), "sanitized-event-projection") {
		t.Fatal("event JSON must identify the actual redacted API projection")
	}
}

func TestSessionSemanticPaletteSharedAcrossViews(t *testing.T) {
	css, err := sessionAssets.ReadFile("assets/session.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"--status-completed:", "--status-rejected:", "--status-failed:", "--status-timeout:", "--status-stale:", "--status-quarantined:", "--status-deprioritized:", "--status-paused:"} {
		if strings.Count(string(css), token) != 2 {
			t.Fatalf("semantic palette must have exactly a light/dark definition: %s", token)
		}
	}
	topology, err := sessionAssets.ReadFile("assets/session-topology.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(topology), "getComputedStyle") || !strings.Contains(string(topology), "--status-") {
		t.Fatal("flow does not read the common semantic CSS palette")
	}
	for _, name := range []string{"session.js", "session-topology.js"} {
		data, err := sessionAssets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, duplicate := range []string{"#31bf97", "#f46a82", "#ef638a", "0x31bf97", "0xef638a"} {
			if strings.Contains(string(data), duplicate) {
				t.Fatalf("view duplicates obsolete semantic palette: %s", name)
			}
		}
	}
	for _, rule := range []string{".completed-bar", ".outcome-marker.rejected", ".outcome-marker.failed", ".state-pill.quarantined", "--status-completed)", "--status-rejected)", "--status-timeout)"} {
		if !strings.Contains(string(css), rule) {
			t.Fatalf("missing shared plotted state %q", rule)
		}
	}
}

func TestSessionTopologySVGLabelBudgetAndDarkAttemptInk(t *testing.T) {
	script, err := sessionAssets.ReadFile("assets/session-topology.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"OrthographicCamera", "InstancedMesh", "createFlowProjector", "projectFlowLayout"} {
		if !strings.Contains(string(script), required) {
			t.Fatalf("missing fixed indexed flow boundary %q", required)
		}
	}
	for _, forbidden := range []string{"PerspectiveCamera", "OrbitControls", "MeshStandardMaterial"} {
		if strings.Contains(string(script), forbidden) {
			t.Fatalf("decorative/free camera renderer returned: %s", forbidden)
		}
	}
	css, err := sessionAssets.ReadFile("assets/session.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"completed", "rejected", "failed"} {
		if !strings.Contains(string(css), ".attempt-row[data-status="+state+"] strong{color:var(--status-"+state+")") {
			t.Fatalf("attempt state must inherit the shared light/dark semantic token: %s", state)
		}
	}
}
