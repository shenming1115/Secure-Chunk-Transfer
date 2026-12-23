package consoleui

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestSessionTopologyAssetsUseFixedEmbeddedRoutes(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/session-topology-model.js", "text/javascript"},
		{"/session-view-model.js", "text/javascript"},
		{"/session-topology.js", "text/javascript"},
		{"/session-topology.css", "text/css"},
		{"/session-icon.svg", "image/svg+xml"},
		{"/vendor/three/three.module.js", "text/javascript"},
		{"/vendor/three/three.core.js", "text/javascript"},
		{"/vendor/three/LICENSE", "text/plain"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := httptest.NewRecorder()
				SessionHandler().ServeHTTP(w, httptest.NewRequest(method, tc.path, nil))
				if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), tc.kind) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
					t.Fatalf("embedded route status=%d headers=%v", w.Code, w.Header())
				}
				if method == http.MethodGet && w.Body.Len() == 0 {
					t.Fatal("empty embedded module")
				}
				if method == http.MethodHead && w.Body.Len() != 0 {
					t.Fatal("HEAD returned module body")
				}
			}
		})
	}
	for _, path := range []string{"/vendor/three/", "/vendor/three/package.json", "/vendor/three/../../../session.go", "/THIRD_PARTY.md", "/vendor/three/SHA256SUMS", "/scripts/vendor/axe-core/axe.min.js"} {
		w := httptest.NewRecorder()
		SessionHandler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Fatalf("unlisted route %s status=%d", path, w.Code)
		}
	}
}

func TestSessionRoundFourNeutralTypeAndContrast(t *testing.T) {
	data, err := sessionAssets.ReadFile("assets/session.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(data)
	for _, token := range []string{"--text-xs:12px", "--text-sm:13px", "--text-md:15px", "--text-lg:20px", "--text-xl:28px", "font-variant-numeric:tabular-nums", "--space-1:4px", "--space-2:8px", "--space-3:12px", "--space-4:16px", "--space-6:24px", "--space-8:32px", "--space-12:48px"} {
		if !strings.Contains(css, token) {
			t.Fatalf("missing design token %q", token)
		}
	}
	for _, name := range []string{"session.css", "session-topology.css"} {
		style, err := sessionAssets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"linear-gradient(", "radial-gradient(", "backdrop-filter:", "text-shadow:"} {
			if strings.Contains(string(style), forbidden) {
				t.Fatalf("prohibited decoration %q in %s", forbidden, name)
			}
		}
	}
	for _, selector := range []string{":root{", "html[data-theme=dark]{"} {
		start := strings.Index(css, selector)
		if start < 0 {
			t.Fatalf("missing theme %s", selector)
		}
		block := css[start+len(selector):]
		end := strings.IndexByte(block, '}')
		if end < 0 {
			t.Fatal("unclosed design tokens")
		}
		tokens := map[string]string{}
		for _, part := range strings.Split(block[:end], ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(part), ":")
			if ok {
				tokens[key] = strings.TrimSpace(value)
			}
		}
		for _, key := range []string{"--ink", "--muted", "--accent", "--status-completed", "--status-rejected", "--status-failed", "--status-timeout", "--status-quarantined"} {
			for _, surface := range []string{"--bg", "--surface", "--surface-secondary", "--accent-surface"} {
				ratio := roundFourContrast(t, tokens[key], tokens[surface])
				if ratio < 4.5 {
					t.Fatalf("%s %s/%s contrast %.3f below AA4.5", selector, key, surface, ratio)
				}
			}
		}
		background := tokens["--bg"]
		r, g, b := roundFourRGB(t, background)
		if math.Max(r, math.Max(g, b))-math.Min(r, math.Min(g, b)) > 8.0/255.0 {
			t.Fatalf("main theme background must be neutral: %s", background)
		}
	}
}

func roundFourRGB(t *testing.T, value string) (float64, float64, float64) {
	t.Helper()
	if len(value) == 4 && value[0] == '#' {
		value = "#" + strings.Repeat(value[1:2], 2) + strings.Repeat(value[2:3], 2) + strings.Repeat(value[3:4], 2)
	}
	if len(value) != 7 || value[0] != '#' {
		t.Fatalf("expected explicit reviewed color, got %q", value)
	}
	n, err := strconv.ParseUint(value[1:], 16, 24)
	if err != nil {
		t.Fatal(err)
	}
	return float64((n>>16)&255) / 255, float64((n>>8)&255) / 255, float64(n&255) / 255
}
func roundFourContrast(t *testing.T, a, b string) float64 {
	t.Helper()
	luminance := func(value string) float64 {
		r, g, b := roundFourRGB(t, value)
		linear := func(x float64) float64 {
			if x <= .04045 {
				return x / 12.92
			}
			return math.Pow((x+.055)/1.055, 2.4)
		}
		return .2126*linear(r) + .7152*linear(g) + .0722*linear(b)
	}
	x, y := luminance(a), luminance(b)
	return (math.Max(x, y) + .05) / (math.Min(x, y) + .05)
}
