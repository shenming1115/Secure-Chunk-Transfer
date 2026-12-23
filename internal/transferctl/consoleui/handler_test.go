package consoleui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedAssetsAreServedLocally(t *testing.T) {
	handler := Handler()
	for _, test := range []struct {
		path, contentType, marker string
	}{
		{"/", "text/html; charset=utf-8", "传输任务控制台"},
		{"/assets/styles.css", "text/css; charset=utf-8", "@media"},
		{"/assets/app.js", "text/javascript; charset=utf-8", "/api/session"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType {
				t.Fatalf("asset response = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			if !strings.Contains(response.Body.String(), test.marker) {
				t.Fatal("embedded asset is missing its expected content")
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("console assets do not declare cache and content-type boundaries")
			}
		})
	}
}

func TestHeadDoesNotSendDocumentBody(t *testing.T) {
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/", nil))
	if response.Code != http.StatusOK || response.Body.Len() != 0 || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("HEAD returned %d and %d body bytes", response.Code, response.Body.Len())
	}
}

func TestStaticHandlerDoesNotConsumeAPIOrUnknownPaths(t *testing.T) {
	for _, path := range []string{"/api/status", "/api/control", "/assets/../index.html", "/assets/missing.js", "/unknown"} {
		response := httptest.NewRecorder()
		Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("unknown path %q returned %d", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatal("static handler accepted a mutation request")
	}
}

func TestDocumentUsesEmbeddedResourcesAndPrivateTokenInput(t *testing.T) {
	data, err := assets.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	document := string(data)
	if !strings.Contains(document, `src="/assets/app.js"`) || !strings.Contains(document, `href="/assets/styles.css"`) || !strings.Contains(document, `type="password"`) {
		t.Fatal("document is missing local resources or protected token input")
	}
	if !strings.Contains(document, `<form id="login-form" method="post" action="/api/session">`) {
		t.Fatal("login form could place a credential in the URL if JavaScript fails")
	}
	if strings.Contains(document, "https://") || strings.Contains(document, "http://") || strings.Contains(document, "<script>") {
		t.Fatal("document introduces an external resource or inline executable script")
	}
}
