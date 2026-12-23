package consoleui

import (
	"embed"
	"net/http"
)

// sessionAssets is deliberately separate from the batch console. The session
// viewer has no control interface, runtime configuration, or external assets.
//
//go:embed assets/session.html assets/session.js assets/session.css
//go:embed assets/session-view-model.js
//go:embed assets/session-topology-model.js assets/session-topology.js assets/session-topology.css
//go:embed assets/session-icon.svg
//go:embed assets/vendor/three/three.module.js assets/vendor/three/three.core.js assets/vendor/three/LICENSE
var sessionAssets embed.FS

// SessionHandler serves the local, read-only session document and its assets.
// Authentication and the restrictive CSP are supplied by the console handler.
func SessionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var name, contentType string
		switch r.URL.Path {
		case "/":
			name, contentType = "assets/session.html", "text/html; charset=utf-8"
		case "/session.js":
			name, contentType = "assets/session.js", "text/javascript; charset=utf-8"
		case "/session-view-model.js":
			name, contentType = "assets/session-view-model.js", "text/javascript; charset=utf-8"
		case "/session.css":
			name, contentType = "assets/session.css", "text/css; charset=utf-8"
		case "/session-topology-model.js":
			name, contentType = "assets/session-topology-model.js", "text/javascript; charset=utf-8"
		case "/session-topology.js":
			name, contentType = "assets/session-topology.js", "text/javascript; charset=utf-8"
		case "/session-topology.css":
			name, contentType = "assets/session-topology.css", "text/css; charset=utf-8"
		case "/session-icon.svg":
			name, contentType = "assets/session-icon.svg", "image/svg+xml; charset=utf-8"
		case "/vendor/three/three.module.js":
			name, contentType = "assets/vendor/three/three.module.js", "text/javascript; charset=utf-8"
		case "/vendor/three/three.core.js":
			name, contentType = "assets/vendor/three/three.core.js", "text/javascript; charset=utf-8"
		case "/vendor/three/LICENSE":
			name, contentType = "assets/vendor/three/LICENSE", "text/plain; charset=utf-8"
		default:
			http.NotFound(w, r)
			return
		}
		data, err := sessionAssets.ReadFile(name)
		if err != nil {
			http.Error(w, "session asset unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}
