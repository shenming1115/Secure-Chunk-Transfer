// Package consoleui serves the embedded, local transfer-console interface.
// Authentication, origin checks, and API authorization are provided by the
// parent console server; these assets contain no runtime configuration.
package consoleui

import (
	"embed"
	"net/http"
)

//go:embed assets/index.html assets/styles.css assets/app.js
var assets embed.FS

// Handler serves the console document and its two local assets. Mount the API
// endpoints separately on the parent mux. Unknown paths never return the app.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var name, contentType string
		switch r.URL.Path {
		case "/":
			name, contentType = "assets/index.html", "text/html; charset=utf-8"
		case "/assets/styles.css":
			name, contentType = "assets/styles.css", "text/css; charset=utf-8"
		case "/assets/app.js":
			name, contentType = "assets/app.js", "text/javascript; charset=utf-8"
		default:
			http.NotFound(w, r)
			return
		}
		data, err := assets.ReadFile(name)
		if err != nil {
			http.Error(w, "console asset unavailable", http.StatusInternalServerError)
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
