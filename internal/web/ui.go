package web

import (
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

func init() {
	// The system table may lack these; fonts and maps ship with the app.
	_ = mime.AddExtensionType(".woff2", "font/woff2")
	_ = mime.AddExtensionType(".woff", "font/woff")
	_ = mime.AddExtensionType(".map", "application/json")
}

// ui serves the built app. The page has no client-side routes, so an unknown
// path is a plain 404 rather than the index page: that keeps mistyped API
// paths from answering with HTML.
func (s *server) ui(w http.ResponseWriter, r *http.Request) {
	if s.UI == nil {
		http.Error(w, "This binary was built without the web interface.\nBuild with `go build -tags ui` after `pnpm build` in web/, or run `pnpm dev` and open the Vite address.", http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	// ReadFile fails on a directory too, so folders are never listed.
	data, err := fs.ReadFile(s.UI, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Files under assets/ carry a content hash in their name and never change.
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}
