package core

import (
	"net/http"

	"dockport/internal/appinfo"
)

// routesAppInfo serves display names and icons of executables (read-only).
//
//	GET /api/v1/appinfo?path=...&path=...  -> [{path,title,product,company}]
//	GET /api/v1/icon?path=...              -> image/png (404 when none)
func (c *Core) routesAppInfo(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/appinfo", func(w http.ResponseWriter, r *http.Request) {
		paths := r.URL.Query()["path"]
		if len(paths) > 200 {
			paths = paths[:200]
		}
		out := make([]appinfo.Info, 0, len(paths))
		for _, p := range paths {
			i, _ := appinfo.Lookup(p)
			out = append(out, i)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/v1/icon", func(w http.ResponseWriter, r *http.Request) {
		b, err := appinfo.Icon(r.URL.Query().Get("path"))
		if err != nil || b == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		_, _ = w.Write(b)
	})
}
