//go:build ui

// Package webui holds the built single-page app. Build the binary with
// `-tags ui` after `pnpm build` in this directory (see the Makefile).
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the built app, or nil if it cannot be read.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	return sub
}
