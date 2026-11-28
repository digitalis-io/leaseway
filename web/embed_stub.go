//go:build !ui

// Package webui holds the built single-page app. This build has none: build
// with `-tags ui` after `pnpm build` to include it.
package webui

import "io/fs"

// FS returns nil because this binary was built without the app.
func FS() fs.FS { return nil }
