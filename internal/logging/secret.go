// Package logging provides the single logger and the redaction type used for
// every value that carries a secret.
package logging

import (
	"fmt"
	"log/slog"
)

const redacted = "[redacted]"

// Secret holds a sensitive string. Every rendering path (fmt verbs, JSON,
// text marshalling, slog) prints a placeholder. Use Reveal at the single
// point where the real value is needed.
type Secret string

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }

// Format covers every verb, including %x and %q, which would otherwise
// bypass String on a string-kinded type.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// Reveal returns the underlying value.
func (s Secret) Reveal() string { return string(s) }
