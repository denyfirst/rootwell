//go:build !linux

package vault

import (
	"os"
	"time"
)

// Secret custody runs on Linux only. Elsewhere the checked paths refuse; the
// package's own tests reach the store through the unchecked test opener.
func privateDirectory(string, string) error { return ErrRefused }
func openKeyFile(string) (*os.File, error)  { return nil, ErrRefused }
func syncDirectory(string) error            { return ErrRefused }
func syncRoot(*os.Root) error               { return nil }

// bbolt takes its own lock right after.
func lockFile(*os.File, time.Duration) error { return nil }

// A file in use cannot be renamed over on every platform, so a rewrite
// closes the vault and opens it again.
const renameOverOpen = false
