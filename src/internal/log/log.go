// Package log is a minimal logging shim used by code derived from Portmaster.
package log

import (
	"io"
	stdlog "log"
	"os"
)

var std = stdlog.New(os.Stderr, "dockport ", stdlog.LstdFlags)

// Warningf logs a warning.
func Warningf(format string, v ...any) { std.Printf("WARN "+format, v...) }

// Infof logs an informational message.
func Infof(format string, v ...any) { std.Printf("INFO "+format, v...) }

// Errorf logs an error.
func Errorf(format string, v ...any) { std.Printf("ERROR "+format, v...) }

// SetOutput redirects log output (e.g. to a file when running as a service).
func SetOutput(w io.Writer) { std.SetOutput(w) }
