package appinfo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupAndIcon(t *testing.T) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	i, err := Lookup(exe)
	if err != nil || i.Title == "" {
		t.Fatalf("Lookup(%s) = %+v, %v", exe, i, err)
	}
	t.Logf("title=%q product=%q company=%q", i.Title, i.Product, i.Company)
	b, err := Icon(exe)
	if err != nil || len(b) < 100 || string(b[1:4]) != "PNG" {
		t.Fatalf("Icon: %d bytes, %v", len(b), err)
	}
	if d := os.Getenv("APPINFO_OUT"); d != "" {
		_ = os.WriteFile(filepath.Join(d, "notepad.png"), b, 0o644)
	}
	if _, err := Lookup(`\\server\share\x.exe`); err == nil {
		t.Fatal("UNC path accepted")
	}
	if _, err := Lookup(exe + ".txt"); err == nil {
		t.Fatal("non-exe accepted")
	}
}
