package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

// The product was called Inspect: what is stored under that name must survive the rename.
func TestTokenMovesFromOldName(t *testing.T) {
	keyring.MockInit()
	if _, err := storedToken("cloudflare"); err == nil {
		t.Fatal("no token stored, want an error")
	}
	keyring.Set(krLegacy, "cloudflare", "old-token")
	for range 2 { // the second read finds the moved entry
		if tok, err := storedToken("cloudflare"); err != nil || tok != "old-token" {
			t.Fatalf("got %q, %v", tok, err)
		}
	}
	if _, err := keyring.Get(krLegacy, "cloudflare"); err == nil {
		t.Error("the old entry is still there")
	}
	keyring.Set(krLegacy, "cloudflare", "stale")
	if tok, _ := storedToken("cloudflare"); tok != "old-token" {
		t.Errorf("a stale old entry won: %q", tok)
	}
	if err := deleteToken("cloudflare"); err != nil {
		t.Fatal(err)
	}
	if _, err := storedToken("cloudflare"); err == nil {
		t.Error("a deleted token came back from the old name")
	}
}

func TestConfigDirMoves(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, legacyDir, "config.json")
	os.Mkdir(filepath.Dir(old), 0o700)
	os.WriteFile(old, []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(base, legacyDir, "history.jsonl"), []byte("x\n"), 0o600)

	if p := migrateConfigDir(base, "/elsewhere/config.json"); p != "/elsewhere/config.json" || !isDir(filepath.Dir(old)) {
		t.Fatal("a config outside the old folder must leave it alone")
	}
	p := migrateConfigDir(base, old)
	if p != filepath.Join(base, configDir, "config.json") || isDir(filepath.Dir(old)) {
		t.Fatalf("not moved: %s", p)
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "history.jsonl")); string(b) != "x\n" {
		t.Error("history lost")
	}
	// Both folders exist: nothing is overwritten.
	os.Mkdir(filepath.Dir(old), 0o700)
	if q := migrateConfigDir(base, old); q != old {
		t.Errorf("got %s", q)
	}
}
