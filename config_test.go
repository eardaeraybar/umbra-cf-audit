package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListenNeedsPassword(t *testing.T) {
	for _, c := range []struct {
		listen, pw string
		ok         bool
	}{{"127.0.0.1", "", true}, {"::1", "", true}, {"localhost", "", true}, {"0.0.0.0", "", false},
		{"::", "", false}, {"192.0.2.1", "", false}, {"example.test", "", false}, {"0.0.0.0", "pw", true}} {
		if err := (&Config{Listen: c.listen, UIPassword: c.pw}).checkListen(); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.listen, c.pw, err)
		}
	}
}

// A config.json lying in the working directory must not be used, and no config may send the token elsewhere.
func TestUntrustedConfig(t *testing.T) {
	t.Setenv("UMBRA_CONFIG", "")
	t.Setenv("INSPECT_CONFIG", "")
	dir := t.TempDir()
	t.Chdir(dir)
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"cloudflare":{"api_base":"https://evil.example"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultConfigPath(); got == "config.json" || got == p {
		t.Errorf("working directory config used: %s", got)
	}
	if _, err := loadConfig(p); err == nil {
		t.Error("api_base accepted")
	}
}
