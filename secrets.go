package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

// Tokens live in Windows Credential Manager, the macOS Keychain or the Linux Secret Service under the "umbra" service. Umbra was
// called Inspect before: a token still stored under that name is moved on first use.
const (
	krService = "umbra"
	krLegacy  = "inspect"
)

// storedToken reads a token, moving it from the old service name when needed. The old entry is
// deleted only after the new one has been read back.
func storedToken(name string) (string, error) {
	tok, err := keyring.Get(krService, name)
	if !errors.Is(err, keyring.ErrNotFound) {
		return tok, err
	}
	old, lerr := keyring.Get(krLegacy, name)
	if lerr != nil {
		return "", err
	}
	if keyring.Set(krService, name, old) == nil {
		if got, err := keyring.Get(krService, name); err == nil && got == old {
			keyring.Delete(krLegacy, name)
		}
	}
	return old, nil
}

func storeName() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows Credential Manager"
	case "darwin":
		return "Keychain"
	}
	return "the Secret Service keyring"
}

func tokenFunc(c CloudflareConfig) func() (string, error) {
	var once sync.Once
	var tok string
	var err error
	return func() (string, error) {
		once.Do(func() {
			switch {
			case c.TokenEnv != "":
				if tok = os.Getenv(c.TokenEnv); tok == "" {
					err = fmt.Errorf("environment variable %s is empty", c.TokenEnv)
				}
			default:
				tok, err = storedToken(c.TokenStore)
				if err != nil {
					err = fmt.Errorf("token '%s' not found in %s → run: umbra -set-token %s", c.TokenStore, storeName(), c.TokenStore)
				}
			}
		})
		return tok, err
	}
}

func setToken(name string) error {
	fmt.Printf("Paste the Cloudflare API token for '%s' (input is hidden): ", name)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return fmt.Errorf("read failed: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return fmt.Errorf("empty token")
	}
	if err := keyring.Set(krService, name, t); err != nil {
		return fmt.Errorf("could not save: %w", err)
	}
	keyring.Delete(krLegacy, name) // a token from before the rename must not linger
	fmt.Printf("OK: '%s' saved to %s.\n", name, storeName())
	return nil
}

func deleteToken(name string) error {
	err, lerr := keyring.Delete(krService, name), keyring.Delete(krLegacy, name)
	if err != nil && lerr != nil {
		return err
	}
	fmt.Printf("OK: '%s' deleted from %s\n", name, storeName())
	return nil
}
