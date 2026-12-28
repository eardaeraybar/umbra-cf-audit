package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Config struct {
	Listen      string `json:"listen"`
	Port        int    `json:"port"`
	OpenBrowser *bool  `json:"open_browser"`
	UIUser      string `json:"ui_user"`
	UIPassword  string `json:"ui_password"`
	// ActivityLog records what was run from the UI (never the data). Relative = next to config.
	ActivityLog string `json:"activity_log"`
	// HistoryLog keeps one line of scores per scan for trend tracking. Relative = next to config.
	HistoryLog string `json:"history_log"`
	// Demo starts with synthetic data, like -demo; -demo=false overrides it.
	Demo bool `json:"demo"`
	// ScanInterval in minutes; 0 = scan only at start and on demand.
	ScanInterval int              `json:"scan_interval"`
	Cloudflare   CloudflareConfig `json:"cloudflare"`
	Checks       ChecksConfig     `json:"checks"`
}

type CloudflareConfig struct {
	TokenStore string `json:"token_store"`
	TokenEnv   string `json:"token_env"`
	// IPVersion forces the address family for Cloudflare API connections: "4", "6" or "" (system
	// default). Use "4" when the token's Client IP filter lists only an IPv4 address.
	IPVersion string `json:"ip_version"`
	// Accounts / Zones limit the scan (IDs or names); empty = everything the token can read.
	Accounts     []string `json:"accounts"`
	Zones        []string `json:"zones"`
	ExcludeZones []string `json:"exclude_zones"`
}

type ChecksConfig struct {
	// ResolveDNS: look up CNAME / NS targets to find dangling records (plain DNS queries
	// through the system resolver). Default true.
	ResolveDNS *bool `json:"resolve_dns"`
	// OriginProbe: connect to origin IPs of proxied records to see whether they answer
	// directly (bypassing Cloudflare). Sends traffic to your origins. Default false.
	OriginProbe bool `json:"origin_probe"`
	// CompanyDomains: extra e-mail domains that count as the company's own for ACC-09
	// (the account's zone names always count).
	CompanyDomains []string `json:"company_domains"`
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1"
	}
	if c.Port == 0 {
		c.Port = 8766
	}
	if c.Cloudflare.TokenStore == "" && c.Cloudflare.TokenEnv == "" {
		c.Cloudflare.TokenStore = "cloudflare"
	}
	if c.ActivityLog == "" {
		c.ActivityLog = "activity.jsonl"
	}
	if c.HistoryLog == "" {
		c.HistoryLog = "history.jsonl"
	}
}

// checkListen refuses to show scan results to the network without a password.
func (c *Config) checkListen() error {
	ip := net.ParseIP(c.Listen)
	if c.Listen == "localhost" || ip != nil && ip.IsLoopback() || c.UIPassword != "" {
		return nil
	}
	return fmt.Errorf("listen is %s, which other machines can reach: set ui_user and ui_password in the config first", c.Listen)
}

func (c *Config) resolveDNS() bool { return c.Checks.ResolveDNS == nil || *c.Checks.ResolveDNS }

// defaultConfigPath: $UMBRA_CONFIG (or its old name), next to the exe, user config dir. The working directory is
// not searched: a config.json in a folder someone else wrote must not take effect.
func defaultConfigPath() string {
	for _, k := range []string{"UMBRA_CONFIG", "INSPECT_CONFIG"} {
		if p := os.Getenv(k); p != "" {
			return p
		}
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "config.json")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		if isDir(filepath.Join(dir, legacyDir)) && !isDir(filepath.Join(dir, configDir)) {
			return filepath.Join(dir, legacyDir, "config.json")
		}
		return filepath.Join(dir, configDir, "config.json")
	}
	return "config.json"
}

// Umbra was called Inspect before; its folder in the user config dir is renamed on the first start.
const configDir, legacyDir = "umbra", "inspect"

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

// migrateConfigDir renames <base>/inspect to <base>/umbra (config, activity log and scan history)
// when path is the config file in there. It returns the path to use from now on; if the rename
// is not possible, that is the old one.
func migrateConfigDir(base, path string) string {
	from, to := filepath.Join(base, legacyDir), filepath.Join(base, configDir)
	if filepath.Dir(path) != from || !isDir(from) || isDir(to) {
		return path
	}
	if err := os.Rename(from, to); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not rename", from, "to", to+":", err)
		return path
	}
	fmt.Println("Moved settings and scan history to", to)
	return filepath.Join(to, filepath.Base(path))
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c := &Config{}
		c.defaults()
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "warning: %s is readable by other users; chmod 600 recommended\n", path)
		}
	}
	b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.defaults()
	if !filepath.IsAbs(c.ActivityLog) {
		c.ActivityLog = filepath.Join(filepath.Dir(path), c.ActivityLog)
	}
	if !filepath.IsAbs(c.HistoryLog) {
		c.HistoryLog = filepath.Join(filepath.Dir(path), c.HistoryLog)
	}
	return &c, nil
}
