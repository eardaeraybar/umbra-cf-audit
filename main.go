// Umbra audits Cloudflare accounts read-only: security posture findings, DNS hygiene,
// security events, HTTP analytics and the account audit trail. Data only travels between
// api.cloudflare.com and this machine and is kept in memory.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"umbra/cf"
	"umbra/checks"
)

const version = "1.0.0"

func main() {
	cfgPath := flag.String("config", defaultConfigPath(), "path to config.json")
	setTok := flag.String("set-token", "", "store a Cloudflare API token under this name in "+storeName())
	delTok := flag.String("delete-token", "", "delete a stored token")
	check := flag.Bool("check", false, "test the token and list what it can read, then exit")
	demo := flag.Bool("demo", false, "run with synthetic demo data, no Cloudflare calls (same as demo in config; -demo=false overrides it)")
	flag.IntVar(&demoZones, "demo-zones", demoZones, "number of zones in demo data (up to 30)")
	open := flag.Bool("open", false, "open the browser")
	ver := flag.Bool("version", false, "print the version")
	ipv4 := flag.Bool("ipv4", false, "connect to the Cloudflare API over IPv4 only (same as ip_version \"4\" in config)")
	flag.Parse()

	switch {
	case *ver:
		fmt.Println("Umbra", version)
		return
	case *setTok != "":
		exitOn(setToken(*setTok))
		return
	case *delTok != "":
		exitOn(deleteToken(*delTok))
		return
	}

	cfg, err := loadConfig(*cfgPath)
	exitOn(err)

	demoSet := false
	flag.Visit(func(f *flag.Flag) { demoSet = demoSet || f.Name == "demo" })
	if !demoSet {
		*demo = cfg.Demo
	}
	if *ipv4 {
		cfg.Cloudflare.IPVersion = "4"
	}
	client, err := cf.New("", tokenFunc(cfg.Cloudflare), transportFor(cfg.Cloudflare.IPVersion))
	exitOn(err)

	if *check {
		exitOn(runCheck(client, cfg))
		return
	}

	exitOn(cfg.checkListen())
	addr := net.JoinHostPort(cfg.Listen, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	exitOn(err)
	// The port is ours, so no older copy is still writing to the old folder.
	if base, err := os.UserConfigDir(); err == nil && !*demo {
		if p := migrateConfigDir(base, *cfgPath); p != *cfgPath {
			*cfgPath = p
			moved, err := loadConfig(p)
			exitOn(err)
			cfg.ActivityLog, cfg.HistoryLog = moved.ActivityLog, moved.HistoryLog
		}
	}

	hist := &History{path: cfg.HistoryLog}
	st := &State{demo: *demo, hist: hist}
	if !*demo {
		if _, err := tokenFunc(cfg.Cloudflare)(); err != nil {
			exitOn(err)
		}
		sc := &Scanner{cfg: cfg, client: client}
		if cfg.resolveDNS() {
			sc.res = netResolver{r: net.DefaultResolver}
		}
		if cfg.Checks.OriginProbe {
			sc.prober = &Prober{Max: 500}
		}
		st.scanner = sc
	}
	act := &Activity{path: cfg.ActivityLog}
	if *demo {
		act = &Activity{} // demo runs leave no trace on disk
	}

	srv := &server{hist: hist, cfg: cfg, st: st, act: act, allowedHosts: allowedHosts(cfg.Listen, cfg.Port),
		info: map[string]any{
			"version": version, "demo": *demo, "api_host": client.Host(), "config": *cfgPath,
			"activity_log": act.path, "history_log": hist.path, "resolve_dns": cfg.resolveDNS(), "origin_probe": cfg.Checks.OriginProbe,
			"scan_interval": cfg.ScanInterval, "os": runtime.GOOS,
		}}

	hs := &http.Server{Handler: srv.routes(), ReadHeaderTimeout: 10 * time.Second}
	url := "http://" + net.JoinHostPort(map[bool]string{true: "127.0.0.1", false: cfg.Listen}[cfg.Listen == "0.0.0.0" || cfg.Listen == "::"], strconv.Itoa(cfg.Port))
	fmt.Printf("Umbra %s → %s%s\n", version, url, map[bool]string{true: "  (demo data)", false: ""}[*demo])
	fmt.Println("Read-only: only GET and GraphQL queries to", client.Host(), "are allowed. Ctrl+C to stop.")

	st.StartScan("startup", act)
	if cfg.ScanInterval > 0 {
		go func() {
			t := time.NewTicker(time.Duration(cfg.ScanInterval) * time.Minute)
			for range t.C {
				st.StartScan("scheduled", act)
			}
		}()
	}
	if *open || (cfg.OpenBrowser != nil && *cfg.OpenBrowser) || (cfg.OpenBrowser == nil && runtime.GOOS == "windows") {
		go openBrowser(url)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		exitOn(err)
	}
}

// runCheck shows which resources the token can read, without printing any of their content.
func runCheck(c *cf.Client, cfg *Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if info, err := c.VerifyUserToken(ctx); err == nil {
		fmt.Println("token: user-owned, " + info.Status)
		own, _ := c.UserToken(ctx, info.ID)
		printSelf(describeToken("user", info, own))
	} else {
		fmt.Println("token: user-token verify not available (normal for account-owned tokens)")
	}
	accs, err := c.Accounts(ctx)
	if err != nil {
		return fmt.Errorf("listing accounts: %w", err)
	}
	line := func(name string, err error) {
		switch {
		case err == nil, cf.StatusOf(err) == 404:
			fmt.Printf("    ok      %s\n", name)
		default:
			fmt.Printf("    MISSING %s: %v\n", name, err)
		}
	}
	fmt.Printf("accounts: %d\n", len(accs))
	for _, a := range accs {
		zs, err := c.Zones(ctx, a.ID)
		if err != nil {
			fmt.Printf("  account %s: zones: %v\n", a.ID, err)
			continue
		}
		fmt.Printf("  account %s: %d zones\n", a.ID, len(zs))
		_, err = c.AccountDetails(ctx, a.ID)
		line("account settings (2FA enforcement)", err)
		_, err = c.Members(ctx, a.ID)
		line("account members", err)
		for _, ph := range accountPhases {
			_, err = c.AccountEntrypoint(ctx, a.ID, ph)
			line("account rulesets: "+ph, err)
		}
		_, err = c.AllowAccessRules(ctx, "account", a.ID)
		line("account IP Access rules", err)
		_, err = c.AccountTokens(ctx, a.ID)
		line("account API tokens", err)
		_, err = c.AccessApps(ctx, a.ID)
		line("Access applications", err)
		_, err = c.LogpushJobs(ctx, "account", a.ID)
		line("account Logpush jobs", err)
		_, err = c.SSOConnectors(ctx, a.ID)
		line("dashboard SSO connectors", err)
		_, err = c.R2Buckets(ctx, a.ID, 1)
		line("R2 buckets and public domains", err)
		ws, err := c.WorkerScripts(ctx, a.ID, 1)
		line("Workers scripts and bindings", err)
		if err == nil && len(ws) > 0 {
			var e error
			if ws[0].DevURL == nil {
				e = errors.New("the workers.dev subdomain setting of a Worker could not be read")
			}
			line("Workers workers.dev setting", e)
		}
		_, err = c.WorkerDomains(ctx, a.ID)
		line("Workers custom domains", err)
		_, err = c.GatewayRules(ctx, a.ID)
		line("Zero Trust Gateway policies", err)
		_, err = c.PostureRules(ctx, a.ID)
		line("device posture rules", err)
		_, err = c.RegistrarDomains(ctx, a.ID)
		line("Registrar domains", err)
		_, err = c.AuditLogs(ctx, a.ID, time.Now().AddDate(0, 0, -1), 1)
		line("account audit log", err)
		if info, err := c.VerifyAccountToken(ctx, a.ID); err == nil {
			toks, _ := c.AccountTokens(ctx, a.ID)
			var own *cf.APIToken
			for i := range toks {
				if toks[i].ID == info.ID {
					own = &toks[i]
				}
			}
			printSelf(describeToken("account", info, own))
		}
		if len(zs) == 0 {
			continue
		}
		z := zs[0]
		fmt.Println("  first zone:")
		_, err = c.Settings(ctx, z.ID)
		line("zone settings", err)
		_, err = c.DNSRecords(ctx, z.ID)
		line("DNS records", err)
		_, err = c.DNSSEC(ctx, z.ID)
		line("DNSSEC", err)
		_, err = c.AuthenticatedOriginPulls(ctx, z.ID)
		line("Authenticated Origin Pulls", err)
		_, err = c.LogpushJobs(ctx, "zone", z.ID)
		line("zone Logpush jobs", err)
		_, err = c.LeakedCredentialChecks(ctx, z.ID)
		line("Leaked Credentials Detection", err)
		_, err = c.PageShield(ctx, z.ID)
		line("Page Shield", err)
		_, err = c.ZoneHold(ctx, z.ID)
		line("Zone Hold", err)
		_, err = c.APIOperations(ctx, z.ID)
		line("API Shield operations", err)
		_, err = c.WorkerRoutes(ctx, z.ID)
		line("Workers routes", err)
		lf := c.LegacyFirewall(ctx, z.ID)
		for _, n := range []string{"Zone Lockdown", "User Agent Blocking", "legacy rate limiting"} {
			var e error
			if m, ok := lf.Errs[n]; ok {
				e = errors.New(m)
			}
			line("legacy firewall: "+n, e)
		}
		if _, err = c.ZoneEntrypoint(ctx, z.ID, "http_request_cache_settings"); cf.StatusOf(err) == 404 {
			err = nil
		}
		line("Cache Rules", err)
		_, err = c.PageRules(ctx, z.ID)
		line("Page Rules", err)
		_, err = c.ZoneRulesets(ctx, z.ID)
		line("zone rulesets list", err)
		for _, ph := range phases {
			_, err = c.ZoneEntrypoint(ctx, z.ID, ph)
			line("zone rulesets: "+ph, err)
		}
		_, err = c.ManagedRuleset(ctx, a.ID, "", checks.CloudflareManagedID)
		line("Cloudflare Managed Ruleset definition (account level)", err)
		_, err = c.ManagedRuleset(ctx, "", z.ID, checks.CloudflareManagedID)
		line("Cloudflare Managed Ruleset definition (zone level)", err)
		_, err = c.AllowAccessRules(ctx, "zone", z.ID)
		line("zone IP Access rules", err)
		_, err = c.BotManagement(ctx, z.ID)
		line("bot settings", err)
		_, err = c.CertificatePacks(ctx, z.ID)
		line("edge certificates", err)
	}
	return nil
}

func openBrowser(url string) {
	time.Sleep(300 * time.Millisecond)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func printSelf(t *SelfToken) {
	if t.Known {
		fmt.Printf("  Umbra's own token (%s-owned): %s, permissions: %s\n", t.Kind, t.Status, strings.Join(t.Perms, ", "))
	}
	for _, w := range t.Warnings {
		fmt.Println("  WARNING " + w)
	}
	if len(t.Warnings) == 0 {
		fmt.Println("  Umbra's own token is read-only, IP-restricted and expires " + t.Expires)
	}
}

// transportFor returns an HTTP transport limited to one IP version ("4" or "6"), or nil for the
// system default. A token's Client IP filter often lists only the office IPv4 address.
func transportFor(v string) http.RoundTripper {
	if v != "4" && v != "6" {
		return nil
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp"+v, addr)
	}
	return t
}
