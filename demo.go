package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"umbra/cf"
	"umbra/checks"
)

// Demo data is synthetic (example domains, RFC 5737 documentation IPs). It is only used with
// -demo and in tests, never mixed with real data.

type demoResolver map[string]bool

func (d demoResolver) Exists(_ context.Context, host string) (bool, error) {
	if ok, known := d[host]; known {
		return ok, nil
	}
	return true, nil
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func bptr(b bool) *bool         { return &b }
func iptr(i int) *int           { return &i }

// demoRSAKey builds a syntactically valid RSA public key of the given size (not a real key).
func demoRSAKey(bits int) string {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(12345))
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(der)
}

func demoSettings(ssl, minTLS, https string, hstsOn bool, maxAge int, secLevel string) map[string]json.RawMessage {
	return map[string]json.RawMessage{
		"ssl": raw(ssl), "min_tls_version": raw(minTLS), "always_use_https": raw(https), "tls_1_3": raw("on"),
		"security_level": raw(secLevel), "browser_check": raw("on"), "development_mode": raw("off"), "cache_deception_armor": raw("off"),
		"automatic_https_rewrites": raw("on"), "0rtt": raw("off"),
		"security_header": raw(map[string]any{"strict_transport_security": map[string]any{
			"enabled": hstsOn, "max_age": maxAge, "include_subdomains": true, "preload": false, "nosniff": true}}),
	}
}

// withSetting returns m with one zone setting replaced.
func withSetting(m map[string]json.RawMessage, k string, v any) map[string]json.RawMessage {
	m[k] = raw(v)
	return m
}

// demoCMR is a small stand-in for the Cloudflare Managed Ruleset definition.
func demoCMR() *cf.Ruleset {
	rules := []struct {
		id, desc string
		tags     []string
		off      bool
	}{
		{"5de7edfa648c4d6891dc3e7f84534ffa", "SQLi - Comment", []string{"sqli"}, false},
		{"e3a567afc347477d9702d9047e97d760", "SQLi - Body", []string{"sqli"}, false},
		{"8ac8bc2a661e475d940980f9317f28e1", "XSS - HTML Encoding", []string{"xss"}, false},
		{"2a7d7b7bc3524a4ea0e46b9e1d1e3a38", "XSS - JavaScript Events", []string{"xss"}, false},
		{"6a61a14f44af4232a44e45aad127592a", "Log4j Headers - CVE-2021-44228", []string{"cve-2021-44228", "log4j"}, false},
		{"0242110ae62e44028a13bf4834780914", "Apache Struts - Remote Code Execution - CVE-2017-5638", []string{"apache-struts", "cve-2017-5638"}, false},
		{"85b4b2a2b4f94b2f8b4b8b9e9b6e7c11", "WordPress - XML-RPC Abuse", []string{"wordpress"}, false},
		{"d6f6d394cb01400284cfb7971e7aed1e", "Drupal - Anomaly:Header:X-Forwarded-For", []string{"drupal"}, true},
		{"a8e2f1c0d1b34f2c9e5d6b7a8c9d0e1f", "Anomaly:Body - Large", []string{"anomaly"}, true},
		{"b1c2d3e4f5a6478899aabbccddeeff00", "Command Injection - Common Attack Commands", []string{"command-injection"}, false},
		{"c0ffee00112233445566778899aabbcc", "Microsoft Exchange - SSRF - CVE-2021-26855", []string{"microsoft-exchange", "cve-2021-26855"}, false},
		{"deadbeef00112233445566778899aabb", "Citrix - Code Injection - CVE-2023-3519", []string{"citrix", "cve-2023-3519"}, false},
	}
	rs := &cf.Ruleset{ID: checks.CloudflareManagedID, Name: "Cloudflare Managed Ruleset"}
	for _, r := range rules {
		x := cf.Rule{ID: r.id, Description: r.desc, Action: "block", Categories: r.tags}
		if r.off {
			x.Enabled = bptr(false)
		}
		rs.Rules = append(rs.Rules, x)
	}
	return rs
}

func demoOWASP() *cf.Ruleset {
	rs := &cf.Ruleset{ID: checks.OWASPID, Name: "Cloudflare OWASP Core Ruleset"}
	for pl := 1; pl <= 4; pl++ {
		for i := 0; i < 3; i++ {
			rs.Rules = append(rs.Rules, cf.Rule{ID: fmt.Sprintf("%030d%02d", pl, i), Description: fmt.Sprintf("9%d%04d: demo scoring rule", 2+pl, i*10),
				Action: "score", Categories: []string{fmt.Sprintf("paranoia-level-%d", pl)}})
		}
	}
	rs.Rules = append(rs.Rules, cf.Rule{ID: "6179ae15870a4bb7b2d480d4843b323c", Description: "949110: Inbound Anomaly Score Exceeded", Action: "block", ScoreThreshold: iptr(40)})
	return rs
}

func execRule(id, expr string, ov *cf.Overrides) cf.Rule {
	return cf.Rule{Action: "execute", Expression: expr, Params: &cf.ActionParams{ID: id, Overrides: ov}}
}

func cert(days int, hosts ...string) cf.CertificatePack {
	p := cf.CertificatePack{Type: "universal", Status: "active", Hosts: hosts}
	p.Certificates = append(p.Certificates, struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		ExpiresOn string `json:"expires_on"`
	}{Status: "active", ExpiresOn: time.Now().UTC().AddDate(0, 0, days).Format(time.RFC3339)})
	return p
}

func allow(target, value, notes string) cf.AccessRule {
	var r cf.AccessRule
	r.Mode, r.Notes = "whitelist", notes
	r.Configuration.Target, r.Configuration.Value = target, value
	r.Scope.Type = "zone"
	return r
}

type zdef struct {
	name, plan string
	in         checks.ZoneInput
	dns        []cf.DNSRecord
}

// demoZones is the number of zones in demo data (-demo-zones); extra zones copy the four base
// zones under other names, to check the console with an account of realistic size.
var demoZones = 4

func demoSnapshot() *Snapshot {
	now := time.Now().UTC()
	acc := "Example Group (demo)"
	cmr, owasp := demoCMR(), demoOWASP()
	defs := []zdef{
		{name: "brand.example", plan: "Enterprise Website", in: checks.ZoneInput{
			Settings: demoSettings("strict", "1.2", "on", true, 31536000, "medium"), DNSSEC: "active", AOP: bptr(true),
			CacheRules: []cf.Rule{cacheRule("Static assets", `http.request.uri.path.extension in {"css" "js" "png"}`, "override_origin")},
			Managed: []checks.Deployment{
				checks.Evaluate("account", execRule(checks.CloudflareManagedID, `cf.zone.plan eq "ENT"`, nil), cmr, ""),
				checks.Evaluate("zone", execRule(checks.OWASPID, "true", &cf.Overrides{Categories: []cf.CategoryOverride{
					{Category: "paranoia-level-3", Enabled: bptr(false)}, {Category: "paranoia-level-4", Enabled: bptr(false)}}}), owasp, ""),
			},
			RateLimitRules: 4, RateLimitExprs: []string{`http.request.uri.path in {"/login" "/api/otp/verify"}`, `starts_with(http.request.uri.path, "/password-reset")`, "true", `http.request.uri.path contains "/search"`},
			Bot: map[string]any{"sbfm_definitely_automated": "block"}, Certs: []cf.CertificatePack{cert(80, "brand.example", "*.brand.example")},
			Custom:  []checks.CustomRule{{Scope: "zone", Desc: "Admin only from office", Action: "block", Expression: `http.request.uri.path contains "/admin"`, Enabled: true}},
			Logpush: []cf.LogpushJob{{ID: 1, Name: "siem-firewall", Dataset: "firewall_events", Enabled: true}},
			Leaked:  bptr(true), PageShield: bptr(true),
			Hold:      &cf.ZoneHold{Hold: true, IncludeSubdomains: raw(true)},
			Registrar: &cf.RegDomain{Name: "brand.example", Locked: bptr(true), AutoRenew: bptr(true), ExpiresAt: now.AddDate(0, 7, 0).Format(time.RFC3339)},
		}, dns: []cf.DNSRecord{
			{Type: "A", Name: "brand.example", Content: "192.0.2.50", Proxied: true},
			{Type: "CAA", Name: "brand.example", Content: `0 issue "digicert.com"`},
			{Type: "TXT", Name: "brand.example", Content: `"v=spf1 -all"`},
			{Type: "TXT", Name: "_dmarc.brand.example", Content: `"v=DMARC1; p=reject"`},
		}},
		{name: "shop.example", plan: "Enterprise Website", in: checks.ZoneInput{
			Settings: withSetting(demoSettings("strict", "1.2", "on", true, 31536000, "medium"), "0rtt", "on"), DNSSEC: "active", AOP: bptr(false),
			CacheRules: []cf.Rule{cacheRule("Cache account pages", `starts_with(http.request.uri.path, "/account")`, "override_origin")},
			PageRules:  []cf.PageRule{{Target: "shop.example/campaign/*", Status: "active", CacheLevel: "cache_everything"}},
			Managed: []checks.Deployment{
				checks.Evaluate("zone", execRule(checks.CloudflareManagedID, "true", &cf.Overrides{
					Categories: []cf.CategoryOverride{{Category: "wordpress", Enabled: bptr(false)}},
					Rules: []cf.RuleOverride{{ID: "e3a567afc347477d9702d9047e97d760", Action: "log"},
						{ID: "0242110ae62e44028a13bf4834780914", Enabled: bptr(false)}}}), cmr, ""),
				checks.Evaluate("zone", execRule(checks.OWASPID, "true", &cf.Overrides{Rules: []cf.RuleOverride{
					{ID: "6179ae15870a4bb7b2d480d4843b323c", Action: "log", ScoreThreshold: iptr(60)}}}), owasp, ""),
			},
			Skips: checks.SkipRules("zone", &cf.Ruleset{Rules: []cf.Rule{
				{Action: "skip", Description: "Payment provider callbacks", Expression: `ip.src in {198.51.100.0/24} and http.request.uri.path eq "/payment/callback"`,
					Params: &cf.ActionParams{Phases: []string{"http_request_firewall_managed"}}},
				{Action: "skip", Description: "Partner integrations (monitoring, ERP, marketing automation)",
					Expression: `(ip.src in {198.51.100.10 198.51.100.11 198.51.100.12 198.51.100.13 198.51.100.14 203.0.113.0/26 203.0.113.64/26 192.0.2.128/25} and http.request.uri.path matches "^/(api/v[0-9]+/integrations|webhooks/erp|webhooks/marketing-automation-platform)/") or http.request.headers["x-partner-integration-signature-verification-token"][0] eq "present"`,
					Params:     &cf.ActionParams{Phases: []string{"http_ratelimit", "http_request_sbfm", "http_request_firewall_managed"}, Products: []string{"zoneLockdown", "uaBlock", "bic", "securityLevel", "rateLimit"}}},
			}}),
			Allow:          []cf.AccessRule{allow("ip", "203.0.113.200", "former supplier")},
			RateLimitRules: 2, RateLimitExprs: []string{"true", `http.request.uri.path contains "/api/"`}, Bot: map[string]any{"fight_mode": true}, Certs: []cf.CertificatePack{cert(9, "shop.example", "*.shop.example")},
			Custom: []checks.CustomRule{
				{Scope: "zone", Desc: "Block bad bots", Action: "block", Expression: `cf.client.bot and not cf.bot_management.verified_bot`, Enabled: true},
				{Scope: "zone", Desc: "Geo block (old campaign)", Action: "block", Expression: `ip.src.country in {"XX"}`},
				{Scope: "zone", Desc: "Checkout SQLi test", Action: "log", Expression: `http.request.uri.path eq "/checkout"`, Enabled: true},
			},
			Logpush: []cf.LogpushJob{{ID: 2, Name: "siem-http", Dataset: "http_requests", Enabled: true}},
			Leaked:  bptr(false), PageShield: bptr(false),
			Hold:      &cf.ZoneHold{Hold: false},
			Registrar: &cf.RegDomain{Name: "shop.example", Locked: bptr(true), AutoRenew: bptr(false), ExpiresAt: now.AddDate(0, 0, 20).Format(time.RFC3339)},
		}, dns: []cf.DNSRecord{
			{Type: "A", Name: "shop.example", Content: "203.0.113.10", Proxied: true},
			{Type: "A", Name: "www.shop.example", Content: "203.0.113.10", Proxied: true},
			{Type: "A", Name: "legacy.shop.example", Content: "203.0.113.10"},
			{Type: "A", Name: "staging.shop.example", Content: "203.0.113.20", Proxied: true},
			{Type: "A", Name: "uat.shop.example", Content: "203.0.113.21", Proxied: true},
			{Type: "CNAME", Name: "promo.shop.example", Content: "promo-old-site.azurewebsites.net"},
			{Type: "MX", Name: "shop.example", Content: "mx.mail.example"},
			{Type: "TXT", Name: "shop.example", Content: `"v=spf1 include:spf.mail.example ~all"`},
			{Type: "TXT", Name: "_dmarc.shop.example", Content: `"v=DMARC1; p=none; rua=mailto:dmarc@shop.example"`},
			{Type: "TXT", Name: "old._domainkey.shop.example", Content: `"v=DKIM1; k=rsa; p=` + demoRSAKey(1024) + `"`},
		}},
		{name: "corp.example", plan: "Enterprise Website", in: checks.ZoneInput{
			Settings: demoSettings("full", "1.0", "off", true, 0, "essentially_off"), DNSSEC: "disabled", AOP: bptr(false),
			Managed: []checks.Deployment{
				checks.Evaluate("zone", execRule(checks.CloudflareManagedID, `http.host eq "app.corp.example"`, &cf.Overrides{Action: "log"}), cmr, ""),
			},
			Skips: checks.SkipRules("zone", &cf.Ruleset{Rules: []cf.Rule{
				{Action: "skip", Description: "temp - report export false positives", Expression: `http.host eq "reports.corp.example"`,
					Params: &cf.ActionParams{Phases: []string{"http_request_firewall_managed", "http_ratelimit"}, Products: []string{"securityLevel", "bic"}}},
			}}),
			Allow: []cf.AccessRule{allow("country", "NL", "office"), allow("asn", "64500", "ISP")},
			DDoS:  []cf.Rule{execRule("4d21379b4f9f4bb088e0729962c8b3cf", "true", &cf.Overrides{SensitivityLevel: "low"})},
			Config: []cf.Rule{{Action: "set_config", Description: "Report uploads", Expression: `http.host eq "reports.corp.example"`,
				Params: &cf.ActionParams{RequestBodyBuffering: "none", BIC: bptr(false)}}},
			Bot: map[string]any{"fight_mode": false}, Certs: []cf.CertificatePack{cert(45, "corp.example", "*.corp.example")},
			Leaked: bptr(false), PageShield: bptr(false), Hold: &cf.ZoneHold{Hold: false},
			Legacy:      &cf.LegacyFirewall{Lockdowns: 2, UARules: 1},
			OpenOrigins: []string{"app.corp.example → 198.51.100.25:443 answered HTTP 200 (Server: nginx)"},
		}, dns: []cf.DNSRecord{
			{Type: "A", Name: "app.corp.example", Content: "198.51.100.25", Proxied: true},
			{Type: "A", Name: "reports.corp.example", Content: "198.51.100.25", Proxied: true},
			{Type: "A", Name: "vpn.corp.example", Content: "10.20.30.40"},
			{Type: "A", Name: "*.corp.example", Content: "198.51.100.25"},
			{Type: "A", Name: "dev.corp.example", Content: "198.51.100.26"},
			{Type: "NS", Name: "labs.corp.example", Content: "ns1.expired-dns-provider.example"},
			{Type: "TXT", Name: "mail._domainkey.corp.example", Content: `"v=DKIM1; k=rsa; p=` + demoRSAKey(768) + `"`},
		}},
		{name: "api.example", plan: "Business Website", in: checks.ZoneInput{
			Settings: withSetting(demoSettings("strict", "1.2", "on", true, 15552000, "medium"), "security_header", map[string]any{"strict_transport_security": map[string]any{
				"enabled": true, "max_age": 15552000, "include_subdomains": false, "preload": false}}), DNSSEC: "active", AOP: bptr(false),
			Managed: []checks.Deployment{checks.Evaluate("zone", execRule(checks.CloudflareManagedID, "true", nil), cmr, "")},
			Bot:     map[string]any{"sbfm_definitely_automated": "managed_challenge"}, Certs: []cf.CertificatePack{cert(60, "api.example")},
			Custom:     []checks.CustomRule{{Scope: "zone", Desc: "API keys required", Action: "block", Expression: `not any(http.request.headers.names[*] eq "x-api-key")`, Enabled: true}},
			Logpush:    []cf.LogpushJob{{ID: 3, Name: "api-firewall", Dataset: "firewall_events", Enabled: false, LastError: "2026-11-02T08:00:00Z"}},
			PageShield: bptr(true), Hold: &cf.ZoneHold{Hold: true, IncludeSubdomains: raw("false")},
			APIOperations: 42, SchemaAction: "log",
		}, dns: []cf.DNSRecord{
			{Type: "CNAME", Name: "api.example", Content: "api-tunnel.cfargotunnel.com", Proxied: true},
			{Type: "CNAME", Name: "docs.example", Content: "docs-site.pages.dev", Proxied: true},
			{Type: "TXT", Name: "api.example", Content: `"v=spf1 -all"`},
			{Type: "TXT", Name: "_dmarc.api.example", Content: `"v=DMARC1; p=quarantine"`},
		}},
	}
	ev := func(days int, actor, action, target, hay string) checks.AuditEvent {
		return checks.AuditEvent{When: now.AddDate(0, 0, -days).Format(time.RFC3339), Actor: actor, Action: action, Target: target, Hay: hay}
	}
	audit := []checks.AuditEvent{
		ev(9, "netops@group.example", "update", "dns_record", "update dns_record promo.shop.example cname shop.example"),
		ev(12, "netops@group.example", "update", "ruleset", "update ruleset corp.example http_request_firewall_managed action log"),
		ev(20, "admin1@group.example", "create", "token", "create token terraform-ci"),
		ev(35, "dev@group.example", "update", "ruleset", "update ruleset shop.example http_request_firewall_managed wordpress enabled false"),
		ev(40, "netops@group.example", "change", "zone_setting", "change zone_setting corp.example min_tls_version 1.0"),
	}
	res := demoResolver{"promo-old-site.azurewebsites.net": false, "ns1.expired-dns-provider.example": false}
	defs = append(defs, extraDemoZones(defs, demoZones-len(defs))...)
	snap := &Snapshot{Started: now.Add(-42 * time.Second), Finished: now, Demo: true, Errors: []string{}}
	accID := strings.Repeat("a", 32)
	for i, d := range defs {
		in := d.in
		in.Name, in.Account, in.Status, in.Plan, in.Now, in.Err = d.name, acc, "active", d.plan, now, map[string]string{}
		in.ProbeRan, in.ProbeTested = true, 1
		if in.Legacy == nil {
			in.Legacy = &cf.LegacyFirewall{}
		}
		zr := &ZoneReport{ID: fmt.Sprintf("%032x", i+1), Name: d.name, Status: "active", Plan: d.plan, AccountID: accID, AccountName: acc,
			DNS: d.dns, Errors: map[string]string{}, Settings: map[string]any{}, Deployments: in.Managed, Skips: in.Skips, Allow: in.Allow}
		for k, v := range in.Settings {
			zr.Settings[k] = v
		}
		for _, r := range d.dns {
			zr.Records++
			if r.Proxied {
				zr.Proxied++
			}
			in.DNS = append(in.DNS, checks.Record{Type: r.Type, Name: r.Name, Content: r.Content, Proxied: r.Proxied})
		}
		zr.Results = checks.Zone(context.Background(), in, res)
		checks.Attribute(zr.Results, audit, nil)
		zr.Workers = map[string][]cf.WorkerRoute{
			"shop.example": {{ID: "w1", Pattern: "shop.example/*", Script: "edge-geo-redirect"}},
			"api.example":  {{ID: "w2", Pattern: "api.example/v1/*", Script: "auth-proxy"}},
		}[d.name]
		zr.Score = checks.Compute(zr.Results)
		zr.Domains = domainScores(zr.Results)
		snap.Zones = append(snap.Zones, zr)
	}
	ar := &AccountReport{ID: accID, Name: acc, Members: 6, Errors: map[string]string{}}
	members := []checks.Member{
		{Email: "admin1@group.example", Status: "accepted", TwoFactor: true, Roles: []string{"Super Administrator - All Privileges"}},
		{Email: "admin2@group.example", Status: "accepted", TwoFactor: true, Roles: []string{"Super Administrator - All Privileges"}},
		{Email: "netops@group.example", Status: "accepted", TwoFactor: false, Roles: []string{"Administrator"}},
		{Email: "dev@group.example", Status: "accepted", TwoFactor: false, Roles: []string{"Analytics"}},
		{Email: "contractor@partner.example", Status: "pending", Roles: []string{"DNS"}},
		{Email: "web.agency.team@gmail.com", Status: "accepted", TwoFactor: true, Roles: []string{"Administrator"}},
	}
	ar.Results = checks.Account(acc, bptr(false), members, "")
	var companyDomains []string
	for _, d := range defs {
		companyDomains = append(companyDomains, d.name)
	}
	ar.Results = append(ar.Results, checks.AccountMore(acc, checks.AccountInput{Now: now, Members: members,
		CompanyDomains: append(companyDomains, "group.example"),
		Tokens: []cf.APIToken{
			demoToken("terraform-ci", nil, "", now.AddDate(0, 0, -2), "DNS Write", "Zone Settings Write"),
			demoToken("siem-reader", []string{"198.51.100.0/24"}, now.AddDate(0, 6, 0).Format(time.RFC3339), now.AddDate(0, 0, -1), "Logs Read"),
			demoToken("old-migration", nil, "", now.AddDate(0, -9, 0), "DNS Read"),
		},
		Apps:    demoApps(),
		SSO:     []cf.SSOConnector{{ID: "sso1", EmailDomain: "group.example", Enabled: false}},
		R2:      []cf.R2Bucket{{Name: "product-images", CustomDomains: []string{"img.shop.example"}}, {Name: "invoice-exports", DevURL: true}, {Name: "db-backups"}},
		Workers: demoWorkers(),
		Gateway: []cf.GatewayRule{{Name: "Block security threats (DNS)", Action: "block", Enabled: true, Filters: []string{"dns"}, Traffic: "any(dns.security_category[*] in {68 178 80 83})"}},
		Posture: []cf.PostureRule{{ID: "p1", Name: "WARP connected", Type: "warp"}},
	})...)
	ar.Results = append(ar.Results, checks.WorkersDev(acc, demoWorkers(), "", map[string]bool{"edge-geo-redirect": true, "auth-proxy": true}))
	checks.SortResults(ar.Results)
	checks.Attribute(ar.Results, audit, nil)
	ar.Score = checks.Compute(ar.Results)
	self := demoToken("umbra-audit", nil, now.AddDate(0, 3, 0).Format(time.RFC3339), now, "Zone Read", "DNS Read", "Zone WAF Read", "Account Settings Read")
	snap.Token = describeToken("account", &cf.TokenInfo{ID: self.ID, Status: "active", ExpiresOn: self.ExpiresOn}, &self)
	snap.Accounts = []*AccountReport{ar}
	snap.Finalize()
	return snap
}

// demoPast returns synthetic earlier scans for the demo: weekly counts plus open-result keys
// chosen so that the current scan shows new, resolved and long-standing issues.
func demoPast(cur *Snapshot) []HistoryEntry {
	var out []HistoryEntry
	// Earlier scans had more open results than the current one.
	fails, partials := []int{16, 13, 14, 8, 5, 2}, []int{4, 3, 3, 2, 2, 1}
	if cur != nil {
		for i := range fails {
			fails[i] += cur.Score.Counts["fail"]
			partials[i] += cur.Score.Counts["partial"]
		}
	}
	newNow := []string{"ORG-02|shop.example", "TLS-06|shop.example", "EDGE-05|shop.example"}
	fixed := []string{"TLS-02|shop.example", "WAF-09|brand.example", "ACC-02|@Example Group (demo)"}
	later := map[string]int{"WAF-02|shop.example": 2, "WAF-07|shop.example": 2, "MAIL-03|shop.example": 4, "ACC-04|@Example Group (demo)": 3}
	var base []string
	if cur != nil {
		for _, k := range openKeys(cur) {
			if !slices.Contains(newNow, k) {
				base = append(base, k)
			}
		}
		base = append(base, fixed...)
	}
	for i := range fails {
		e := HistoryEntry{Time: time.Now().UTC().AddDate(0, 0, -7*(len(fails)-i)).Format(time.RFC3339), Fail: fails[i], Partial: partials[i], Coverage: 92, ZoneCounts: map[string][2]int{}, Open: []string{}}
		for _, k := range base {
			if from, ok := later[k]; !ok || i >= from {
				e.Open = append(e.Open, k)
			}
		}
		if cur != nil && cur.Score.Counts["fail"] > 0 {
			// Per-zone counts follow the open keys (so they agree with new/resolved), plus a share
			// of the extra synthetic totals for scans older than the previous one.
			status := map[string]checks.Status{}
			for _, z := range cur.Zones {
				for _, r := range z.Results {
					status[resultKey(r)] = r.Status
				}
			}
			last := len(fails) - 1
			ef := float64(fails[i]-fails[last]) / float64(cur.Score.Counts["fail"])
			ep := float64(partials[i]-partials[last]) / float64(max(1, cur.Score.Counts["partial"]))
			for _, z := range cur.Zones {
				var c [2]int
				for _, k := range e.Open {
					if strings.HasSuffix(k, "|"+z.Name) {
						if status[k] == checks.Partial {
							c[1]++
						} else {
							c[0]++
						}
					}
				}
				c[0] += int(float64(z.Score.Counts["fail"])*ef + .5)
				c[1] += int(float64(z.Score.Counts["partial"])*ep + .5)
				e.ZoneCounts[z.Name] = c
			}
		}
		out = append(out, e)
	}
	return out
}

// demoHistory returns the synthetic trend including the current scan.
func demoHistory(cur *Snapshot) []HistoryEntry {
	out := demoPast(cur)
	if cur != nil {
		out = append(out, entryFor(cur))
	}
	return out
}

func demoToken(name string, ips []string, expires string, lastUsed time.Time, perms ...string) cf.APIToken {
	t := cf.APIToken{ID: name, Name: name, Status: "active", IssuedOn: lastUsed.AddDate(-1, 0, 0).Format(time.RFC3339),
		ExpiresOn: expires, LastUsedOn: lastUsed.Format(time.RFC3339)}
	t.Condition.RequestIP.In = ips
	t.Policies = make([]struct {
		Effect           string `json:"effect"`
		PermissionGroups []struct {
			Name string `json:"name"`
		} `json:"permission_groups"`
	}, 1)
	t.Policies[0].Effect = "allow"
	for _, p := range perms {
		t.Policies[0].PermissionGroups = append(t.Policies[0].PermissionGroups, struct {
			Name string `json:"name"`
		}{p})
	}
	return t
}

func demoWorkers() []cf.WorkerScript {
	return []cf.WorkerScript{
		{Name: "edge-geo-redirect", Bindings: []cf.WorkerBinding{{Name: "DEFAULT_REGION", Type: "plain_text"}}, DevURL: bptr(false), Previews: bptr(true)},
		{Name: "auth-proxy", Bindings: []cf.WorkerBinding{{Name: "UPSTREAM_URL", Type: "plain_text"}, {Name: "JWT_SIGNING_KEY", Type: "plain_text"}, {Name: "SESSION_SECRET", Type: "secret_text"}}, DevURL: bptr(true), Previews: bptr(true)},
		{Name: "image-resizer", DevURL: bptr(true)},
	}
}

func demoApps() []cf.AccessApp {
	apps := []cf.AccessApp{
		demoApp("Grafana", "grafana.corp.example", "allow", "email_domain"),
		demoApp("Status page", "status.corp.example", "bypass", "everyone"),
		demoApp("Jenkins webhooks", "ci.corp.example/github-webhook", "bypass", "ip"),
		demoApp("Shop UAT", "uat.shop.example", "allow", "email_domain"),
		{ID: "agency", Name: "Agency preview", Domain: "preview.shop.example", Type: "self_hosted", SessionDuration: "720h",
			Policies: []cf.AccessPolicy{{Name: "Agency staff", Decision: "allow", Include: []map[string]json.RawMessage{
				{"email_domain": raw(map[string]any{"domain": "gmail.com"})}}}}},
	}
	apps[0].SessionDuration, apps[3].SessionDuration = "24h", "168h"
	return apps
}

func demoApp(name, domain, decision, include string) cf.AccessApp {
	return cf.AccessApp{ID: name, Name: name, Domain: domain, Type: "self_hosted", Policies: []cf.AccessPolicy{
		{Name: name + " policy", Decision: decision, Include: []map[string]json.RawMessage{{include: raw(map[string]any{})}}}}}
}

func cacheRule(desc, expr, mode string) cf.Rule {
	p := &cf.ActionParams{Cache: bptr(true)}
	p.EdgeTTL = &struct {
		Mode string `json:"mode"`
	}{mode}
	return cf.Rule{ID: desc, Action: "set_cache_settings", Description: desc, Expression: expr, Params: p}
}

var extraNames = []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
	"juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
	"sierra", "tango", "uniform", "victor", "whiskey", "x", "zulu", "a-very-long-zone-name-to-check-the-layout-of-tables"}

// extraDemoZones copies the base demo zones under new names, renaming their DNS records.
func extraDemoZones(base []zdef, n int) []zdef {
	var out []zdef
	for i := 0; i < n && i < len(extraNames); i++ {
		d := base[i%len(base)]
		old, name := d.name, extraNames[i]+".example"
		d.name = name
		var dns []cf.DNSRecord
		for _, r := range d.dns {
			r.Name = strings.Replace(r.Name, old, name, 1)
			dns = append(dns, r)
		}
		d.dns = dns
		out = append(out, d)
	}
	return out
}
