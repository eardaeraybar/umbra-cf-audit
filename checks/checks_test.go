package checks

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"umbra/cf"
)

type fakeRes map[string]bool

func (f fakeRes) Exists(_ context.Context, h string) (bool, error) {
	if v, ok := f[h]; ok {
		return v, nil
	}
	return true, nil
}

func j(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func bp(b bool) *bool         { return &b }
func ip(i int) *int           { return &i }

func key(bits int) string {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	der, _ := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	return base64.StdEncoding.EncodeToString(der)
}

func statuses(rs []Result) map[string]Status {
	m := map[string]Status{}
	for _, r := range rs {
		m[r.Control] = r.Status
	}
	return m
}

func cmrDef() *cf.Ruleset {
	return &cf.Ruleset{ID: CloudflareManagedID, Name: "Cloudflare Managed Ruleset", Rules: []cf.Rule{
		{ID: "r1", Description: "SQLi - Body", Action: "block", Categories: []string{"sqli"}},
		{ID: "r2", Description: "XSS - Attribute", Action: "block", Categories: []string{"xss"}},
		{ID: "r3", Description: "Log4j", Action: "block", Categories: []string{"cve-2021-44228", "xss"}},
		{ID: "r4", Description: "Drupal - Default off", Action: "block", Enabled: bp(false), Categories: []string{"drupal"}},
		{ID: "r5", Description: "WordPress", Action: "block", Categories: []string{"wordpress"}},
	}}
}

func TestEvaluatePrecedence(t *testing.T) {
	exec := cf.Rule{Action: "execute", Expression: "true", Params: &cf.ActionParams{ID: CloudflareManagedID, Overrides: &cf.Overrides{
		Categories: []cf.CategoryOverride{{Category: "xss", Enabled: bp(false)}, {Category: "wordpress", Action: "log"}},
		Rules:      []cf.RuleOverride{{ID: "r3", Enabled: bp(true)}, {ID: "r1", Action: "log"}},
	}}}
	d := Evaluate("zone", exec, cmrDef(), "")
	if d.kind != kindCMR || !d.AllTraffic || d.Total != 5 {
		t.Fatalf("%+v", d)
	}
	ids := func(s []Sig) string {
		var out []string
		for _, x := range s {
			out = append(out, x.ID)
		}
		return strings.Join(out, ",")
	}
	// r2 off by tag; r3 has tag xss but a rule override re-enables it (rule beats tag);
	// r4 off by default; r1 and r5 log (rule / tag override).
	if ids(d.OffOverride) != "r2" || ids(d.OffDefault) != "r4" || ids(d.LogOnly) != "r1,r5" || d.Active != 1 {
		t.Fatalf("off=%s default=%s log=%s active=%d", ids(d.OffOverride), ids(d.OffDefault), ids(d.LogOnly), d.Active)
	}
	// last tag wins: rule in two tags
	exec.Params.Overrides = &cf.Overrides{Categories: []cf.CategoryOverride{{Category: "cve-2021-44228", Enabled: bp(false)}, {Category: "xss", Enabled: bp(true)}}}
	d = Evaluate("zone", exec, cmrDef(), "")
	if strings.Contains(ids(d.OffOverride), "r3") {
		t.Fatal("last matching tag override should win")
	}
	// ruleset disabled
	exec.Params.Overrides = &cf.Overrides{Enabled: bp(false)}
	if d = Evaluate("zone", exec, cmrDef(), ""); !d.RulesetOff || d.Active != 0 {
		t.Fatalf("ruleset off: %+v", d)
	}
}

func TestOWASP(t *testing.T) {
	def := &cf.Ruleset{ID: OWASPID, Name: "Cloudflare OWASP Core Ruleset", Rules: []cf.Rule{
		{ID: "a", Description: "920100", Action: "score", Categories: []string{"paranoia-level-1"}},
		{ID: "b", Description: "920200", Action: "score", Categories: []string{"paranoia-level-2"}},
		{ID: "c", Description: "920300", Action: "score", Categories: []string{"paranoia-level-3"}},
		{ID: "x", Description: "949110: Inbound Anomaly Score Exceeded", Action: "block", ScoreThreshold: ip(40)},
	}}
	exec := cf.Rule{Action: "execute", Expression: "true", Params: &cf.ActionParams{ID: OWASPID, Overrides: &cf.Overrides{
		Categories: []cf.CategoryOverride{{Category: "paranoia-level-3", Enabled: bp(false)}},
		Rules:      []cf.RuleOverride{{ID: "x", ScoreThreshold: ip(60), Action: "managed_challenge"}},
	}}}
	d := Evaluate("zone", exec, def, "")
	if d.OWASP == nil || d.OWASP.Paranoia != 2 || d.OWASP.Threshold != 60 || d.OWASP.Action != "managed_challenge" {
		t.Fatalf("%+v", d.OWASP)
	}
}

func TestSkipAndAllow(t *testing.T) {
	rs := &cf.Ruleset{Rules: []cf.Rule{
		{Action: "skip", Expression: "true", Description: "all", Params: &cf.ActionParams{Phases: []string{"http_request_firewall_managed"}}},
		{Action: "skip", Expression: `ip.src in {192.0.2.1} and http.request.uri.path eq "/hook"`, Params: &cf.ActionParams{Products: []string{"waf"}}},
		{Action: "skip", Expression: "true", Params: &cf.ActionParams{Ruleset: "current"}}, // skips the block rule after it
		{Action: "block", Expression: "true"},
	}}
	sk := SkipRules("zone", rs)
	if len(sk) != 3 || !sk[2].Broad || !sk[0].Broad || sk[1].Broad {
		t.Fatalf("%+v", sk)
	}
	mk := func(target, v string) cf.AccessRule {
		var r cf.AccessRule
		r.Configuration.Target, r.Configuration.Value = target, v
		return r
	}
	if BroadAllow(mk("country", "TR")) == "" || BroadAllow(mk("ip_range", "10.0.0.0/8")) == "" ||
		BroadAllow(mk("ip", "192.0.2.1")) != "" || BroadAllow(mk("ip_range", "192.0.2.0/24")) != "" {
		t.Fatal("BroadAllow")
	}
	if !CoversZone(`cf.zone.plan eq "ENT"`, "a.test", "Enterprise Website") || CoversZone(`cf.zone.name in {"b.test"}`, "a.test", "") ||
		!CoversZone(`cf.zone.name in {"a.test" "b.test"} and cf.zone.plan eq "ENT"`, "a.test", "Enterprise Website") {
		t.Fatal("CoversZone")
	}
}

func weakZone() ZoneInput {
	f := false
	exec := cf.Rule{Action: "execute", Expression: `http.host eq "www.weak.test"`, Params: &cf.ActionParams{ID: CloudflareManagedID,
		Overrides: &cf.Overrides{Rules: []cf.RuleOverride{{ID: "r1", Enabled: bp(false)}}}}}
	return ZoneInput{
		Name: "weak.test", Status: "active", Now: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		Settings: map[string]json.RawMessage{
			"ssl": j("flexible"), "min_tls_version": j("1.0"), "always_use_https": j("off"), "tls_1_3": j("on"),
			"security_level": j("essentially_off"), "browser_check": j("on"), "development_mode": j("on"),
			"security_header": j(map[string]any{"strict_transport_security": map[string]any{"enabled": true, "max_age": 0}}),
		},
		DNSSEC: "disabled", AOP: &f,
		Managed: []Deployment{Evaluate("zone", exec, cmrDef(), "")},
		Skips:   SkipRules("zone", &cf.Ruleset{Rules: []cf.Rule{{Action: "skip", Expression: "true", Params: &cf.ActionParams{Phases: []string{"http_ratelimit"}}}}}),
		DDoS:    []cf.Rule{{Action: "execute", Expression: "true", Params: &cf.ActionParams{Overrides: &cf.Overrides{SensitivityLevel: "eoff"}}}},
		Config:  []cf.Rule{{Action: "set_config", Expression: "true", Params: &cf.ActionParams{RequestBodyBuffering: "none"}}},
		Bot:     map[string]any{"fight_mode": false},
		Certs: []cf.CertificatePack{{Type: "universal", Status: "active", Hosts: []string{"weak.test"},
			Certificates: []struct {
				ID        string `json:"id"`
				Status    string `json:"status"`
				ExpiresOn string `json:"expires_on"`
			}{{ExpiresOn: "2026-12-20T00:00:00Z"}}}},
		DNS: []Record{
			{Type: "A", Name: "www.weak.test", Content: "203.0.113.5", Proxied: true},
			{Type: "A", Name: "direct.weak.test", Content: "203.0.113.5"},
			{Type: "A", Name: "intra.weak.test", Content: "10.1.2.3"},
			{Type: "CNAME", Name: "old.weak.test", Content: "gone.azurewebsites.net"},
			{Type: "NS", Name: "sub.weak.test", Content: "ns1.unregistered.example"},
			{Type: "TXT", Name: "weak.test", Content: `"v=spf1 +all"`},
			{Type: "TXT", Name: "_dmarc.weak.test", Content: `"v=DMARC1; p=none"`},
			{Type: "TXT", Name: "s1._domainkey.weak.test", Content: `"v=DKIM1; k=rsa; " "p=` + key(512) + `"`},
		},
		Err: map[string]string{},
	}
}

func TestWeakZone(t *testing.T) {
	res := fakeRes{"gone.azurewebsites.net": false, "ns1.unregistered.example": false, "unregistered.example": false}
	got := statuses(Zone(context.Background(), weakZone(), res))
	want := map[string]Status{
		"WAF-01": Partial, "WAF-02": Partial, "WAF-03": Pass, "WAF-04": Fail, "WAF-05": NA, "WAF-07": Fail,
		"WAF-08": Pass, "WAF-09": Fail, "WAF-10": Fail, "EDGE-01": Fail, "EDGE-02": Fail, "EDGE-03": Fail, "EDGE-04": Fail,
		"ORG-02": Fail, "ORG-03": Fail, "ORG-04": Unknown, "TLS-01": Fail, "TLS-02": Fail, "TLS-03": Fail, "TLS-04": Fail,
		"TLS-06": Fail, "DNS-01": Fail, "DNS-03": Fail, "DNS-04": Fail,
		"MAIL-01": Fail, "MAIL-02": Partial, "MAIL-03": Fail,
	}
	for id, st := range want {
		if got[id] != st {
			t.Errorf("%s: want %s, got %s", id, st, got[id])
		}
	}
	sc := Compute(Zone(context.Background(), weakZone(), res))
	if sc.Score > 30 || sc.Grade != "F" {
		t.Errorf("weak zone scored %+v", sc)
	}
}

func TestStrongZoneAndUnknown(t *testing.T) {
	z := weakZone()
	z.Settings = map[string]json.RawMessage{
		"ssl": j("strict"), "min_tls_version": j("1.2"), "always_use_https": j("on"), "tls_1_3": j("on"),
		"security_level": j("medium"), "browser_check": j("on"), "development_mode": j("off"),
		"security_header": j(map[string]any{"strict_transport_security": map[string]any{"enabled": true, "max_age": 31536000, "include_subdomains": true}}),
	}
	z.DNSSEC, z.AOP = "active", bp(true)
	z.RateLimitExprs = []string{`http.request.uri.path eq "/login"`, "true"}
	z.Legacy = &cf.LegacyFirewall{}
	z.Managed = []Deployment{Evaluate("zone", cf.Rule{Action: "execute", Expression: "true", Params: &cf.ActionParams{ID: CloudflareManagedID}}, cmrDef(), "")}
	z.Skips, z.DDoS, z.Config, z.RateLimitRules = nil, nil, nil, 2
	z.Bot = map[string]any{"sbfm_definitely_automated": "block"}
	z.PageShield, z.Logpush = bp(true), []cf.LogpushJob{{Dataset: "firewall_events", Enabled: true}}
	z.Custom = []CustomRule{{Scope: "zone", Action: "block", Enabled: true}}
	z.Hold = &cf.ZoneHold{Hold: true, IncludeSubdomains: j(true)}
	z.Certs[0].Certificates[0].ExpiresOn = "2027-06-01T00:00:00Z"
	z.DNS = []Record{
		{Type: "A", Name: "strong.test", Content: "192.0.2.1", Proxied: true},
		{Type: "TXT", Name: "weak.test", Content: "v=spf1 -all"},
		{Type: "TXT", Name: "_dmarc.weak.test", Content: "v=DMARC1; p=reject"},
		{Type: "CAA", Name: "weak.test", Content: `0 issue "letsencrypt.org"`},
		{Type: "MX", Name: "weak.test", Content: "."},
	}
	rs := Zone(context.Background(), z, fakeRes{})
	for _, r := range rs {
		if r.Status == Fail || r.Status == Partial {
			if r.Control != "WAF-04" && r.Control != "WAF-06" {
				t.Errorf("%s %s: %s", r.Control, r.Status, r.Evidence)
			}
		}
	}
	// unreadable resources become unknown, not fail
	z.Err = map[string]string{RManaged: "403", RSettings: "403"}
	got := statuses(Zone(context.Background(), z, fakeRes{}))
	if got["WAF-01"] != Unknown || got["TLS-01"] != Unknown || got["EDGE-03"] != Unknown {
		t.Fatalf("%v", got)
	}
}

func TestComputeAndAccount(t *testing.T) {
	rs := []Result{result("WAF-01", Pass, ""), result("WAF-07", Fail, ""), result("TLS-05", Partial, ""), result("ORG-04", Unknown, ""), result("MAIL-03", NA, "")}
	sc := Compute(rs)
	// (10*1 + 6*0 + 1*0.5) / 17 = 61.8
	if sc.Score != 61.8 || sc.Grade != "D" || sc.Coverage != 75 {
		t.Fatalf("%+v", sc)
	}
	acc := Account("acc", bp(false), []Member{
		{Email: "a", Status: "accepted", Roles: []string{"Administrator"}},
		{Email: "p", Status: "pending"},
	}, "")
	got := statuses(acc)
	if got["ACC-01"] != Fail || got["ACC-02"] != Pass || got["ACC-03"] != Partial {
		t.Fatalf("%v", got)
	}
	if statuses(Account("acc", bp(true), nil, ""))["ACC-01"] != Pass {
		t.Fatal("enforced 2FA")
	}
}

func TestCatalogueComplete(t *testing.T) {
	for _, c := range Catalogue() {
		if c.Issue == "" || len(c.Refs) == 0 {
			t.Errorf("%s: missing issue or refs", c.ID)
		}
		for fw, ids := range c.Refs {
			for _, id := range ids {
				if Requirements[fw][id] == "" {
					t.Errorf("%s: %s %s has no name", c.ID, fw, id)
				}
			}
		}
	}
}

func TestAccountMore(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	tok := func(name string, ip bool, exp string, perm string) cf.APIToken {
		var x cf.APIToken
		_ = json.Unmarshal([]byte(`{"name":"`+name+`","status":"active","issued_on":"2026-12-01T00:00:00Z","last_used_on":"2026-12-10T00:00:00Z",
			"expires_on":"`+exp+`","policies":[{"effect":"allow","permission_groups":[{"name":"`+perm+`"}]}]}`), &x)
		if ip {
			x.Condition.RequestIP.In = []string{"192.0.2.0/24"}
		}
		return x
	}
	got := statuses(AccountMore("acc", AccountInput{Now: now,
		Tokens:  []cf.APIToken{tok("ci", false, "", "DNS Write"), tok("ro", true, "2027-01-01T00:00:00Z", "DNS Read")},
		Apps:    []cf.AccessApp{{Name: "a", Policies: []cf.AccessPolicy{{Decision: "bypass", Include: []map[string]json.RawMessage{{"everyone": j(map[string]any{})}}}}}},
		Logpush: []cf.LogpushJob{{Dataset: "audit_logs", Enabled: true}},
	}))
	if got["ACC-04"] != Fail || got["ACC-05"] != Fail || got["LOG-02"] != Pass {
		t.Fatalf("%v", got)
	}
	got = statuses(AccountMore("acc", AccountInput{Now: now, Tokens: []cf.APIToken{tok("ro", true, "2027-01-01T00:00:00Z", "DNS Read")}, AppsErr: "403"}))
	if got["ACC-04"] != Pass || got["ACC-05"] != Unknown || got["LOG-02"] != Fail {
		t.Fatalf("%v", got)
	}
}

func TestHoldRegistrarAPIShieldAndAudit(t *testing.T) {
	z := weakZone()
	z.Hold = &cf.ZoneHold{Hold: true, IncludeSubdomains: j("false")}
	z.Registrar = &cf.RegDomain{Name: "weak.test", Locked: bp(false)}
	z.APIOperations, z.SchemaAction = 3, "none"
	rs := Zone(context.Background(), z, fakeRes{"gone.azurewebsites.net": false, "ns1.unregistered.example": false, "unregistered.example": false})
	got := statuses(rs)
	if got["DNS-05"] != Partial || got["DNS-06"] != Fail || got["WAF-12"] != Fail {
		t.Fatalf("%v %v %v", got["DNS-05"], got["DNS-06"], got["WAF-12"])
	}
	Attribute(rs, []AuditEvent{
		{When: "2", Actor: "a", Hay: "change zone_setting other.test min_tls_version"},
		{When: "1", Actor: "b", Hay: "change zone_setting weak.test min_tls_version 1.0"},
	}, nil)
	for _, r := range rs {
		if r.Control == "TLS-02" && (len(r.Changes) != 1 || r.Changes[0].Actor != "b") {
			t.Fatalf("TLS-02 changes %+v", r.Changes)
		}
	}
	if got := statuses(AccountMore("acc", AccountInput{SSO: []cf.SSOConnector{{EmailDomain: "x.test", Enabled: true}}})); got["ACC-06"] != Pass {
		t.Fatalf("%v", got)
	}
}

func TestSecretLikeAndCache(t *testing.T) {
	for n, want := range map[string]bool{"DB_PASSWORD": true, "API_KEY": true, "JWT_SIGNING_KEY": true, "STRIPE_SECRET": true,
		"AUTH_URL": false, "REGION": false, "CLIENT_ID": false, "UPSTREAM_URL": false, "SECRET_URL": true} {
		if SecretLike(n) != want {
			t.Errorf("SecretLike(%s) = %v", n, !want)
		}
	}
	z := weakZone()
	z.Settings["cache_deception_armor"] = j("on")
	tr := true
	p := &cf.ActionParams{Cache: &tr}
	p.EdgeTTL = &struct {
		Mode string `json:"mode"`
	}{"override_origin"}
	z.CacheRules = []cf.Rule{{Action: "set_cache_settings", Expression: `http.request.uri.path.extension eq "css"`, Params: p}}
	if got := statuses(Zone(context.Background(), z, fakeRes{}))["EDGE-06"]; got != Pass {
		t.Fatalf("static cache rule: %v", got)
	}
	z.CacheRules[0].Expression = "true"
	if got := statuses(Zone(context.Background(), z, fakeRes{}))["EDGE-06"]; got != Partial {
		t.Fatalf("cache everything with armor: %v", got)
	}
}

func TestMoreControls(t *testing.T) {
	z := ZoneInput{Name: "x.test", Err: map[string]string{}, Legacy: &cf.LegacyFirewall{Lockdowns: 1, Errs: map[string]string{}},
		Settings:       map[string]json.RawMessage{"0rtt": j("on"), "security_header": j(map[string]any{"strict_transport_security": map[string]any{"enabled": true, "include_subdomains": false}})},
		RateLimitExprs: []string{`http.request.uri.path contains "/search"`},
		DNS: []Record{
			{Type: "A", Name: "x.test", Content: "192.0.2.1", Proxied: true},
			{Type: "A", Name: "uat.x.test", Content: "192.0.2.2", Proxied: true},
			{Type: "A", Name: "a.qa.x.test", Content: "192.0.2.3", Proxied: true},
			{Type: "A", Name: "stage.x.test", Content: "192.0.2.4", Proxied: true},
			{Type: "A", Name: "dev.x.test", Content: "192.0.2.5"},
			{Type: "A", Name: "test.x.test", Content: "10.0.0.5"},
			{Type: "CNAME", Name: "*.x.test", Content: "x.test", Proxied: true},
			{Type: "TXT", Name: "x.test", Content: "v=spf1 -all"},
		}}
	rs := moreZoneControls(z, true)
	got := map[string]Result{}
	for _, r := range rs {
		got[r.Control] = r
	}
	want := map[string]Status{"WAF-13": Fail, "WAF-14": Fail, "TLS-07": Fail, "TLS-08": Fail, "DNS-07": Partial, "DNS-08": Fail, "MAIL-04": Fail}
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %s (%s), want %s", id, got[id].Status, got[id].Evidence, st)
		}
	}

	// account controls
	var out []Result
	accessControls(AccountInput{
		Members:        []Member{{Email: "a@corp.test"}, {Email: "b@ops.corp.test"}, {Email: "c@gmail.com", Roles: []string{"Administrator"}}},
		CompanyDomains: []string{"corp.test"},
		Apps: []cf.AccessApp{{Name: "A", SessionDuration: "720h", Policies: []cf.AccessPolicy{{Name: "p", Decision: "allow",
			Include: []map[string]json.RawMessage{{"email_domain": j(map[string]any{"domain": "Gmail.com"})}}}}}},
	}, func(r Result) { out = append(out, r) })
	st := statuses(out)
	if st["ACC-09"] != Fail || st["ACC-10"] != Fail || st["ACC-11"] != Fail {
		t.Errorf("account %v", st)
	}

	routed := map[string]bool{"api": true}
	if r := workersDev([]cf.WorkerScript{{Name: "api", DevURL: bp(true)}, {Name: "solo", DevURL: bp(true)}}, "", routed); r.Status != Fail {
		t.Errorf("DATA-03 %v", r)
	}
	if r := workersDev([]cf.WorkerScript{{Name: "api", DevURL: bp(false)}}, "", routed); r.Status != Pass {
		t.Errorf("DATA-03 %v", r)
	}
}

func ctlResult(t *testing.T, rs []Result, id string) Result {
	t.Helper()
	for _, r := range rs {
		if r.Control == id {
			return r
		}
	}
	t.Fatalf("no %s result", id)
	return Result{}
}

func TestDNS01BrokenVsDangling(t *testing.T) {
	z := weakZone()
	z.DNS = []Record{{Type: "NS", Name: "prod.weak.test", Content: "ns-1.dns-provider.test"}}
	// The host is missing but its domain resolves: broken delegation, not a takeover.
	r := ctlResult(t, Zone(context.Background(), z, fakeRes{"ns-1.dns-provider.test": false}), "DNS-01")
	if r.Status != Partial || !strings.Contains(r.Items[0], "dns-provider.test exists") {
		t.Fatalf("typo: want Partial, got %s %v", r.Status, r.Items)
	}
	// Neither host nor domain resolves: the domain may be registrable.
	z.DNS = []Record{{Type: "NS", Name: "campaign.weak.test", Content: "ns12.unregistered.test"}}
	r = ctlResult(t, Zone(context.Background(), z, fakeRes{"ns12.unregistered.test": false, "unregistered.test": false}), "DNS-01")
	if r.Status != Fail {
		t.Fatalf("unregistered: want Fail, got %s %v", r.Status, r.Items)
	}
	// Under a two-label public suffix, the suffix itself does not count as the registered domain.
	if _, ok := registeredParent("ns1.gone.com.tr", func(h string) (bool, bool) { return h == "com.tr", true }); ok {
		t.Fatal("com.tr treated as a registered domain")
	}
	if p, ok := registeredParent("ns1.x.gone.com.tr", func(h string) (bool, bool) { return h == "gone.com.tr", true }); !ok || p != "gone.com.tr" {
		t.Fatalf("parent %q %v", p, ok)
	}
}

func TestWAF01FreePlan(t *testing.T) {
	z := weakZone()
	z.Managed = nil
	z.Plan = "Free Website"
	if r := ctlResult(t, Zone(context.Background(), z, fakeRes{}), "WAF-01"); r.Status != NA {
		t.Fatalf("free plan: want NA, got %s %s", r.Status, r.Evidence)
	}
	z.Plan = "Pro Website"
	if r := ctlResult(t, Zone(context.Background(), z, fakeRes{}), "WAF-01"); r.Status != Fail {
		t.Fatalf("pro plan: want Fail, got %s %s", r.Status, r.Evidence)
	}
}

func TestAuditDedupe(t *testing.T) {
	ev := func(when, actor string) AuditEvent {
		return AuditEvent{When: when, Actor: actor, Action: "rulesets_update", Target: "rulesets", Hay: "ruleset weak.test"}
	}
	rs := []Result{{Control: "WAF-01", Zone: "weak.test", Status: Fail}}
	Attribute(rs, []AuditEvent{ev("2026-12-15T10:00:00Z", "a@x"), ev("2026-12-15T09:00:00Z", "a@x"), ev("2026-12-15T08:00:00Z", "system"),
		ev("2026-12-15T07:00:00Z", "a@x"), ev("2026-12-14T07:00:00Z", "a@x")}, nil)
	c := rs[0].Changes
	if len(c) != 2 || c[0].Count != 3 || c[1].Count != 0 {
		t.Fatalf("changes %+v", c)
	}
}

func TestPlanAndScopeAwareFindings(t *testing.T) {
	z := weakZone()
	z.Plan = "Free Website"
	z.Managed = nil
	st := statuses(Zone(context.Background(), z, fakeRes{}))
	if st["WAF-04"] != NA || st["DNS-05"] != NA {
		t.Errorf("free plan: WAF-04 %s DNS-05 %s", st["WAF-04"], st["DNS-05"])
	}
	z.Plan = "Enterprise Website"
	if st := statuses(Zone(context.Background(), z, fakeRes{})); st["DNS-05"] != Fail {
		t.Errorf("enterprise without hold: DNS-05 %s", st["DNS-05"])
	}

	// DDoS off only for the company's own IP list is partial; for all traffic it fails.
	z = weakZone()
	z.DDoS = []cf.Rule{{Action: "execute", Expression: "ip.src in $own_ips", Params: &cf.ActionParams{Overrides: &cf.Overrides{Action: "log"}}}}
	if r := ctlResult(t, Zone(context.Background(), z, fakeRes{}), "EDGE-01"); r.Status != Partial {
		t.Errorf("scoped DDoS: %s %s", r.Status, r.Evidence)
	}

	// No rate limiting at all is WAF-09's finding, not WAF-13's.
	z = weakZone()
	z.RateLimitRules, z.RateLimitExprs = 0, nil
	if st := statuses(Zone(context.Background(), z, fakeRes{})); st["WAF-09"] != Fail || st["WAF-13"] != NA {
		t.Errorf("rate limits: WAF-09 %s WAF-13 %s", st["WAF-09"], st["WAF-13"])
	}

	// A domain with no MX and no SPF is judged by MAIL-04 only.
	z = weakZone()
	z.DNS = []Record{{Type: "A", Name: "weak.test", Content: "192.0.2.1", Proxied: true}}
	if st := statuses(Zone(context.Background(), z, fakeRes{})); st["MAIL-01"] != NA || st["MAIL-02"] != NA || st["MAIL-04"] != Fail {
		t.Errorf("no-mail: MAIL-01 %s MAIL-02 %s MAIL-04 %s", st["MAIL-01"], st["MAIL-02"], st["MAIL-04"])
	}
	z.DNS = append(z.DNS, Record{Type: "MX", Name: "weak.test", Content: "mx.weak.test"})
	if st := statuses(Zone(context.Background(), z, fakeRes{})); st["MAIL-01"] != Fail || st["MAIL-04"] != NA {
		t.Errorf("mail domain: MAIL-01 %s MAIL-04 %s", st["MAIL-01"], st["MAIL-04"])
	}
}

func TestWAF03DefaultLog(t *testing.T) {
	z := weakZone()
	for i := range z.Managed {
		z.Managed[i].LogOnly = []Sig{{ID: "a1", Description: "new CVE", Why: "default"}}
		z.Managed[i].RulesetLog = false
	}
	r := ctlResult(t, Zone(context.Background(), z, fakeRes{}), "WAF-03")
	if r.Status != Pass || !strings.HasPrefix(r.Items[0], "default-log · ") {
		t.Fatalf("default log: %s %v", r.Status, r.Items)
	}
	z.Managed[0].LogOnly = append(z.Managed[0].LogOnly, Sig{ID: "b2", Description: "sqli", Why: "rule override"})
	if r := ctlResult(t, Zone(context.Background(), z, fakeRes{}), "WAF-03"); r.Status != Partial {
		t.Fatalf("override log: %s %s", r.Status, r.Evidence)
	}
}
