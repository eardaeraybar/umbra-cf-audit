package main

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"umbra/cf"
	"umbra/checks"
)

const zid = "0123456789abcdef0123456789abcdef"
const aid = "fedcba9876543210fedcba9876543210"

// fakeCloudflare serves a tiny account with one zone and records every method it sees.
func fakeCloudflare(t *testing.T, methods *[]string) *httptest.Server {
	ok := func(w http.ResponseWriter, result string) {
		w.Write([]byte(`{"success":true,"errors":[],"result":` + result + `,"result_info":{"page":1,"per_page":50,"total_pages":1}}`))
	}
	notFound := func(w http.ResponseWriter) {
		w.WriteHeader(404)
		w.Write([]byte(`{"success":false,"errors":[{"code":10003,"message":"not found"}]}`))
	}
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*methods = append(*methods, r.Method+" "+r.URL.Path)
		p := r.URL.Path
		zp, ap := "/zones/"+zid, "/accounts/"+aid
		switch {
		case p == "/accounts":
			ok(w, `[{"id":"`+aid+`","name":"Test Co"}]`)
		case p == ap:
			ok(w, `{"id":"`+aid+`","name":"Test Co","settings":{"enforce_twofactor":false}}`)
		case p == ap+"/members":
			ok(w, `[{"id":"m1","status":"accepted","user":{"email":"ops@test.example","two_factor_authentication_enabled":false},"roles":[{"name":"Administrator"}]}]`)
		case strings.HasPrefix(p, ap+"/rulesets/phases/"):
			notFound(w)
		case p == ap+"/rulesets/"+checks.CloudflareManagedID:
			ok(w, `{"id":"`+checks.CloudflareManagedID+`","name":"Cloudflare Managed Ruleset","rules":[
				{"id":"r1","description":"SQLi","action":"block","categories":["sqli"]},
				{"id":"r2","description":"XSS","action":"block","categories":["xss"]},
				{"id":"r3","description":"Old","action":"block","enabled":false}]}`)
		case p == ap+"/firewall/access_rules/rules":
			ok(w, `[]`)
		case p == ap+"/tokens":
			ok(w, `[{"id":"t1","name":"ci","status":"active","policies":[{"effect":"allow","permission_groups":[{"name":"DNS Write"}]}]}]`)
		case p == ap+"/access/apps":
			ok(w, `[]`)
		case p == ap+"/logpush/jobs", p == zp+"/logpush/jobs":
			ok(w, `[]`)
		case p == zp+"/leaked-credential-checks":
			ok(w, `{"enabled":true}`)
		case p == zp+"/page_shield":
			ok(w, `{"enabled":false}`)
		case p == ap+"/r2/buckets":
			ok(w, `{"buckets":[{"name":"exports"}]}`)
		case p == ap+"/r2/buckets/exports/domains/managed":
			ok(w, `{"bucketId":"b","domain":"pub-x.r2.dev","enabled":true}`)
		case p == ap+"/r2/buckets/exports/domains/custom":
			ok(w, `{"domains":[]}`)
		case p == ap+"/workers/scripts":
			ok(w, `[{"id":"api"}]`)
		case p == ap+"/workers/scripts/api/settings":
			ok(w, `{"bindings":[{"name":"DB_PASSWORD","type":"plain_text","text":"do-not-store-me"},{"name":"REGION","type":"plain_text","text":"eu"}]}`)
		case p == ap+"/workers/scripts/api/subdomain":
			ok(w, `{"enabled":true,"previews_enabled":true}`)
		case p == ap+"/workers/domains":
			ok(w, `[{"hostname":"api.test.example","service":"api"}]`)
		case p == zp+"/firewall/lockdowns", p == zp+"/firewall/ua_rules":
			ok(w, `[]`)
		case p == zp+"/rate_limits":
			ok(w, `[{"id":"rl","disabled":false}]`)
		case p == ap+"/gateway/rules", p == ap+"/devices/posture":
			ok(w, `[]`)
		case p == zp+"/pagerules":
			ok(w, `[{"status":"active","targets":[{"target":"url","constraint":{"operator":"matches","value":"test.example/*"}}],
				"actions":[{"id":"cache_level","value":"cache_everything"},{"id":"edge_cache_ttl","value":7200}]}]`)
		case p == zp+"/hold":
			ok(w, `{"hold":false}`)
		case p == zp+"/api_gateway/operations", p == zp+"/workers/routes", p == ap+"/sso_connectors", p == ap+"/registrar/registrations":
			ok(w, `[]`)
		case p == ap+"/audit_logs":
			ok(w, `[{"when":"2026-12-01T10:00:00Z","action":{"type":"update","result":true},"actor":{"email":"ops@test.example"},
				"resource":{"type":"ruleset"},"metadata":{"zone_name":"test.example"}}]`)
		case p == ap+"/tokens/verify":
			ok(w, `{"id":"t1","status":"active"}`)
		case p == "/zones":
			ok(w, `[{"id":"`+zid+`","name":"test.example","status":"active","plan":{"name":"Enterprise Website"},"account":{"id":"`+aid+`","name":"Test Co"}}]`)
		case p == zp+"/origin_tls_client_auth/settings":
			ok(w, `{"enabled":false}`)
		case p == zp+"/settings":
			ok(w, `[{"id":"ssl","value":"full"},{"id":"min_tls_version","value":"1.2"},{"id":"always_use_https","value":"on"}]`)
		case p == zp+"/dns_records":
			ok(w, `[{"type":"A","name":"test.example","content":"203.0.113.9","proxied":true},{"type":"A","name":"ftp.test.example","content":"203.0.113.9","proxied":false}]`)
		case p == zp+"/dnssec":
			ok(w, `{"status":"active"}`)
		case p == zp+"/rulesets":
			ok(w, `[{"id":"`+checks.CloudflareManagedID+`","name":"Cloudflare Managed Ruleset","kind":"managed","phase":"http_request_firewall_managed"}]`)
		case p == zp+"/rulesets/phases/http_request_firewall_managed/entrypoint":
			ok(w, `{"id":"e1","rules":[{"id":"x1","action":"execute","expression":"true","enabled":true,
				"action_parameters":{"id":"`+checks.CloudflareManagedID+`","overrides":{"categories":[{"category":"xss","enabled":false}]}}}]}`)
		case p == zp+"/rulesets/phases/http_request_firewall_custom/entrypoint":
			ok(w, `{"id":"e2","rules":[{"id":"s1","action":"skip","expression":"true","enabled":true,"action_parameters":{"phases":["http_request_firewall_managed"]}},
				{"id":"c1","action":"block","expression":"ip.src eq 192.0.2.1","enabled":false}]}`)
		case strings.HasPrefix(p, zp+"/rulesets/phases/"):
			notFound(w)
		case p == zp+"/firewall/access_rules/rules":
			ok(w, `[{"id":"ar1","mode":"whitelist","configuration":{"target":"country","value":"TR"},"scope":{"type":"zone"}}]`)
		case p == zp+"/bot_management":
			w.WriteHeader(403)
			w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
		case p == zp+"/ssl/certificate_packs":
			ok(w, `[]`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, p)
			notFound(w)
		}
	}))
}

func TestScanEndToEnd(t *testing.T) {
	var methods []string
	srv := fakeCloudflare(t, &methods)
	defer srv.Close()
	client, err := cf.New(srv.URL, func() (string, error) { return "t", nil }, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.defaults()
	snap := (&Scanner{cfg: cfg, client: client}).Run(context.Background(), func(string) {})
	if b, _ := json.Marshal(snap); strings.Contains(string(b), "do-not-store-me") {
		t.Error("a plain text Worker variable value ended up in the snapshot")
	}
	if len(snap.Errors) != 0 || len(snap.Zones) != 1 {
		t.Fatalf("errors=%v zones=%d", snap.Errors, len(snap.Zones))
	}
	st := map[string]checks.Status{}
	for _, r := range snap.AllResults() {
		st[r.Control] = r.Status
	}
	want := map[string]checks.Status{
		"WAF-01": checks.Pass, "WAF-02": checks.Partial, "WAF-03": checks.Pass, "WAF-07": checks.Fail, "WAF-08": checks.Fail,
		"WAF-09": checks.Fail, "TLS-01": checks.Partial, "ORG-02": checks.Fail, "ORG-03": checks.Fail, "ACC-01": checks.Fail,
		"EDGE-02": checks.Unknown, // bot endpoint returns 403 in the fake
		"WAF-06":  checks.Pass, "WAF-11": checks.Partial, "EDGE-05": checks.Fail, "LOG-01": checks.Fail, "LOG-02": checks.Fail,
		"ACC-04": checks.Fail, "ACC-05": checks.NA, "DNS-05": checks.Fail, "DNS-06": checks.NA, "WAF-12": checks.NA, "ACC-06": checks.Fail,
		"DATA-01": checks.Fail, "DATA-02": checks.Fail, "DATA-03": checks.Fail, "WAF-14": checks.Fail, "ACC-07": checks.NA, "ACC-08": checks.NA, "EDGE-06": checks.Fail,
	}
	for id, s := range want {
		if st[id] != s {
			t.Errorf("%s: want %s, got %s", id, s, st[id])
		}
	}
	for _, m := range methods {
		if !strings.HasPrefix(m, "GET ") {
			t.Errorf("non-GET request during scan: %s", m)
		}
	}
	if snap.Token == nil || !snap.Token.Write || snap.Token.Kind != "account" {
		t.Errorf("self token: %+v", snap.Token)
	}
	attributed := false
	for _, r := range snap.Zones[0].Results {
		if r.Control == "WAF-02" && len(r.Changes) == 1 && r.Changes[0].Actor == "ops@test.example" {
			attributed = true
		}
	}
	if !attributed {
		t.Error("audit log entry not attached to WAF-02")
	}
	z := snap.Zones[0]
	if len(z.Deployments) != 1 || len(z.Deployments[0].OffOverride) != 1 || z.Score.Score <= 0 || snap.Score.Grade == "" {
		t.Fatalf("zone report: %+v", z)
	}
}

func newTestServer(t *testing.T) http.Handler {
	cfg := &Config{}
	cfg.defaults()
	st := &State{demo: true, snap: demoSnapshot(), hist: &History{}}
	s := &server{hist: &History{}, cfg: cfg, st: st, act: &Activity{}, allowedHosts: allowedHosts(cfg.Listen, cfg.Port), info: map[string]any{}}
	return s.routes()
}

func TestGuard(t *testing.T) {
	h := newTestServer(t)
	do := func(method, host, path, body string, hdr map[string]string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = host
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := do("GET", "evil.example:8766", "/api/state", "", nil); c != 403 {
		t.Errorf("rebinding host: %d", c)
	}
	if c := do("GET", "127.0.0.1:8766", "/api/state", "", nil); c != 200 {
		t.Errorf("state: %d", c)
	}
	if c := do("POST", "127.0.0.1:8766", "/api/scan", "{}", map[string]string{"Content-Type": "text/plain"}); c != 403 {
		t.Errorf("csrf: %d", c)
	}
	json := map[string]string{"Content-Type": "application/json", "X-Umbra": "1"}
	if c := do("POST", "127.0.0.1:8766", "/api/scan", "{}", json); c != 202 {
		t.Errorf("scan: %d", c)
	}
	if c := do("GET", "127.0.0.1:8766", "/api/results.csv?all=1", "", nil); c != 200 {
		t.Errorf("csv: %d", c)
	}
}

func TestStateHidesHeavyFields(t *testing.T) {
	h := newTestServer(t)
	req := httptest.NewRequest("GET", "/api/state", nil)
	req.Host = "127.0.0.1:8766"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var r struct {
		Snapshot struct {
			Zones []map[string]any `json:"zones"`
		} `json:"snapshot"`
	}
	json.Unmarshal(rr.Body.Bytes(), &r)
	if len(r.Snapshot.Zones) == 0 {
		t.Fatal("empty demo state")
	}
	if _, ok := r.Snapshot.Zones[0]["dns"]; ok {
		t.Error("state should not carry DNS records")
	}
}

func TestDemoCoversControls(t *testing.T) {
	snap := demoSnapshot()
	seen := map[checks.Status]bool{}
	for _, r := range snap.AllResults() {
		seen[r.Status] = true
	}
	if !seen[checks.Pass] || !seen[checks.Fail] || !seen[checks.Partial] || snap.Score.Score <= 0 {
		t.Fatalf("demo statuses %v score %+v", seen, snap.Score)
	}
}

func TestCSVSafe(t *testing.T) {
	if csvSafe("=HYPERLINK(1)") != "'=HYPERLINK(1)" || csvSafe("ok") != "ok" {
		t.Fatal("csv injection not neutralised")
	}
}

func TestChanges(t *testing.T) {
	s := demoSnapshot()
	ch := computeChanges(demoPast(s), s)
	if ch.Since == "" || len(ch.New) != 3 || len(ch.Resolved) != 3 {
		t.Fatalf("new=%v resolved=%+v", ch.New, ch.Resolved)
	}
	if ch.FirstSeen["ORG-02|shop.example"] != s.Finished.Format("2006-01-02T15:04:05Z07:00") {
		t.Errorf("new issue first seen %s", ch.FirstSeen["ORG-02|shop.example"])
	}
	if ch.FirstSeen["WAF-01|corp.example"] >= ch.FirstSeen["MAIL-03|shop.example"] {
		t.Errorf("first seen order: %v", ch.FirstSeen)
	}
	// History written before revisions existed counts as revision 1 everywhere.
	if !slices.Contains(ch.Updated, "DNS-01") || slices.Contains(ch.Updated, "TLS-01") {
		t.Errorf("updated %v", ch.Updated)
	}
	past := demoPast(s)
	for i := range past {
		past[i].Revs = maps.Clone(checks.Revisions)
	}
	if c := computeChanges(past, s); len(c.Updated) != 0 {
		t.Errorf("same revisions: updated %v", c.Updated)
	}
	if c := computeChanges(nil, s); c.Since != "" || len(c.New) != 0 {
		t.Errorf("no history: %+v", c)
	}
}

func TestHistoryDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.jsonl")
	h := &History{path: path}
	now := time.Now().UTC()
	old, mid, recent := now.AddDate(0, 0, -100), now.AddDate(0, 0, -40), now.AddDate(0, 0, -1)
	for _, ts := range []time.Time{old, mid, recent} {
		h.Append(&Snapshot{Finished: ts, Zones: []*ZoneReport{{Name: "shop.example"}}})
	}
	// A line that cannot be parsed must survive a rewrite.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("not json\n")
	f.Close()
	if n, err := h.Delete(nil, now.AddDate(0, 0, -90)); err != nil || n != 1 {
		t.Fatalf("older than 90 days: n=%d err=%v", n, err)
	}
	if n, err := h.Delete([]string{recent.Format(time.RFC3339)}, time.Time{}); err != nil || n != 1 {
		t.Fatalf("by time: n=%d err=%v", n, err)
	}
	es := h.Read(100)
	if len(es) != 1 || es[0].Time != mid.Format(time.RFC3339) {
		t.Fatalf("left: %+v", es)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "not json") {
		t.Error("unparseable line dropped")
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix modes
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if n, err := h.Delete([]string{"nope"}, time.Time{}); err != nil || n != 0 {
		t.Errorf("no match: n=%d err=%v", n, err)
	}
}

func TestHistoryDeleteAPI(t *testing.T) {
	h := newTestServer(t) // demo: there is no history file to change
	req := httptest.NewRequest("POST", "/api/history/delete", strings.NewReader(`{"older_than_days":30}`))
	req.Host = "127.0.0.1:8766"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Umbra", "1")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 409 {
		t.Errorf("demo delete: %d", rr.Code)
	}
}
