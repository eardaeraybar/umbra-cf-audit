package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"umbra/cf"
	"umbra/checks"
)

// stub replaces the answer of one path of fakeCloudflare.
type stub struct {
	body string
	code int
}

// scanWith runs a full scan with some answers replaced and returns the results by control.
func scanWith(t *testing.T, ov map[string]stub) map[string]checks.Result {
	var m []string
	base := fakeCloudflare(t, &m)
	defer base.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o, ok := ov[r.URL.Path]; ok {
			if o.code == 0 {
				o.code = 200
			}
			w.WriteHeader(o.code)
			if o.code >= 400 {
				w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"denied"}]}`))
			} else {
				w.Write([]byte(`{"success":true,"result":` + o.body + `,"result_info":{"total_pages":1}}`))
			}
			return
		}
		base.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c, _ := cf.New(srv.URL, func() (string, error) { return "t", nil }, srv.Client().Transport)
	cfg := &Config{}
	cfg.defaults()
	s := (&Scanner{cfg: cfg, client: c}).Run(context.Background(), func(string) {})
	out := map[string]checks.Result{}
	for _, r := range s.AllResults() {
		out[r.Control] = r
	}
	return out
}

// Edge cases where a simple reading of the configuration would give the wrong result.
func TestScanRegressions(t *testing.T) {
	zp, ap := "/zones/"+zid, "/accounts/"+aid
	phase := func(base, ph string) string { return base + "/rulesets/phases/" + ph + "/entrypoint" }
	man, cus, rl := phase(zp, "http_request_firewall_managed"), phase(zp, "http_request_firewall_custom"), phase(zp, "http_ratelimit")
	aman, acus, arl := phase(ap, "http_request_firewall_managed"), phase(ap, "http_request_firewall_custom"), phase(ap, "http_ratelimit")
	cmr := checks.CloudflareManagedID
	none, denied := stub{`{"rules":[]}`, 0}, stub{"", 403}
	rules := func(s string) stub { return stub{`{"rules":[` + s + `]}`, 0} }
	exec := func(e string) string {
		return `{"id":"x","action":"execute","expression":"` + e + `","action_parameters":{"id":"` + cmr + `"}}`
	}
	skip := func(e, params string) string {
		return `{"action":"skip","expression":"` + e + `","action_parameters":` + params + `}`
	}
	zone := func(extra string) stub {
		return stub{`[{"id":"` + zid + `","name":"test.example",` + extra + `,"account":{"id":"` + aid + `"}}]`, 0}
	}
	type m = map[string]stub
	type want = map[string]checks.Status
	const pass, partial, fail, unknown, na = checks.Pass, checks.Partial, checks.Fail, checks.Unknown, checks.NA
	for _, c := range []struct {
		name string
		in   m
		want want
	}{
		{"managed exception skips everything", m{cus: none, man: rules(skip("true", `{"ruleset":"current"}`) + "," + exec("true"))}, want{"WAF-01": fail, "WAF-07": fail}},
		{"exception by ruleset id", m{cus: none, man: rules(skip("true", `{"rulesets":["`+cmr+`"]}`) + "," + exec("true"))}, want{"WAF-01": fail, "WAF-07": fail}},
		{"exception after the execute rule has no effect", m{cus: none, man: rules(exec("true") + "," + skip("true", `{"ruleset":"current"}`))}, want{"WAF-01": pass, "WAF-07": pass}},
		{"exception for single rules", m{cus: none, man: rules(skip("true", `{"rules":{"`+cmr+`":["r1"]}}`) + "," + exec("true"))}, want{"WAF-01": pass, "WAF-07": partial}},
		{"account phases unreadable", m{man: none, cus: none, aman: denied, arl: denied, acus: denied}, want{"WAF-01": unknown, "WAF-02": unknown, "WAF-04": unknown, "WAF-07": unknown, "WAF-09": unknown, "WAF-13": unknown}},
		{"account phases unreadable, zone deployed", m{aman: denied, arl: denied, acus: denied}, want{"WAF-01": pass, "WAF-07": fail}},
		{"account phases unreadable, Pro zone", m{man: none, aman: denied, "/zones": zone(`"status":"active","plan":{"name":"Pro Website"}`)}, want{"WAF-01": fail}},
		{"account allow rules unreadable", m{ap + "/firewall/access_rules/rules": denied, zp + "/firewall/access_rules/rules": {"[]", 0}}, want{"WAF-08": unknown}},
		{"account rule names the zone", m{man: none, aman: rules(exec(`(cf.zone.name in {\"test.example\" \"b.example\"}) and cf.zone.plan eq \"ENT\"`))}, want{"WAF-01": pass}},
		{"account rule excludes the zone", m{man: none, aman: rules(exec(`cf.zone.name ne \"test.example\"`))}, want{"WAF-01": fail}},
		{"account rate limit ruleset is off", m{rl: none, arl: rules(`{"action":"execute","expression":"true","action_parameters":{"id":"rs"}}`), ap + "/rulesets/rs": rules(`{"action":"block","enabled":false,"expression":"true"}`)}, want{"WAF-09": fail, "WAF-13": na}},
		{"account rate limit ruleset covers login", m{rl: none, arl: rules(`{"action":"execute","expression":"true","action_parameters":{"id":"rs"}}`), ap + "/rulesets/rs": rules(`{"action":"block","expression":"http.request.uri.path eq \"/login\""}`)}, want{"WAF-09": pass, "WAF-13": pass}},
		{"rate limit only logs", m{rl: rules(`{"action":"log","expression":"http.request.uri.path eq \"/login\""}`)}, want{"WAF-09": partial, "WAF-13": na}},
		{"skip for a country", m{cus: rules(skip(`ip.src.country eq \"TR\"`, `{"phases":["http_request_firewall_managed"]}`))}, want{"WAF-07": fail}},
		{"skip of later custom rules", m{cus: rules(skip("true", `{"ruleset":"current"}`) + `,{"action":"block","expression":"ip.src eq 192.0.2.1"}`)}, want{"WAF-07": fail}},
		{"verified bot skip is not bot protection", m{cus: rules(skip("cf.client.bot", `{"phases":["http_ratelimit"]}`)), zp + "/bot_management": {`{"fight_mode":false}`, 0}}, want{"EDGE-02": fail}},
		{"leaked credential checks unreadable", m{zp + "/leaked-credential-checks": denied}, want{"WAF-06": unknown}},
		{"pending CNAME setup", m{"/zones": zone(`"status":"pending","type":"partial","plan":{"name":"Enterprise Website"}`)}, want{"ORG-01": partial, "DNS-01": na, "DNS-03": na, "DNS-08": na, "MAIL-02": na, "MAIL-04": na, "DNS-05": fail}},
		{"moved zone", m{"/zones": zone(`"status":"moved","plan":{"name":"Enterprise Website"}`)}, want{"ORG-01": fail}},
		{"expired pack", m{zp + "/ssl/certificate_packs": {`[{"type":"advanced","status":"expired","hosts":["api.test.example"],"certificates":[]},{"type":"universal","status":"active","hosts":["test.example"],"certificates":[{"expires_on":"2099-01-01T00:00:00Z"}]}]`, 0}}, want{"TLS-06": fail}},
		{"expired pack that was replaced", m{zp + "/ssl/certificate_packs": {`[{"type":"advanced","status":"expired","hosts":["api.test.example"],"certificates":[]},{"type":"universal","status":"active","hosts":["*.test.example"],"certificates":[{"expires_on":"2099-01-01T00:00:00Z"}]}]`, 0}}, want{"TLS-06": pass}},
		{"Logpush keeps failing", m{zp + "/logpush/jobs": {`[{"id":1,"dataset":"firewall_events","enabled":true,"last_error":"2026-12-02T00:00:00Z","last_complete":"2026-06-01T00:00:00Z"}]`, 0}}, want{"LOG-01": fail}},
		{"Logpush recovered", m{zp + "/logpush/jobs": {`[{"id":1,"dataset":"firewall_events","enabled":true,"last_error":"2026-06-01T00:00:00Z","last_complete":"2026-12-02T00:00:00Z"}]`, 0}}, want{"LOG-01": pass}},
		{"Everyone limited by Require", m{ap + "/access/apps": {`[{"name":"hr","policies":[{"decision":"allow","include":[{"everyone":{}}],"require":[{"group":{"id":"g"}}]}]}]`, 0}}, want{"ACC-05": partial}},
		{"Page Rule turns SSL off", m{zp + "/pagerules": {`[{"status":"active","targets":[{"constraint":{"value":"test.example/*"}}],"actions":[{"id":"ssl","value":"off"}]}]`, 0}}, want{"WAF-10": fail}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := scanWith(t, c.in)
			for id, st := range c.want {
				if got[id].Status != st {
					t.Errorf("%s: want %s, got %s (%s)", id, st, got[id].Status, got[id].Evidence)
				}
			}
		})
	}
}

func TestProber(t *testing.T) {
	addrs := map[string]string{"app.azurewebsites.net": "20.50.2.1", "site.pages.dev": "172.66.40.1", "locked.example.net": "20.50.2.2", "shut.example.net": "20.50.2.3"}
	p := &Prober{
		lookup: func(_ context.Context, h string) ([]netip.Addr, error) {
			if a, ok := addrs[h]; ok {
				return []netip.Addr{netip.MustParseAddr(a)}, nil
			}
			return nil, errors.New("no such host")
		},
		get: func(_ context.Context, ip, host string) (int, string, error) {
			switch ip {
			case "20.50.2.1":
				return 200, "", nil
			case "20.50.2.2":
				return 403, "", nil
			}
			return 0, "", errors.New("timeout")
		},
	}
	run := func(contents ...string) *ProbeResult {
		z := &ZoneReport{Name: "test.example"}
		for _, c := range contents {
			z.DNS = append(z.DNS, cf.DNSRecord{Type: "CNAME", Name: c + ".test.example", Content: c, Proxied: true})
		}
		return p.Run(context.Background(), []*ZoneReport{z})["test.example"]
	}
	for _, c := range []struct {
		target                         string
		open, refused, tested, skipped int
	}{
		{"app.azurewebsites.net", 1, 0, 1, 0}, {"locked.example.net", 0, 1, 1, 0}, {"shut.example.net", 0, 0, 1, 0},
		{"site.pages.dev", 0, 0, 0, 0}, {"x.cfargotunnel.com", 0, 0, 0, 0}, {"gone.example.net", 0, 0, 0, 1},
	} {
		r := run(c.target)
		if len(r.Open) != c.open || len(r.Refused) != c.refused || r.Tested != c.tested || r.Skipped != c.skipped {
			t.Errorf("%s: %+v", c.target, r)
		}
	}
	p.Max = 1
	if r := run("app.azurewebsites.net", "locked.example.net"); r.Tested != 1 || r.Skipped != 1 {
		t.Errorf("limit: %+v", r)
	}
}
