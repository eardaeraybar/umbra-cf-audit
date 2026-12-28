package checks

import (
	"slices"
	"strings"
)

// AuditEvent is an account audit log entry reduced to what is shown next to a finding.
// Hay is a lower-cased text used only for matching; it is dropped from JSON.
type AuditEvent struct {
	When   string `json:"when"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Count  int    `json:"count,omitempty"` // >1 when the same change was made several times that day
	Hay    string `json:"-"`
}

// auditKeys lists, per control, words that mark an audit entry as related. Matching is a
// heuristic on the entry's action, resource and changed values.
var auditKeys = map[string][]string{
	"WAF-01": {"ruleset", "waf"}, "WAF-02": {"ruleset", "waf"}, "WAF-03": {"ruleset", "waf"},
	"WAF-04": {"ruleset", "waf"}, "WAF-05": {"ruleset", "waf"}, "WAF-06": {"leaked", "credential", "ruleset"},
	"WAF-07": {"ruleset", "firewall"}, "WAF-08": {"access_rule", "access rule", "firewall"},
	"WAF-09": {"ratelimit", "rate_limit", "rate limit"}, "WAF-10": {"http_config_settings", "config"},
	"WAF-11": {"ruleset", "firewall"}, "WAF-12": {"api_gateway", "schema", "api shield"},
	"EDGE-01": {"ddos"}, "EDGE-02": {"bot"}, "EDGE-03": {"security_level", "browser_check"},
	"EDGE-04": {"development_mode"}, "EDGE-05": {"page_shield"},
	"ORG-01": {"pause"}, "ORG-02": {"dns"}, "ORG-03": {"origin_tls_client_auth", "origin pull"}, "ORG-04": {"dns", "origin"},
	"TLS-01": {`"ssl"`, "ssl_mode", "ssl mode"}, "TLS-02": {"min_tls_version"}, "TLS-03": {"always_use_https"},
	"TLS-04": {"security_header", "strict_transport"}, "TLS-05": {"tls_1_3"}, "TLS-06": {"certificate"},
	"DNS-01": {"dns"}, "DNS-03": {"dnssec"}, "DNS-04": {"dns"}, "DNS-05": {"hold"}, "DNS-06": {"registrar"},
	"MAIL-01": {"txt", "spf"}, "MAIL-02": {"_dmarc", "dmarc"}, "MAIL-03": {"domainkey", "dkim"},
	"ACC-01": {"two_factor", "twofactor", "2fa"}, "ACC-02": {"member", "role"}, "ACC-03": {"member", "invite"},
	"ACC-04": {"token"}, "ACC-05": {"access"}, "ACC-06": {"sso"},
	"LOG-01": {"logpush"}, "LOG-02": {"logpush"},
}

// Attribute attaches up to three recent related audit events to each failing or partial result.
// zoneIDs maps zone names to IDs; zone results need the entry to name the zone or its ID.
// events must be newest first.
func Attribute(rs []Result, events []AuditEvent, zoneIDs map[string]string) {
	for i := range rs {
		r := &rs[i]
		if r.Status != Fail && r.Status != Partial {
			continue
		}
		keys := auditKeys[r.Control]
		for _, e := range events {
			if r.Zone != "" && !strings.Contains(e.Hay, strings.ToLower(r.Zone)) &&
				(zoneIDs[r.Zone] == "" || !strings.Contains(e.Hay, zoneIDs[r.Zone])) {
				continue
			}
			// Entries made by Cloudflare itself ("system") do not say who changed anything.
			if strings.EqualFold(e.Actor, "system") || !slices.ContainsFunc(keys, func(k string) bool { return strings.Contains(e.Hay, k) }) {
				continue
			}
			// The same actor making the same change on the same day is one entry with a count.
			if j := slices.IndexFunc(r.Changes, func(c AuditEvent) bool {
				return c.Actor == e.Actor && c.Action == e.Action && c.Target == e.Target && day(c.When) == day(e.When)
			}); j >= 0 {
				r.Changes[j].Count = max(r.Changes[j].Count, 1) + 1
				continue
			}
			r.Changes = append(r.Changes, e)
			if len(r.Changes) == 3 {
				break
			}
		}
	}
}

func day(t string) string {
	if len(t) >= 10 {
		return t[:10]
	}
	return t
}
