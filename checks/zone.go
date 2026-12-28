package checks

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"umbra/cf"
)

type Record struct {
	Type    string
	Name    string
	Content string
	Proxied bool
}

// Resolver answers whether a DNS name exists. ok=false with err=nil means NXDOMAIN.
type Resolver interface {
	Exists(ctx context.Context, host string) (ok bool, err error)
}

// Resource keys for ZoneInput.Err.
const (
	RSettings   = "zone settings"
	RDNS        = "DNS records"
	RDNSSEC     = "DNSSEC"
	RAOP        = "Authenticated Origin Pulls"
	RManaged    = "WAF managed rules"
	RCustom     = "WAF custom rules"
	RAccess     = "IP Access rules"
	RRateLimit  = "rate limiting rules"
	RDDoS       = "HTTP DDoS overrides"
	RConfig     = "configuration rules"
	RBot        = "bot settings"
	RCerts      = "edge certificates"
	RLogpush    = "Logpush jobs"
	RLeaked     = "leaked credential checks"
	RPageShield = "Page Shield"
	RHold       = "Zone Hold"
	RRegistrar  = "Registrar domains"
	RAPIShield  = "API Shield"
	RCache      = "Cache Rules"
	RPageRules  = "Page Rules"
	// Account-level resources, which add to what the zone itself deploys.
	RAccManaged   = "account WAF managed rules"
	RAccCustom    = "account WAF custom rules"
	RAccRateLimit = "account rate limiting rules"
	RAccDDoS      = "account HTTP DDoS overrides"
	RAccAccess    = "account IP Access rules"
)

// CustomRule is an enabled-or-not custom WAF rule (skip rules are evaluated separately).
type CustomRule struct {
	Scope, Desc, Action, Expression string
	Enabled                         bool
}

type ZoneInput struct {
	Name, Account, Status, Plan string
	Type                        string // full, partial (CNAME setup) or secondary
	Paused                      bool
	Settings                    map[string]json.RawMessage
	DNS                         []Record
	DNSSEC                      string
	AOP                         *bool
	Managed                     []Deployment     // zone and account deployments that apply to this zone
	Available                   []cf.RulesetMeta // managed rulesets the zone can deploy
	Skips                       []SkipRule
	CustomExprs                 []string // enabled custom rule expressions (bot score use)
	Allow                       []cf.AccessRule
	RateLimitRules              int
	RateLimitExprs              []string // expressions of the enforcing rate limiting rules that apply
	RateLimitLog                []string // expressions of the rate limiting rules that only log
	Legacy                      *cf.LegacyFirewall
	DDoS                        []cf.Rule // ddos_l7 execute rules (zone, else account)
	Config                      []cf.Rule // http_config_settings rules
	Bot                         map[string]any
	Certs                       []cf.CertificatePack
	Custom                      []CustomRule
	Logpush                     []cf.LogpushJob
	Leaked                      *bool
	PageShield                  *bool
	Hold                        *cf.ZoneHold
	Registrar                   *cf.RegDomain // nil when the domain is not registered with Cloudflare
	APIOperations               int
	CacheRules                  []cf.Rule // http_request_cache_settings rules
	PageRules                   []cf.PageRule
	SchemaAction                string
	ProbeRan                    bool
	OpenOrigins                 []string
	ProbeRefused                []string // answered, but with a status that looks like a block
	ProbeTested, ProbeSkipped   int
	Now                         time.Time
	// Err holds resources that could not be read; their controls become "unknown".
	Err map[string]string
}

func (z ZoneInput) unknown(id string, keys ...string) (Result, bool) {
	for _, k := range keys {
		if e, ok := z.Err[k]; ok {
			return result(id, Unknown, "Could not read "+k+": "+e), true
		}
	}
	return Result{}, false
}

// Zone evaluates every zone control.
func Zone(ctx context.Context, z ZoneInput, res Resolver) []Result {
	if z.Now.IsZero() {
		z.Now = time.Now()
	}
	var out []Result
	add := func(r Result) {
		r.Zone, r.Account = z.Name, z.Account
		out = append(out, r)
	}
	proxied := slices.ContainsFunc(z.DNS, func(r Record) bool { return r.Proxied })
	for _, f := range []func(ZoneInput, bool) []Result{wafControls, edgeControls, tlsControls} {
		for _, r := range f(z, proxied) {
			add(r)
		}
	}
	for _, r := range originControls(z, proxied) {
		add(r)
	}
	for _, r := range dnsControls(ctx, z, res) {
		add(r)
	}
	for _, r := range mailControls(z) {
		add(r)
	}
	for _, r := range logControls(z, proxied) {
		add(r)
	}
	for _, r := range cacheControls(z, proxied) {
		add(r)
	}
	for _, r := range holdControls(z) {
		add(r)
	}
	for _, r := range moreZoneControls(z, proxied) {
		add(r)
	}
	if strings.EqualFold(z.Type, "partial") {
		for i, r := range out {
			if (r.Domain == DDNS && r.Control != "DNS-05" && r.Control != "DNS-06") || r.Domain == DMail {
				na := result(r.Control, NA, "CNAME setup: the domain's DNS is hosted outside Cloudflare, so its records are not visible here.")
				na.Zone, na.Account = r.Zone, r.Account
				out[i] = na
			}
		}
	}
	SortResults(out)
	return out
}

// EnterprisePlan reports whether account-level rulesets can apply to a zone (unknown plan = yes).
func EnterprisePlan(plan string) bool {
	return plan == "" || strings.Contains(strings.ToLower(plan), "enterprise")
}

func sigLines(prefix string, sigs []Sig) []string {
	var out []string
	for _, s := range sigs {
		out = append(out, prefix+s.String())
	}
	return out
}

func wafControls(z ZoneInput, proxied bool) []Result {
	var out []Result
	if r, ok := z.unknown("WAF-01", RManaged); ok {
		out = append(out, r, result("WAF-02", Unknown, r.Evidence), result("WAF-03", Unknown, r.Evidence),
			result("WAF-04", Unknown, r.Evidence), result("WAF-05", Unknown, r.Evidence), result("WAF-06", Unknown, r.Evidence))
	} else {
		out = append(out, managedControls(z, proxied)...)
	}

	// WAF-07 skip rules
	if r, ok := z.unknown("WAF-07", RCustom); ok {
		out = append(out, r)
	} else {
		var items []string
		broad := false
		for _, s := range z.Skips {
			b := ""
			if s.Broad {
				b, broad = "BROAD ", true
			}
			items = append(items, fmt.Sprintf("%s[%s] skips %s — %q when %s", b, s.Scope, strings.Join(s.Skips, ", "), s.Desc, s.Expression))
		}
		r, unread := z.unknown("WAF-07", RManaged, RAccManaged, RAccCustom)
		switch {
		case unread && !broad:
			r.Items = items
			out = append(out, r)
		case len(z.Skips) == 0:
			out = append(out, result("WAF-07", Pass, "No enabled skip rule or managed rule exception bypasses managed WAF, rate limiting or legacy security products."))
		case broad:
			out = append(out, result("WAF-07", Fail, fmt.Sprintf("%d skip rule(s) bypass protection; at least one matches all or nearly all traffic.", len(z.Skips)), items...))
		default:
			out = append(out, result("WAF-07", Partial, fmt.Sprintf("%d scoped skip rule(s) bypass protection; review that each is still needed.", len(z.Skips)), items...))
		}
	}

	// WAF-08 IP Access allow rules
	if r, ok := z.unknown("WAF-08", RAccess); ok {
		out = append(out, r)
	} else {
		var items []string
		broad, shared := 0, 0
		for _, a := range z.Allow {
			if a.Scope.Type != "zone" && a.Scope.Type != "" {
				shared++
			}
			why := BroadAllow(a)
			if why != "" {
				broad++
				why = " — " + why
			}
			items = append(items, fmt.Sprintf("[%s] allow %s %s%s %s", a.Scope.Type, a.Configuration.Target, a.Configuration.Value, why, strings.TrimSpace(a.Notes)))
		}
		r, unread := z.unknown("WAF-08", RAccAccess)
		switch {
		case unread && broad == 0:
			r.Items = items
			out = append(out, r)
		case len(z.Allow) == 0:
			out = append(out, result("WAF-08", Pass, "No IP Access allow rules."))
		case broad > 0:
			out = append(out, result("WAF-08", Fail, fmt.Sprintf("%d allow rule(s), %d of them for a whole country, ASN or large range.%s", len(z.Allow), broad, sharedNote(shared)), items...))
		default:
			out = append(out, result("WAF-08", Partial, fmt.Sprintf("%d allow rule(s) for individual IPs or small ranges bypass security for those sources.%s", len(z.Allow), sharedNote(shared)), items...))
		}
	}

	// WAF-09 rate limiting
	if r, ok := z.unknown("WAF-09", RRateLimit); ok {
		out = append(out, r)
	} else if !proxied {
		out = append(out, result("WAF-09", NA, "No proxied records."))
	} else if z.RateLimitRules > 0 {
		out = append(out, result("WAF-09", Pass, fmt.Sprintf("%d enforcing rate limiting rule(s) apply to the zone.", z.RateLimitRules)))
	} else if r, ok := z.unknown("WAF-09", RAccRateLimit); ok {
		out = append(out, r)
	} else if len(z.RateLimitLog) > 0 {
		out = append(out, result("WAF-09", Partial, fmt.Sprintf("%d rate limiting rule(s) only log; none stops requests.", len(z.RateLimitLog)), limit(z.RateLimitLog, 5)...))
	} else {
		out = append(out, result("WAF-09", Fail, "No enabled rate limiting rule at zone or account level."))
	}

	// WAF-10 configuration rules
	if r, ok := z.unknown("WAF-10", RConfig); ok {
		out = append(out, r)
	} else {
		var items []string
		for _, r := range z.Config {
			if !r.On() || r.Params == nil {
				continue
			}
			p := r.Params
			var bad []string
			if p.SecurityLevel == "off" || p.SecurityLevel == "essentially_off" {
				bad = append(bad, "security_level="+p.SecurityLevel)
			}
			if p.BIC != nil && !*p.BIC {
				bad = append(bad, "bic=false")
			}
			if p.SSL == "off" || p.SSL == "flexible" {
				bad = append(bad, "ssl="+p.SSL)
			}
			if p.RequestBodyBuffering == "none" {
				bad = append(bad, "request_body_buffering=none")
			}
			if p.ResponseBodyBuffering == "none" {
				bad = append(bad, "response_body_buffering=none")
			}
			if len(bad) > 0 {
				items = append(items, fmt.Sprintf("%s — %q when %s", strings.Join(bad, ", "), r.Description, r.Expression))
			}
		}
		for _, p := range z.PageRules {
			if p.Status != "active" {
				continue
			}
			var bad []string
			if p.NoSecurity {
				bad = append(bad, "disable_security")
			}
			if p.SecurityLvl == "off" || p.SecurityLvl == "essentially_off" {
				bad = append(bad, "security_level="+p.SecurityLvl)
			}
			if p.BrowserCheck == "off" {
				bad = append(bad, "browser_check=off")
			}
			if p.SSL == "off" || p.SSL == "flexible" {
				bad = append(bad, "ssl="+p.SSL)
			}
			if len(bad) > 0 {
				items = append(items, fmt.Sprintf("%s — Page Rule %s", strings.Join(bad, ", "), p.Target))
			}
		}
		if r, ok := z.unknown("WAF-10", RPageRules); ok && len(items) == 0 {
			out = append(out, r)
		} else if len(items) == 0 {
			out = append(out, result("WAF-10", Pass, "No configuration or Page Rule lowers security level, BIC, SSL or body inspection."))
		} else {
			out = append(out, result("WAF-10", Fail, fmt.Sprintf("%d configuration or Page Rule(s) weaken security for matching requests.", len(items)), items...))
		}
	}
	// WAF-12 API Shield schema validation
	switch r, ok := z.unknown("WAF-12", RAPIShield); {
	case ok:
		out = append(out, r)
	case z.APIOperations == 0:
		out = append(out, result("WAF-12", NA, "No API operations saved in API Shield."))
	case z.SchemaAction == "block":
		out = append(out, result("WAF-12", Pass, fmt.Sprintf("%d API operation(s); schema violations are blocked.", z.APIOperations)))
	case z.SchemaAction == "log":
		out = append(out, result("WAF-12", Partial, fmt.Sprintf("%d API operation(s); schema violations are only logged.", z.APIOperations)))
	default:
		out = append(out, result("WAF-12", Fail, fmt.Sprintf("%d API operation(s); schema validation action is %s.", z.APIOperations, orDefault(z.SchemaAction))))
	}

	// WAF-11 custom rules that are off or only log
	if r, ok := z.unknown("WAF-11", RCustom); ok {
		out = append(out, r)
	} else {
		var items []string
		for _, c := range z.Custom {
			switch {
			case !c.Enabled:
				items = append(items, fmt.Sprintf("[%s] disabled: %q (%s) when %s", c.Scope, c.Desc, c.Action, c.Expression))
			case c.Action == "log":
				items = append(items, fmt.Sprintf("[%s] log only: %q when %s", c.Scope, c.Desc, c.Expression))
			}
		}
		r, unread := z.unknown("WAF-11", RAccCustom)
		switch {
		case unread && len(items) == 0:
			out = append(out, r)
		case len(z.Custom) == 0:
			out = append(out, result("WAF-11", NA, "No custom WAF rules."))
		case len(items) == 0:
			out = append(out, result("WAF-11", Pass, fmt.Sprintf("All %d custom rule(s) are enabled and enforce.", len(z.Custom))))
		default:
			out = append(out, result("WAF-11", Partial, fmt.Sprintf("%d of %d custom rule(s) are disabled or only log (listed for review).", len(items), len(z.Custom)), limit(items, 40)...))
		}
	}
	return out
}

// freePlan reports whether a zone is on the Free plan (plan name as the API returns it, e.g. "Free Website").
func freePlan(plan string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(plan)), "free")
}

func managedControls(z ZoneInput, proxied bool) []Result {
	var cmr, owasp, creds []Deployment
	for _, d := range z.Managed {
		switch d.kind {
		case kindCMR:
			cmr = append(cmr, d)
		case kindOWASP:
			owasp = append(owasp, d)
		case kindExposedCreds:
			creds = append(creds, d)
		}
	}
	var out []Result
	if !proxied {
		na := "No proxied records: WAF does not see this zone's traffic."
		return []Result{result("WAF-01", NA, na), result("WAF-02", NA, na), result("WAF-03", NA, na),
			result("WAF-04", NA, na), result("WAF-05", NA, na), result("WAF-06", NA, na)}
	}

	// WAF-01
	running := slices.ContainsFunc(cmr, Deployment.Runs)
	full := slices.ContainsFunc(cmr, func(d Deployment) bool { return d.Runs() && d.AllTraffic })
	bypassed := slices.ContainsFunc(cmr, func(d Deployment) bool { return d.Enabled && !d.RulesetOff && d.Bypassed })
	accErr, accUnread := z.unknown("WAF-01", RAccManaged)
	var dep []string
	for _, d := range cmr {
		line := fmt.Sprintf("[%s] enabled=%v expression=%s", d.Scope, d.Enabled && !d.RulesetOff, d.Expression)
		if d.Bypassed {
			line += " (skipped for all traffic by an exception in front of it)"
		}
		dep = append(dep, line)
	}
	switch {
	case len(cmr) == 0 && freePlan(z.Plan):
		// The Cloudflare Managed Ruleset needs Pro or higher; a Free zone cannot deploy it.
		ev := "Not available on the Free plan (the Cloudflare Managed Ruleset needs Pro or higher)."
		if slices.ContainsFunc(z.Managed, func(d Deployment) bool { return d.kind == kindFree && d.Enabled && !d.RulesetOff }) {
			ev += " The Cloudflare Free Managed Ruleset is deployed."
		} else {
			ev += " Check Security → WAF → Managed rules that the Free Managed Ruleset is on."
		}
		out = append(out, result("WAF-01", NA, ev))
	case full:
		out = append(out, result("WAF-01", Pass, "Deployed for all traffic.", dep...))
	case running:
		out = append(out, result("WAF-01", Partial, "Deployed, but only for traffic matching a narrower expression.", dep...))
	case accUnread:
		accErr.Items = dep
		out = append(out, accErr)
	case bypassed:
		out = append(out, result("WAF-01", Fail, "Deployed, but an exception in front of it skips it for all traffic.", dep...))
	case len(cmr) > 0:
		out = append(out, result("WAF-01", Fail, "An execute rule exists but it, or the whole ruleset, is disabled.", dep...))
	default:
		out = append(out, result("WAF-01", Fail, "The Cloudflare Managed Ruleset is not deployed at zone or account level."))
	}

	// WAF-02 / WAF-03 across all managed deployments
	var offOv, logOnly, logDefault, offDef []string
	var notes []string
	defsKnown := true
	for _, d := range z.Managed {
		if !d.Enabled {
			continue
		}
		if d.Total == 0 {
			defsKnown = false
			notes = append(notes, d.Name+": rule definitions not readable")
		}
		if d.RulesetOff {
			offOv = append(offOv, fmt.Sprintf("%s: whole ruleset disabled by override", d.Name))
		}
		if d.RulesetLog {
			logOnly = append(logOnly, fmt.Sprintf("%s: whole ruleset set to log", d.Name))
		}
		offOv = append(offOv, sigLines(d.Name+": ", d.OffOverride)...)
		// Signatures that log because Cloudflare ships them that way (new or beta detections)
		// are not a configuration weakness; only overrides to log are.
		var ovLog, defLog []Sig
		for _, s := range d.LogOnly {
			if s.Why == "default" {
				defLog = append(defLog, s)
			} else {
				ovLog = append(ovLog, s)
			}
		}
		logOnly = append(logOnly, sigLines(d.Name+": ", ovLog)...)
		logDefault = append(logDefault, sigLines(d.Name+": ", defLog)...)
		offDef = append(offDef, sigLines(d.Name+": ", d.OffDefault)...)
		if d.TagNote != "" {
			notes = append(notes, d.Name+": "+d.TagNote)
		}
	}
	if len(z.Managed) == 0 && accUnread {
		out = append(out, result("WAF-02", Unknown, accErr.Evidence), result("WAF-03", Unknown, accErr.Evidence))
	} else if len(z.Managed) == 0 {
		out = append(out, result("WAF-02", NA, "No managed ruleset deployed."), result("WAF-03", NA, "No managed ruleset deployed."))
	} else {
		ev := fmt.Sprintf("%d signature(s) disabled by overrides.", len(offOv))
		if len(offDef) > 0 {
			ev += fmt.Sprintf(" %d more are off by Cloudflare's default and were not enabled (listed under WAF signatures and in Appendix A).", len(offDef))
		}
		items := slices.Concat(offOv, notes)
		st := Pass
		switch {
		case slices.ContainsFunc(z.Managed, func(d Deployment) bool { return d.RulesetOff }):
			st = Fail
		case len(offOv) > 0:
			st = Partial
		case !defsKnown:
			st = Unknown
			ev = "Execute rules carry no disabling overrides, but rule definitions could not be read. " + strings.Join(notes, "; ")
		}
		out = append(out, result("WAF-02", st, ev, items...))

		st = Pass
		ev = "No managed rule is overridden to log."
		switch {
		case slices.ContainsFunc(z.Managed, func(d Deployment) bool { return d.RulesetLog && d.Enabled }):
			st, ev = Fail, "A whole managed ruleset runs in log mode."
		case len(logOnly) > 0:
			st, ev = Partial, fmt.Sprintf("%d signature(s) overridden to log only.", len(logOnly))
		}
		if len(logDefault) > 0 {
			ev += fmt.Sprintf(" %d more log because that is Cloudflare's default for them (new or beta detections; listed for review).", len(logDefault))
		}
		dl := make([]string, len(logDefault))
		for i, s := range logDefault {
			dl[i] = "default-log · " + s
		}
		out = append(out, result("WAF-03", st, ev, slices.Concat(logOnly, limit(dl, 20))...))
	}

	// WAF-04 / WAF-05 OWASP
	if len(owasp) == 0 && freePlan(z.Plan) {
		na := "Not available on the Free plan (the OWASP Core Ruleset needs Pro or higher)."
		out = append(out, result("WAF-04", NA, na), result("WAF-05", NA, na))
	} else if len(owasp) == 0 && accUnread {
		out = append(out, result("WAF-04", Unknown, accErr.Evidence), result("WAF-05", Unknown, accErr.Evidence))
	} else if len(owasp) == 0 {
		out = append(out, result("WAF-04", Fail, "Not deployed."), result("WAF-05", NA, "OWASP Core Ruleset not deployed."))
	} else {
		o := owasp[0]
		if i := slices.IndexFunc(owasp, Deployment.Runs); i >= 0 {
			o = owasp[i]
		}
		if !o.Runs() && accUnread {
			out = append(out, result("WAF-04", Unknown, accErr.Evidence), result("WAF-05", Unknown, accErr.Evidence))
		} else if !o.Runs() {
			ev := "Execute rule present but disabled."
			if o.Enabled && !o.RulesetOff {
				ev = "Deployed, but an exception in front of it skips it for all traffic."
			}
			out = append(out, result("WAF-04", Fail, ev), result("WAF-05", NA, "OWASP does not run."))
		} else {
			out = append(out, result("WAF-04", Pass, "Deployed ("+o.Scope+", expression "+o.Expression+")."))
			ow := o.OWASP
			switch {
			case o.RulesetLog:
				out = append(out, result("WAF-05", Fail, "OWASP ruleset overridden to log."))
			case ow == nil || !ow.Found:
				out = append(out, result("WAF-05", Unknown, "Rule 949110 (Inbound Anomaly Score Exceeded) not found in the ruleset definition."))
			default:
				ev := fmt.Sprintf("Action %s, score threshold %d (%s), paranoia level %d.", ow.Action, ow.Threshold, thrName(ow.Threshold), ow.Paranoia)
				switch {
				case ow.Action == "log" || ow.Action == "disabled" || o.RulesetLog:
					out = append(out, result("WAF-05", Fail, ev+" Scored attacks are not stopped."))
				case ow.Threshold > 40:
					out = append(out, result("WAF-05", Partial, ev+" A Low threshold only stops very high scores."))
				default:
					out = append(out, result("WAF-05", Pass, ev))
				}
			}
		}
	}

	// WAF-06 exposed credentials
	avail := slices.ContainsFunc(z.Available, func(m cf.RulesetMeta) bool { return classify(m.ID, m.Name) == kindExposedCreds })
	switch {
	case z.Leaked != nil && *z.Leaked:
		out = append(out, result("WAF-06", Pass, "Leaked Credentials Detection is on."))
	case slices.ContainsFunc(creds, Deployment.Runs):
		out = append(out, result("WAF-06", Pass, "Exposed Credentials Check is deployed."))
	case z.Err[RLeaked] != "":
		out = append(out, result("WAF-06", Unknown, "Could not read "+RLeaked+": "+z.Err[RLeaked]))
	case !avail && len(z.Available) > 0:
		out = append(out, result("WAF-06", NA, "Not available on this zone's plan."))
	default:
		out = append(out, result("WAF-06", Fail, "Neither Leaked Credentials Detection nor the Exposed Credentials Check is on."))
	}
	return out
}

func thrName(t int) string {
	switch {
	case t >= 60:
		return "Low"
	case t >= 40:
		return "Medium"
	}
	return "High"
}

func str(m map[string]json.RawMessage, id string) (string, bool) {
	raw, ok := m[id]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func edgeControls(z ZoneInput, proxied bool) []Result {
	var out []Result
	// EDGE-01 DDoS
	if r, ok := z.unknown("EDGE-01", RDDoS); ok {
		out = append(out, r)
	} else {
		var bad, scoped, weak []string
		accErr, accUnread := z.unknown("EDGE-01", RAccDDoS)
		for _, r := range z.DDoS {
			if !r.On() || r.Params == nil || r.Params.Overrides == nil {
				continue
			}
			ov := r.Params.Overrides
			all := MatchesAll(r.Expression, z.Name, z.Plan)
			check := func(where, sens, act string) {
				switch {
				case (sens == "eoff" || act == "log") && !all:
					// Off or log only for a subset (typically the company's own IP lists).
					scoped = append(scoped, fmt.Sprintf("%s: sensitivity=%s action=%s only when %s", where, orDefault(sens), orDefault(act), clip(r.Expression, 300)))
				case sens == "eoff" || act == "log":
					bad = append(bad, fmt.Sprintf("%s: sensitivity=%s action=%s (all traffic)", where, orDefault(sens), orDefault(act)))
				case sens == "low" || sens == "medium":
					weak = append(weak, fmt.Sprintf("%s: sensitivity=%s (expr %s)", where, sens, r.Expression))
				}
			}
			check("ruleset", ov.SensitivityLevel, ov.Action)
			for _, c := range ov.Categories {
				check("tag "+c.Category, c.SensitivityLevel, c.Action)
			}
			for _, ro := range ov.Rules {
				check("rule "+short(ro.ID), ro.SensitivityLevel, ro.Action)
			}
		}
		switch {
		case len(bad) > 0:
			out = append(out, result("EDGE-01", Fail, "HTTP DDoS protection is off or only logs for all traffic.", slices.Concat(bad, scoped, weak)...))
		case len(scoped) > 0:
			out = append(out, result("EDGE-01", Partial, "HTTP DDoS protection is off or only logs for traffic matching an override expression; check that it only matches trusted sources.", slices.Concat(scoped, weak)...))
		case len(weak) > 0:
			out = append(out, result("EDGE-01", Partial, "HTTP DDoS sensitivity lowered.", weak...))
		case accUnread && len(z.DDoS) == 0:
			out = append(out, accErr)
		default:
			out = append(out, result("EDGE-01", Pass, "No override weakens the HTTP DDoS managed ruleset."))
		}
	}
	// EDGE-02 bots
	usesScore := slices.ContainsFunc(z.CustomExprs, func(e string) bool {
		return strings.Contains(e, "cf.bot_management") || strings.Contains(e, "cf.client.bot")
	})
	if !proxied {
		out = append(out, result("EDGE-02", NA, "No proxied records."))
	} else if usesScore {
		out = append(out, result("EDGE-02", Pass, "Custom rules act on bot score / verified bot fields."))
	} else if r, ok := z.unknown("EDGE-02", RBot, RCustom, RAccCustom); ok && !botMode(z.Bot) {
		out = append(out, r)
	} else {
		on := []string{}
		if v, _ := z.Bot["fight_mode"].(bool); v {
			on = append(on, "Bot Fight Mode")
		}
		if v, _ := z.Bot["sbfm_definitely_automated"].(string); v == "block" || v == "managed_challenge" || v == "challenge" {
			on = append(on, "Super Bot Fight Mode (definitely automated: "+v+")")
		}
		if len(on) > 0 {
			out = append(out, result("EDGE-02", Pass, strings.Join(on, ", ")+"."))
		} else {
			out = append(out, result("EDGE-02", Fail, "Neither Bot Fight Mode, Super Bot Fight Mode nor custom rules on bot score are active."))
		}
	}
	// EDGE-05 Page Shield
	if !proxied {
		out = append(out, result("EDGE-05", NA, "No proxied records."))
	} else if r, ok := z.unknown("EDGE-05", RPageShield); ok {
		out = append(out, r)
	} else if z.PageShield != nil && *z.PageShield {
		out = append(out, result("EDGE-05", Pass, "Page Shield is on."))
	} else {
		out = append(out, result("EDGE-05", Fail, "Page Shield is off: script changes on pages are not detected."))
	}
	// EDGE-03 / 04
	if r, ok := z.unknown("EDGE-03", RSettings); ok {
		out = append(out, r, result("EDGE-04", Unknown, r.Evidence))
		return out
	}
	sl, _ := str(z.Settings, "security_level")
	bic, _ := str(z.Settings, "browser_check")
	switch {
	case sl == "off" || sl == "essentially_off":
		out = append(out, result("EDGE-03", Fail, "Security level "+sl+", Browser Integrity Check "+orDefault(bic)+"."))
	case bic == "off":
		out = append(out, result("EDGE-03", Partial, "Security level "+orDefault(sl)+", Browser Integrity Check off."))
	default:
		out = append(out, result("EDGE-03", Pass, "Security level "+orDefault(sl)+", Browser Integrity Check "+orDefault(bic)+"."))
	}
	if dm, _ := str(z.Settings, "development_mode"); dm == "on" {
		out = append(out, result("EDGE-04", Fail, "Development Mode is on."))
	} else {
		out = append(out, result("EDGE-04", Pass, "Development Mode is off."))
	}
	return out
}

// botMode reports whether Bot Fight Mode or Super Bot Fight Mode acts on automated traffic.
func botMode(b map[string]any) bool {
	fight, _ := b["fight_mode"].(bool)
	v, _ := b["sbfm_definitely_automated"].(string)
	return fight || v == "block" || v == "managed_challenge" || v == "challenge"
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

func originControls(z ZoneInput, proxied bool) []Result {
	var out []Result
	switch st := strings.ToLower(z.Status); {
	case z.Paused:
		out = append(out, result("ORG-01", Fail, "Zone is paused."))
	case st == "active" || st == "":
		out = append(out, result("ORG-01", Pass, "Zone is active."))
	case st == "pending" || st == "initializing":
		out = append(out, result("ORG-01", Partial, "Zone status is "+st+": setup is not finished, so Cloudflare does not protect its traffic yet."))
	default:
		out = append(out, result("ORG-01", Fail, "Zone status is "+st+": Cloudflare does not handle its traffic."))
	}
	if r, ok := z.unknown("ORG-02", RDNS); ok {
		out = append(out, r)
	} else {
		proxiedIPs := map[string][]string{}
		for _, r := range z.DNS {
			if r.Proxied && (r.Type == "A" || r.Type == "AAAA") {
				proxiedIPs[r.Content] = append(proxiedIPs[r.Content], r.Name)
			}
		}
		var items []string
		for _, r := range z.DNS {
			if !r.Proxied && (r.Type == "A" || r.Type == "AAAA") {
				if hosts, ok := proxiedIPs[r.Content]; ok {
					items = append(items, fmt.Sprintf("%s → %s (origin of %s)", r.Name, r.Content, strings.Join(limit(hosts, 4), ", ")))
				}
			}
		}
		if len(items) > 0 {
			out = append(out, result("ORG-02", Fail, fmt.Sprintf("%d DNS-only record(s) publish a proxied origin IP.", len(items)), items...))
		} else {
			out = append(out, result("ORG-02", Pass, "No DNS-only record shares an IP with a proxied record."))
		}
	}
	// ORG-03 AOP or Tunnel
	tunnels, origins := 0, 0
	for _, r := range z.DNS {
		if !r.Proxied {
			continue
		}
		switch r.Type {
		case "CNAME":
			origins++
			if strings.HasSuffix(lower(r.Content), ".cfargotunnel.com") {
				tunnels++
			}
		case "A", "AAAA":
			origins++
		}
	}
	globalAOP, _ := str(z.Settings, "tls_client_auth")
	switch {
	case origins == 0:
		out = append(out, result("ORG-03", NA, "No proxied origins."))
	case (z.AOP != nil && *z.AOP) || globalAOP == "on":
		out = append(out, result("ORG-03", Pass, "Authenticated Origin Pulls is on. Confirm origins require the client certificate."))
	case tunnels == origins:
		out = append(out, result("ORG-03", Pass, "All proxied origins are Cloudflare Tunnels."))
	case z.AOP == nil && z.Err[RAOP] != "" && tunnels == 0:
		out = append(out, result("ORG-03", Unknown, "Could not read Authenticated Origin Pulls: "+z.Err[RAOP]))
	case tunnels > 0:
		out = append(out, result("ORG-03", Partial, fmt.Sprintf("%d of %d proxied origins use Tunnel; AOP is off for the rest.", tunnels, origins)))
	default:
		out = append(out, result("ORG-03", Fail, "Authenticated Origin Pulls is off and no origin uses Tunnel; origin lock depends only on firewall allowlists (not visible to Cloudflare)."))
	}
	// ORG-04 probe
	switch {
	case !z.ProbeRan:
		out = append(out, result("ORG-04", Unknown, "Not measured: enable checks.origin_probe to test whether origins answer direct HTTPS."))
	case len(z.OpenOrigins) > 0:
		out = append(out, result("ORG-04", Fail, fmt.Sprintf("%d origin(s) answered a direct HTTPS request.", len(z.OpenOrigins)), slices.Concat(z.OpenOrigins, z.ProbeRefused)...))
	case len(z.ProbeRefused) > 0:
		out = append(out, result("ORG-04", Partial, fmt.Sprintf("%d origin(s) are reachable but refused the direct request; check that this is an access restriction and not only the start page.", len(z.ProbeRefused)), z.ProbeRefused...))
	case z.ProbeSkipped > 0:
		out = append(out, result("ORG-04", Unknown, fmt.Sprintf("%d origin(s) did not answer, but %d could not be tested (name not resolved, probe limit or cancelled scan).", z.ProbeTested, z.ProbeSkipped)))
	case z.ProbeTested == 0:
		out = append(out, result("ORG-04", NA, "No origin that can be tested: no proxied record points to a public address outside Cloudflare."))
	default:
		out = append(out, result("ORG-04", Pass, fmt.Sprintf("None of %d probed origin(s) answered directly on port 443.", z.ProbeTested)))
	}
	return out
}

func tlsControls(z ZoneInput, proxied bool) []Result {
	var out []Result
	if r, ok := z.unknown("TLS-01", RSettings); ok {
		for _, id := range []string{"TLS-01", "TLS-02", "TLS-03", "TLS-04", "TLS-05"} {
			out = append(out, result(id, Unknown, r.Evidence))
		}
	} else {
		ssl, _ := str(z.Settings, "ssl")
		switch ssl {
		case "strict", "origin_pull":
			out = append(out, result("TLS-01", Pass, "SSL mode "+ssl+"."))
		case "full":
			out = append(out, result("TLS-01", Partial, "SSL mode full: origin certificate not validated."))
		case "":
			out = append(out, result("TLS-01", Unknown, "ssl setting not returned."))
		default:
			out = append(out, result("TLS-01", Fail, "SSL mode "+ssl+"."))
		}
		if v, ok := str(z.Settings, "min_tls_version"); ok {
			if v == "1.0" || v == "1.1" {
				out = append(out, result("TLS-02", Fail, "Minimum TLS "+v+"."))
			} else {
				out = append(out, result("TLS-02", Pass, "Minimum TLS "+v+"."))
			}
		} else {
			out = append(out, result("TLS-02", Unknown, "min_tls_version not returned."))
		}
		if v, _ := str(z.Settings, "always_use_https"); v == "on" {
			out = append(out, result("TLS-03", Pass, "On."))
		} else {
			out = append(out, result("TLS-03", Fail, "Off."))
		}
		out = append(out, hsts(z.Settings))
		if v, _ := str(z.Settings, "tls_1_3"); v == "off" {
			out = append(out, result("TLS-05", Fail, "Off."))
		} else {
			out = append(out, result("TLS-05", Pass, "TLS 1.3 "+orDefault(v)+"."))
		}
	}
	if r, ok := z.unknown("TLS-06", RCerts); ok {
		out = append(out, r)
	} else if !proxied {
		out = append(out, result("TLS-06", NA, "No proxied records."))
	} else {
		var bad, stuck []string
		soonest := time.Time{}
		for _, p := range z.Certs {
			if p.Status != "" && p.Status != "active" {
				// An expired or stuck pack only matters when no valid pack covers its hosts.
				if (p.Status == "expired" || strings.HasSuffix(p.Status, "_timed_out") && p.Status != "deletion_timed_out") && !certCovered(p.Hosts, z.Certs, z.Now) {
					line := fmt.Sprintf("%s pack (%s) is %s and no other pack covers its hosts", p.Type, strings.Join(limit(p.Hosts, 3), ", "), strings.ReplaceAll(p.Status, "_", " "))
					if p.Status == "expired" {
						bad = append(bad, line)
					} else {
						stuck = append(stuck, line)
					}
				}
				continue
			}
			for _, c := range p.Certificates {
				t, err := time.Parse(time.RFC3339, c.ExpiresOn)
				if err != nil {
					continue
				}
				if soonest.IsZero() || t.Before(soonest) {
					soonest = t
				}
				if t.Sub(z.Now) < 14*24*time.Hour {
					bad = append(bad, fmt.Sprintf("%s pack (%s) expires %s", p.Type, strings.Join(limit(p.Hosts, 3), ", "), t.Format("2006-01-02")))
				}
			}
		}
		switch {
		case len(bad) > 0:
			out = append(out, result("TLS-06", Fail, fmt.Sprintf("%d certificate(s) expire within 14 days or have expired.", len(bad)), append(bad, stuck...)...))
		case len(stuck) > 0:
			out = append(out, result("TLS-06", Partial, fmt.Sprintf("%d certificate order(s) timed out before the certificate was active.", len(stuck)), stuck...))
		case soonest.IsZero():
			out = append(out, result("TLS-06", Unknown, "No active certificate pack with an expiry date was returned."))
		default:
			out = append(out, result("TLS-06", Pass, "Next expiry "+soonest.Format("2006-01-02")+"."))
		}
	}
	return out
}

// certCovered reports whether active packs valid for 14 more days cover every host.
func certCovered(hosts []string, packs []cf.CertificatePack, now time.Time) bool {
	var have []string
	for _, p := range packs {
		if p.Status != "" && p.Status != "active" {
			continue
		}
		for _, c := range p.Certificates {
			if t, err := time.Parse(time.RFC3339, c.ExpiresOn); err == nil && t.Sub(now) >= 14*24*time.Hour {
				have = append(have, p.Hosts...)
				break
			}
		}
	}
	for _, h := range hosts {
		h = lower(h)
		_, parent, _ := strings.Cut(h, ".")
		if !slices.ContainsFunc(have, func(x string) bool { return lower(x) == h || lower(x) == "*."+parent }) {
			return false
		}
	}
	return len(hosts) > 0
}

func hsts(s map[string]json.RawMessage) Result {
	raw, ok := s["security_header"]
	if !ok {
		return result("TLS-04", Unknown, "security_header not returned.")
	}
	var v struct {
		STS struct {
			Enabled           bool `json:"enabled"`
			MaxAge            int  `json:"max_age"`
			IncludeSubdomains bool `json:"include_subdomains"`
			Preload           bool `json:"preload"`
		} `json:"strict_transport_security"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return result("TLS-04", Unknown, "security_header unreadable.")
	}
	days := v.STS.MaxAge / 86400
	switch {
	case !v.STS.Enabled:
		return result("TLS-04", Fail, "HSTS is off at the edge (origins may still send it).")
	case v.STS.MaxAge == 0:
		return result("TLS-04", Fail, "HSTS is on with max-age=0, which tells browsers to forget it.")
	case v.STS.MaxAge < 15552000:
		return result("TLS-04", Partial, fmt.Sprintf("HSTS max-age is %d days (under 6 months).", days))
	}
	return result("TLS-04", Pass, fmt.Sprintf("HSTS on, max-age %d days, includeSubDomains=%v, preload=%v.", days, v.STS.IncludeSubdomains, v.STS.Preload))
}

func isPrivate(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func lower(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func dnsControls(ctx context.Context, z ZoneInput, res Resolver) []Result {
	var out []Result
	if z.DNSSEC == "" {
		msg := "not returned"
		if e := z.Err[RDNSSEC]; e != "" {
			msg = e
		}
		out = append(out, result("DNS-03", Unknown, "Could not read DNSSEC: "+msg))
	} else if z.DNSSEC == "active" {
		out = append(out, result("DNS-03", Pass, "Active."))
	} else {
		out = append(out, result("DNS-03", Fail, "DNSSEC "+z.DNSSEC+"."))
	}
	if r, ok := z.unknown("DNS-01", RDNS); ok {
		return append(out, r, result("DNS-04", Unknown, r.Evidence))
	}
	var priv []string
	for _, r := range z.DNS {
		if (r.Type == "A" || r.Type == "AAAA") && !r.Proxied {
			if a, err := netip.ParseAddr(r.Content); err == nil && isPrivate(a) {
				priv = append(priv, r.Name+" → "+r.Content)
			}
		}
	}
	if len(priv) > 0 {
		out = append(out, result("DNS-04", Fail, fmt.Sprintf("%d record(s) point to private addresses.", len(priv)), priv...))
	} else {
		out = append(out, result("DNS-04", Pass, "None."))
	}
	if res == nil {
		return append(out, result("DNS-01", Unknown, "DNS lookups are off (checks.resolve_dns)."))
	}
	exists := map[string]bool{}
	var lookupErr []string
	look := func(h string) (bool, bool) {
		if v, ok := exists[h]; ok {
			return v, true
		}
		if ctx.Err() != nil {
			lookupErr = append(lookupErr, h)
			return false, false
		}
		ok, err := res.Exists(ctx, h)
		if err != nil {
			lookupErr = append(lookupErr, h)
			return false, false
		}
		exists[h] = ok
		return ok, true
	}
	var ns, nsDangling, nsBroken []string
	for _, r := range z.DNS {
		if r.Type == "NS" && lower(r.Name) != lower(z.Name) {
			ns = append(ns, r.Name)
			if ok, known := look(lower(r.Content)); known && !ok {
				// A missing host under a domain that still exists is a typo or a retired name: the
				// delegation is broken, but nobody can register the domain to take it over.
				failed := len(lookupErr)
				if parent, exists := registeredParent(lower(r.Content), look); !exists && len(lookupErr) > failed {
					continue // the parent lookup failed: neither broken nor dangling is proven
				} else if exists {
					nsBroken = append(nsBroken, fmt.Sprintf("%s → %s (NXDOMAIN; %s exists, so this is a broken delegation, not a takeover)", r.Name, r.Content, parent))
				} else {
					nsDangling = append(nsDangling, fmt.Sprintf("%s → %s (NXDOMAIN; the nameserver's domain does not resolve and may be registrable)", r.Name, r.Content))
				}
			}
		}
	}
	unjudged := ""
	if len(lookupErr) > 0 {
		unjudged = fmt.Sprintf(" %d lookup(s) failed and were not judged.", len(lookupErr))
	}
	switch {
	case len(nsDangling) > 0:
		out = append(out, result("DNS-01", Fail, fmt.Sprintf("%d delegated subdomain(s) point to nameservers whose domain does not exist.%s", len(nsDangling), unjudged), slices.Concat(nsDangling, nsBroken)...))
	case len(nsBroken) > 0:
		out = append(out, result("DNS-01", Partial, fmt.Sprintf("%d delegated subdomain(s) point to nameserver names that do not exist, under domains that do (typo or retired server). The delegation is broken but cannot be taken over.%s", len(nsBroken), unjudged), nsBroken...))
	case len(lookupErr) > 0:
		out = append(out, result("DNS-01", Unknown, fmt.Sprintf("%d delegation(s); %d DNS lookup(s) failed, so dangling nameservers cannot be ruled out.", len(ns), len(lookupErr)), ns...))
	case len(ns) > 0:
		out = append(out, result("DNS-01", Pass, fmt.Sprintf("%d delegation(s), all nameservers resolve. Confirm the nameserver domains are owned and auto-renewed.", len(ns)), ns...))
	default:
		out = append(out, result("DNS-01", Pass, "No subdomain delegations."))
	}
	return out
}

// twoLabelSuffix lists second-level labels that, under a country code, form a public suffix
// (com.tr, co.uk, ...). Without a public suffix list this keeps registeredParent from treating
// such a suffix as the registered domain.
var twoLabelSuffix = map[string]bool{"com": true, "co": true, "net": true, "org": true, "gov": true, "edu": true, "ac": true,
	"gen": true, "biz": true, "info": true, "web": true, "or": true, "ne": true, "go": true, "bel": true, "av": true, "k12": true, "tv": true}

// registeredParent walks up from host's parent and returns the first ancestor that resolves,
// stopping at the registrable domain. ok=false means no ancestor down to the registrable
// domain resolves (or lookups failed), so the domain may be unregistered.
func registeredParent(host string, look func(string) (bool, bool)) (string, bool) {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	minLabels := 2
	if n := len(labels); n >= 3 && len(labels[n-1]) == 2 && twoLabelSuffix[labels[n-2]] {
		minLabels = 3
	}
	for i := 1; len(labels)-i >= minLabels; i++ {
		name := strings.Join(labels[i:], ".")
		if ok, known := look(name); known && ok {
			return name, true
		}
	}
	return "", false
}

func txt(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, `"`) {
		return s
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && in && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case c == '"':
			in = !in
		case in:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func tag(v, key string) string {
	for _, p := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func dkimBits(v string) int {
	p := tag(v, "p")
	if p == "" {
		return 0
	}
	der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(p, " ", ""))
	if err != nil {
		return 0
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rk, ok := k.(*rsa.PublicKey); ok {
			return rk.N.BitLen()
		}
		return 4096 // non-RSA (Ed25519) keys are strong
	}
	if rk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return rk.N.BitLen()
	}
	return 0
}

func mailControls(z ZoneInput) []Result {
	if r, ok := z.unknown("MAIL-01", RDNS); ok {
		return []Result{r, result("MAIL-02", Unknown, r.Evidence), result("MAIL-03", Unknown, r.Evidence)}
	}
	apex := lower(z.Name)
	var spf, dmarc, dkimWeak, dkim1024 []string
	dkimCount := 0
	for _, r := range z.DNS {
		if r.Type != "TXT" {
			continue
		}
		name, v := lower(r.Name), txt(r.Content)
		lv := strings.ToLower(v)
		switch {
		case name == apex && strings.HasPrefix(lv, "v=spf1"):
			spf = append(spf, v)
		case name == "_dmarc."+apex && strings.HasPrefix(lv, "v=dmarc1"):
			dmarc = append(dmarc, v)
		case strings.Contains(name, "._domainkey."):
			b := dkimBits(v)
			if b == 0 {
				continue
			}
			dkimCount++
			if b < 1024 {
				dkimWeak = append(dkimWeak, fmt.Sprintf("%s: %d-bit RSA", r.Name, b))
			} else if b < 2048 {
				dkim1024 = append(dkim1024, fmt.Sprintf("%s: %d-bit RSA", r.Name, b))
			}
		}
	}
	var out []Result
	// A domain that neither sends nor receives mail is assessed by MAIL-04 alone.
	if !handlesMail(z) {
		na := "The domain sends no mail; MAIL-04 covers how it is locked down."
		out = append(out, result("MAIL-01", NA, na), result("MAIL-02", NA, na))
	} else {
		out = append(out, spfDMARC(spf, dmarc, dmarcElsewhere(z))...)
	}
	switch {
	case dkimCount == 0:
		out = append(out, result("MAIL-03", NA, "No DKIM key in this zone."))
	case len(dkimWeak) > 0:
		out = append(out, result("MAIL-03", Fail, fmt.Sprintf("%d DKIM key(s) under 1024 bits, which can be factored%s.", len(dkimWeak), also1024(dkim1024)), append(dkimWeak, dkim1024...)...))
	case len(dkim1024) > 0:
		out = append(out, result("MAIL-03", Partial, fmt.Sprintf("%d 1024-bit DKIM key(s); 2048-bit is recommended.", len(dkim1024)), dkim1024...))
	default:
		out = append(out, result("MAIL-03", Pass, fmt.Sprintf("%d DKIM key(s), all ≥ 2048-bit.", dkimCount)))
	}
	return out
}

func also1024(k []string) string {
	if len(k) == 0 {
		return ""
	}
	return fmt.Sprintf(", and %d 1024-bit key(s)", len(k))
}

// dmarcElsewhere returns where the apex DMARC record is hosted when it is a CNAME or delegated.
func dmarcElsewhere(z ZoneInput) string {
	for _, r := range z.DNS {
		if (r.Type == "CNAME" || r.Type == "NS") && lower(r.Name) == "_dmarc."+lower(z.Name) {
			return r.Type + " " + r.Content
		}
	}
	return ""
}

// spfAll returns the qualifier of the "all" mechanism ("" = none) and the redirect target.
func spfAll(spf string) (qualifier, redirect string) {
	for _, f := range strings.Fields(strings.ToLower(spf)) {
		switch f {
		case "all", "+all":
			return "+", ""
		case "-all", "~all", "?all":
			return f[:1], ""
		}
		if v, ok := strings.CutPrefix(f, "redirect="); ok {
			redirect = v
		}
	}
	return "", redirect
}

func spfDMARC(spf, dmarc []string, dmarcAt string) []Result {
	var out []Result
	switch {
	case len(spf) == 0:
		out = append(out, result("MAIL-01", Fail, "No SPF record at the apex."))
	case len(spf) > 1:
		out = append(out, result("MAIL-01", Fail, "More than one SPF record (permanent error).", spf...))
	default:
		q, redirect := spfAll(spf[0])
		switch {
		case q == "" && redirect != "":
			out = append(out, result("MAIL-01", Unknown, "SPF is decided by another record (redirect="+redirect+"), which was not read.", spf[0]))
		case q == "":
			out = append(out, result("MAIL-01", Partial, "SPF has no all mechanism: servers that are not listed get a neutral result, as with ?all.", spf[0]))
		case q == "+":
			out = append(out, result("MAIL-01", Fail, "SPF allows every server (+all).", spf[0]))
		case q == "?":
			out = append(out, result("MAIL-01", Partial, "SPF is neutral (?all): it does not tell receivers to reject other servers.", spf[0]))
		default:
			out = append(out, result("MAIL-01", Pass, spf[0]))
		}
	}
	switch {
	case len(dmarc) == 0 && dmarcAt != "":
		out = append(out, result("MAIL-02", Unknown, "DMARC is hosted outside this zone ("+dmarcAt+"); its policy was not read."))
	case len(dmarc) > 1:
		out = append(out, result("MAIL-02", Fail, "More than one DMARC record: receivers ignore all of them.", dmarc...))
	case len(dmarc) == 0:
		out = append(out, result("MAIL-02", Fail, "No DMARC record."))
	default:
		p := strings.ToLower(tag(dmarc[0], "p"))
		var weak []string
		if strings.EqualFold(tag(dmarc[0], "sp"), "none") {
			weak = append(weak, "subdomains are not covered (sp=none)")
		}
		if n, err := strconv.Atoi(tag(dmarc[0], "pct")); err == nil && n < 100 {
			weak = append(weak, fmt.Sprintf("only %d%% of failing mail is covered (pct=%d)", n, n))
		}
		if (p == "reject" || p == "quarantine") && len(weak) > 0 {
			out = append(out, result("MAIL-02", Partial, "DMARC is p="+p+", but "+strings.Join(weak, " and ")+".", dmarc[0]))
		} else if p == "reject" || p == "quarantine" {
			out = append(out, result("MAIL-02", Pass, dmarc[0]))
		} else {
			out = append(out, result("MAIL-02", Partial, "DMARC is monitor only (p=none): spoofed mail is reported but still delivered.", dmarc[0]))
		}
	}
	return out
}

type Member struct {
	Email     string
	Status    string
	TwoFactor bool
	Roles     []string
}

// Account evaluates account controls. members == nil with membersErr set → unknown.
func Account(name string, enforce2FA *bool, members []Member, membersErr string) []Result {
	var out []Result
	add := func(r Result) { r.Account = name; out = append(out, r) }
	var no2fa, pending []string
	supers := 0
	for _, m := range members {
		if m.Status == "pending" {
			pending = append(pending, m.Email)
			continue
		}
		for _, r := range m.Roles {
			if strings.Contains(strings.ToLower(r), "super administrator") {
				supers++
				break
			}
		}
		if !m.TwoFactor {
			no2fa = append(no2fa, m.Email+" ("+strings.Join(m.Roles, ", ")+")")
		}
	}
	switch {
	case enforce2FA != nil && *enforce2FA:
		add(result("ACC-01", Pass, "2FA is enforced at account level."))
	case membersErr != "":
		add(result("ACC-01", Unknown, "Could not read members: "+membersErr))
	case len(no2fa) > 0:
		add(result("ACC-01", Fail, fmt.Sprintf("2FA not enforced; %d member(s) without 2FA (SSO-only members may show here).", len(no2fa)), no2fa...))
	default:
		add(result("ACC-01", Partial, "All members use 2FA, but it is not enforced for new members."))
	}
	switch {
	case membersErr != "":
		add(result("ACC-02", Unknown, "Could not read members: "+membersErr))
		add(result("ACC-03", Unknown, "Could not read members: "+membersErr))
	default:
		if supers > 3 {
			add(result("ACC-02", Fail, fmt.Sprintf("%d Super Administrators.", supers)))
		} else {
			add(result("ACC-02", Pass, fmt.Sprintf("%d Super Administrator(s).", supers)))
		}
		if len(pending) > 0 {
			add(result("ACC-03", Partial, fmt.Sprintf("%d pending invitation(s).", len(pending)), pending...))
		} else {
			add(result("ACC-03", Pass, "None."))
		}
	}
	SortResults(out)
	return out
}

func limit(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(slices.Clone(s[:n]), fmt.Sprintf("+%d more", len(s)-n))
}

var staticHints = []string{"uri.path.extension", ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".woff", ".ico",
	".mp4", ".pdf", "/static", "/assets", "/images", "/img/", "/media/", "/fonts", "/_next/", "/dist/", "/cdn-cgi/image"}

// staticOnly reports whether a rule expression or Page Rule pattern is limited to static content
// or keyed on cookies/authorization (which an author adds to keep sessions out of the cache).
func staticOnly(s string) bool {
	s = strings.ToLower(s)
	for _, h := range append(staticHints, "http.cookie", "authorization") {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

func cacheControls(z ZoneInput, proxied bool) []Result {
	if r, ok := z.unknown("EDGE-06", RCache, RPageRules, RSettings); ok {
		return []Result{r}
	}
	if !proxied {
		return []Result{result("EDGE-06", NA, "No proxied records: nothing is cached.")}
	}
	var risky, weak []string
	for _, r := range z.CacheRules {
		if !r.On() || r.Action != "set_cache_settings" || r.Params == nil || r.Params.Cache == nil || !*r.Params.Cache || staticOnly(r.Expression) {
			continue
		}
		label := "Cache Rule \u201c" + orDefault(r.Description) + "\u201d: " + clip(r.Expression, 300)
		if r.Params.EdgeTTL != nil && r.Params.EdgeTTL.Mode == "override_origin" {
			risky = append(risky, "overrides origin headers · "+label)
		} else {
			weak = append(weak, "respects origin headers · "+label)
		}
	}
	for _, p := range z.PageRules {
		if p.Status != "active" || p.CacheLevel != "cache_everything" || staticOnly(p.Target) {
			continue
		}
		if p.EdgeCacheTTL {
			risky = append(risky, "overrides origin headers · Page Rule "+p.Target+": Cache Everything with Edge Cache TTL")
		} else {
			weak = append(weak, "respects origin headers · Page Rule "+p.Target+": Cache Everything")
		}
	}
	armor, _ := str(z.Settings, "cache_deception_armor")
	armorTxt := "Cache Deception Armor is " + orDefault(armor) + "."
	items := slices.Concat(risky, weak)
	also := ""
	if len(weak) > 0 {
		also = fmt.Sprintf(" %d more make non-static paths cacheable but respect origin headers (listed for review).", len(weak))
	}
	switch {
	case len(risky) > 0 && armor != "on":
		return []Result{result("EDGE-06", Fail, fmt.Sprintf("%d rule(s) cache non-static paths regardless of origin headers.%s %s", len(risky), also, armorTxt), items...)}
	case len(risky) > 0:
		return []Result{result("EDGE-06", Partial, fmt.Sprintf("%d rule(s) cache non-static paths regardless of origin headers; Cache Deception Armor is on but only catches extension mismatches.%s", len(risky), also), items...)}
	case len(weak) > 0 && armor != "on":
		return []Result{result("EDGE-06", Partial, fmt.Sprintf("%d rule(s) make non-static paths cacheable; safe only if the origin marks private pages no-store. %s", len(weak), armorTxt), items...)}
	default:
		return []Result{result("EDGE-06", Pass, "No rule caches dynamic paths regardless of origin headers. "+armorTxt, weak...)}
	}
}

func holdControls(z ZoneInput) []Result {
	var out []Result
	switch r, ok := z.unknown("DNS-05", RHold); {
	case ok:
		out = append(out, r)
	case !strings.Contains(strings.ToLower(z.Plan), "enterprise") && (z.Hold == nil || !z.Hold.Hold):
		out = append(out, result("DNS-05", NA, "Zone Hold is available on Enterprise plans only."))
	case z.Hold == nil || !z.Hold.Hold:
		out = append(out, result("DNS-05", Fail, "No Zone Hold: another Cloudflare account can add this zone or its subdomains."))
	case z.Hold.HoldAfter != "" && func() bool { t, err := time.Parse(time.RFC3339, z.Hold.HoldAfter); return err == nil && t.After(z.Now) }():
		out = append(out, result("DNS-05", Partial, "Zone Hold is temporarily released until "+z.Hold.HoldAfter+"."))
	case !z.Hold.Subdomains():
		out = append(out, result("DNS-05", Partial, "Zone Hold is on for the apex only; subdomains are not held."))
	default:
		out = append(out, result("DNS-05", Pass, "Zone Hold is on, including subdomains."))
	}
	switch r, ok := z.unknown("DNS-06", RRegistrar); {
	case ok:
		out = append(out, r)
	case z.Registrar == nil:
		out = append(out, result("DNS-06", NA, "Not registered with Cloudflare Registrar; check the lock at the domain's registrar."))
	default:
		d := z.Registrar
		var bad, weak []string
		if d.Locked != nil && !*d.Locked {
			bad = append(bad, "registrar lock off")
		}
		if t, err := time.Parse(time.RFC3339, d.ExpiresAt); err == nil && t.Sub(z.Now) < 30*24*time.Hour && (d.AutoRenew == nil || !*d.AutoRenew) {
			weak = append(weak, "expires "+t.Format("2006-01-02")+" without auto-renew")
		}
		switch {
		case len(bad) > 0:
			out = append(out, result("DNS-06", Fail, strings.Join(append(bad, weak...), "; ")+"."))
		case len(weak) > 0:
			out = append(out, result("DNS-06", Partial, strings.Join(weak, "; ")+"."))
		default:
			out = append(out, result("DNS-06", Pass, "Registrar lock on."))
		}
	}
	return out
}

// jobFailing reports whether a Logpush job's last push failed, and whether nothing has been
// delivered for a day.
func jobFailing(j cf.LogpushJob, now time.Time) (failing, stale bool) {
	bad, err := time.Parse(time.RFC3339, j.LastError)
	if err != nil {
		return false, false
	}
	good, err := time.Parse(time.RFC3339, j.LastComplete)
	if err != nil {
		return true, true
	}
	return bad.After(good), now.Sub(good) > 24*time.Hour
}

func failingStatus(stale bool) Status {
	if stale {
		return Fail
	}
	return Partial
}

func orNever(s string) string {
	if s == "" {
		return "never"
	}
	return s
}

func logControls(z ZoneInput, proxied bool) []Result {
	if r, ok := z.unknown("LOG-01", RLogpush); ok {
		return []Result{r}
	}
	if !proxied {
		return []Result{result("LOG-01", NA, "No proxied records: no security events to export.")}
	}
	var on, off, failing []string
	stale := false
	for _, j := range z.Logpush {
		if j.Dataset != "firewall_events" && j.Dataset != "http_requests" {
			continue
		}
		d := j.Dataset + " → " + orDefault(j.Name)
		if j.LastError != "" {
			d += " (last error " + j.LastError + ", last success " + orNever(j.LastComplete) + ")"
		}
		if bad, old := jobFailing(j, z.Now); j.Enabled && bad {
			failing, stale = append(failing, d), stale || old
		} else if j.Enabled {
			on = append(on, d)
		} else {
			off = append(off, d+" [disabled]")
		}
	}
	switch {
	case len(on) > 0:
		return []Result{result("LOG-01", Pass, fmt.Sprintf("%d enabled Logpush job(s) export security events.", len(on)), slices.Concat(on, failing, off)...)}
	case len(failing) > 0:
		return []Result{result("LOG-01", failingStatus(stale), "Logpush jobs for security events are enabled, but their last push failed.", append(failing, off...)...)}
	case len(off) > 0:
		return []Result{result("LOG-01", Fail, "Logpush jobs for security events exist but are disabled.", off...)}
	}
	return []Result{result("LOG-01", Fail, "No Logpush job exports firewall_events or http_requests.")}
}

// AccountInput holds account data beyond members.
type AccountInput struct {
	Tokens     []cf.APIToken
	TokensErr  string
	Apps       []cf.AccessApp
	AppsErr    string
	Logpush    []cf.LogpushJob
	LogpushErr string
	SSO        []cf.SSOConnector
	SSOErr     string
	R2         []cf.R2Bucket
	R2Err      string
	Workers    []cf.WorkerScript
	WorkersErr string
	Gateway    []cf.GatewayRule
	GatewayErr string
	Posture    []cf.PostureRule
	PostureErr string
	Members    []Member
	MembersErr string
	// CompanyDomains are the account's zone names plus checks.company_domains (ACC-09).
	CompanyDomains []string
	Now            time.Time
}

// WritePerm reports whether a permission group grants changes.
func WritePerm(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, " write") || strings.HasSuffix(n, " edit") || strings.Contains(n, "admin")
}

// AccountMore evaluates API tokens, Access applications and account log export.
func AccountMore(name string, in AccountInput) []Result {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	var out []Result
	add := func(r Result) { r.Account = name; out = append(out, r) }

	// ACC-04 API tokens (account-owned only; members' own tokens are not visible to this token).
	if in.TokensErr != "" {
		add(result("ACC-04", Unknown, "Could not read account API tokens: "+in.TokensErr))
	} else {
		var bad, weak []string
		active := 0
		for _, t := range in.Tokens {
			if t.Status != "active" {
				continue
			}
			active++
			write := false
			for _, p := range t.Policies {
				for _, g := range p.PermissionGroups {
					if p.Effect != "deny" && WritePerm(g.Name) {
						write = true
					}
				}
			}
			var why []string
			noIP := len(t.Condition.RequestIP.In) == 0
			if write {
				why = append(why, "edit rights")
			}
			if noIP {
				why = append(why, "no client IP filter")
			}
			if t.ExpiresOn == "" {
				why = append(why, "no expiry")
			}
			last := t.LastUsedOn
			if last == "" {
				last = t.IssuedOn
			}
			if ts, err := time.Parse(time.RFC3339, last); err == nil && in.Now.Sub(ts) > 90*24*time.Hour {
				if t.LastUsedOn == "" {
					why = append(why, "never used")
				} else {
					why = append(why, "unused since "+ts.Format("2006-01-02"))
				}
			}
			line := t.Name + " — " + strings.Join(why, ", ")
			switch {
			case write && noIP:
				bad = append(bad, line)
			case len(why) > 0 && !(len(why) == 1 && write):
				weak = append(weak, line)
			}
		}
		switch {
		case len(bad) > 0:
			add(result("ACC-04", Fail, fmt.Sprintf("%d of %d active account token(s) can edit without a client IP filter.", len(bad), active), append(bad, weak...)...))
		case len(weak) > 0:
			add(result("ACC-04", Partial, fmt.Sprintf("%d of %d active account token(s) lack an IP filter or expiry, or are unused.", len(weak), active), weak...))
		case active == 0:
			add(result("ACC-04", Pass, "No active account-owned API tokens. Tokens owned by individual users are not visible here."))
		default:
			add(result("ACC-04", Pass, fmt.Sprintf("%d active account token(s), all scoped. Tokens owned by individual users are not visible here.", active)))
		}
	}

	// ACC-05 Access applications
	if in.AppsErr != "" {
		add(result("ACC-05", Unknown, "Could not read Access applications: "+in.AppsErr))
	} else {
		var open, review []string
		for _, ap := range in.Apps {
			for _, p := range ap.Policies {
				everyone := slices.ContainsFunc(p.Include, func(m map[string]json.RawMessage) bool { _, ok := m["everyone"]; return ok })
				where := orDefault(ap.Name)
				if ap.Domain != "" {
					where += " (" + ap.Domain + ")"
				}
				switch d := strings.ToLower(p.Decision); {
				case everyone && len(p.Require) > 0 && (d == "bypass" || d == "allow" || d == "non_identity"):
					review = append(review, where+" — "+d+" includes everyone, limited only by its Require rules: "+p.Name)
				case d == "bypass" && everyone:
					open = append(open, where+" — Bypass for everyone: "+p.Name)
				case (d == "allow" || d == "non_identity") && everyone:
					open = append(open, where+" — "+d+" includes everyone: "+p.Name)
				case d == "bypass":
					review = append(review, where+" — Bypass: "+p.Name)
				}
			}
		}
		switch {
		case len(in.Apps) == 0:
			add(result("ACC-05", NA, "No Access applications."))
		case len(open) > 0:
			add(result("ACC-05", Fail, fmt.Sprintf("%d policy(ies) let anyone in without identity.", len(open)), append(open, review...)...))
		case len(review) > 0:
			add(result("ACC-05", Partial, fmt.Sprintf("%d policy(ies) use a scoped Bypass, or Everyone limited by Require rules; check each.", len(review)), review...))
		default:
			add(result("ACC-05", Pass, fmt.Sprintf("%d Access application(s), all require identity.", len(in.Apps))))
		}
	}

	// ACC-06 dashboard SSO
	var ssoOn, ssoOff []string
	for _, c := range in.SSO {
		if c.Enabled {
			ssoOn = append(ssoOn, c.EmailDomain)
		} else {
			ssoOff = append(ssoOff, c.EmailDomain+" (not enabled)")
		}
	}
	switch {
	case in.SSOErr != "":
		add(result("ACC-06", Unknown, "Could not read SSO connectors: "+in.SSOErr))
	case len(ssoOn) > 0:
		add(result("ACC-06", Pass, "Dashboard SSO is enabled for "+strings.Join(ssoOn, ", ")+".", ssoOff...))
	case len(ssoOff) > 0:
		add(result("ACC-06", Partial, "An SSO connector exists but is not enabled.", ssoOff...))
	default:
		add(result("ACC-06", Fail, "No dashboard SSO connector: members log in with Cloudflare passwords."))
	}

	accessControls(in, add)

	// DATA-01 public R2 buckets
	switch {
	case in.R2Err != "":
		add(result("DATA-01", Unknown, "Could not read R2 buckets: "+in.R2Err))
	case len(in.R2) == 0:
		add(result("DATA-01", NA, "No R2 buckets."))
	default:
		var dev, custom []string
		for _, b := range in.R2 {
			if b.DevURL {
				dev = append(dev, b.Name+": public r2.dev URL")
			}
			for _, d := range b.CustomDomains {
				custom = append(custom, b.Name+": public on "+d)
			}
		}
		switch {
		case len(dev) > 0:
			add(result("DATA-01", Fail, fmt.Sprintf("%d of %d bucket(s) have the public r2.dev URL on.", len(dev), len(in.R2)), append(dev, custom...)...))
		case len(custom) > 0:
			add(result("DATA-01", Partial, fmt.Sprintf("%d public custom domain(s); confirm each bucket is meant to be public.", len(custom)), custom...))
		default:
			add(result("DATA-01", Pass, fmt.Sprintf("None of %d bucket(s) is public.", len(in.R2))))
		}
	}

	// DATA-02 secrets in plain text Worker variables
	switch {
	case in.WorkersErr != "":
		add(result("DATA-02", Unknown, "Could not read Worker settings: "+in.WorkersErr))
	case len(in.Workers) == 0:
		add(result("DATA-02", NA, "No Workers."))
	default:
		var bad []string
		for _, w := range in.Workers {
			for _, b := range w.Bindings {
				if b.Type == "plain_text" && SecretLike(b.Name) {
					bad = append(bad, w.Name+": "+b.Name)
				}
			}
		}
		if len(bad) > 0 {
			add(result("DATA-02", Fail, fmt.Sprintf("%d plain text variable(s) look like secrets (judged by name; values were not read).", len(bad)), bad...))
		} else {
			add(result("DATA-02", Pass, fmt.Sprintf("No plain text variable in %d Worker(s) looks like a secret.", len(in.Workers))))
		}
	}

	// ACC-07 Gateway security filtering
	switch {
	case in.GatewayErr != "":
		add(result("ACC-07", Unknown, "Could not read Gateway policies: "+in.GatewayErr))
	case len(in.Gateway) == 0 && len(in.Posture) == 0:
		add(result("ACC-07", NA, "Zero Trust Gateway is not in use (no policies)."))
	default:
		blocks := 0
		covered := map[string]bool{}
		for _, g := range in.Gateway {
			if !g.Enabled || g.Action != "block" {
				continue
			}
			blocks++
			if strings.Contains(g.Traffic, "security_category") {
				for _, f := range g.Filters {
					covered[f] = true
				}
			}
		}
		switch {
		case covered["dns"] && covered["http"]:
			add(result("ACC-07", Pass, "DNS and HTTP policies block security categories."))
		case covered["dns"] || covered["http"]:
			miss := "HTTP"
			if covered["http"] {
				miss = "DNS"
			}
			have := "DNS"
			if miss == "DNS" {
				have = "HTTP"
			}
			add(result("ACC-07", Partial, "Security categories are blocked only by "+have+" policies; no "+miss+" policy blocks them."))
		case blocks > 0:
			add(result("ACC-07", Partial, fmt.Sprintf("%d block policy(ies), none on security categories.", blocks)))
		default:
			add(result("ACC-07", Fail, "No enabled Gateway block policy."))
		}
	}

	// ACC-08 device posture in Access policies
	switch {
	case in.AppsErr != "":
		add(result("ACC-08", Unknown, "Could not read Access applications: "+in.AppsErr))
	case in.PostureErr != "":
		add(result("ACC-08", Unknown, "Could not read device posture rules: "+in.PostureErr))
	default:
		var with, without []string
		for _, ap := range in.Apps {
			identity, posture := false, false
			for _, p := range ap.Policies {
				if p.Decision == "bypass" {
					continue
				}
				identity = true
				for _, rs := range [][]map[string]json.RawMessage{p.Include, p.Require} {
					for _, r := range rs {
						if _, ok := r["device_posture"]; ok {
							posture = true
						}
					}
				}
			}
			switch {
			case !identity:
			case posture:
				with = append(with, ap.Name)
			default:
				without = append(without, ap.Name+" ("+ap.Domain+")")
			}
		}
		switch {
		case len(with)+len(without) == 0:
			add(result("ACC-08", NA, "No Access application with identity policies."))
		case len(without) == 0:
			add(result("ACC-08", Pass, fmt.Sprintf("All %d Access application(s) require device posture.", len(with))))
		case len(with) > 0:
			add(result("ACC-08", Partial, fmt.Sprintf("%d of %d Access application(s) do not check device posture.", len(without), len(with)+len(without)), without...))
		case len(in.Posture) > 0:
			add(result("ACC-08", Fail, fmt.Sprintf("%d posture rule(s) exist but no Access policy requires them.", len(in.Posture)), without...))
		default:
			add(result("ACC-08", Fail, "No device posture rules: Access checks identity only.", without...))
		}
	}

	// LOG-02 audit logs export
	if in.LogpushErr != "" {
		add(result("LOG-02", Unknown, "Could not read account Logpush jobs: "+in.LogpushErr))
	} else {
		var on, off, failing []string
		stale := false
		for _, j := range in.Logpush {
			if !strings.HasPrefix(j.Dataset, "audit_logs") {
				continue
			}
			if bad, old := jobFailing(j, in.Now); j.Enabled && bad {
				failing = append(failing, j.Dataset+" → "+orDefault(j.Name)+" (last error "+j.LastError+", last success "+orNever(j.LastComplete)+")")
				stale = stale || old
			} else if j.Enabled {
				on = append(on, j.Dataset+" → "+orDefault(j.Name))
			} else {
				off = append(off, j.Dataset+" → "+orDefault(j.Name)+" [disabled]")
			}
		}
		switch {
		case len(on) > 0:
			add(result("LOG-02", Pass, "Audit logs are exported.", append(on, failing...)...))
		case len(failing) > 0:
			add(result("LOG-02", failingStatus(stale), "The audit log Logpush job is enabled, but its last push failed.", append(failing, off...)...))
		case len(off) > 0:
			add(result("LOG-02", Fail, "An audit log Logpush job exists but is disabled.", off...))
		default:
			add(result("LOG-02", Fail, "No Logpush job exports audit_logs."))
		}
	}
	SortResults(out)
	return out
}

var (
	secretName = regexp.MustCompile(`(?i)(secret|passw|pwd|token|api_?key|apikey|private_?key|access_?key|credential|auth|bearer|signing|dsn|conn(ection)?_?str|webhook)`)
	notSecret  = regexp.MustCompile(`(?i)(_url|_uri|_host|_endpoint|_id|_name|_region|_ttl|_expiry|_header|_enabled|_mode)$`)
	strongName = regexp.MustCompile(`(?i)(secret|passw|private_?key)`)
)

// SecretLike guesses from a variable name whether it holds a credential.
func SecretLike(name string) bool {
	return secretName.MatchString(name) && (!notSecret.MatchString(name) || strongName.MatchString(name))
}

// clip shortens a long rule expression for evidence; the full text stays in Cloudflare.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + fmt.Sprintf("… (+%d characters)", len(r)-n)
}
