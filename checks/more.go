package checks

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"umbra/cf"
)

// Resource keys of the controls in this file.
const (
	RLegacy = "legacy firewall rules"
)

// moreZoneControls evaluates WAF-13, WAF-14, TLS-07, TLS-08, DNS-07, DNS-08 and MAIL-04.
func moreZoneControls(z ZoneInput, proxied bool) []Result {
	var out []Result
	out = append(out, authRateLimit(z, proxied), legacyFirewall(z, proxied))
	if r, ok := z.unknown("TLS-07", RSettings); ok {
		out = append(out, r, result("TLS-08", Unknown, r.Evidence))
	} else {
		out = append(out, zeroRTT(z, proxied), hstsSubdomains(z.Settings, proxied))
	}
	if r, ok := z.unknown("DNS-07", RDNS); ok {
		out = append(out, r, result("DNS-08", Unknown, r.Evidence), result("MAIL-04", Unknown, r.Evidence))
		return out
	}
	return append(out, wildcards(z), caa(z), noMail(z))
}

// authPath matches expressions that name login, OTP, password reset or registration paths.
var authPath = regexp.MustCompile(`(?i)(log-?in|log-?on|sign-?in|sign-?up|auth|oauth|token|otp|2fa|mfa|passw|reset|forgot|register|registration|verify|session)`)

func authRateLimit(z ZoneInput, proxied bool) Result {
	if r, ok := z.unknown("WAF-13", RRateLimit); ok {
		return r
	}
	if !proxied {
		return result("WAF-13", NA, "No proxied records.")
	}
	accErr, accUnread := z.unknown("WAF-13", RAccRateLimit)
	if len(z.RateLimitExprs) == 0 && accUnread {
		return accErr
	}
	if len(z.RateLimitExprs) == 0 {
		return result("WAF-13", NA, "No enforcing rate limiting rule at all; WAF-09 reports it.")
	}
	var auth, general []string
	for _, e := range z.RateLimitExprs {
		switch {
		case authPath.MatchString(e):
			auth = append(auth, e)
		case !strings.Contains(e, "http.request.uri") && !strings.Contains(e, "http.host") && !strings.Contains(e, "http.request.full_uri"):
			general = append(general, e)
		}
	}
	switch {
	case len(auth) > 0:
		return result("WAF-13", Pass, fmt.Sprintf("%d rate limiting rule(s) target authentication paths.", len(auth)), limit(auth, 5)...)
	case accUnread:
		return accErr
	case len(general) > 0:
		return result("WAF-13", Partial, "Only general rate limits cover all paths; no rule targets login, OTP or password reset with a tighter limit.", limit(general, 5)...)
	}
	return result("WAF-13", Fail, fmt.Sprintf("%d rate limiting rule(s), none covers login, OTP or password reset paths.", len(z.RateLimitExprs)), limit(z.RateLimitExprs, 5)...)
}

func legacyFirewall(z ZoneInput, proxied bool) Result {
	if z.Legacy == nil {
		return result("WAF-14", Unknown, "Legacy firewall rules were not read.")
	}
	l := z.Legacy
	if len(l.Errs) == 3 {
		return result("WAF-14", Unknown, "Could not read "+RLegacy+".")
	}
	var used, unread []string
	for _, x := range []struct {
		name string
		n    int
	}{{"Zone Lockdown", l.Lockdowns}, {"User Agent Blocking", l.UARules}, {"legacy rate limiting", l.RateLimits}} {
		if e, ok := l.Errs[x.name]; ok {
			unread = append(unread, x.name+": not readable ("+e+")")
		} else if x.n > 0 {
			used = append(used, fmt.Sprintf("%s: %d active rule(s)", x.name, x.n))
		}
	}
	switch {
	case len(used) > 0:
		return result("WAF-14", Fail, "Deprecated firewall features are still in use.", append(used, unread...)...)
	case len(unread) > 0:
		return result("WAF-14", Unknown, "Some legacy features could not be read.", unread...)
	case !proxied:
		return result("WAF-14", NA, "No proxied records.")
	}
	return result("WAF-14", Pass, "No active Zone Lockdown, User Agent Blocking or legacy rate limiting rules.")
}

func zeroRTT(z ZoneInput, proxied bool) Result {
	if !proxied {
		return result("TLS-07", NA, "No proxied records.")
	}
	if v, _ := str(z.Settings, "0rtt"); v == "on" {
		return result("TLS-07", Fail, "0-RTT Connection Resumption is on.")
	}
	return result("TLS-07", Pass, "0-RTT is off.")
}

func hstsSubdomains(s map[string]json.RawMessage, proxied bool) Result {
	raw, ok := s["security_header"]
	if !ok {
		return result("TLS-08", Unknown, "security_header not returned.")
	}
	var v struct {
		STS struct {
			Enabled           bool `json:"enabled"`
			IncludeSubdomains bool `json:"include_subdomains"`
			Preload           bool `json:"preload"`
		} `json:"strict_transport_security"`
	}
	switch {
	case json.Unmarshal(raw, &v) != nil:
		return result("TLS-08", Unknown, "security_header unreadable.")
	case !proxied:
		return result("TLS-08", NA, "No proxied records.")
	case !v.STS.Enabled:
		return result("TLS-08", NA, "HSTS is off (see TLS-04).")
	case !v.STS.IncludeSubdomains:
		return result("TLS-08", Fail, "HSTS is on without includeSubDomains.")
	case !v.STS.Preload:
		return result("TLS-08", Pass, "includeSubDomains on; preload off (optional).")
	}
	return result("TLS-08", Pass, "includeSubDomains and preload on.")
}

func wildcards(z ZoneInput) Result {
	var dnsOnly, proxied []string
	for _, r := range z.DNS {
		if !strings.HasPrefix(r.Name, "*.") || (r.Type != "A" && r.Type != "AAAA" && r.Type != "CNAME") {
			continue
		}
		line := fmt.Sprintf("%s %s %s", r.Name, r.Type, r.Content)
		if r.Proxied {
			proxied = append(proxied, line+" (proxied)")
		} else {
			dnsOnly = append(dnsOnly, line+" (DNS-only)")
		}
	}
	switch {
	case len(dnsOnly) > 0:
		return result("DNS-07", Fail, fmt.Sprintf("%d DNS-only wildcard record(s) answer for every subdomain.", len(dnsOnly)), append(dnsOnly, proxied...)...)
	case len(proxied) > 0:
		return result("DNS-07", Partial, "Proxied wildcard record(s): every guessed subdomain reaches the origin.", proxied...)
	}
	return result("DNS-07", Pass, "No wildcard records.")
}

func caa(z ZoneInput) Result {
	apex := lower(z.Name)
	var recs []string
	for _, r := range z.DNS {
		if r.Type == "CAA" && lower(r.Name) == apex {
			recs = append(recs, r.Content)
		}
	}
	if len(recs) == 0 {
		return result("DNS-08", Fail, "No CAA record at the apex: any certificate authority may issue certificates.")
	}
	return result("DNS-08", Pass, fmt.Sprintf("%d CAA record(s).", len(recs)), limit(recs, 5)...)
}

func noMail(z ZoneInput) Result {
	if handlesMail(z) {
		return result("MAIL-04", NA, "The domain sends or receives mail (MAIL-01 to MAIL-03 apply).")
	}
	apex := lower(z.Name)
	nullMX := false
	var spf, dmarc string
	for _, r := range z.DNS {
		name := lower(r.Name)
		switch {
		case r.Type == "MX" && name == apex:
			if c := strings.TrimSpace(r.Content); c == "." || c == "" {
				nullMX = true
			}
		case r.Type == "TXT" && name == apex && strings.HasPrefix(strings.ToLower(txt(r.Content)), "v=spf1"):
			spf = txt(r.Content)
		case r.Type == "TXT" && name == "_dmarc."+apex && strings.HasPrefix(strings.ToLower(txt(r.Content)), "v=dmarc1"):
			dmarc = txt(r.Content)
		}
	}
	ls := strings.Join(strings.Fields(strings.ToLower(spf)), " ")
	var miss []string
	if ls != "v=spf1 -all" {
		miss = append(miss, "SPF: publish v=spf1 -all")
	}
	at := dmarcElsewhere(z)
	if p := strings.ToLower(tag(dmarc, "p")); p != "reject" && (dmarc != "" || at == "") {
		miss = append(miss, "DMARC: publish p=reject (now "+orDefault(dmarc)+")")
	}
	switch {
	case len(miss) > 0 && !nullMX:
		return result("MAIL-04", Fail, "Domain sends no mail but does not say so; it can be spoofed.", append(miss, "MX: publish a null MX (MX 0 .)")...)
	case len(miss) > 0:
		return result("MAIL-04", Fail, "Domain sends no mail but does not say so; it can be spoofed.", miss...)
	case dmarc == "" && at != "":
		return result("MAIL-04", Unknown, "SPF -all is published, but DMARC is hosted outside this zone ("+at+"); its policy was not read.")
	case !nullMX:
		return result("MAIL-04", Partial, "SPF -all and DMARC reject are published; a null MX is missing.", "MX: publish a null MX (MX 0 .)")
	}
	return result("MAIL-04", Pass, "SPF -all, DMARC reject and a null MX are published.")
}

// publicMail lists consumer mail providers whose addresses anyone can create.
var publicMail = map[string]bool{"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true,
	"msn.com": true, "yahoo.com": true, "ymail.com": true, "icloud.com": true, "me.com": true, "aol.com": true, "yandex.com": true,
	"yandex.ru": true, "mail.ru": true, "proton.me": true, "protonmail.com": true, "gmx.com": true, "gmx.net": true, "zoho.com": true,
	"hotmail.com.tr": true, "windowslive.com": true}

func mailDomain(email string) string {
	_, d, _ := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	return d
}

// companyMail reports whether domain is one of the company domains or a subdomain of one.
func companyMail(domain string, company []string) bool {
	for _, c := range company {
		c = lower(c)
		if domain == c || strings.HasSuffix(domain, "."+c) {
			return true
		}
	}
	return false
}

// accessControls evaluates ACC-09, ACC-10 and ACC-11.
func accessControls(in AccountInput, add func(Result)) {
	// ACC-09 member e-mail domains
	switch {
	case in.MembersErr != "":
		add(result("ACC-09", Unknown, "Could not read members: "+in.MembersErr))
	case len(in.Members) == 0:
		add(result("ACC-09", NA, "No members returned."))
	case len(in.CompanyDomains) == 0:
		add(result("ACC-09", Unknown, "No company domain known (no zones listed and none set in checks.company_domains)."))
	default:
		var admins, others []string
		for _, m := range in.Members {
			d := mailDomain(m.Email)
			if companyMail(d, in.CompanyDomains) {
				continue
			}
			line := m.Email
			if len(m.Roles) > 0 {
				line += " (" + strings.Join(limit(m.Roles, 3), ", ") + ")"
			}
			if slices.ContainsFunc(m.Roles, func(r string) bool { return strings.Contains(strings.ToLower(r), "admin") }) {
				admins = append(admins, line)
			} else {
				others = append(others, line)
			}
		}
		switch {
		case len(admins) > 0:
			add(result("ACC-09", Fail, fmt.Sprintf("%d external member(s), %d with administrator roles.", len(admins)+len(others), len(admins)), append(admins, others...)...))
		case len(others) > 0:
			add(result("ACC-09", Partial, fmt.Sprintf("%d external member(s) without administrator roles.", len(others)), others...))
		default:
			add(result("ACC-09", Pass, fmt.Sprintf("All %d member(s) use company domains (%s).", len(in.Members), strings.Join(limit(in.CompanyDomains, 3), ", "))))
		}
	}

	if in.AppsErr != "" {
		add(result("ACC-10", Unknown, "Could not read Access applications: "+in.AppsErr))
		add(result("ACC-11", Unknown, "Could not read Access applications: "+in.AppsErr))
		return
	}
	// ACC-10 public mail domains in Access policies
	var public, single []string
	identity := 0
	for _, ap := range in.Apps {
		if len(ap.Policies) > 0 {
			identity++
		}
		for _, p := range ap.Policies {
			if strings.EqualFold(p.Decision, "deny") {
				continue
			}
			for _, rule := range append(slices.Clone(p.Include), p.Require...) {
				if raw, ok := rule["email_domain"]; ok {
					var v struct {
						Domain string `json:"domain"`
					}
					if json.Unmarshal(raw, &v) == nil && publicMail[strings.ToLower(v.Domain)] {
						public = append(public, fmt.Sprintf("%s — %s allows @%s", orDefault(ap.Name), p.Name, v.Domain))
					}
				}
				if raw, ok := rule["email"]; ok {
					var v struct {
						Email string `json:"email"`
					}
					if json.Unmarshal(raw, &v) == nil && publicMail[mailDomain(v.Email)] {
						single = append(single, fmt.Sprintf("%s — %s allows %s", orDefault(ap.Name), p.Name, v.Email))
					}
				}
			}
		}
	}
	switch {
	case identity == 0:
		add(result("ACC-10", NA, "No Access applications with policies."))
	case len(public) > 0:
		add(result("ACC-10", Fail, fmt.Sprintf("%d policy rule(s) admit a public mail domain: anyone can register such an address.", len(public)), append(public, single...)...))
	case len(single) > 0:
		add(result("ACC-10", Partial, fmt.Sprintf("%d individual address(es) at public mail providers; check each is still needed.", len(single)), single...))
	default:
		add(result("ACC-10", Pass, "No policy admits a public mail domain."))
	}

	// ACC-11 session duration
	var long, longer []string
	n := 0
	for _, ap := range in.Apps {
		if ap.SessionDuration == "" || ap.Type == "bookmark" {
			continue
		}
		d, err := time.ParseDuration(ap.SessionDuration)
		if err != nil {
			continue
		}
		n++
		line := fmt.Sprintf("%s: %s", orDefault(ap.Name), ap.SessionDuration)
		switch {
		case d > 7*24*time.Hour:
			longer = append(longer, line)
		case d > 24*time.Hour:
			long = append(long, line)
		}
	}
	switch {
	case n == 0:
		add(result("ACC-11", NA, "No Access application with a session duration."))
	case len(longer) > 0:
		add(result("ACC-11", Fail, fmt.Sprintf("%d application(s) keep sessions for more than 7 days.", len(longer)), append(longer, long...)...))
	case len(long) > 0:
		add(result("ACC-11", Partial, fmt.Sprintf("%d application(s) keep sessions for more than 24 hours.", len(long)), long...))
	default:
		add(result("ACC-11", Pass, fmt.Sprintf("%d application(s), all sessions 24 hours or less.", n)))
	}
}

// WorkersDev evaluates DATA-03. routed holds the Workers that serve a zone route or a custom
// domain; scriptsErr is the error of reading the Worker list.
func WorkersDev(account string, scripts []cf.WorkerScript, scriptsErr string, routed map[string]bool) Result {
	r := workersDev(scripts, scriptsErr, routed)
	r.Account = account
	return r
}

func workersDev(scripts []cf.WorkerScript, scriptsErr string, routed map[string]bool) Result {
	if scriptsErr != "" {
		return result("DATA-03", Unknown, "Could not read Workers: "+scriptsErr)
	}
	if len(scripts) == 0 {
		return result("DATA-03", NA, "No Workers.")
	}
	var bypass, only, previews, unread []string
	for _, w := range scripts {
		switch {
		case w.DevURL == nil:
			unread = append(unread, w.Name+": workers.dev setting not readable")
		case *w.DevURL && routed[w.Name]:
			bypass = append(bypass, w.Name+": serves zone routes and is also on workers.dev")
		case *w.DevURL:
			only = append(only, w.Name+": served on workers.dev only, without zone protection")
		case w.Previews != nil && *w.Previews && routed[w.Name]:
			previews = append(previews, w.Name+": preview URLs on workers.dev are enabled")
		}
	}
	switch {
	case len(bypass) > 0:
		return result("DATA-03", Fail, fmt.Sprintf("%d Worker(s) can be called on workers.dev, skipping the zone's WAF and Access.", len(bypass)), append(bypass, append(only, previews...)...)...)
	case len(only)+len(previews) > 0:
		return result("DATA-03", Partial, "Workers reachable on workers.dev; check they need no zone protection.", append(only, previews...)...)
	case len(unread) == len(scripts):
		return result("DATA-03", Unknown, "The workers.dev settings could not be read.")
	}
	return result("DATA-03", Pass, fmt.Sprintf("%d Worker(s), none reachable on workers.dev.", len(scripts)-len(unread)), unread...)
}

// handlesMail reports whether the zone's apex sends or receives mail: it has a real MX record,
// or an SPF record other than "v=spf1 -all". MAIL-01 to MAIL-03 apply to such domains and
// MAIL-04 to the others.
func handlesMail(z ZoneInput) bool {
	apex := lower(z.Name)
	for _, r := range z.DNS {
		if lower(r.Name) != apex {
			continue
		}
		switch {
		case r.Type == "MX" && strings.TrimSpace(r.Content) != "." && strings.TrimSpace(r.Content) != "":
			return true
		case r.Type == "TXT" && strings.HasPrefix(strings.ToLower(txt(r.Content)), "v=spf1"):
			if strings.Join(strings.Fields(strings.ToLower(txt(r.Content))), " ") != "v=spf1 -all" {
				return true
			}
		}
	}
	return false
}

// sharedNote explains allow rules set at account or organization level, which every zone inherits.
func sharedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %d of them set at account or organization level and shared by every zone.", n)
}
