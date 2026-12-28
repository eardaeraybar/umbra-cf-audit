// Package checks measures Cloudflare security posture against a fixed control catalogue.
// Every control yields a Result per zone (or account): pass, partial, fail, unknown (the data
// could not be read) or n/a, with evidence. Scores are computed from pass/partial/fail only;
// unknown results lower coverage, not the score.
package checks

import (
	"math"
	"sort"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Weight of a control in the score.
func (s Severity) Weight() float64 {
	switch s {
	case Critical:
		return 10
	case High:
		return 6
	case Medium:
		return 3
	case Low:
		return 1
	}
	return 0
}

type Status string

const (
	Pass    Status = "pass"
	Partial Status = "partial"
	Fail    Status = "fail"
	Unknown Status = "unknown"
	NA      Status = "na"
)

func (s Status) value() (float64, bool) {
	switch s {
	case Pass:
		return 1, true
	case Partial:
		return 0.5, true
	case Fail:
		return 0, true
	}
	return 0, false
}

type Domain string

const (
	DWAF    Domain = "WAF"
	DEdge   Domain = "Bot, DDoS & edge"
	DOrigin Domain = "Origin protection"
	DTLS    Domain = "TLS"
	DDNS    Domain = "DNS"
	DMail   Domain = "Email"
	DAccess Domain = "Account access"
	DLog    Domain = "Logging"
	DData   Domain = "Workers & R2"
)

var Domains = []Domain{DWAF, DEdge, DOrigin, DTLS, DDNS, DMail, DData, DAccess, DLog}

// Control is one item of the catalogue.
type Control struct {
	ID       string   `json:"id"`
	Domain   Domain   `json:"domain"`
	Title    string   `json:"title"` // the control, phrased as the desired state
	Issue    string   `json:"issue"` // the finding, phrased as the problem
	Severity Severity `json:"severity"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
	Account  bool     `json:"account,omitempty"` // evaluated per account, not per zone
	// Refs maps a framework name to the requirements this control supports (indicative).
	Refs map[string][]string `json:"refs,omitempty"`
}

// Revisions numbers each change to a control's logic (absent = 1). Raise a control's number
// whenever a change can turn its results from open to closed or back, so the change tracker
// shows the difference as "check updated" and not as an issue that was fixed or introduced.
var Revisions = map[string]int{
	"ACC-05":  2, // Everyone with Require rules is partial
	"DNS-01":  3, // a missing NS host under an existing domain is a broken delegation (partial); failed lookups are unknown; not applicable to CNAME setup
	"DNS-03":  2, // not applicable to CNAME setup
	"DNS-04":  2, // not applicable to CNAME setup
	"DNS-05":  2, // Zone Hold is Enterprise only
	"DNS-07":  2, // not applicable to CNAME setup
	"DNS-08":  2, // not applicable to CNAME setup
	"EDGE-01": 3, // off/log for a scoped expression is partial; account overrides are matched to the zone
	"EDGE-02": 2, // skip and log rules are not bot protection
	"EDGE-06": 2, // rules are labelled by whether they respect origin headers
	"LOG-01":  2, // failing jobs do not count
	"LOG-02":  2, // failing jobs do not count
	"MAIL-01": 3, // domains that send no mail are left to MAIL-04; missing all is neutral, redirect is unknown
	"MAIL-02": 3, // domains that send no mail are left to MAIL-04; sp=none, pct, duplicates and hosted DMARC
	"MAIL-03": 2, // not applicable to CNAME setup
	"MAIL-04": 2, // hosted DMARC is unknown
	"ORG-01":  2, // pending and moved zones are not active
	"ORG-04":  2, // CNAME origins are probed; refusals are partial
	"TLS-06":  2, // expired and timed out packs count
	"WAF-01":  3, // not applicable on the Free plan; account scope expressions are evaluated, exceptions and unreadable account rules count
	"WAF-02":  2, // unknown when account rules are unreadable
	"WAF-03":  3, // signatures that log by Cloudflare's default no longer count; unknown when account rules are unreadable
	"WAF-04":  3, // not applicable on the Free plan; exceptions and unreadable account rules count
	"WAF-05":  2, // unknown when account rules are unreadable
	"WAF-06":  2, // unknown when leaked credential checks are unreadable
	"WAF-07":  2, // managed rule exceptions, country skips and broad skips of custom rules count
	"WAF-08":  2, // unknown when account rules are unreadable
	"WAF-09":  2, // log-only rules do not count; account rulesets are opened
	"WAF-10":  2, // Page Rules count
	"WAF-11":  2, // unknown when account rules are unreadable
	"WAF-13":  3, // not applicable when the zone has no rate limiting at all (WAF-09); log-only rules do not count; account rulesets are opened
}

// Revision returns the logic revision of a control.
func Revision(id string) int {
	if n := Revisions[id]; n > 0 {
		return n
	}
	return 1
}

// Result is the outcome of one control for one zone or account.
type Result struct {
	Control  string   `json:"control"`
	Domain   Domain   `json:"domain"`
	Title    string   `json:"title"`
	Issue    string   `json:"issue"`
	Severity Severity `json:"severity"`
	Account  string   `json:"account,omitempty"`
	Zone     string   `json:"zone,omitempty"`
	Status   Status   `json:"status"`
	Evidence string   `json:"evidence"`
	Items    []string `json:"items,omitempty"`
	Fix      string   `json:"fix"`
	// Changes are recent audit log entries that probably relate to this result (heuristic).
	Changes []AuditEvent `json:"changes,omitempty"`
}

// Finding severity of a result: partial results count one level lower.
func (r Result) FindingSeverity() Severity {
	if r.Status != Partial {
		return r.Severity
	}
	switch r.Severity {
	case Critical:
		return High
	case High:
		return Medium
	case Medium:
		return Low
	}
	return Info
}

var catalogue = []Control{
	// WAF
	{ID: "WAF-01", Domain: DWAF, Severity: Critical, Title: "Cloudflare Managed Ruleset is deployed and enabled",
		Why: "The managed ruleset carries Cloudflare's signatures for common web attacks and new CVEs.",
		Fix: "Security → WAF → Managed rules: deploy the Cloudflare Managed Ruleset with expression true (all traffic)."},
	{ID: "WAF-02", Domain: DWAF, Severity: High, Title: "Managed signatures are not switched off by overrides",
		Why: "Rule, tag or ruleset overrides with enabled=false remove protection for those attack classes.",
		Fix: "Re-enable the listed rules or tags; replace blanket disables with narrow skip exceptions scoped to the affected path or host."},
	{ID: "WAF-03", Domain: DWAF, Severity: High, Title: "Managed rules block rather than only log",
		Why: "A rule or ruleset overridden to action=log detects attacks but lets them through.",
		Fix: "Set the action back to the default (or block / managed_challenge) after the evaluation period."},
	{ID: "WAF-04", Domain: DWAF, Severity: Low, Title: "OWASP Core Ruleset is deployed",
		Why: "Anomaly-scoring rules catch generic injection patterns the signature ruleset does not. Cloudflare notes it adds limited value on top of the Managed Ruleset and Attack Score.",
		Fix: "Deploy the Cloudflare OWASP Core Ruleset, start in log, then enforce with threshold Medium (40)."},
	{ID: "WAF-05", Domain: DWAF, Severity: Medium, Title: "OWASP Core Ruleset enforces (action and threshold)",
		Why: "OWASP with action log or a Low (60) threshold lets most scored attacks through.",
		Fix: "Override rule 949110 (Inbound Anomaly Score Exceeded): action block or managed_challenge, score_threshold 40 or 25."},
	{ID: "WAF-06", Domain: DWAF, Severity: Low, Title: "Leaked credential checks are enabled",
		Why: "Flags logins that use leaked username/password pairs (credential stuffing).",
		Fix: "Enable Leaked Credentials Detection and act on it with a custom or rate limiting rule, or deploy the Exposed Credentials Check managed ruleset."},
	{ID: "WAF-07", Domain: DWAF, Severity: High, Title: "No broad skip rules or exceptions bypass WAF or rate limiting",
		Why: "Skip rules and managed rule exceptions that bypass managed WAF, rate limiting or legacy WAF switch off protection for all matching traffic.",
		Fix: "Scope each skip to the exact host + path + source that needs it, and skip individual rules instead of whole phases."},
	{ID: "WAF-08", Domain: DWAF, Severity: High, Title: "No IP Access allow rules that bypass security",
		Why: "IP Access allow rules bypass custom rules, rate limiting and (for IP / ASN) managed WAF rules for that source.",
		Fix: "Replace allow rules with skip rules that bypass only what is needed; never allow whole countries, ASNs or large ranges."},
	{ID: "WAF-09", Domain: DWAF, Severity: Medium, Title: "Rate limiting rules are configured",
		Why: "Without rate limits, credential stuffing, scraping and application-layer floods are limited only by DDoS heuristics.",
		Fix: "Add rate limiting rules for login, OTP, search and API endpoints."},
	{ID: "WAF-10", Domain: DWAF, Severity: High, Title: "Configuration and Page Rules do not weaken security",
		Why: "Configuration rules and Page Rules can turn off security level, Browser Integrity Check, request-body inspection or downgrade SSL for matching requests.",
		Fix: "Remove the listed settings or restrict them to the narrowest possible expression."},
	{ID: "WAF-11", Domain: DWAF, Severity: Low, Title: "Custom WAF rules are enabled and enforce",
		Why: "Disabled custom rules and rules with action log no longer stop the traffic they were written for.",
		Fix: "Re-enable or delete the listed rules; move log rules to block or managed_challenge once tuned."},
	{ID: "WAF-12", Domain: DWAF, Severity: Medium, Title: "API Shield schema validation enforces",
		Why: "Saved API endpoints with schema validation set to none or log accept requests that do not match the API's schema.",
		Fix: "Upload the API schema and set the default schema validation action to block once it has been tuned in log."},
	{ID: "WAF-13", Domain: DWAF, Severity: Medium, Title: "Login and authentication endpoints are rate limited",
		Why: "Without a dedicated limit, login, OTP and password reset endpoints are open to credential stuffing, OTP brute force and SMS/e-mail flooding.",
		Fix: "Add a rate limiting rule for login, OTP, password reset and registration paths (per IP, and per session or header where possible) with a block or challenge action."},
	{ID: "WAF-14", Domain: DWAF, Severity: Low, Title: "Legacy firewall features are retired",
		Why: "Zone Lockdown, User Agent Blocking and legacy rate limiting are deprecated: they are harder to review, are not in the rulesets engine and will stop working when Cloudflare retires them.",
		Fix: "Recreate the listed rules as WAF custom rules or rate limiting rules, then delete the legacy rules."},
	// Bot, DDoS & edge
	{ID: "EDGE-01", Domain: DEdge, Severity: High, Title: "HTTP DDoS protection is not weakened",
		Why: "ddos_l7 overrides with sensitivity eoff/low or action log reduce or remove HTTP flood mitigation.",
		Fix: "Remove the override or restore sensitivity High (default) and a mitigating action."},
	{ID: "EDGE-02", Domain: DEdge, Severity: Medium, Title: "Bot protection is active",
		Why: "Bot Fight Mode, Super Bot Fight Mode or Bot Management rules stop automated abuse at the edge.",
		Fix: "Enable Super Bot Fight Mode (definitely automated: block) or, on Enterprise Bot Management, block low bot scores with custom rules."},
	{ID: "EDGE-03", Domain: DEdge, Severity: Medium, Title: "Security level and Browser Integrity Check are on",
		Why: "Security level off disables IP-reputation challenges; BIC catches common abusive headers.",
		Fix: "Set Security Level to Medium or higher and keep Browser Integrity Check on."},
	{ID: "EDGE-04", Domain: DEdge, Severity: Medium, Title: "Development Mode is off",
		Why: "Development Mode bypasses the cache, sending every request to the origin.",
		Fix: "Turn Development Mode off."},
	{ID: "EDGE-05", Domain: DEdge, Severity: Low, Title: "Page Shield (client-side security) is on",
		Why: "Detects new or changed third-party scripts, such as Magecart-style card skimmers. PCI DSS 4.0 requires this on payment pages.",
		Fix: "Enable Page Shield, review its script monitor and add content security rules on payment pages."},
	// Origin
	{ID: "ORG-01", Domain: DOrigin, Severity: High, Title: "Zone is active on Cloudflare",
		Why: "A paused, pending or moved zone is not served through Cloudflare: no WAF, no DDoS protection.",
		Fix: "Resume the zone, or finish its setup (nameservers at the registrar); remove zones that are no longer used."},
	{ID: "ORG-02", Domain: DOrigin, Severity: High, Title: "No DNS-only record exposes a proxied origin IP",
		Why: "If a DNS-only record resolves to the same IP as proxied hosts, anyone can reach the origin directly and bypass Cloudflare.",
		Fix: "Proxy the record, move it off the origin IP, or lock the origin to Cloudflare."},
	{ID: "ORG-03", Domain: DOrigin, Severity: Medium, Title: "Origins authenticate Cloudflare (AOP or Tunnel)",
		Why: "Authenticated Origin Pulls or Cloudflare Tunnel make the origin accept only Cloudflare; IP allowlists alone can be bypassed from other Cloudflare tenants.",
		Fix: "Enable Authenticated Origin Pulls and require the client certificate at the origin, or move origins behind Cloudflare Tunnel."},
	{ID: "ORG-04", Domain: DOrigin, Severity: High, Title: "Origins do not answer direct connections",
		Why: "An origin that answers HTTPS from the internet lets attackers skip every Cloudflare control.",
		Fix: "Allow only Cloudflare IP ranges at the origin firewall / NSG / Access Restrictions, or use Tunnel."},
	// TLS
	{ID: "TLS-01", Domain: DTLS, Severity: High, Title: "SSL/TLS mode is Full (strict)",
		Why: "Flexible sends traffic to the origin in cleartext; Full does not validate the origin certificate.",
		Fix: "Install a valid or Origin CA certificate on every origin and switch to Full (strict)."},
	{ID: "TLS-02", Domain: DTLS, Severity: Medium, Title: "Minimum TLS version is 1.2 or higher",
		Why: "TLS 1.0/1.1 are deprecated (RFC 8996) and fail PCI DSS.",
		Fix: "Set Minimum TLS Version to 1.2."},
	{ID: "TLS-03", Domain: DTLS, Severity: Medium, Title: "Always Use HTTPS is on",
		Why: "Plain HTTP requests are otherwise served without a redirect.",
		Fix: "Enable Always Use HTTPS."},
	{ID: "TLS-04", Domain: DTLS, Severity: Medium, Title: "HSTS is on with max-age ≥ 6 months",
		Why: "Without HSTS, first visits can be downgraded (SSL stripping); max-age=0 actively clears it.",
		Fix: "Enable HSTS with max-age ≥ 15552000 and includeSubDomains once all subdomains serve HTTPS."},
	{ID: "TLS-05", Domain: DTLS, Severity: Low, Title: "TLS 1.3 is enabled",
		Why: "TLS 1.3 removes legacy cipher negotiation.", Fix: "Enable TLS 1.3."},
	{ID: "TLS-06", Domain: DTLS, Severity: High, Title: "Edge certificates are valid for more than 14 days",
		Why: "An expired edge certificate breaks HTTPS for visitors.",
		Fix: "Renew or replace the listed certificate packs; check custom certificate renewal."},
	{ID: "TLS-07", Domain: DTLS, Severity: Low, Title: "TLS 1.3 0-RTT is off",
		Why: "0-RTT early data can be replayed by an attacker; an origin that does not guard non-idempotent requests may process them twice.",
		Fix: "Turn off 0-RTT Connection Resumption unless the origin is known to handle replayed early data."},
	{ID: "TLS-08", Domain: DTLS, Severity: Low, Title: "HSTS covers subdomains",
		Why: "Without includeSubDomains, subdomains can still be reached over plain HTTP and cookies scoped to the parent domain can leak.",
		Fix: "Enable includeSubDomains in the HSTS settings once every subdomain serves HTTPS; consider preload."},
	// DNS
	{ID: "DNS-01", Domain: DDNS, Severity: Critical, Title: "No subdomain is delegated to a non-existent nameserver",
		Why: "If the nameserver's domain is unregistered, anyone can register it and control the subdomain (and get certificates for it).",
		Fix: "Delete the NS record and check who owns the nameserver domain."},
	{ID: "DNS-03", Domain: DDNS, Severity: Low, Title: "DNSSEC is active",
		Why: "Lets resolvers detect forged answers.", Fix: "Enable DNSSEC and publish the DS record at the registrar."},
	{ID: "DNS-04", Domain: DDNS, Severity: Low, Title: "No public record points to a private address",
		Why: "Reveals internal addressing.", Fix: "Move internal names to internal DNS."},
	{ID: "DNS-05", Domain: DDNS, Severity: Medium, Title: "Zone Hold is on, including subdomains",
		Why: "Without a hold, someone in another Cloudflare account can add this zone or one of its subdomains as their own zone or custom hostname.",
		Fix: "Enable Zone Hold with Also prevent subdomains, and release it only temporarily when needed."},
	{ID: "DNS-06", Domain: DDNS, Severity: Medium, Title: "Registrar lock is on and the registration will renew",
		Why: "An unlocked domain can be transferred away; an expiring one without auto-renew can be lost and re-registered by others.",
		Fix: "Turn on the registrar lock and auto-renew for the domain in Cloudflare Registrar."},
	{ID: "DNS-07", Domain: DDNS, Severity: Medium, Title: "No wildcard DNS records",
		Why: "A wildcard answers for every possible name: DNS-only wildcards reveal the origin for any guessed subdomain, and all wildcards hide which hosts really exist.",
		Fix: "Replace the wildcard with explicit records for the hosts in use; if it must stay, proxy it and protect it with WAF rules."},
	{ID: "DNS-08", Domain: DDNS, Severity: Low, Title: "A CAA record limits who can issue certificates",
		Why: "Without CAA any public certificate authority may issue a certificate for the domain.",
		Fix: "Publish CAA records for the authorities you use; Cloudflare adds its own authorities automatically for proxied hosts."},
	{ID: "EDGE-06", Domain: DEdge, Severity: Medium, Title: "Only static content is cached regardless of origin headers",
		Why: "A Cache Rule or Page Rule that caches everything and overrides the origin's Cache-Control can store a logged-in user's page and serve it to others (web cache deception).",
		Fix: "Limit cache-everything rules to static paths or file extensions, keep Respect origin TTL for dynamic paths, and turn on Cache Deception Armor."},
	// Email
	{ID: "MAIL-01", Domain: DMail, Severity: Medium, Title: "SPF is published and strict",
		Why: "SPF tells receivers which servers may send as the domain.", Fix: "Publish one v=spf1 record ending in -all or ~all."},
	{ID: "MAIL-02", Domain: DMail, Severity: Medium, Title: "DMARC enforces (quarantine or reject)",
		Why: "p=none only monitors; spoofed mail is still delivered.", Fix: "Move DMARC to p=quarantine, then p=reject."},
	{ID: "MAIL-03", Domain: DMail, Severity: High, Title: "DKIM keys are 2048-bit or stronger",
		Why: "RSA keys under 1024 bits can be factored; 1024 is below current guidance.", Fix: "Rotate to 2048-bit keys and revoke weak selectors."},
	{ID: "MAIL-04", Domain: DMail, Severity: Medium, Title: "Domains that send no mail are locked down",
		Why: "Parked and web-only domains are spoofed in phishing because nothing tells receivers that they never send mail.",
		Fix: "Publish v=spf1 -all, a DMARC record with p=reject (and sp=reject), and a null MX record (MX 0 .)."},
	// Account
	{ID: "ACC-01", Domain: DAccess, Severity: High, Title: "Two-factor authentication is enforced for all members", Account: true,
		Why: "A phished password is enough to change DNS, WAF and certificates for every zone.",
		Fix: "Manage Account → Members → enforce 2FA, or require SSO with MFA."},
	{ID: "ACC-02", Domain: DAccess, Severity: Medium, Title: "Super Administrators are limited (≤ 3)", Account: true,
		Why: "Every Super Administrator can change anything and create API tokens.",
		Fix: "Keep 2-3 break-glass Super Administrators and give others scoped roles."},
	{ID: "ACC-03", Domain: DAccess, Severity: Low, Title: "No stale pending invitations", Account: true,
		Why: "Pending invitations grant access to whoever accepts them later.", Fix: "Revoke invitations that are not needed."},
	{ID: "ACC-04", Domain: DAccess, Severity: High, Title: "API tokens are least-privilege, IP-restricted and expiring", Account: true,
		Why: "A leaked token with edit rights and no client IP filter can change DNS, WAF and certificates from anywhere.",
		Fix: "Limit each token to the permissions and zones it needs, add a client IP filter and an expiry date, and delete unused tokens."},
	{ID: "ACC-05", Domain: DAccess, Severity: High, Title: "Access applications require identity", Account: true,
		Why: "A Bypass policy, or an Allow policy that includes Everyone, lets anyone reach the application without logging in.",
		Fix: "Replace Bypass and Everyone rules with identity-based include rules (groups, email domains) and require MFA."},
	{ID: "ACC-06", Domain: DAccess, Severity: Medium, Title: "Dashboard login requires SSO", Account: true,
		Why: "With SSO, joiners and leavers, MFA and password policy are handled by the company identity provider instead of individual Cloudflare logins.",
		Fix: "Set up a dashboard SSO connector for the company email domain and enable it."},
	{ID: "ACC-07", Domain: DAccess, Severity: Medium, Title: "Gateway blocks security threat categories", Account: true,
		Why: "Without a Gateway block policy on security categories, devices sent through Zero Trust can still reach malware, phishing and command-and-control domains.",
		Fix: "Add enabled Gateway DNS and HTTP policies that block the Security Risks categories."},
	{ID: "ACC-08", Domain: DAccess, Severity: Low, Title: "Access policies check device posture", Account: true,
		Why: "Identity alone lets a valid login from an unmanaged or compromised device reach internal apps.",
		Fix: "Create device posture rules (WARP, OS version, disk encryption, EDR) and require them in Access policies for sensitive apps."},
	{ID: "ACC-09", Domain: DAccess, Severity: Medium, Title: "Account members use company e-mail domains", Account: true,
		Why: "Members with personal or third-party addresses are outside the company's identity lifecycle and are easily forgotten when they leave.",
		Fix: "Replace external addresses with company accounts or remove them; where a supplier needs access, give the least role and review it regularly."},
	{ID: "ACC-10", Domain: DAccess, Severity: Medium, Title: "Access policies do not admit public e-mail domains", Account: true,
		Why: "Anyone can create an address at a public mail provider, so allowing such a domain is close to allowing everyone.",
		Fix: "Allow company domains or IdP groups instead; list individual external users by address only where needed."},
	{ID: "ACC-11", Domain: DAccess, Severity: Low, Title: "Access sessions expire within 24 hours", Account: true,
		Why: "A long session keeps a stolen or shared Access cookie usable after the user has left or lost the device.",
		Fix: "Set the session duration of the listed applications to 24 hours or less."},
	// Workers & R2
	{ID: "DATA-01", Domain: DData, Severity: High, Title: "R2 buckets are not publicly readable", Account: true,
		Why: "A bucket with the r2.dev URL or a public custom domain lets anyone who learns an object key download it.",
		Fix: "Disable the r2.dev URL, and keep a custom domain only for buckets meant to be public (put Access or WAF rules in front otherwise)."},
	{ID: "DATA-02", Domain: DData, Severity: Medium, Title: "Worker secrets are stored as secrets", Account: true,
		Why: "Plain text variables are visible to everyone who can read the Worker's settings and end up in deploy configs; secrets are encrypted and write-only.",
		Fix: "Move the listed variables to Worker secrets (wrangler secret put / cf secrets) and remove them from vars."},
	{ID: "DATA-03", Domain: DData, Severity: High, Title: "Workers are not reachable on workers.dev", Account: true,
		Why: "A Worker that also answers on its workers.dev address can be called there directly, skipping the zone's WAF, rate limiting and Access policies.",
		Fix: "Turn off the workers.dev route (and preview URLs) for Workers that serve production routes or custom domains; set workers_dev = false in the Worker's config."},
	// Logging
	{ID: "LOG-01", Domain: DLog, Severity: Medium, Title: "Security events are exported with Logpush",
		Why: "Cloudflare keeps security events only for a limited time; without export there is no evidence for incident response or log retention requirements.",
		Fix: "Create a Logpush job for the firewall_events (and http_requests) dataset to your SIEM or storage."},
	{ID: "LOG-02", Domain: DLog, Severity: Medium, Title: "Account audit logs are exported with Logpush", Account: true,
		Why: "Audit logs show who changed DNS, WAF and access settings; dashboard retention is limited.",
		Fix: "Create an account Logpush job for the audit_logs dataset."},
}

// Catalogue returns the control definitions.
func Catalogue() []Control { return catalogue }

func control(id string) Control {
	for _, c := range catalogue {
		if c.ID == id {
			return c
		}
	}
	panic("unknown control " + id)
}

func result(id string, st Status, evidence string, items ...string) Result {
	c := control(id)
	return Result{Control: id, Domain: c.Domain, Title: c.Title, Issue: c.Issue, Severity: c.Severity, Status: st,
		Evidence: evidence, Items: items, Fix: c.Fix}
}

// Score aggregates results into 0-100 (pass=1, partial=0.5, fail=0, weighted by severity).
type Score struct {
	Score    float64        `json:"score"` // -1 = nothing measurable
	Grade    string         `json:"grade"`
	Counts   map[Status]int `json:"counts"`
	Coverage float64        `json:"coverage"` // share of applicable controls that could be evaluated
}

func Compute(rs []Result) Score {
	var got, max float64
	s := Score{Counts: map[Status]int{}}
	applicable, measured := 0, 0
	for _, r := range rs {
		s.Counts[r.Status]++
		if r.Status == NA {
			continue
		}
		applicable++
		v, ok := r.Status.value()
		if !ok {
			continue
		}
		measured++
		w := r.Severity.Weight()
		got += w * v
		max += w
	}
	if applicable > 0 {
		s.Coverage = math.Round(float64(measured)/float64(applicable)*1000) / 10
	}
	if max == 0 {
		s.Score, s.Grade = -1, "-"
		return s
	}
	s.Score = math.Round(got/max*1000) / 10
	s.Grade = Grade(s.Score)
	return s
}

func Grade(score float64) string {
	switch {
	case score < 0:
		return "-"
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	}
	return "F"
}

// SortResults orders by status (fail first), severity, zone, control.
func SortResults(rs []Result) {
	rank := map[Status]int{Fail: 0, Partial: 1, Unknown: 2, Pass: 3, NA: 4}
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Zone != b.Zone {
			return a.Zone < b.Zone
		}
		return a.Control < b.Control
	})
}
