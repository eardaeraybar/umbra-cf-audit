package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"umbra/cf"
	"umbra/checks"
)

// ZoneReport is what the UI shows for one zone. It lives only in memory.
type ZoneReport struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Status      string                  `json:"status"`
	Paused      bool                    `json:"paused"`
	Plan        string                  `json:"plan"`
	AccountID   string                  `json:"account_id"`
	AccountName string                  `json:"account_name"`
	Records     int                     `json:"records"`
	Proxied     int                     `json:"proxied"`
	Score       checks.Score            `json:"score"`
	Domains     map[string]checks.Score `json:"domains"`
	Results     []checks.Result         `json:"results"`
	Deployments []checks.Deployment     `json:"deployments"`
	Skips       []checks.SkipRule       `json:"skips"`
	Allow       []cf.AccessRule         `json:"allow"`
	DNS         []cf.DNSRecord          `json:"dns,omitempty"`
	Workers     []cf.WorkerRoute        `json:"workers,omitempty"`
	Settings    map[string]any          `json:"settings,omitempty"`
	Errors      map[string]string       `json:"errors,omitempty"`
}

type AccountReport struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Members int               `json:"members"`
	Score   checks.Score      `json:"score"`
	Results []checks.Result   `json:"results"`
	Errors  map[string]string `json:"errors,omitempty"`
}

type Snapshot struct {
	Started  time.Time               `json:"started"`
	Finished time.Time               `json:"finished"`
	Score    checks.Score            `json:"score"`
	Domains  map[string]checks.Score `json:"domains"`
	Accounts []*AccountReport        `json:"accounts"`
	Zones    []*ZoneReport           `json:"zones"`
	Errors   []string                `json:"errors"`
	Demo     bool                    `json:"demo"`
	Changes  *Changes                `json:"changes,omitempty"`
	Token    *SelfToken              `json:"token,omitempty"`
}

// SelfToken describes the API token Umbra runs with, so a token with edit rights is noticed.
type SelfToken struct {
	Kind     string   `json:"kind"` // account or user
	Status   string   `json:"status"`
	Expires  string   `json:"expires,omitempty"`
	Known    bool     `json:"known"` // permissions could be read
	Perms    []string `json:"perms,omitempty"`
	Write    bool     `json:"write"`
	IPFilter bool     `json:"ip_filter"`
	Warnings []string `json:"warnings"`
}

func describeToken(kind string, info *cf.TokenInfo, t *cf.APIToken) *SelfToken {
	st := &SelfToken{Kind: kind, Status: info.Status, Expires: info.ExpiresOn, Warnings: []string{}}
	if t != nil {
		st.Known = true
		st.IPFilter = len(t.Condition.RequestIP.In) > 0
		for _, p := range t.Policies {
			for _, g := range p.PermissionGroups {
				st.Perms = append(st.Perms, g.Name)
				if p.Effect != "deny" && checks.WritePerm(g.Name) {
					st.Write = true
				}
			}
		}
		if st.Write {
			st.Warnings = append(st.Warnings, "Umbra's token has edit permissions. Umbra never uses them, but a read-only token limits the damage if it leaks.")
		}
		if !st.IPFilter {
			st.Warnings = append(st.Warnings, "Umbra's token has no client IP filter.")
		}
	} else {
		st.Warnings = append(st.Warnings, "The token's permissions could not be read; check them in the dashboard.")
	}
	if st.Expires == "" {
		st.Warnings = append(st.Warnings, "Umbra's token does not expire.")
	}
	return st
}

// auditEvents reduces audit log entries to what can be shown next to findings.
func auditEvents(es []cf.AuditEntry) []checks.AuditEvent {
	out := make([]checks.AuditEvent, 0, len(es))
	for _, e := range es {
		if !e.Action.Result {
			continue
		}
		actor := e.Actor.Email
		if actor == "" {
			actor = e.Actor.Type
		}
		hay := strings.ToLower(strings.Join([]string{e.Action.Type, e.Resource.Type, e.Resource.ID, string(e.Metadata), string(e.NewValue), string(e.OldValue)}, " "))
		out = append(out, checks.AuditEvent{When: e.When, Actor: actor, Action: e.Action.Type, Target: e.Resource.Type, Hay: hay})
	}
	return out
}

// AllResults returns account and zone results together.
func (s *Snapshot) AllResults() []checks.Result {
	var all []checks.Result
	for _, a := range s.Accounts {
		all = append(all, a.Results...)
	}
	for _, z := range s.Zones {
		all = append(all, z.Results...)
	}
	return all
}

// Finalize computes overall and per-domain scores.
func (s *Snapshot) Finalize() {
	all := s.AllResults()
	s.Score = checks.Compute(all)
	s.Domains = domainScores(all)
}

func domainScores(rs []checks.Result) map[string]checks.Score {
	by := map[checks.Domain][]checks.Result{}
	for _, r := range rs {
		by[r.Domain] = append(by[r.Domain], r)
	}
	out := map[string]checks.Score{}
	for d, list := range by {
		out[string(d)] = checks.Compute(list)
	}
	return out
}

type Scanner struct {
	cfg    *Config
	client *cf.Client
	res    checks.Resolver
	prober *Prober
}

func matchAny(list []string, id, name string) bool {
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == strings.ToLower(id) || s == strings.ToLower(name) {
			return true
		}
	}
	return false
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// acctCtx holds what was read once per account.
type acctCtx struct {
	id, name   string
	ok         bool // account-level rulesets readable
	entry      map[string]*cf.Ruleset
	entryErr   map[string]error
	allow      []cf.AccessRule
	allowErr   error
	reg        map[string]cf.RegDomain
	regErr     error
	audit      []checks.AuditEvent
	zones      []cf.Zone
	zonesErr   error
	workers    []cf.WorkerScript
	workersErr string
}

// defCache caches ruleset definitions (managed and account custom rulesets) by id.
type defCache struct {
	mu sync.Mutex
	m  map[string]*cf.Ruleset
	e  map[string]error
}

func (s *Scanner) def(ctx context.Context, c *defCache, accountID, zoneID, id string) (*cf.Ruleset, error) {
	c.mu.Lock()
	if r, ok := c.m[id]; ok {
		c.mu.Unlock()
		return r, nil
	}
	if e, ok := c.e[id]; ok && accountID == "" {
		c.mu.Unlock()
		return nil, e
	}
	c.mu.Unlock()
	var r *cf.Ruleset
	var err error
	if accountID != "" {
		r, err = s.client.ManagedRuleset(ctx, accountID, "", id)
	}
	if accountID == "" || err != nil {
		r, err = s.client.ManagedRuleset(ctx, "", zoneID, id)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.e[id] = err
		return nil, err
	}
	c.m[id] = r
	return r, nil
}

var phases = []string{"http_request_firewall_managed", "http_request_firewall_custom", "http_ratelimit", "ddos_l7", "http_config_settings"}

// accountPhases are the phases that exist at account level (configuration rules are zone-only).
var accountPhases = phases[:4]

// Run performs a full read-only scan.
func (s *Scanner) Run(ctx context.Context, progress func(string)) *Snapshot {
	snap := &Snapshot{Started: time.Now().UTC(), Errors: []string{}, Zones: []*ZoneReport{}, Accounts: []*AccountReport{}}
	defer func() { snap.Finished = time.Now().UTC() }()
	cc := s.cfg.Cloudflare
	s.client.OnWait = func(d time.Duration) {
		progress(fmt.Sprintf("Cloudflare rate limit reached; continuing in %s", d.Round(time.Second)))
	}

	progress("Reading accounts")
	accounts, err := s.client.Accounts(ctx)
	if err != nil {
		snap.Errors = append(snap.Errors, "accounts: "+err.Error())
		snap.Finalize()
		return snap
	}
	actx := map[string]*acctCtx{}
	for _, a := range accounts {
		if len(cc.Accounts) > 0 && !matchAny(cc.Accounts, a.ID, a.Name) {
			continue
		}
		progress("Reading account " + a.Name)
		ar := &AccountReport{ID: a.ID, Name: a.Name, Errors: map[string]string{}}
		var enforce *bool
		if d, err := s.client.AccountDetails(ctx, a.ID); err == nil {
			v := d.Settings.EnforceTwoFactor
			enforce = &v
		} else {
			ar.Errors["account settings"] = err.Error()
		}
		members, membersErr := s.client.Members(ctx, a.ID)
		ar.Members = len(members)
		var in []checks.Member
		for _, m := range members {
			cm := checks.Member{Email: m.User.Email, Status: m.Status, TwoFactor: m.User.TwoFactor}
			for _, r := range m.Roles {
				cm.Roles = append(cm.Roles, r.Name)
			}
			for _, p := range m.Policies {
				for _, g := range p.PermissionGroups {
					cm.Roles = append(cm.Roles, g.Name)
				}
			}
			in = append(in, cm)
		}
		ai := checks.AccountInput{Members: in, MembersErr: errStr(membersErr)}
		azs, azErr := s.client.Zones(ctx, a.ID)
		for _, z := range azs {
			ai.CompanyDomains = append(ai.CompanyDomains, z.Name)
		}
		ai.CompanyDomains = append(ai.CompanyDomains, s.cfg.Checks.CompanyDomains...)
		if ai.Tokens, err = s.client.AccountTokens(ctx, a.ID); err != nil {
			ai.TokensErr = err.Error()
		}
		if ai.Apps, err = s.client.AccessApps(ctx, a.ID); err != nil {
			ai.AppsErr = err.Error()
		}
		if ai.Logpush, err = s.client.LogpushJobs(ctx, "account", a.ID); err != nil {
			ai.LogpushErr = err.Error()
		}
		if ai.SSO, err = s.client.SSOConnectors(ctx, a.ID); err != nil {
			ai.SSOErr = err.Error()
		}
		progress("Reading R2, Workers and Zero Trust of " + a.Name)
		if ai.R2, err = s.client.R2Buckets(ctx, a.ID, 500); err != nil {
			ai.R2Err = err.Error()
		}
		if ai.Workers, err = s.client.WorkerScripts(ctx, a.ID, 500); err != nil {
			ai.WorkersErr = err.Error()
		}
		if ai.Gateway, err = s.client.GatewayRules(ctx, a.ID); err != nil {
			ai.GatewayErr = err.Error()
		}
		if ai.Posture, err = s.client.PostureRules(ctx, a.ID); err != nil {
			ai.PostureErr = err.Error()
		}
		if snap.Token == nil {
			if info, err := s.client.VerifyAccountToken(ctx, a.ID); err == nil {
				var own *cf.APIToken
				for i := range ai.Tokens {
					if ai.Tokens[i].ID == info.ID {
						own = &ai.Tokens[i]
					}
				}
				snap.Token = describeToken("account", info, own)
			}
		}
		ar.Results = append(checks.Account(a.Name, enforce, in, errStr(membersErr)), checks.AccountMore(a.Name, ai)...)
		checks.SortResults(ar.Results)
		ar.Score = checks.Compute(ar.Results)
		snap.Accounts = append(snap.Accounts, ar)

		ac := &acctCtx{id: a.ID, name: a.Name, entry: map[string]*cf.Ruleset{}, entryErr: map[string]error{},
			zones: azs, zonesErr: azErr, workers: ai.Workers, workersErr: ai.WorkersErr}
		for _, ph := range accountPhases {
			rs, err := s.client.AccountEntrypoint(ctx, a.ID, ph)
			switch {
			case err == nil:
				ac.entry[ph], ac.ok = rs, true
			case cf.StatusOf(err) == 404:
				ac.ok = true
			default:
				ac.entryErr[ph] = err
			}
		}
		ac.allow, ac.allowErr = s.client.AllowAccessRules(ctx, "account", a.ID)
		ac.reg = map[string]cf.RegDomain{}
		if doms, err := s.client.RegistrarDomains(ctx, a.ID); err != nil {
			ac.regErr = err
		} else {
			for _, d := range doms {
				ac.reg[strings.ToLower(d.Domain())] = d
			}
		}
		progress("Reading audit log of " + a.Name)
		if es, err := s.client.AuditLogs(ctx, a.ID, time.Now().AddDate(0, 0, -90), 5000); err != nil {
			ar.Errors["audit log"] = err.Error()
		} else {
			ac.audit = auditEvents(es)
		}
		actx[a.ID] = ac
	}
	if len(snap.Accounts) == 0 {
		snap.Errors = append(snap.Errors, "no account matched (check cloudflare.accounts in config.json)")
		snap.Finalize()
		return snap
	}

	var zones []cf.Zone
	for _, a := range snap.Accounts {
		progress("Listing zones of " + a.Name)
		zs, err := actx[a.ID].zones, actx[a.ID].zonesErr
		if err != nil {
			snap.Errors = append(snap.Errors, "zones of "+a.Name+": "+err.Error())
			continue
		}
		for _, z := range zs {
			if len(cc.Zones) > 0 && !matchAny(cc.Zones, z.ID, z.Name) {
				continue
			}
			if matchAny(cc.ExcludeZones, z.ID, z.Name) {
				continue
			}
			zones = append(zones, z)
		}
	}

	cache := &defCache{m: map[string]*cf.Ruleset{}, e: map[string]error{}}
	var mu sync.Mutex
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	done := 0
	inputs := map[string]*checks.ZoneInput{}
	for _, z := range zones {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			zr, in := s.zone(ctx, z, actx[z.Account.ID], cache)
			mu.Lock()
			snap.Zones = append(snap.Zones, zr)
			inputs[z.ID] = in
			done++
			progress(fmt.Sprintf("Zones %d/%d (%s)", done, len(zones), z.Name))
			mu.Unlock()
		}()
	}
	wg.Wait()
	slices.SortFunc(snap.Zones, func(a, b *ZoneReport) int { return strings.Compare(a.Name, b.Name) })

	if snap.Token == nil {
		if info, err := s.client.VerifyUserToken(ctx); err == nil {
			own, _ := s.client.UserToken(ctx, info.ID)
			snap.Token = describeToken("user", info, own)
		}
	}

	var probed map[string]*ProbeResult
	if s.prober != nil && ctx.Err() == nil {
		progress("Probing origins")
		probed = s.prober.Run(ctx, snap.Zones)
	}
	progress("Scoring")
	for _, zr := range snap.Zones {
		in := inputs[zr.ID]
		in.ProbeRan = s.prober != nil
		if p := probed[zr.Name]; p != nil {
			in.OpenOrigins, in.ProbeRefused, in.ProbeTested, in.ProbeSkipped = p.Open, p.Refused, p.Tested, p.Skipped
		}
		zr.Results = checks.Zone(ctx, *in, s.res)
		if ac := actx[zr.AccountID]; ac != nil {
			checks.Attribute(zr.Results, ac.audit, map[string]string{zr.Name: zr.ID})
		}
		zr.Score = checks.Compute(zr.Results)
		zr.Domains = domainScores(zr.Results)
	}
	// DATA-03 needs the Workers routes read with the zones.
	for _, ar := range snap.Accounts {
		ac := actx[ar.ID]
		if ac == nil {
			continue
		}
		routed := map[string]bool{}
		for _, zr := range snap.Zones {
			if zr.AccountID == ar.ID {
				for _, r := range zr.Workers {
					routed[r.Script] = true
				}
			}
		}
		if doms, err := s.client.WorkerDomains(ctx, ar.ID); err == nil {
			for _, d := range doms {
				routed[d.Service] = true
			}
		}
		ar.Results = append(ar.Results, checks.WorkersDev(ar.Name, ac.workers, ac.workersErr, routed))
		checks.SortResults(ar.Results)
		ar.Score = checks.Compute(ar.Results)
		checks.Attribute(ar.Results, ac.audit, nil)
	}
	if ctx.Err() != nil {
		snap.Errors = append(snap.Errors, "scan cancelled: "+ctx.Err().Error())
	}
	snap.Finalize()
	return snap
}

func (s *Scanner) zone(ctx context.Context, z cf.Zone, ac *acctCtx, cache *defCache) (*ZoneReport, *checks.ZoneInput) {
	zr := &ZoneReport{ID: z.ID, Name: z.Name, Status: z.Status, Paused: z.Paused, Plan: z.Plan.Name,
		AccountID: z.Account.ID, AccountName: z.Account.Name, Errors: map[string]string{}}
	in := &checks.ZoneInput{Name: z.Name, Account: z.Account.Name, Status: z.Status, Paused: z.Paused, Plan: z.Plan.Name, Type: z.Type,
		Err: map[string]string{}}
	fail := func(key string, err error) { in.Err[key] = err.Error() }

	if v, err := s.client.Settings(ctx, z.ID); err != nil {
		fail(checks.RSettings, err)
	} else {
		in.Settings = v
		zr.Settings = map[string]any{}
		for k, x := range v {
			zr.Settings[k] = x
		}
	}
	if recs, err := s.client.DNSRecords(ctx, z.ID); err != nil {
		fail(checks.RDNS, err)
	} else {
		zr.DNS, zr.Records = recs, len(recs)
		for _, r := range recs {
			if r.Proxied {
				zr.Proxied++
			}
			in.DNS = append(in.DNS, checks.Record{Type: r.Type, Name: r.Name, Content: r.Content, Proxied: r.Proxied})
		}
	}
	if st, err := s.client.DNSSEC(ctx, z.ID); err != nil {
		fail(checks.RDNSSEC, err)
	} else {
		in.DNSSEC = st
	}
	if on, err := s.client.AuthenticatedOriginPulls(ctx, z.ID); err != nil {
		fail(checks.RAOP, err)
	} else {
		in.AOP = &on
	}
	if list, err := s.client.ZoneRulesets(ctx, z.ID); err == nil {
		in.Available = list
	}
	names := map[string]string{}
	for _, m := range in.Available {
		names[m.ID] = m.Name
	}

	// Zone entry points per phase.
	entry := map[string]*cf.Ruleset{}
	for _, ph := range phases {
		rs, err := s.client.ZoneEntrypoint(ctx, z.ID, ph)
		switch {
		case err == nil:
			entry[ph] = rs
		case cf.StatusOf(err) == 404:
		default:
			key := map[string]string{"http_request_firewall_managed": checks.RManaged, "http_request_firewall_custom": checks.RCustom,
				"http_ratelimit": checks.RRateLimit, "ddos_l7": checks.RDDoS, "http_config_settings": checks.RConfig}[ph]
			fail(key, err)
		}
	}
	accEntry := func(ph string) *cf.Ruleset {
		if ac == nil {
			return nil
		}
		return ac.entry[ph]
	}
	// Account-level rulesets apply to Enterprise zones only, so an unreadable one leaves only
	// those zones undecided.
	if ac != nil && checks.EnterprisePlan(z.Plan.Name) {
		for ph, key := range map[string]string{"http_request_firewall_managed": checks.RAccManaged, "http_request_firewall_custom": checks.RAccCustom,
			"http_ratelimit": checks.RAccRateLimit, "ddos_l7": checks.RAccDDoS} {
			if err := ac.entryErr[ph]; err != nil {
				fail(key, err)
			}
		}
	}
	if ac != nil && ac.allowErr != nil {
		fail(checks.RAccAccess, ac.allowErr)
	}
	acctID := ""
	if ac != nil && ac.ok {
		acctID = ac.id
	}

	// Managed deployments: zone execute rules + account execute rules covering this zone.
	evaluate := func(scope string) func(cf.Rule) checks.Deployment {
		return func(r cf.Rule) checks.Deployment {
			def, err := s.def(ctx, cache, acctID, z.ID, r.Params.ID)
			if err != nil {
				zr.Errors["ruleset "+r.Params.ID] = err.Error()
			}
			return checks.Evaluate(scope, r, def, names[r.Params.ID])
		}
	}
	zoneManaged := entry["http_request_firewall_managed"]
	zoneExec := zoneManaged != nil && slices.ContainsFunc(zoneManaged.Rules, func(r cf.Rule) bool { return r.Action == "execute" && r.On() })
	for _, m := range []struct {
		scope string
		rs    *cf.Ruleset
		later bool
	}{{"zone", zoneManaged, false}, {"account", accEntry("http_request_firewall_managed"), zoneExec}} {
		deps, skips := checks.ManagedPhase(m.scope, m.rs, z.Name, z.Plan.Name, m.later, evaluate(m.scope))
		in.Managed = append(in.Managed, deps...)
		in.Skips = append(in.Skips, skips...)
	}
	zr.Deployments = in.Managed

	// Custom rules (skip rules, bot score use), zone + account custom rulesets covering the zone.
	collectCustom := func(scope string, rs *cf.Ruleset) {
		if rs == nil {
			return
		}
		in.Skips = append(in.Skips, checks.SkipRules(scope, rs)...)
		for _, r := range rs.Rules {
			if r.On() && checks.Enforces(r.Action) {
				in.CustomExprs = append(in.CustomExprs, r.Expression)
			}
			if r.Action != "skip" && r.Action != "execute" {
				in.Custom = append(in.Custom, checks.CustomRule{Scope: scope, Desc: r.Description, Action: r.Action, Expression: r.Expression, Enabled: r.On()})
			}
		}
	}
	collectCustom("zone", entry["http_request_firewall_custom"])
	if rs := accEntry("http_request_firewall_custom"); rs != nil {
		for _, r := range rs.Rules {
			if r.Action == "execute" && r.On() && r.Params != nil && checks.CoversZone(r.Expression, z.Name, z.Plan.Name) {
				if def, err := s.def(ctx, cache, acctID, z.ID, r.Params.ID); err != nil {
					fail(checks.RAccCustom, err)
				} else {
					collectCustom("account", def)
				}
			}
		}
	}
	zr.Skips = in.Skips

	// Rate limiting: zone rules, plus the rules of the account rulesets executed for this zone.
	limits := func(rs *cf.Ruleset) {
		if rs == nil {
			return
		}
		for _, r := range rs.Rules {
			switch {
			case !r.On():
			case checks.Enforces(r.Action):
				in.RateLimitRules++
				in.RateLimitExprs = append(in.RateLimitExprs, r.Expression)
			case r.Action == "log":
				in.RateLimitLog = append(in.RateLimitLog, r.Expression)
			}
		}
	}
	limits(entry["http_ratelimit"])
	if rs := accEntry("http_ratelimit"); rs != nil {
		for _, r := range rs.Rules {
			if !r.On() || !checks.CoversZone(r.Expression, z.Name, z.Plan.Name) {
				continue
			}
			if r.Action != "execute" {
				limits(&cf.Ruleset{Rules: []cf.Rule{r}})
			} else if r.Params != nil {
				if def, err := s.def(ctx, cache, acctID, z.ID, r.Params.ID); err != nil {
					fail(checks.RAccRateLimit, err)
				} else {
					limits(def)
				}
			}
		}
	}
	// HTTP DDoS: zone overrides, else account overrides.
	if rs := entry["ddos_l7"]; rs != nil && len(rs.Rules) > 0 {
		in.DDoS = rs.Rules
	} else if rs := accEntry("ddos_l7"); rs != nil {
		for _, r := range rs.Rules {
			if checks.CoversZone(r.Expression, z.Name, z.Plan.Name) {
				in.DDoS = append(in.DDoS, r)
			}
		}
	}
	if rs := entry["http_config_settings"]; rs != nil {
		in.Config = rs.Rules
	}

	// IP Access allow rules: zone + account.
	if rules, err := s.client.AllowAccessRules(ctx, "zone", z.ID); err != nil {
		fail(checks.RAccess, err)
	} else {
		in.Allow = rules
	}
	if ac != nil && ac.allowErr == nil {
		for _, r := range ac.allow {
			if !slices.ContainsFunc(in.Allow, func(x cf.AccessRule) bool { return x.ID == r.ID }) {
				in.Allow = append(in.Allow, r)
			}
		}
	}
	zr.Allow = in.Allow

	lf := s.client.LegacyFirewall(ctx, z.ID)
	in.Legacy = &lf

	if b, err := s.client.BotManagement(ctx, z.ID); err != nil {
		fail(checks.RBot, err)
	} else {
		in.Bot = b
	}
	if h, err := s.client.ZoneHold(ctx, z.ID); err != nil {
		fail(checks.RHold, err)
	} else {
		in.Hold = h
	}
	if ac != nil {
		if ac.regErr != nil {
			fail(checks.RRegistrar, ac.regErr)
		} else if d, ok := ac.reg[strings.ToLower(z.Name)]; ok {
			in.Registrar = &d
		}
	}
	if n, err := s.client.APIOperations(ctx, z.ID); err != nil {
		fail(checks.RAPIShield, err)
	} else if in.APIOperations = n; n > 0 {
		if act, err := s.client.SchemaValidation(ctx, z.ID); err != nil {
			fail(checks.RAPIShield, err)
		} else {
			in.SchemaAction = act
		}
	}
	switch rs, err := s.client.ZoneEntrypoint(ctx, z.ID, "http_request_cache_settings"); {
	case err == nil:
		in.CacheRules = rs.Rules
	case cf.StatusOf(err) == 404:
	default:
		fail(checks.RCache, err)
	}
	if prs, err := s.client.PageRules(ctx, z.ID); err != nil {
		fail(checks.RPageRules, err)
	} else {
		in.PageRules = prs
	}
	if routes, err := s.client.WorkerRoutes(ctx, z.ID); err != nil {
		zr.Errors["Workers routes"] = err.Error()
	} else {
		zr.Workers = routes
	}
	if jobs, err := s.client.LogpushJobs(ctx, "zone", z.ID); err != nil {
		fail(checks.RLogpush, err)
	} else {
		in.Logpush = jobs
	}
	if on, err := s.client.LeakedCredentialChecks(ctx, z.ID); err != nil {
		fail(checks.RLeaked, err)
	} else {
		in.Leaked = &on
	}
	if on, err := s.client.PageShield(ctx, z.ID); err != nil {
		fail(checks.RPageShield, err)
	} else {
		in.PageShield = &on
	}
	if certs, err := s.client.CertificatePacks(ctx, z.ID); err != nil {
		fail(checks.RCerts, err)
	} else {
		in.Certs = certs
	}
	for k, v := range in.Err {
		zr.Errors[k] = v
	}
	return zr, in
}

// netResolver uses the system resolver; NXDOMAIN → (false, nil).
//
// Go reports NODATA (name exists, no A/AAAA) with IsNotFound too, so a
// not-found host lookup is followed by TXT, MX and NS lookups: DKIM keys,
// ACM validation tokens and mail-only names carry only those types.
type netResolver struct{ r *net.Resolver }

func (n netResolver) Exists(ctx context.Context, host string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := n.r.LookupHost(ctx, host)
	if err == nil {
		return true, nil
	}
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		return false, err
	}
	if _, err := n.r.LookupTXT(ctx, host); err == nil {
		return true, nil
	}
	if _, err := n.r.LookupMX(ctx, host); err == nil {
		return true, nil
	}
	if _, err := n.r.LookupNS(ctx, host); err == nil {
		return true, nil
	}
	return false, nil
}
