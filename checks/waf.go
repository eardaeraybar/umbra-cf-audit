package checks

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"umbra/cf"
)

// Managed ruleset IDs (Cloudflare docs, WAF managed rules reference). Rulesets are also matched by
// name, because zones list the managed rulesets available to them.
const (
	CloudflareManagedID = "efb7b8c949ac4650a09736fc376e9aee"
	OWASPID             = "4814384a9e5d4991b9815dcfc25d2f1f"
)

type rulesetKind int

const (
	kindOther rulesetKind = iota
	kindCMR
	kindOWASP
	kindExposedCreds
	kindFree // Cloudflare Free Managed Ruleset (Free plan)
)

func classify(id, name string) rulesetKind {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "free managed"):
		return kindFree
	case id == CloudflareManagedID || (strings.Contains(n, "cloudflare") && strings.Contains(n, "managed ruleset") && !strings.Contains(n, "owasp") && !strings.Contains(n, "credential")):
		return kindCMR
	case id == OWASPID || strings.Contains(n, "owasp"):
		return kindOWASP
	case strings.Contains(n, "exposed credentials") || strings.Contains(n, "leaked credentials"):
		return kindExposedCreds
	}
	return kindOther
}

// Deployment is one execute rule of the managed phase, at zone or account level, with the
// effective state of every rule of the managed ruleset it runs.
type Deployment struct {
	Scope       string `json:"scope"` // zone | account
	RulesetID   string `json:"ruleset_id"`
	Name        string `json:"name"`
	Expression  string `json:"expression"`
	Enabled     bool   `json:"enabled"`
	AllTraffic  bool   `json:"all_traffic"`
	RulesetOff  bool   `json:"ruleset_off"`  // overrides.enabled=false
	RulesetLog  bool   `json:"ruleset_log"`  // overrides.action=log
	Total       int    `json:"total"`        // rules in the managed ruleset (0 = definition unreadable)
	Active      int    `json:"active"`       // effectively enabled and not log-only
	OffDefault  []Sig  `json:"off_default"`  // disabled by Cloudflare's default and not re-enabled
	OffOverride []Sig  `json:"off_override"` // disabled by an override
	LogOnly     []Sig  `json:"log_only"`     // effectively enabled with action log
	TagNote     string `json:"tag_note,omitempty"`
	// Bypassed is set when an exception that runs first skips this deployment for all traffic.
	Bypassed bool   `json:"bypassed,omitempty"`
	OWASP    *OWASP `json:"owasp,omitempty"`
	kind     rulesetKind
}

// Sig is one managed rule (signature).
type Sig struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tags        []string `json:"tags,omitempty"`
	Why         string   `json:"why"` // which override decided the state
}

func (s Sig) String() string {
	d := s.Description
	if d == "" {
		d = s.ID
	}
	return d + "  [" + short(s.ID) + "] " + s.Why
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

type OWASP struct {
	Paranoia  int    `json:"paranoia"`
	Threshold int    `json:"threshold"`
	Action    string `json:"action"`
	Found     bool   `json:"found"` // the 949110 rule was found in the definition
}

func isAllTraffic(expr string) bool {
	e := strings.ReplaceAll(strings.TrimSpace(expr), " ", "")
	return e == "" || e == "true" || e == "(true)" ||
		e == `cf.zone.planeq"ENT"` || e == `(cf.zone.planeq"ENT")`
}

// Evaluate computes the effective state of each rule of def under the execute rule's overrides,
// following the documented precedence: rule override > last matching tag override > ruleset override.
func Evaluate(scope string, exec cf.Rule, def *cf.Ruleset, name string) Deployment {
	d := Deployment{Scope: scope, Expression: exec.Expression, Enabled: exec.On(), Name: name}
	var ov cf.Overrides
	if exec.Params != nil {
		d.RulesetID = exec.Params.ID
		if exec.Params.Overrides != nil {
			ov = *exec.Params.Overrides
		}
	}
	d.AllTraffic = isAllTraffic(exec.Expression)
	d.kind = classify(d.RulesetID, name)
	d.RulesetOff = ov.Enabled != nil && !*ov.Enabled
	d.RulesetLog = ov.Action == "log"
	if def == nil {
		return d
	}
	if d.Name == "" {
		d.Name = def.Name
		d.kind = classify(d.RulesetID, def.Name)
	}
	ruleOv := map[string]cf.RuleOverride{}
	for _, r := range ov.Rules {
		ruleOv[r.ID] = r
	}
	anyTags := slices.ContainsFunc(def.Rules, func(r cf.Rule) bool { return len(r.Categories) > 0 })
	if len(ov.Categories) > 0 && !anyTags {
		d.TagNote = fmt.Sprintf("%d tag override(s) present but the ruleset definition does not list rule tags; their effect is not reflected below", len(ov.Categories))
	}
	maxPL := 0
	owasp := &OWASP{Threshold: 40, Action: "block"}
	for _, r := range def.Rules {
		d.Total++
		enabled, action, why := r.On(), r.Action, "default"
		if !enabled {
			why = "disabled by default"
		}
		if ov.Enabled != nil {
			enabled, why = *ov.Enabled, "ruleset override"
		}
		if ov.Action != "" {
			action, why = ov.Action, "ruleset override"
		}
		for _, co := range ov.Categories {
			if !slices.Contains(r.Categories, co.Category) {
				continue
			}
			if co.Enabled != nil {
				enabled, why = *co.Enabled, "tag override ("+co.Category+")"
			}
			if co.Action != "" {
				action, why = co.Action, "tag override ("+co.Category+")"
			}
		}
		thr := r.ScoreThreshold
		if ro, ok := ruleOv[r.ID]; ok {
			if ro.Enabled != nil {
				enabled, why = *ro.Enabled, "rule override"
			}
			if ro.Action != "" {
				action, why = ro.Action, "rule override"
			}
			if ro.ScoreThreshold != nil {
				thr = ro.ScoreThreshold
			}
		}
		if d.RulesetOff {
			enabled = false
		}
		sig := Sig{ID: r.ID, Description: r.Description, Tags: r.Categories, Why: why}
		switch {
		case !enabled && why == "disabled by default":
			d.OffDefault = append(d.OffDefault, sig)
		case !enabled && d.kind == kindOWASP && strings.HasPrefix(why, "tag override (paranoia-level-"):
			// Turning off higher paranoia levels is how the paranoia level is set, not a weakening.
			d.Total--
		case !enabled:
			d.OffOverride = append(d.OffOverride, sig)
		case action == "log":
			d.LogOnly = append(d.LogOnly, sig)
		default:
			d.Active++
		}
		if d.kind == kindOWASP {
			if enabled {
				for _, t := range r.Categories {
					if n, ok := strings.CutPrefix(t, "paranoia-level-"); ok {
						if v, err := strconv.Atoi(n); err == nil && v > maxPL {
							maxPL = v
						}
					}
				}
			}
			if strings.HasPrefix(strings.TrimSpace(r.Description), "949110") {
				owasp.Found = true
				owasp.Action = action
				if !enabled {
					owasp.Action = "disabled"
				}
				if thr != nil {
					owasp.Threshold = *thr
				}
			}
		}
	}
	if d.kind == kindOWASP {
		owasp.Paranoia = maxPL
		d.OWASP = owasp
	}
	return d
}

// SkipRule is a custom rule with action skip that bypasses protection.
type SkipRule struct {
	Scope      string   `json:"scope"`
	Expression string   `json:"expression"`
	Desc       string   `json:"description"`
	Skips      []string `json:"skips"`
	Broad      bool     `json:"broad"`
}

var riskySkip = map[string]string{
	"http_request_firewall_managed": "managed WAF rules", "http_ratelimit": "rate limiting",
	"http_request_sbfm": "Super Bot Fight Mode", "waf": "legacy WAF", "rateLimit": "legacy rate limiting",
	"securityLevel": "security level", "bic": "Browser Integrity Check", "zoneLockdown": "zone lockdown", "uaBlock": "UA blocking",
}

// Runs reports whether the deployment inspects traffic at all.
func (d Deployment) Runs() bool { return d.Enabled && !d.RulesetOff && !d.Bypassed }

// ManagedPhase reads the entry point of the managed WAF phase in rule order: the execute rules
// that apply to the zone, and the exceptions (skip rules) in front of them. A skip rule only
// affects rules after it. laterExec tells that managed rulesets are also deployed after this
// entry point (at zone level, for the account's). evaluate builds one deployment.
func ManagedPhase(scope string, rs *cf.Ruleset, zone, plan string, laterExec bool, evaluate func(cf.Rule) Deployment) ([]Deployment, []SkipRule) {
	if rs == nil {
		return nil, nil
	}
	isExec := func(r cf.Rule) bool {
		return r.Action == "execute" && r.Params != nil && (scope != "account" || CoversZone(r.Expression, zone, plan))
	}
	var deps []Deployment
	var skips []SkipRule
	skipAll := false
	skipIDs := map[string]bool{}
	for i, r := range rs.Rules {
		if isExec(r) {
			d := evaluate(r)
			d.AllTraffic = MatchesAll(r.Expression, zone, plan)
			d.Bypassed = skipAll || skipIDs[d.RulesetID]
			deps = append(deps, d)
			continue
		}
		if r.Action != "skip" || !r.On() || r.Params == nil || !CoversZone(r.Expression, zone, plan) {
			continue
		}
		p := r.Params
		var after []cf.Rule
		for _, x := range rs.Rules[i+1:] {
			if isExec(x) && x.On() {
				after = append(after, x)
			}
		}
		var what []string
		whole := false
		all := p.Ruleset == "current" || slices.Contains(p.Phases, "http_request_firewall_managed")
		if all && (len(after) > 0 || p.Ruleset != "current" && laterExec) {
			what, whole = append(what, "all managed WAF rules"), true
		}
		runs := func(id string) bool {
			return laterExec || slices.ContainsFunc(after, func(x cf.Rule) bool { return x.Params.ID == id })
		}
		for _, id := range p.Rulesets {
			if runs(id) {
				what, whole = append(what, "managed ruleset "+rulesetName(id)), true
			}
		}
		var rules map[string][]string
		if len(p.Rules) > 0 && json.Unmarshal(p.Rules, &rules) == nil {
			for _, id := range slices.Sorted(maps.Keys(rules)) {
				if len(rules[id]) > 0 && runs(id) {
					what = append(what, fmt.Sprintf("%d rule(s) of %s", len(rules[id]), rulesetName(id)))
				}
			}
		}
		for _, ph := range p.Phases {
			if n, ok := riskySkip[ph]; ok && ph != "http_request_firewall_managed" {
				what, whole = append(what, n), true
			}
		}
		if len(what) == 0 {
			continue
		}
		if MatchesAll(r.Expression, zone, plan) {
			skipAll = skipAll || all
			for _, id := range p.Rulesets {
				skipIDs[id] = true
			}
		}
		// Skipping single rules is an exception by design; only whole rulesets count as broad.
		skips = append(skips, SkipRule{Scope: scope, Expression: r.Expression, Desc: r.Description, Skips: what, Broad: whole && broadExpr(r.Expression)})
	}
	return deps, skips
}

func rulesetName(id string) string {
	switch id {
	case CloudflareManagedID:
		return "Cloudflare Managed Ruleset"
	case OWASPID:
		return "Cloudflare OWASP Core Ruleset"
	}
	return short(id)
}

// Enforces reports whether a custom or rate limiting rule action acts on the request.
func Enforces(action string) bool {
	switch action {
	case "", "log", "skip", "execute":
		return false
	}
	return true
}

// SkipRules extracts enabled skip rules of the custom rules phase that bypass security phases
// or products, or that switch off the custom rules after them for nearly all traffic.
func SkipRules(scope string, rs *cf.Ruleset) []SkipRule {
	if rs == nil {
		return nil
	}
	var out []SkipRule
	for i, r := range rs.Rules {
		if r.Action != "skip" || !r.On() || r.Params == nil {
			continue
		}
		var skips []string
		for _, p := range append(slices.Clone(r.Params.Phases), r.Params.Products...) {
			if n, ok := riskySkip[p]; ok {
				skips = append(skips, n)
			}
		}
		if len(r.Params.Rulesets) > 0 || len(r.Params.Rules) > 2 {
			skips = append(skips, "selected managed rules/rulesets")
		}
		broad := broadExpr(r.Expression)
		if r.Params.Ruleset == "current" && broad {
			n := 0
			for _, x := range rs.Rules[i+1:] {
				if x.On() && (Enforces(x.Action) || x.Action == "execute") {
					n++
				}
			}
			if n > 0 {
				skips = append(skips, fmt.Sprintf("the %d custom rule(s) after it", n))
			}
		}
		if len(skips) == 0 {
			continue
		}
		out = append(out, SkipRule{Scope: scope, Expression: r.Expression, Desc: r.Description, Skips: skips, Broad: broad})
	}
	return out
}

// BroadAllow reports why an IP Access allow rule is broad ("" = narrow).
func BroadAllow(r cf.AccessRule) string {
	switch r.Configuration.Target {
	case "country":
		return "whole country"
	case "asn":
		return "whole ASN"
	case "ip_range":
		p, err := netip.ParsePrefix(r.Configuration.Value)
		if err == nil && ((p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48)) {
			return "large range"
		}
	}
	return ""
}
