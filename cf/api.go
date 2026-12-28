package cf

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"
)

type Account struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Settings struct {
		EnforceTwoFactor bool `json:"enforce_twofactor"`
	} `json:"settings"`
}

type Zone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Paused      bool     `json:"paused"`
	Type        string   `json:"type"`
	NameServers []string `json:"name_servers"`
	Plan        struct {
		Name string `json:"name"`
	} `json:"plan"`
	Account Account `json:"account"`
}

type DNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
	Comment string `json:"comment,omitempty"`
}

type Setting struct {
	ID    string          `json:"id"`
	Value json.RawMessage `json:"value"`
}

// RulesetMeta is an item of a ruleset list (no rules).
type RulesetMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Phase       string `json:"phase"`
}

type Ruleset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Phase       string `json:"phase"`
	Rules       []Rule `json:"rules"`
}

type Rule struct {
	ID          string   `json:"id"`
	Ref         string   `json:"ref,omitempty"`
	Action      string   `json:"action"`
	Enabled     *bool    `json:"enabled"`
	Description string   `json:"description"`
	Expression  string   `json:"expression,omitempty"`
	Categories  []string `json:"categories,omitempty"`
	// ScoreThreshold appears on OWASP anomaly score rules.
	ScoreThreshold *int          `json:"score_threshold,omitempty"`
	Params         *ActionParams `json:"action_parameters,omitempty"`
}

// On reports the rule's enabled flag (absent = enabled).
func (r Rule) On() bool { return r.Enabled == nil || *r.Enabled }

// ActionParams covers the action_parameters of execute, skip and set_config rules.
type ActionParams struct {
	ID        string     `json:"id,omitempty"`
	Overrides *Overrides `json:"overrides,omitempty"`
	// skip
	Ruleset  string          `json:"ruleset,omitempty"`
	Phase    string          `json:"phase,omitempty"`
	Phases   []string        `json:"phases,omitempty"`
	Products []string        `json:"products,omitempty"`
	Rulesets []string        `json:"rulesets,omitempty"`
	Rules    json.RawMessage `json:"rules,omitempty"`
	// set_config
	SecurityLevel         string `json:"security_level,omitempty"`
	BIC                   *bool  `json:"bic,omitempty"`
	SSL                   string `json:"ssl,omitempty"`
	RequestBodyBuffering  string `json:"request_body_buffering,omitempty"`
	ResponseBodyBuffering string `json:"response_body_buffering,omitempty"`
	// set_cache_settings
	Cache   *bool `json:"cache,omitempty"`
	EdgeTTL *struct {
		Mode string `json:"mode"`
	} `json:"edge_ttl,omitempty"`
}

type Overrides struct {
	Enabled          *bool              `json:"enabled,omitempty"`
	Action           string             `json:"action,omitempty"`
	SensitivityLevel string             `json:"sensitivity_level,omitempty"`
	Categories       []CategoryOverride `json:"categories,omitempty"`
	Rules            []RuleOverride     `json:"rules,omitempty"`
}

type CategoryOverride struct {
	Category         string `json:"category"`
	Enabled          *bool  `json:"enabled,omitempty"`
	Action           string `json:"action,omitempty"`
	SensitivityLevel string `json:"sensitivity_level,omitempty"`
}

type RuleOverride struct {
	ID               string `json:"id"`
	Enabled          *bool  `json:"enabled,omitempty"`
	Action           string `json:"action,omitempty"`
	ScoreThreshold   *int   `json:"score_threshold,omitempty"`
	SensitivityLevel string `json:"sensitivity_level,omitempty"`
}

type AccessRule struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	Notes         string `json:"notes"`
	Configuration struct {
		Target string `json:"target"`
		Value  string `json:"value"`
	} `json:"configuration"`
	Scope struct {
		Type string `json:"type"`
	} `json:"scope"`
}

type CertificatePack struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	Status       string   `json:"status"`
	Hosts        []string `json:"hosts"`
	Certificates []struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		ExpiresOn string `json:"expires_on"`
	} `json:"certificates"`
}

type Member struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	User   struct {
		Email     string `json:"email"`
		TwoFactor bool   `json:"two_factor_authentication_enabled"`
	} `json:"user"`
	Roles []struct {
		Name string `json:"name"`
	} `json:"roles"`
	Policies []struct {
		PermissionGroups []struct {
			Name string `json:"name"`
		} `json:"permission_groups"`
	} `json:"policies"`
}

func z(id string) string { return "/zones/" + url.PathEscape(id) }
func a(id string) string { return "/accounts/" + url.PathEscape(id) }

func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	return GetAll[Account](ctx, c, "/accounts", nil, 50, 0)
}

// AccountDetails returns one account including its settings (enforce_twofactor).
func (c *Client) AccountDetails(ctx context.Context, accountID string) (*Account, error) {
	var acc Account
	if _, err := c.Get(ctx, a(accountID), nil, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}

func (c *Client) Zones(ctx context.Context, accountID string) ([]Zone, error) {
	q := url.Values{}
	if accountID != "" {
		q.Set("account.id", accountID)
	}
	return GetAll[Zone](ctx, c, "/zones", q, 50, 0)
}

func (c *Client) DNSRecords(ctx context.Context, zoneID string) ([]DNSRecord, error) {
	return GetAll[DNSRecord](ctx, c, z(zoneID)+"/dns_records", nil, 500, 50000)
}

func (c *Client) Settings(ctx context.Context, zoneID string) (map[string]json.RawMessage, error) {
	var list []Setting
	if _, err := c.Get(ctx, z(zoneID)+"/settings", nil, &list); err != nil {
		return nil, err
	}
	m := make(map[string]json.RawMessage, len(list))
	for _, s := range list {
		m[s.ID] = s.Value
	}
	return m, nil
}

func (c *Client) DNSSEC(ctx context.Context, zoneID string) (string, error) {
	var r struct {
		Status string `json:"status"`
	}
	_, err := c.Get(ctx, z(zoneID)+"/dnssec", nil, &r)
	return r.Status, err
}

// AuthenticatedOriginPulls reports whether zone-level Authenticated Origin Pulls is on.
func (c *Client) AuthenticatedOriginPulls(ctx context.Context, zoneID string) (bool, error) {
	var r struct {
		Enabled bool `json:"enabled"`
	}
	_, err := c.Get(ctx, z(zoneID)+"/origin_tls_client_auth/settings", nil, &r)
	return r.Enabled, err
}

// ZoneEntrypoint returns the zone entry point ruleset of a phase (404 = none deployed).
func (c *Client) ZoneEntrypoint(ctx context.Context, zoneID, phase string) (*Ruleset, error) {
	var r Ruleset
	if _, err := c.Get(ctx, z(zoneID)+"/rulesets/phases/"+url.PathEscape(phase)+"/entrypoint", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// AccountEntrypoint returns the account entry point ruleset of a phase (Enterprise).
func (c *Client) AccountEntrypoint(ctx context.Context, accountID, phase string) (*Ruleset, error) {
	var r Ruleset
	if _, err := c.Get(ctx, a(accountID)+"/rulesets/phases/"+url.PathEscape(phase)+"/entrypoint", nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ZoneRulesets lists the rulesets visible to a zone, including Cloudflare managed rulesets.
func (c *Client) ZoneRulesets(ctx context.Context, zoneID string) ([]RulesetMeta, error) {
	var r []RulesetMeta
	_, err := c.Get(ctx, z(zoneID)+"/rulesets", nil, &r)
	return r, err
}

// ManagedRuleset fetches a ruleset with its rules: at account level when accountID is set,
// otherwise at zone level.
func (c *Client) ManagedRuleset(ctx context.Context, accountID, zoneID, rulesetID string) (*Ruleset, error) {
	path := z(zoneID) + "/rulesets/" + url.PathEscape(rulesetID)
	if accountID != "" {
		path = a(accountID) + "/rulesets/" + url.PathEscape(rulesetID)
	}
	var r Ruleset
	if _, err := c.Get(ctx, path, nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// AllowAccessRules lists IP Access rules in allow ("whitelist") mode for a zone or account.
func (c *Client) AllowAccessRules(ctx context.Context, scope, id string) ([]AccessRule, error) {
	base := z(id)
	if scope == "account" {
		base = a(id)
	}
	q := url.Values{}
	q.Set("mode", "whitelist")
	return GetAll[AccessRule](ctx, c, base+"/firewall/access_rules/rules", q, 100, 5000)
}

// BotManagement returns the zone's bot configuration as raw JSON.
func (c *Client) BotManagement(ctx context.Context, zoneID string) (map[string]any, error) {
	var r map[string]any
	_, err := c.Get(ctx, z(zoneID)+"/bot_management", nil, &r)
	return r, err
}

func (c *Client) CertificatePacks(ctx context.Context, zoneID string) ([]CertificatePack, error) {
	q := url.Values{}
	q.Set("status", "all")
	return GetAll[CertificatePack](ctx, c, z(zoneID)+"/ssl/certificate_packs", q, 50, 500)
}

func (c *Client) Members(ctx context.Context, accountID string) ([]Member, error) {
	return GetAll[Member](ctx, c, a(accountID)+"/members", nil, 50, 0)
}

// Verify checks a user-owned token. Account-owned tokens fail here even though they work.
func (c *Client) Verify(ctx context.Context) (string, error) {
	var r struct {
		Status    string `json:"status"`
		ExpiresOn string `json:"expires_on"`
	}
	if _, err := c.Get(ctx, "/user/tokens/verify", nil, &r); err != nil {
		return "", err
	}
	s := r.Status
	if r.ExpiresOn != "" {
		s += ", expires " + r.ExpiresOn
	}
	return s, nil
}

// APIToken is an account-owned API token (no secret is ever returned by the API).
type APIToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	IssuedOn   string `json:"issued_on"`
	ExpiresOn  string `json:"expires_on"`
	LastUsedOn string `json:"last_used_on"`
	Policies   []struct {
		Effect           string `json:"effect"`
		PermissionGroups []struct {
			Name string `json:"name"`
		} `json:"permission_groups"`
	} `json:"policies"`
	Condition struct {
		RequestIP struct {
			In    []string `json:"in"`
			NotIn []string `json:"not_in"`
		} `json:"request_ip"`
	} `json:"condition"`
}

// AccessApp is a Zero Trust Access application with its policies.
type AccessApp struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Domain            string   `json:"domain"`
	SelfHostedDomains []string `json:"self_hosted_domains"`
	Destinations      []struct {
		Type string `json:"type"`
		URI  string `json:"uri"`
	} `json:"destinations"`
	Type            string         `json:"type"`
	SessionDuration string         `json:"session_duration"`
	Policies        []AccessPolicy `json:"policies"`
}

// Hosts returns every public hostname (optionally with a path) the application protects.
func (ap AccessApp) Hosts() []string {
	var out []string
	add := func(h string) {
		if h = strings.TrimSpace(h); h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	add(ap.Domain)
	for _, h := range ap.SelfHostedDomains {
		add(h)
	}
	for _, d := range ap.Destinations {
		if d.Type == "" || d.Type == "public" {
			add(d.URI)
		}
	}
	return out
}

type AccessPolicy struct {
	Name     string                       `json:"name"`
	Decision string                       `json:"decision"`
	Include  []map[string]json.RawMessage `json:"include"`
	Require  []map[string]json.RawMessage `json:"require"`
}

// LogpushJob omits destination_conf on purpose: it can carry credentials.
type LogpushJob struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Dataset   string `json:"dataset"`
	Enabled   bool   `json:"enabled"`
	LastError string `json:"last_error"`
	// LastComplete is the last successful push; an older LastError has been recovered from.
	LastComplete string `json:"last_complete"`
}

func (c *Client) AccountTokens(ctx context.Context, accountID string) ([]APIToken, error) {
	return GetAll[APIToken](ctx, c, a(accountID)+"/tokens", nil, 50, 0)
}

func (c *Client) AccessApps(ctx context.Context, accountID string) ([]AccessApp, error) {
	return GetAll[AccessApp](ctx, c, a(accountID)+"/access/apps", nil, 100, 0)
}

// LogpushJobs lists Logpush jobs of a zone or account.
func (c *Client) LogpushJobs(ctx context.Context, scope, id string) ([]LogpushJob, error) {
	base := z(id)
	if scope == "account" {
		base = a(id)
	}
	var r []LogpushJob
	_, err := c.Get(ctx, base+"/logpush/jobs", nil, &r)
	return r, err
}

// LeakedCredentialChecks reports whether Leaked Credentials Detection is on.
func (c *Client) LeakedCredentialChecks(ctx context.Context, zoneID string) (bool, error) {
	var r struct {
		Enabled bool `json:"enabled"`
	}
	_, err := c.Get(ctx, z(zoneID)+"/leaked-credential-checks", nil, &r)
	return r.Enabled, err
}

// PageShield reports whether Page Shield (client-side security) is on.
func (c *Client) PageShield(ctx context.Context, zoneID string) (bool, error) {
	var r struct {
		Enabled bool `json:"enabled"`
	}
	_, err := c.Get(ctx, z(zoneID)+"/page_shield", nil, &r)
	return r.Enabled, err
}

// AuditEntry is one account audit log entry (v1). Values are used only to match entries to
// findings in memory; they are never stored.
type AuditEntry struct {
	When   string `json:"when"`
	Action struct {
		Type   string `json:"type"`
		Result bool   `json:"result"`
	} `json:"action"`
	Actor struct {
		Email string `json:"email"`
		IP    string `json:"ip"`
		Type  string `json:"type"`
	} `json:"actor"`
	Resource struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"resource"`
	Interface string          `json:"interface"`
	Metadata  json.RawMessage `json:"metadata"`
	NewValue  json.RawMessage `json:"newValue"`
	OldValue  json.RawMessage `json:"oldValue"`
}

// AuditLogs returns account audit log entries since the given time, newest first.
func (c *Client) AuditLogs(ctx context.Context, accountID string, since time.Time, max int) ([]AuditEntry, error) {
	q := url.Values{}
	q.Set("since", since.UTC().Format(time.RFC3339))
	q.Set("direction", "desc")
	return GetAll[AuditEntry](ctx, c, a(accountID)+"/audit_logs", q, 1000, max)
}

type ZoneHold struct {
	Hold              bool            `json:"hold"`
	HoldAfter         string          `json:"hold_after"`
	IncludeSubdomains json.RawMessage `json:"include_subdomains"` // documented as string and as bool
}

// Subdomains reports whether the hold also covers subdomains.
func (h ZoneHold) Subdomains() bool {
	s := strings.Trim(strings.ToLower(string(h.IncludeSubdomains)), `"`)
	return s == "true"
}

func (c *Client) ZoneHold(ctx context.Context, zoneID string) (*ZoneHold, error) {
	var h ZoneHold
	if _, err := c.Get(ctx, z(zoneID)+"/hold", nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// RegDomain is a domain registered with Cloudflare Registrar.
type RegDomain struct {
	Name       string `json:"name"`
	DomainName string `json:"domain_name"`
	Locked     *bool  `json:"locked"`
	AutoRenew  *bool  `json:"auto_renew"`
	ExpiresAt  string `json:"expires_at"`
}

func (d RegDomain) Domain() string {
	if d.DomainName != "" {
		return d.DomainName
	}
	return d.Name
}

// RegistrarDomains lists Cloudflare Registrar domains: the registrations API, else the older
// (deprecated) domains list.
func (c *Client) RegistrarDomains(ctx context.Context, accountID string) ([]RegDomain, error) {
	r, err := GetAll[RegDomain](ctx, c, a(accountID)+"/registrar/registrations", nil, 50, 0)
	if err == nil {
		return r, nil
	}
	r2, err2 := GetAll[RegDomain](ctx, c, a(accountID)+"/registrar/domains", nil, 50, 0)
	if err2 != nil {
		return nil, err
	}
	return r2, nil
}

type WorkerRoute struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Script  string `json:"script"`
}

func (c *Client) WorkerRoutes(ctx context.Context, zoneID string) ([]WorkerRoute, error) {
	var r []WorkerRoute
	_, err := c.Get(ctx, z(zoneID)+"/workers/routes", nil, &r)
	return r, err
}

// SchemaValidation returns API Shield's default mitigation action for schema violations.
func (c *Client) SchemaValidation(ctx context.Context, zoneID string) (string, error) {
	var r struct {
		Action string `json:"validation_default_mitigation_action"`
	}
	_, err := c.Get(ctx, z(zoneID)+"/api_gateway/settings/schema_validation", nil, &r)
	return r.Action, err
}

// APIOperations returns how many API operations are saved in API Shield's endpoint management.
func (c *Client) APIOperations(ctx context.Context, zoneID string) (int, error) {
	q := url.Values{}
	q.Set("per_page", "5") // the API rejects anything below 5
	var r []json.RawMessage
	info, err := c.Get(ctx, z(zoneID)+"/api_gateway/operations", q, &r)
	if err != nil {
		return 0, err
	}
	if info != nil && info.TotalCount > 0 {
		return info.TotalCount, nil
	}
	return len(r), nil
}

type SSOConnector struct {
	ID           string `json:"id"`
	EmailDomain  string `json:"email_domain"`
	Enabled      bool   `json:"enabled"`
	Verification struct {
		Status string `json:"status"`
	} `json:"verification"`
}

func (c *Client) SSOConnectors(ctx context.Context, accountID string) ([]SSOConnector, error) {
	var r []SSOConnector
	_, err := c.Get(ctx, a(accountID)+"/sso_connectors", nil, &r)
	return r, err
}

// TokenInfo identifies the token Umbra itself runs with.
type TokenInfo struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	ExpiresOn string `json:"expires_on"`
}

// VerifyAccountToken verifies an account-owned token against an account.
func (c *Client) VerifyAccountToken(ctx context.Context, accountID string) (*TokenInfo, error) {
	var t TokenInfo
	if _, err := c.Get(ctx, a(accountID)+"/tokens/verify", nil, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// VerifyUserToken verifies a user-owned token.
func (c *Client) VerifyUserToken(ctx context.Context) (*TokenInfo, error) {
	var t TokenInfo
	if _, err := c.Get(ctx, "/user/tokens/verify", nil, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// UserToken reads a user-owned token's policies (needs the user's API Tokens Read permission).
func (c *Client) UserToken(ctx context.Context, id string) (*APIToken, error) {
	var t APIToken
	if _, err := c.Get(ctx, "/user/tokens/"+url.PathEscape(id), nil, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// R2Bucket is an R2 bucket with how it can be reached publicly.
type R2Bucket struct {
	Name          string   `json:"name"`
	DevURL        bool     `json:"dev_url"`        // public r2.dev URL enabled
	CustomDomains []string `json:"custom_domains"` // enabled public custom domains
}

// R2Buckets lists buckets and their public access (r2.dev and custom domains), at most max buckets.
func (c *Client) R2Buckets(ctx context.Context, accountID string, max int) ([]R2Bucket, error) {
	var r struct {
		Buckets []struct {
			Name string `json:"name"`
		} `json:"buckets"`
	}
	if _, err := c.Get(ctx, a(accountID)+"/r2/buckets", url.Values{"per_page": {"1000"}}, &r); err != nil {
		return nil, err
	}
	var out []R2Bucket
	for i, b := range r.Buckets {
		if i == max {
			break
		}
		base := a(accountID) + "/r2/buckets/" + url.PathEscape(b.Name) + "/domains"
		var m struct {
			Enabled bool `json:"enabled"`
		}
		if _, err := c.Get(ctx, base+"/managed", nil, &m); err != nil {
			return nil, err
		}
		var cd struct {
			Domains []struct {
				Domain  string `json:"domain"`
				Enabled bool   `json:"enabled"`
			} `json:"domains"`
		}
		if _, err := c.Get(ctx, base+"/custom", nil, &cd); err != nil {
			return nil, err
		}
		bk := R2Bucket{Name: b.Name, DevURL: m.Enabled}
		for _, d := range cd.Domains {
			if d.Enabled {
				bk.CustomDomains = append(bk.CustomDomains, d.Domain)
			}
		}
		out = append(out, bk)
	}
	return out, nil
}

// WorkerBinding is a Worker binding's name and type. The value of plain_text bindings is
// deliberately not decoded: only names are used.
type WorkerBinding struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type WorkerScript struct {
	Name     string          `json:"name"`
	Bindings []WorkerBinding `json:"bindings"`
	// DevURL and Previews report the workers.dev subdomain settings; nil when unreadable.
	DevURL   *bool `json:"dev_url,omitempty"`
	Previews *bool `json:"previews,omitempty"`
}

// WorkerScripts lists Worker scripts with their binding names and types, at most max scripts.
func (c *Client) WorkerScripts(ctx context.Context, accountID string, max int) ([]WorkerScript, error) {
	var list []struct {
		ID string `json:"id"`
	}
	if _, err := c.Get(ctx, a(accountID)+"/workers/scripts", nil, &list); err != nil {
		return nil, err
	}
	var out []WorkerScript
	for i, w := range list {
		if i == max {
			break
		}
		var st struct {
			Bindings []WorkerBinding `json:"bindings"`
		}
		if _, err := c.Get(ctx, a(accountID)+"/workers/scripts/"+url.PathEscape(w.ID)+"/settings", nil, &st); err != nil {
			return nil, err
		}
		ws := WorkerScript{Name: w.ID, Bindings: st.Bindings}
		var sd struct {
			Enabled         bool `json:"enabled"`
			PreviewsEnabled bool `json:"previews_enabled"`
		}
		if _, err := c.Get(ctx, a(accountID)+"/workers/scripts/"+url.PathEscape(w.ID)+"/subdomain", nil, &sd); err == nil {
			ws.DevURL, ws.Previews = &sd.Enabled, &sd.PreviewsEnabled
		}
		out = append(out, ws)
	}
	return out, nil
}

// PageRule is a legacy Page Rule reduced to its URL pattern, cache and security actions.
type PageRule struct {
	Target       string `json:"target"`
	Status       string `json:"status"`
	CacheLevel   string `json:"cache_level,omitempty"`
	EdgeCacheTTL bool   `json:"edge_cache_ttl,omitempty"`
	SSL          string `json:"ssl,omitempty"`
	BrowserCheck string `json:"browser_check,omitempty"`
	SecurityLvl  string `json:"security_level,omitempty"`
	NoSecurity   bool   `json:"disable_security,omitempty"`
}

func (c *Client) PageRules(ctx context.Context, zoneID string) ([]PageRule, error) {
	var r []struct {
		Status  string `json:"status"`
		Targets []struct {
			Constraint struct {
				Value string `json:"value"`
			} `json:"constraint"`
		} `json:"targets"`
		Actions []struct {
			ID    string          `json:"id"`
			Value json.RawMessage `json:"value"`
		} `json:"actions"`
	}
	if _, err := c.Get(ctx, z(zoneID)+"/pagerules", nil, &r); err != nil {
		return nil, err
	}
	var out []PageRule
	for _, x := range r {
		p := PageRule{Status: x.Status}
		if len(x.Targets) > 0 {
			p.Target = x.Targets[0].Constraint.Value
		}
		for _, act := range x.Actions {
			switch act.ID {
			case "cache_level":
				_ = json.Unmarshal(act.Value, &p.CacheLevel)
			case "edge_cache_ttl":
				p.EdgeCacheTTL = true
			case "ssl":
				_ = json.Unmarshal(act.Value, &p.SSL)
			case "browser_check":
				_ = json.Unmarshal(act.Value, &p.BrowserCheck)
			case "security_level":
				_ = json.Unmarshal(act.Value, &p.SecurityLvl)
			case "disable_security":
				p.NoSecurity = true
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// GatewayRule is a Zero Trust Gateway policy.
type GatewayRule struct {
	Name    string   `json:"name"`
	Action  string   `json:"action"`
	Enabled bool     `json:"enabled"`
	Filters []string `json:"filters"`
	Traffic string   `json:"traffic"`
}

func (c *Client) GatewayRules(ctx context.Context, accountID string) ([]GatewayRule, error) {
	var r []GatewayRule
	_, err := c.Get(ctx, a(accountID)+"/gateway/rules", nil, &r)
	return r, err
}

// PostureRule is a Zero Trust device posture rule.
type PostureRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

func (c *Client) PostureRules(ctx context.Context, accountID string) ([]PostureRule, error) {
	var r []PostureRule
	_, err := c.Get(ctx, a(accountID)+"/devices/posture", nil, &r)
	return r, err
}

// WorkerDomain is a Worker attached to a hostname with Workers Custom Domains.
type WorkerDomain struct {
	Hostname string `json:"hostname"`
	Service  string `json:"service"`
}

func (c *Client) WorkerDomains(ctx context.Context, accountID string) ([]WorkerDomain, error) {
	var r []WorkerDomain
	_, err := c.Get(ctx, a(accountID)+"/workers/domains", nil, &r)
	return r, err
}

// LegacyFirewall counts the active legacy firewall features of a zone (Zone Lockdown,
// User Agent Blocking, legacy rate limiting). A feature that cannot be read is in Errs.
type LegacyFirewall struct {
	Lockdowns, UARules, RateLimits int
	Errs                           map[string]string
}

func (c *Client) LegacyFirewall(ctx context.Context, zoneID string) LegacyFirewall {
	out := LegacyFirewall{Errs: map[string]string{}}
	type item struct {
		Paused   bool `json:"paused"`
		Disabled bool `json:"disabled"`
	}
	count := func(name, path string, n *int) {
		xs, err := GetAll[item](ctx, c, z(zoneID)+path, nil, 100, 2000)
		if st := StatusOf(err); st == 404 || st == 410 {
			return // retired by Cloudflare: nothing left to migrate
		}
		if err != nil {
			out.Errs[name] = err.Error()
			return
		}
		for _, x := range xs {
			if !x.Paused && !x.Disabled {
				*n++
			}
		}
	}
	count("Zone Lockdown", "/firewall/lockdowns", &out.Lockdowns)
	count("User Agent Blocking", "/firewall/ua_rules", &out.UARules)
	count("legacy rate limiting", "/rate_limits", &out.RateLimits)
	return out
}
