# Umbra

Read-only Cloudflare security posture audit. Umbra reads the configuration of every zone in your
Cloudflare accounts and checks it against 59 controls: managed WAF signatures that are switched off or
only log, skip and allow rules that bypass protection, origins that can be reached without Cloudflare,
TLS, DNS takeover risks, email authentication, account access, API tokens, Zero Trust Access
applications and log export. Every issue comes with the evidence read from the API and the fix.
It is a single program with no installer, for macOS, Windows and Linux.

![Overview with demo data](docs/overview.png)

## Try it

Download the program for your system from **Releases**, or build it with Go 1.27 or later:

```
go build -o umbra .
./umbra -demo
```

`-demo` uses synthetic data (example domains, documentation IPs), needs no token and makes no Cloudflare
calls. Open http://127.0.0.1:8766.

| Night mode | PDF report |
|---|---|
| ![Night mode](docs/overview-night.png) | ![Report cover](docs/report.png) |

## Your data

**Data stays between Cloudflare and this machine.** Umbra sends requests only to
`api.cloudflare.com`, plus DNS lookups through your own resolver; the optional origin probe, off by default,
also contacts your origins. No AI service or telemetry is involved. Scan results are kept in memory. Two local files are
written, both mode 0600 (on Windows the permissions of your user profile apply): the activity log (what was run, never the results) and the scan history
(counts per scan and the IDs of open results per zone, e.g. `WAF-02|shop.example`; no evidence or
configuration). Logpush destinations are never read into Umbra, because they can contain credentials.

## Read-only by construction

Every request passes through a guard in the HTTP client (`cf/client.go`):

- Only `GET` is allowed, plus `POST /graphql` carrying a query. A GraphQL `mutation` or `subscription` is
  refused before it leaves the machine.
- Requests to any host other than the configured API host are refused, and redirects are not followed.

Even so, give it a **read-only token**: the guard is a second line of defence, not the first.

## Create the API token

Prefer an **account-owned token** (Manage Account → Account API Tokens → Create Token → Custom token): it
does not depend on one person's login, and Umbra can then show its own permissions on the Settings page.
A user token (My Profile → API Tokens) also works. Grant only **Read**, add a **Client IP Address Filter**
for the machine Umbra runs on, and set an **expiry**; Umbra warns when any of these is missing.
Permission names differ slightly between the dashboard and this table; `-check` shows what is missing. If `-check` reports
error 9109 ("Cannot use the access token from location"), the machine is reaching Cloudflare over IPv6
while the token's IP filter lists an IPv4 address: set `"ip_version": "4"` under `cloudflare` in
config.json (or pass `-ipv4`). Grant **Read** for:

| Scope | Permission | Used for |
|---|---|---|
| Account | Account Settings | 2FA enforcement, members, Super Administrators, invitations |
| Account | Account Rulesets | Account-level WAF, rate limiting and DDoS deployments (Enterprise) |
| Account | Account WAF | Account-level IP Access rules |
| Zone | Zone | Zone list, status, plan |
| Zone | Zone Settings | SSL mode, TLS, HSTS, security level, Browser Integrity Check … |
| Zone | DNS | DNS records, DNSSEC |
| Zone | Zone WAF | Managed rulesets, overrides, custom/skip rules, rate limiting, DDoS, configuration rules |
| Zone | Firewall Services | Zone IP Access rules |
| Zone | SSL and Certificates | Authenticated Origin Pulls, edge certificates |
| Zone | Bot Management | Bot Fight Mode / Super Bot Fight Mode |
| Zone | Page Shield | Page Shield (client-side security) state |
| Zone | Logs | Zone Logpush jobs (dataset and enabled state only) |
| Account | Account API Tokens | Account-owned API tokens: permissions, IP filter, expiry, last use (no secrets) |
| Account | Access: Apps and Policies | Access applications and their Bypass / Everyone policies |
| Account | Logs | Account Logpush jobs (audit logs) |
| Account | SSO Connector | Dashboard SSO connectors (ACC-06) |
| Account | Registrar Domains | Registrar lock, auto-renew and expiry (DNS-06) |
| Zone | API Gateway | API Shield operations and schema validation action (WAF-12) |
| Zone | Workers Routes | Workers routes per zone (inventory in the zone panel) |
| Zone | Cache Rules, Page Rules | Rules that cache dynamic paths (EDGE-06) |
| Account | Workers R2 Storage | R2 buckets and their r2.dev / custom domain access (DATA-01) |
| Account | Workers Scripts | Worker binding names and types (DATA-02); values are never decoded |
| Account | Zero Trust | Gateway policies and device posture rules (ACC-07, ACC-08) |

Account Settings Read also covers the account audit log (last 90 days), used to show who probably
made the change behind a finding. Zone Hold is read with the Zone permission. Permission names can
differ slightly in the dashboard; `-check` shows what the token can actually read.

Under **Account Resources** pick only the company account. Under **Zone Resources** pick all zones of
that account. You can also add **Client IP Address Filtering** so the token only works from the office
or VPN egress IP, and set an expiry date.

`-check` and every scan also look at the token Umbra itself runs with (verify endpoint, then its
permissions where readable) and warn if it has edit rights, no client IP filter or no expiry.

A resource the token cannot read is not an error: the controls that need it are marked *unknown*,
which lowers coverage instead of hiding a problem. `-check` lists what the token can and cannot read.

## Setup (macOS)

```
./umbra-mac -set-token cloudflare     # paste the token; stored in the login Keychain as "umbra"
cp config.example.json config.json && chmod 600 config.json
./umbra-mac -check                    # shows what the token can read, without printing any data
./umbra-mac -open                     # http://127.0.0.1:8766, Ctrl+C stops it
```

On an Intel Mac use `umbra-mac-intel`. The programs are not signed, so macOS refuses a downloaded copy.
Compare it with `SHA256SUMS` in the release (`shasum -a 256 umbra-mac`), then run
`chmod +x umbra-mac && xattr -d com.apple.quarantine umbra-mac`.

## Setup (Windows)

```
umbra.exe -set-token cloudflare       (stored in Windows Credential Manager)
umbra.exe -check
umbra.exe                             (opens the browser)
```

The programs are not signed, so SmartScreen may warn: compare the file with `SHA256SUMS` in the release,
then choose More info → Run anyway.

## Setup (Linux)

```
chmod +x umbra-linux
./umbra-linux -set-token cloudflare   # stored in the Secret Service keyring (GNOME Keyring, KWallet)
./umbra-linux -check
./umbra-linux -open
```

On a server without a keyring, set `"token_env": "CLOUDFLARE_API_TOKEN"` under `cloudflare` in config.json
and pass the token in that environment variable.

## Pages

| Page | What it shows |
|---|---|
| Overview | Open issues, what changed since the previous scan (new and resolved), fix-first list, results by area, WAF coverage and the trend |
| Issues | Every failing or partly failing control, grouped by area, with the zones it affects. Filter by severity, area, status and "new since last scan"; the side panel shows why it matters, the evidence per zone with how long it has been open, related audit log changes (who and when), the fix and the framework requirements |
| Compliance | Results per ISO 27001, PCI DSS 4.0 or CIS v8 requirement |
| Zones | Each zone (filter by open severity, origin protection, managed WAF state and plan)'s open issues by severity, managed WAF state (blocking / total signatures), origin protection and records; side panel with ruleset deployments and edge settings |
| WAF signatures | Every managed signature that is disabled, only logs, or is off by default, with the zone, ruleset and the override that decided it |
| Exceptions | Skip rules and IP Access allow rules that bypass security, marked broad or narrow |
| DNS records | All records of all zones, proxied or DNS only |
| Scans | Failing and partial results per scan over time, filtered by period |
| Scan cleanup | Deletes old scans from the local history file: everything older than 30/90/180/365 days, or the scans you tick. Each delete needs a second click and is written to the activity log; nothing in Cloudflare changes |

Export CSV writes the failing and partial results (`?all=1` for every result). **PDF report** opens a
print-ready A4 report (cover, executive summary with changes since the previous scan, zones, every
finding with evidence, open-since date and fix, appendices for WAF signatures, exceptions, controls,
compliance mapping and coverage); save it with the browser's "Save as PDF".

## Design

The console has one design, **Gnomon**, named after the upright of a sundial: an architect's model in which
every column is one open issue on the plot of its area, taller when it affects more zones (`web/gnomon.js`).
It has a **day** and a **night** mode. The button at the top right switches between them; Settings →
Appearance can also follow the system, which is the default. `?theme=light` or `?theme=dark` in the URL does
the same. The PDF report uses the same design and always prints in day colours.

## Controls

The ISO 27001:2022 (Annex A), PCI DSS 4.0 and CIS Controls v8 columns are an indicative mapping to help
auditors place a finding; they are not a statement of compliance.

| ID | Severity | Control | ISO 27001 | PCI DSS 4.0 | CIS v8 |
|---|---|---|---|---|---|
| WAF-01 | critical | Cloudflare Managed Ruleset is deployed and enabled | A.8.20, A.8.26 | 6.4.2 | 13.10 |
| WAF-02 | high | Managed signatures are not switched off by overrides | A.8.20, A.8.26 | 6.4.2 | 13.10 |
| WAF-03 | high | Managed rules block rather than only log | A.8.20, A.8.26 | 6.4.2 | 13.10 |
| WAF-04 | low | OWASP Core Ruleset is deployed | A.8.26 | 6.4.2 | 13.10 |
| WAF-05 | medium | OWASP Core Ruleset enforces (action and threshold) | A.8.26 | 6.4.2 | 13.10 |
| WAF-06 | low | Leaked credential checks are enabled | A.5.17, A.8.5 | 6.4.2 |  |
| WAF-07 | high | No broad skip rules or exceptions bypass WAF or rate limiting | A.8.20, A.8.9 | 6.4.2 | 13.10 |
| WAF-08 | high | No IP Access allow rules that bypass security | A.8.20, A.8.9 | 6.4.2 | 13.10 |
| WAF-09 | medium | Rate limiting rules are configured | A.8.6, A.8.20 | 6.4.2 | 13.10 |
| WAF-10 | high | Configuration and Page Rules do not weaken security | A.8.9 | 6.4.2 | 4.1 |
| WAF-11 | low | Custom WAF rules are enabled and enforce | A.8.9, A.8.20 | 6.4.2 | 13.10 |
| WAF-12 | medium | API Shield schema validation enforces | A.8.26 | 6.4.2 | 13.10 |
| WAF-13 | medium | Login and authentication endpoints are rate limited | A.8.5, A.8.6 | 8.3.4 | 13.10 |
| WAF-14 | low | Legacy firewall features are retired | A.8.9 |  | 4.1 |
| EDGE-01 | high | HTTP DDoS protection is not weakened | A.8.6, A.8.20 |  |  |
| EDGE-02 | medium | Bot protection is active | A.8.20 | 6.4.2 | 13.10 |
| EDGE-03 | medium | Security level and Browser Integrity Check are on | A.8.20 | 6.4.2 | 13.10 |
| EDGE-04 | medium | Development Mode is off | A.8.9 |  | 4.1 |
| EDGE-05 | low | Page Shield (client-side security) is on | A.8.16 | 6.4.3, 11.6.1 |  |
| ORG-01 | high | Zone is active on Cloudflare | A.8.20 | 1.4.1 |  |
| ORG-02 | high | No DNS-only record exposes a proxied origin IP | A.8.20, A.8.22 | 1.3.1, 1.4.1 | 4.4 |
| ORG-03 | medium | Origins authenticate Cloudflare (AOP or Tunnel) | A.8.21, A.8.22 | 1.3.1 | 4.4 |
| ORG-04 | high | Origins do not answer direct connections | A.8.20, A.8.22 | 1.3.1, 1.4.1 | 4.4 |
| TLS-01 | high | SSL/TLS mode is Full (strict) | A.8.24 | 4.2.1 | 3.10 |
| TLS-02 | medium | Minimum TLS version is 1.2 or higher | A.8.24 | 4.2.1 | 3.10 |
| TLS-03 | medium | Always Use HTTPS is on | A.8.24 | 4.2.1 | 3.10 |
| TLS-04 | medium | HSTS is on with max-age ≥ 6 months | A.8.24 | 4.2.1 | 3.10 |
| TLS-05 | low | TLS 1.3 is enabled | A.8.24 |  | 3.10 |
| TLS-06 | high | Edge certificates are valid for more than 14 days | A.8.24 | 4.2.1 | 3.10 |
| TLS-07 | low | TLS 1.3 0-RTT is off | A.8.24 | 4.2.1 | 3.10 |
| TLS-08 | low | HSTS covers subdomains | A.8.24 | 4.2.1 | 3.10 |
| DNS-01 | critical | No subdomain is delegated to a non-existent nameserver | A.5.9, A.8.9 |  | 1.1 |
| DNS-03 | low | DNSSEC is active | A.8.21 |  |  |
| DNS-04 | low | No public record points to a private address | A.8.20 | 1.4.5 |  |
| DNS-05 | medium | Zone Hold is on, including subdomains | A.5.9, A.8.9 |  | 4.1 |
| DNS-06 | medium | Registrar lock is on and the registration will renew | A.5.9, A.8.9 |  | 1.1 |
| DNS-07 | medium | No wildcard DNS records | A.8.9, A.8.20 | 1.4.5 | 4.1 |
| DNS-08 | low | A CAA record limits who can issue certificates | A.8.24 |  | 4.1 |
| EDGE-06 | medium | Only static content is cached regardless of origin headers | A.8.26 | 6.2.4 | 16.10 |
| MAIL-01 | medium | SPF is published and strict | A.5.14 | 5.4.1 | 9.5 |
| MAIL-02 | medium | DMARC enforces (quarantine or reject) | A.5.14 | 5.4.1 | 9.5 |
| MAIL-03 | high | DKIM keys are 2048-bit or stronger | A.5.14, A.8.24 | 5.4.1 | 9.5 |
| MAIL-04 | medium | Domains that send no mail are locked down | A.5.14 | 5.4.1 | 9.5 |
| ACC-01 | high | Two-factor authentication is enforced for all members | A.8.5 | 8.4.1 | 6.5 |
| ACC-02 | medium | Super Administrators are limited (≤ 3) | A.8.2 | 7.2.2 | 5.4 |
| ACC-03 | low | No stale pending invitations | A.5.18 | 7.2.4 | 6.2 |
| ACC-04 | high | API tokens are least-privilege, IP-restricted and expiring | A.5.17, A.8.2 | 7.2.5, 8.6.3 | 5.3 |
| ACC-05 | high | Access applications require identity | A.5.15, A.8.3, A.8.5 | 7.2.1 | 6.7 |
| ACC-06 | medium | Dashboard login requires SSO | A.5.15, A.5.16, A.8.5 | 8.4.1 | 6.7 |
| ACC-07 | medium | Gateway blocks security threat categories | A.8.23, A.8.7 |  | 9.2, 9.3 |
| ACC-08 | low | Access policies check device posture | A.8.1, A.5.15 |  | 4.1 |
| ACC-09 | medium | Account members use company e-mail domains | A.5.16, A.5.19 | 7.2.4 | 5.1 |
| ACC-10 | medium | Access policies do not admit public e-mail domains | A.5.15, A.8.5 | 7.2.1 | 6.7 |
| ACC-11 | low | Access sessions expire within 24 hours | A.8.5 | 8.2.8 | 6.7 |
| DATA-01 | high | R2 buckets are not publicly readable | A.8.3, A.8.12 | 7.2.1 | 3.3 |
| DATA-02 | medium | Worker secrets are stored as secrets | A.5.17 | 8.6.2 | 3.11 |
| DATA-03 | high | Workers are not reachable on workers.dev | A.8.20, A.8.26 | 6.4.2 | 13.10 |
| LOG-01 | medium | Security events are exported with Logpush | A.8.15, A.8.16 | 10.2.1, 10.5.1 | 8.2, 8.9 |
| LOG-02 | medium | Account audit logs are exported with Logpush | A.8.15 | 10.2.1, 10.5.1 | 8.2, 8.9 |

ACC-04 sees only account-owned API tokens; tokens that individual users created under their own profile
are not visible to another token.

How the WAF state is worked out: for each managed ruleset deployed at zone or account level (account
deployments count for a zone only when their expression covers it), the effective state of every
signature follows Cloudflare's precedence: rule override, then the last matching tag override, then the
ruleset override, then the signature's default. Turning off OWASP paranoia levels 3–4 sets the paranoia
level and is not counted as a disabled signature.

Each result is pass, partial or fail; results that could not be read are unknown and lower coverage, not
the result. The overall numbers (weighted by severity) are kept in the CSV and the scan history.

**Outbound traffic other than the Cloudflare API:**
- `resolve_dns` (default on) looks up CNAME and NS targets through the system resolver to find dangling records.
- `origin_probe` (default **off**) sends one HTTPS `GET /` to each origin IP of proxied A, AAAA and CNAME
  records, with the right SNI (at most 500). A CNAME is resolved first, so the request can reach a hosting
  provider such as Azure or AWS. This is active traffic: enable it only where that is authorised. Run it from
  a network the origins do not allowlist, or allowed origins will look open.
  Without it ORG-04 is *unknown*.

## Configuration

`config.json` is read from `$UMBRA_CONFIG` or `-config`, then the folder of the program, then `umbra/` in the user
config folder. The working directory is not searched.

| Key | Default | Meaning |
|---|---|---|
| `listen`, `port` | `127.0.0.1`, `8766` | Where the console listens. Any address other machines can reach needs `ui_user` and `ui_password`; the password travels over plain HTTP, so put TLS in front. Other users of the same computer can open the console unless a password is set |
| `activity_log` | `activity.jsonl` | Relative to the config file; mode 0600 |
| `history_log` | `history.jsonl` | Per-scan counts and open-result IDs (for new / resolved / open since); relative to the config file; mode 0600 |
| `demo` | `false` | `true` starts with synthetic data and needs no token, like `-demo`. `-demo=false` overrides it for one run |
| `scan_interval` | `0` | Minutes between automatic scans; 0 = only at start and on demand |
| `cloudflare.token_store` / `token_env` | `cloudflare` | Keychain / Credential Manager entry, or an environment variable |
| `cloudflare.accounts`, `zones`, `exclude_zones` | all | IDs or names to limit the scan |
| `checks.resolve_dns` | `true` | Resolve CNAME / NS targets |
| `checks.origin_probe` | `false` | Probe origins directly (see above) |
| `checks.company_domains` | `[]` | Extra e-mail domains that count as the company's own for ACC-09 (the account's zone names always count) |

## Build

`./build.sh` runs vet and the tests, then writes the programs for Windows, macOS and Linux (x64 and arm64)
to `dist/`. Pushing a tag such as `v1.0.0` that matches `version` in `main.go` publishes them as a release.

## Security

See [SECURITY.md](SECURITY.md). Never post a token, real scan results or zone names in an issue.

## Licence

[Apache License 2.0](LICENSE). Third-party components are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

Umbra is an independent project. It is not affiliated with or endorsed by Cloudflare, Inc. Cloudflare is a
trademark of Cloudflare, Inc.
