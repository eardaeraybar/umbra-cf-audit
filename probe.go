package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Prober checks whether origins of proxied records answer when contacted directly, which
// means the WAF can be bypassed. It is off unless checks.origin_probe is true, because it
// sends traffic (one HTTPS GET / per origin and hostname) to the origin servers, including
// the hosting provider a proxied CNAME points to.
type Prober struct {
	Timeout time.Duration
	Max     int
	// lookup and get are replaced in tests.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	get    func(ctx context.Context, ip, host string) (int, string, error)
}

// ProbeResult is the outcome for one zone.
type ProbeResult struct {
	Open    []string // answered
	Refused []string // answered with a status an access restriction would give
	Tested  int
	Skipped int // origins that could not be tested
}

type probeTarget struct {
	zone, host, ip, via string
}

// cloudflareNets are Cloudflare's published ranges (https://www.cloudflare.com/ips/): a CNAME
// that resolves there leads to another Cloudflare service, not to an origin.
var cloudflareNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
		108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
		104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
		2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// publicOrigin reports whether an address can be an origin reachable from the internet.
func publicOrigin(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() &&
		!slices.ContainsFunc(cloudflareNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Run returns, per zone name, how its origins answered.
func (p *Prober) Run(ctx context.Context, zones []*ZoneReport) map[string]*ProbeResult {
	lookup, get := p.lookup, p.get
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if get == nil {
		get = p.probe
	}
	out := map[string]*ProbeResult{}
	seen := map[string]bool{}
	resolved := map[string][]netip.Addr{}
	var targets []probeTarget
	for _, z := range zones {
		res := &ProbeResult{}
		out[z.Name] = res
		for _, r := range z.DNS {
			if !r.Proxied {
				continue
			}
			// A wildcard answers for any name, so one made-up name stands for it.
			host := strings.Replace(r.Name, "*.", "umbra-check.", 1)
			var addrs []netip.Addr
			via := ""
			switch r.Type {
			case "A", "AAAA":
				a, err := netip.ParseAddr(r.Content)
				if err != nil {
					continue
				}
				addrs = []netip.Addr{a}
			case "CNAME":
				name := strings.ToLower(strings.TrimSuffix(r.Content, "."))
				if strings.HasSuffix(name, ".cfargotunnel.com") {
					continue
				}
				via = name + " "
				if _, ok := resolved[name]; !ok {
					as, err := lookup(ctx, name)
					if err != nil {
						as = nil
					}
					resolved[name] = as
				}
				if addrs = resolved[name]; len(addrs) == 0 {
					res.Skipped++
					continue
				}
			default:
				continue
			}
			for _, a := range addrs {
				k := a.String() + "|" + host
				if !publicOrigin(a) || seen[k] {
					continue
				}
				seen[k] = true
				if p.Max > 0 && len(targets) >= p.Max {
					res.Skipped++
					continue
				}
				targets = append(targets, probeTarget{z.Name, host, a.Unmap().String(), via})
			}
		}
	}
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			status, server, err := get(ctx, t.ip, t.host)
			mu.Lock()
			defer mu.Unlock()
			res := out[t.zone]
			if ctx.Err() != nil || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
				res.Skipped++ // scan cancelled, or this machine has no route (often IPv6)
				return
			}
			res.Tested++
			if err != nil {
				return // closed / filtered: what we want
			}
			line := fmt.Sprintf("%s → %s%s:443 answered HTTP %d (Server: %s)", t.host, t.via, t.ip, status, orDash(server))
			switch status {
			case 400, 403, 421:
				// 403: IP restriction; 400: missing client certificate (AOP); 421: wrong host.
				res.Refused = append(res.Refused, line)
			default:
				res.Open = append(res.Open, line)
			}
		}()
	}
	wg.Wait()
	for _, r := range out {
		slices.Sort(r.Open)
		slices.Sort(r.Refused)
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (p *Prober) probe(ctx context.Context, ip, host string) (int, string, error) {
	to := p.Timeout
	if to == 0 {
		to = 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return 0, "", err // a record name that is not a valid host
	}
	req.Header.Set("User-Agent", "umbra-origin-check")
	req.Close = true
	if err := req.Write(conn); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return 0, "", err
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Server"), nil
}
