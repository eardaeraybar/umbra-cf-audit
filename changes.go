package main

import (
	"slices"
	"strings"

	"umbra/checks"
)

// Changes compares the open results of a scan with the previous recorded scan.
type Changes struct {
	Since     string            `json:"since,omitempty"` // time of the previous scan; empty when there is none
	New       []string          `json:"new"`             // keys of results that are open now but were not before
	Resolved  []Resolved        `json:"resolved"`        // results that were open and now pass
	FirstSeen map[string]string `json:"first_seen"`      // key → time of the scan where the open streak began
	// Updated lists controls whose logic changed since the previous scan: their new and
	// resolved results come from the change in Umbra, not from a change in Cloudflare.
	Updated []string `json:"updated"`
}

type Resolved struct {
	Key      string          `json:"key"`
	Control  string          `json:"control"`
	Issue    string          `json:"issue"`
	Severity checks.Severity `json:"severity"`
	Zone     string          `json:"zone,omitempty"`
	Account  string          `json:"account,omitempty"`
	Updated  bool            `json:"updated,omitempty"` // the control's logic changed since the previous scan
}

// resultKey identifies one control on one zone or account across scans.
func resultKey(r checks.Result) string {
	if r.Zone != "" {
		return r.Control + "|" + r.Zone
	}
	return r.Control + "|@" + r.Account
}

func openKeys(s *Snapshot) []string {
	var out []string
	for _, r := range s.AllResults() {
		if r.Status == checks.Fail || r.Status == checks.Partial {
			out = append(out, resultKey(r))
		}
	}
	slices.Sort(out)
	return out
}

func computeChanges(past []HistoryEntry, s *Snapshot) *Changes {
	ch := &Changes{New: []string{}, Resolved: []Resolved{}, FirstSeen: map[string]string{}, Updated: []string{}}
	cur := openKeys(s)
	now := s.Finished.Format("2006-01-02T15:04:05Z07:00")
	// Only entries that recorded open keys can be compared.
	var hist []HistoryEntry
	for _, e := range past {
		if e.Open != nil {
			hist = append(hist, e)
		}
	}
	for _, k := range cur {
		ch.FirstSeen[k] = now
		for i := len(hist) - 1; i >= 0; i-- {
			if !slices.Contains(hist[i].Open, k) {
				break
			}
			ch.FirstSeen[k] = hist[i].Time
		}
	}
	if len(hist) == 0 {
		return ch
	}
	prev := hist[len(hist)-1]
	ch.Since = prev.Time
	for _, c := range checks.Catalogue() {
		was := prev.Revs[c.ID]
		if was == 0 {
			was = 1
		}
		if was != checks.Revision(c.ID) {
			ch.Updated = append(ch.Updated, c.ID)
		}
	}
	for _, k := range cur {
		if !slices.Contains(prev.Open, k) {
			ch.New = append(ch.New, k)
		}
	}
	status := map[string]checks.Result{}
	for _, r := range s.AllResults() {
		status[resultKey(r)] = r
	}
	cat := map[string]checks.Control{}
	for _, c := range checks.Catalogue() {
		cat[c.ID] = c
	}
	for _, k := range prev.Open {
		r, ok := status[k]
		if !ok || (r.Status != checks.Pass && r.Status != checks.NA) {
			continue // still open, not measured now, or the scope is no longer scanned
		}
		id, scope, _ := strings.Cut(k, "|")
		c := cat[id]
		x := Resolved{Key: k, Control: id, Issue: c.Issue, Severity: c.Severity, Updated: slices.Contains(ch.Updated, id)}
		if acc, isAcc := strings.CutPrefix(scope, "@"); isAcc {
			x.Account = acc
		} else {
			x.Zone = scope
		}
		ch.Resolved = append(ch.Resolved, x)
	}
	return ch
}
