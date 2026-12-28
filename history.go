package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"umbra/checks"
)

// History keeps one line per scan: counts, scores and the IDs of open results per zone name
// (no evidence or other Cloudflare data),
// so posture can be tracked over time.
type History struct {
	mu   sync.Mutex
	path string
}

type HistoryEntry struct {
	Time     string             `json:"time"`
	Score    float64            `json:"score"`
	Grade    string             `json:"grade"`
	Coverage float64            `json:"coverage"`
	Fail     int                `json:"fail"`
	Partial  int                `json:"partial"`
	Domains  map[string]float64 `json:"domains"`
	Zones    map[string]float64 `json:"zones"`
	// ZoneCounts holds [failing, partial] per zone, for the per-zone trend.
	ZoneCounts map[string][2]int `json:"zone_counts,omitempty"`
	// Open lists the keys (control|zone or control|@account) of failing and partial results,
	// so later scans can tell what is new, what was fixed and how long each issue has been open.
	Open []string `json:"open,omitempty"`
	// Revs holds the logic revision of every control above revision 1 at the time of the scan
	// (see checks.Revisions). Older entries have none, which means revision 1 everywhere.
	Revs map[string]int `json:"revs,omitempty"`
}

func entryFor(s *Snapshot) HistoryEntry {
	e := HistoryEntry{Time: s.Finished.Format("2006-01-02T15:04:05Z07:00"), Score: s.Score.Score, Grade: s.Score.Grade,
		Coverage: s.Score.Coverage, Fail: s.Score.Counts["fail"], Partial: s.Score.Counts["partial"],
		Domains: map[string]float64{}, Zones: map[string]float64{}, ZoneCounts: map[string][2]int{}, Open: openKeys(s),
		Revs: maps.Clone(checks.Revisions)}
	if e.Open == nil {
		e.Open = []string{}
	}
	for d, sc := range s.Domains {
		e.Domains[d] = sc.Score
	}
	for _, z := range s.Zones {
		e.Zones[z.Name] = z.Score.Score
		e.ZoneCounts[z.Name] = [2]int{z.Score.Counts["fail"], z.Score.Counts["partial"]}
	}
	return e
}

func (h *History) Append(s *Snapshot) {
	if h == nil || h.path == "" || len(s.Zones) == 0 {
		return
	}
	e := entryFor(s)
	h.mu.Lock()
	defer h.mu.Unlock()
	f, err := os.OpenFile(h.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "history:", err)
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(e)
}

func (h *History) Read(n int) []HistoryEntry {
	out := []HistoryEntry{}
	if h == nil || h.path == "" {
		return out
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	f, err := os.Open(h.path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e HistoryEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

// Delete removes the scans whose time is listed in times, or that finished before the cut-off
// (when before is not zero). The file is rewritten through a temporary file and a rename, so a
// failure leaves the old history intact. Lines that cannot be parsed are kept as they are.
// It returns how many scans were removed.
func (h *History) Delete(times []string, before time.Time) (int, error) {
	if h == nil || h.path == "" {
		return 0, fmt.Errorf("no history file")
	}
	drop := map[string]bool{}
	for _, t := range times {
		drop[t] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	data, err := os.ReadFile(h.path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var keep bytes.Buffer
	n := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e HistoryEntry
		if json.Unmarshal(line, &e) == nil {
			t, terr := time.Parse(time.RFC3339, e.Time)
			if drop[e.Time] || (!before.IsZero() && terr == nil && t.Before(before)) {
				n++
				continue
			}
		}
		keep.Write(line)
		keep.WriteByte('\n')
	}
	if n == 0 {
		return 0, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(h.path), ".umbra-history-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return 0, err
	}
	if _, err := tmp.Write(keep.Bytes()); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), h.path); err != nil {
		return 0, err
	}
	return n, nil
}
