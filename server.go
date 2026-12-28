package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"umbra/checks"
)

//go:embed web
var webFS embed.FS

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// State holds the latest scan in memory only; nothing from Cloudflare is written to disk.
type State struct {
	mu       sync.RWMutex
	snap     *Snapshot
	scanning bool
	progress string
	scanner  *Scanner
	demo     bool
	hist     *History
}

func (st *State) StartScan(reason string, act *Activity) bool {
	st.mu.Lock()
	if st.scanning {
		st.mu.Unlock()
		return false
	}
	st.scanning, st.progress = true, "Starting"
	st.mu.Unlock()
	act.Log("scan", reason)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		var snap *Snapshot
		if st.demo {
			snap = demoSnapshot()
		} else {
			snap = st.scanner.Run(ctx, func(p string) {
				st.mu.Lock()
				st.progress = p
				st.mu.Unlock()
			})
		}
		if st.demo {
			snap.Changes = computeChanges(demoPast(snap), snap)
		} else {
			snap.Changes = computeChanges(st.hist.Read(1000), snap)
		}
		st.mu.Lock()
		st.snap, st.scanning, st.progress = snap, false, ""
		st.mu.Unlock()
		act.Log("scan finished", fmt.Sprintf("%d zones, score %.1f (%s), coverage %.0f%%, %d errors", len(snap.Zones), snap.Score.Score, snap.Score.Grade, snap.Score.Coverage, len(snap.Errors)))
		if !st.demo {
			st.hist.Append(snap)
		}
	}()
	return true
}

func (st *State) zone(id string) *ZoneReport {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.snap == nil {
		return nil
	}
	for _, z := range st.snap.Zones {
		if z.ID == id {
			return z
		}
	}
	return nil
}

// Activity is a local log of what was run from the UI: actions and parameters, never results.
type Activity struct {
	mu   sync.Mutex
	path string
}

type ActivityEntry struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

func (a *Activity) Log(action, detail string) {
	if a == nil || a.path == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "activity log:", err)
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(ActivityEntry{Time: time.Now().UTC().Format(time.RFC3339), Action: action, Detail: detail})
}

func (a *Activity) Tail(n int) []ActivityEntry {
	out := []ActivityEntry{}
	if a == nil || a.path == "" {
		return out
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e ActivityEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	slices.Reverse(out)
	return out
}

type server struct {
	hist *History
	cfg  *Config
	st   *State

	act          *Activity
	allowedHosts map[string]bool
	info         map[string]any
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(sub))
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("POST /api/scan", s.scan)
	mux.HandleFunc("GET /api/zone", s.zoneH)
	mux.HandleFunc("GET /api/catalogue", s.catalogue)
	mux.HandleFunc("GET /api/history", s.historyH)
	mux.HandleFunc("POST /api/history/delete", s.historyDelete)
	mux.HandleFunc("GET /api/results.csv", s.resultsCSV)
	mux.HandleFunc("GET /api/info", s.infoH)
	return s.guard(mux)
}

func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.cfg.UIPassword != "" {
			u, p, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(s.cfg.UIUser)) != 1 ||
				subtle.ConstantTimeCompare([]byte(p), []byte(s.cfg.UIPassword)) != 1 {
				h.Set("WWW-Authenticate", `Basic realm="Umbra", charset="UTF-8"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else if !s.allowedHosts[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden) // DNS rebinding protection
			return
		}
		if r.Method == http.MethodPost {
			// CSRF: another origin cannot send this header with a JSON body without a preflight.
			if r.Header.Get("X-Umbra") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "missing X-Umbra / JSON", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// state returns the snapshot without DNS records and settings (those come from /api/zone).
func (s *server) state(w http.ResponseWriter, r *http.Request) {
	s.st.mu.RLock()
	defer s.st.mu.RUnlock()
	resp := map[string]any{"scanning": s.st.scanning, "progress": s.st.progress, "demo": s.st.demo}
	if sn := s.st.snap; sn != nil {
		zones := make([]ZoneReport, 0, len(sn.Zones))
		for _, z := range sn.Zones {
			c := *z
			c.DNS, c.Settings, c.Deployments = nil, nil, nil
			zones = append(zones, c)
		}
		resp["snapshot"] = map[string]any{
			"started": sn.Started, "finished": sn.Finished, "score": sn.Score, "domains": sn.Domains,
			"accounts": sn.Accounts, "zones": zones, "errors": sn.Errors, "changes": sn.Changes, "token": sn.Token,
		}
	}
	writeJSON(w, 200, resp)
}

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	if !s.st.StartScan("manual", s.act) {
		writeJSON(w, 409, map[string]string{"error": "a scan is already running"})
		return
	}
	writeJSON(w, 202, map[string]bool{"started": true})
}

func (s *server) zoneH(w http.ResponseWriter, r *http.Request) {
	z := s.st.zone(r.URL.Query().Get("id"))
	if z == nil {
		errJSON(w, 404, fmt.Errorf("zone not in the last scan"))
		return
	}
	writeJSON(w, 200, z)
}

// fileSafe keeps only characters that are safe in a download file name.
func fileSafe(v string) string {
	b := []byte{}
	for _, c := range []byte(strings.ToLower(v)) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			b = append(b, c)
		}
	}
	return string(b)
}

// csvSafe neutralises spreadsheet formulas (CSV injection) in exported cells.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *server) catalogue(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"controls": checks.Catalogue(), "domains": checks.Domains,
		"frameworks": checks.Frameworks, "requirements": checks.Requirements})
}

func (s *server) historyH(w http.ResponseWriter, r *http.Request) {
	if s.st.demo {
		s.st.mu.RLock()
		cur := s.st.snap
		s.st.mu.RUnlock()
		writeJSON(w, 200, map[string]any{"entries": stripOpen(demoHistory(cur))})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": stripOpen(s.hist.Read(200))})
}

// historyDelete removes scans from the local history file: the listed ones (by time) and/or every
// scan older than older_than_days. It never touches Cloudflare.
func (s *server) historyDelete(w http.ResponseWriter, r *http.Request) {
	if s.st.demo {
		errJSON(w, 409, fmt.Errorf("demo data has no history file"))
		return
	}
	var req struct {
		Times         []string `json:"times"`
		OlderThanDays int      `json:"older_than_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errJSON(w, 400, fmt.Errorf("bad request"))
		return
	}
	if len(req.Times) == 0 && req.OlderThanDays <= 0 {
		errJSON(w, 400, fmt.Errorf("nothing to delete"))
		return
	}
	var before time.Time
	if req.OlderThanDays > 0 {
		before = time.Now().AddDate(0, 0, -req.OlderThanDays)
	}
	n, err := s.hist.Delete(req.Times, before)
	if err != nil {
		errJSON(w, 500, err)
		return
	}
	s.act.Log("history delete", fmt.Sprintf("%d scans removed (selected %d, older than %d days)", n, len(req.Times), req.OlderThanDays))
	writeJSON(w, 200, map[string]int{"deleted": n})
}

func auditText(cs []checks.AuditEvent) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.When+" "+c.Actor+" "+c.Action+" "+c.Target)
	}
	return strings.Join(out, "\n")
}

// stripOpen drops the per-result keys, which the UI does not need for the trend.
func stripOpen(es []HistoryEntry) []HistoryEntry {
	for i := range es {
		es[i].Open = nil
	}
	return es
}

// resultsCSV exports every control result (?all=1) or only failed and partial ones.
func (s *server) resultsCSV(w http.ResponseWriter, r *http.Request) {
	s.st.mu.RLock()
	var rs []checks.Result
	if s.st.snap != nil {
		rs = s.st.snap.AllResults()
	}
	s.st.mu.RUnlock()
	all := r.URL.Query().Get("all") == "1"
	zone := r.URL.Query().Get("zone")
	s.act.Log("export", "results.csv all="+strconv.FormatBool(all)+" zone="+zone)
	checks.SortResults(rs)
	name := "umbra-posture-"
	if zone != "" {
		name += fileSafe(zone) + "-"
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+time.Now().Format("20060102-1504")+`.csv"`)
	w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	s.st.mu.RLock()
	var ch *Changes
	if s.st.snap != nil {
		ch = s.st.snap.Changes
	}
	s.st.mu.RUnlock()
	cw.Write([]string{"status", "severity", "domain", "control", "issue", "control_title", "account", "zone", "open_since", "new", "evidence", "items", "fix", "audit_log"})
	for _, x := range rs {
		if (!all && x.Status != checks.Fail && x.Status != checks.Partial) || (zone != "" && x.Zone != zone) {
			continue
		}
		since, isNew := "", ""
		if ch != nil && (x.Status == checks.Fail || x.Status == checks.Partial) {
			since = ch.FirstSeen[resultKey(x)]
			if ch.Since != "" && slices.Contains(ch.New, resultKey(x)) {
				isNew = "yes"
			}
		}
		cw.Write([]string{string(x.Status), string(x.Severity), string(x.Domain), x.Control, x.Issue, x.Title, csvSafe(x.Account), csvSafe(x.Zone),
			since, isNew, csvSafe(x.Evidence), csvSafe(strings.Join(x.Items, "\n")), csvSafe(x.Fix), csvSafe(auditText(x.Changes))})
	}
	cw.Flush()
}

func (s *server) infoH(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.info)
}

func allowedHosts(listen string, port int) map[string]bool {
	p := strconv.Itoa(port)
	m := map[string]bool{"127.0.0.1:" + p: true, "localhost:" + p: true, "[::1]:" + p: true}
	if listen != "" && listen != "0.0.0.0" && listen != "::" {
		m[strings.ToLower(listen)+":"+p] = true
	}
	return m
}
