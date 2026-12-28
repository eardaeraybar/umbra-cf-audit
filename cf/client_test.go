package cf

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func tok() (string, error) { return "test-token", nil }

// recorder fails the test if a request reaches the network that should have been blocked.
type recorder struct{ hits []string }

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.hits = append(r.hits, req.Method+" "+req.URL.String())
	body := `{"success":true,"errors":[],"result":[]}`
	if strings.HasSuffix(req.URL.Path, "/graphql") {
		body = `{"data":{"viewer":{"zones":[]}}}`
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
}

func TestReadOnlyTransportBlocksWrites(t *testing.T) {
	rec := &recorder{}
	c, err := New("", tok, rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		req, _ := http.NewRequest(m, DefaultBase+"/zones/x/dns_records", strings.NewReader("{}"))
		if _, err := c.http.Do(req); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: want ErrReadOnly, got %v", m, err)
		}
	}
	// other hosts and plain http are refused
	for _, u := range []string{"https://evil.example/client/v4/zones", "http://api.cloudflare.com/client/v4/zones"} {
		req, _ := http.NewRequest("GET", u, nil)
		if _, err := c.http.Do(req); err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Errorf("%s: want blocked, got %v", u, err)
		}
	}
	// GraphQL mutations are refused both in GraphQL() and in the transport
	if err := c.GraphQL(context.Background(), "mutation { x }", nil, nil); !errors.Is(err, ErrReadOnly) {
		t.Errorf("GraphQL mutation: %v", err)
	}
	b, _ := json.Marshal(map[string]string{"query": "mutation{deleteEverything}"})
	req, _ := http.NewRequest("POST", DefaultBase+"/graphql", strings.NewReader(string(b)))
	if _, err := c.http.Do(req); !errors.Is(err, ErrReadOnly) {
		t.Errorf("raw mutation: %v", err)
	}
	if len(rec.hits) != 0 {
		t.Fatalf("blocked requests reached the network: %v", rec.hits)
	}
	// reads go through
	if _, err := c.Get(context.Background(), "/zones", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.GraphQL(context.Background(), "query { viewer { zones { x } } }", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(rec.hits) != 2 {
		t.Fatalf("want 2 reads, got %v", rec.hits)
	}
}

func TestNoRedirects(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, tok, srv.Client().Transport)
	if _, err := c.Get(context.Background(), "/zones", nil, nil); err == nil {
		t.Fatal("redirect was followed")
	}
}

func TestPaginationAndErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/zones":
			p := r.URL.Query().Get("page")
			items := map[string]string{"1": `[{"id":"a"},{"id":"b"}]`, "2": `[{"id":"c"}]`}[p]
			w.Write([]byte(`{"success":true,"result":` + items + `,"result_info":{"page":` + p + `,"per_page":2,"total_pages":2}}`))
		case "/iponly":
			w.WriteHeader(403)
			w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}]}`))
		case "/forbidden":
			w.WriteHeader(403)
			w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, tok, srv.Client().Transport)
	// 9109 before any success may be the Client IP filter; after one it is a missing permission.
	if _, err := c.Get(context.Background(), "/iponly", nil, nil); err == nil || !strings.Contains(err.Error(), "Client IP filter: add it") {
		t.Fatalf("9109 first: %v", err)
	}
	zs, err := GetAll[Zone](context.Background(), c, "/zones", nil, 2, 0)
	if err != nil || len(zs) != 3 || zs[2].ID != "c" {
		t.Fatalf("pagination: %v %+v", err, zs)
	}
	if _, err := c.Get(context.Background(), "/iponly", nil, nil); err == nil || !strings.Contains(err.Error(), "not allowed to read this resource") {
		t.Fatalf("9109 after success: %v", err)
	}
	_, err = c.Get(context.Background(), "/forbidden", nil, nil)
	if StatusOf(err) != 403 || !strings.Contains(err.Error(), "Authentication error") {
		t.Fatalf("403: %v", err)
	}
}

func TestRateLimitPausesAllRequests(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		w.Write([]byte(`{"success":true,"result":{}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, func() (string, error) { return "t", nil }, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	var waited time.Duration
	c.OnWait = func(d time.Duration) { waited = d }
	start := time.Now()
	if _, err := c.Get(context.Background(), "/x", nil, nil); err != nil {
		t.Fatal(err)
	}
	if waited != time.Second || time.Since(start) < 900*time.Millisecond || calls.Load() != 2 {
		t.Fatalf("waited %s, took %s, %d calls", waited, time.Since(start), calls.Load())
	}
	// Another request waits for the shared pause, and a cancelled scan does not.
	c.pause(200 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Get(ctx, "/x", nil, nil); err == nil || calls.Load() != 2 {
		t.Fatalf("request was sent during the pause: err=%v calls=%d", err, calls.Load())
	}
}
