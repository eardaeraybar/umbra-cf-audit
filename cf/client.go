// Package cf is a read-only Cloudflare API client.
//
// Every request passes through readOnlyTransport, which refuses anything that could change
// Cloudflare state: only GET is allowed, plus POST to /graphql carrying a query (never a
// mutation). Requests to any host other than the configured API host are refused too, so data
// fetched here can only travel between Cloudflare and this machine.
package cf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const DefaultBase = "https://api.cloudflare.com/client/v4"

// ErrReadOnly is returned for any request that is not a read.
var ErrReadOnly = errors.New("blocked by Umbra: only read requests are allowed")

type Client struct {
	base  *url.URL
	http  *http.Client
	token func() (string, error)
	// UserAgent sent to Cloudflare; contains no user data.
	UserAgent string
	// okCount counts successful REST calls, so a 9109 error can tell a missing permission
	// (other calls work) from a Client IP filter that blocks this address (nothing works).
	okCount atomic.Int64
	// OnWait, when set before requests start, is told how long a rate limit pauses the client.
	OnWait func(time.Duration)
	// pausedUntil (Unix nanoseconds) stops every request while Cloudflare's rate limit is in
	// effect: more calls would only fail, and the limit is shared by the whole user.
	pausedUntil atomic.Int64
	// retryDefault is the wait after a 429 without Retry-After.
	retryDefault time.Duration
}

// Cloudflare blocks all calls for up to five minutes once the limit is exceeded.
const (
	maxRetryAfter = 330 * time.Second
	maxRetries    = 4
)

// waitTurn returns once no rate limit pause is in effect.
func (c *Client) waitTurn(ctx context.Context) error {
	for {
		d := time.Until(time.Unix(0, c.pausedUntil.Load()))
		if d <= 0 {
			return ctx.Err()
		}
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// pause extends the shared pause to at least d from now.
func (c *Client) pause(d time.Duration) {
	until := time.Now().Add(d).UnixNano()
	for {
		old := c.pausedUntil.Load()
		if until <= old {
			return
		}
		if c.pausedUntil.CompareAndSwap(old, until) {
			if c.OnWait != nil {
				c.OnWait(d)
			}
			return
		}
	}
}

// New returns a client for base (DefaultBase when empty). rt is the underlying transport
// (nil = http.DefaultTransport); it is always wrapped in the read-only guard.
func New(base string, token func() (string, error), rt http.RoundTripper) (*Client, error) {
	if base == "" {
		base = DefaultBase
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("api_base must be an https URL: %q", base)
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	c := &Client{base: u, token: token, UserAgent: "umbra-cf-audit", retryDefault: 15 * time.Second}
	c.http = &http.Client{
		Timeout:   60 * time.Second,
		Transport: readOnlyTransport{next: rt, host: u.Host},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed")
		},
	}
	return c, nil
}

// Host is the only host this client talks to.
func (c *Client) Host() string { return c.base.Host }

type readOnlyTransport struct {
	next http.RoundTripper
	host string
}

var mutationRe = regexp.MustCompile(`(?i)\b(mutation|subscription)\b`)

func (t readOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.EqualFold(r.URL.Host, t.host) || r.URL.Scheme != "https" {
		return nil, fmt.Errorf("blocked by Umbra: request to %s://%s (only https://%s is allowed)", r.URL.Scheme, r.URL.Host, t.host)
	}
	switch {
	case r.Method == http.MethodGet:
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/graphql"):
		if r.Body == nil {
			return nil, ErrReadOnly
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body.Close()
		if err != nil {
			return nil, err
		}
		var q struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(b, &q) != nil || q.Query == "" || mutationRe.MatchString(q.Query) {
			return nil, ErrReadOnly
		}
		r = r.Clone(r.Context())
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
	default:
		return nil, ErrReadOnly
	}
	return t.next.RoundTrip(r)
}

// APIError is a Cloudflare error response.
type APIError struct {
	Status   int
	Codes    []int
	Messages []string
	// OthersOK is set when earlier calls with the same token succeeded.
	OthersOK bool
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Messages, "; ")
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if slices.Contains(e.Codes, 9109) && e.OthersOK {
		return fmt.Sprintf("cloudflare %d: %s (the token is not allowed to read this resource; other requests succeeded, so the Client IP filter is not the cause: add the read permission for it to the token)", e.Status, msg)
	}
	if slices.Contains(e.Codes, 9109) {
		return fmt.Sprintf("cloudflare %d: %s (this address is not in the token's Client IP filter: add it, or connect over IPv4 with -ipv4 / \"ip_version\": \"4\")", e.Status, msg)
	}
	if e.Status == 403 || e.Status == 401 {
		msg += " (the token may lack the read permission for this resource, or the plan may not include it)"
	}
	return fmt.Sprintf("cloudflare %d: %s", e.Status, msg)
}

// StatusOf returns the HTTP status of a Cloudflare error, or 0.
func StatusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

type ResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiMsg        `json:"errors"`
	Result  json.RawMessage `json:"result"`
	Info    *ResultInfo     `json:"result_info"`
}

type apiMsg struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type gqlError struct {
	Message string `json:"message"`
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body []byte) ([]byte, int, error) {
	u := *c.base
	u.Path = c.base.Path + path
	u.RawQuery = q.Encode()
	tok, err := c.token()
	if err != nil {
		return nil, 0, err
	}
	for attempt := 0; ; attempt++ {
		if err := c.waitTurn(ctx); err != nil {
			return nil, 0, err
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.UserAgent)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, 0, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, resp.StatusCode, err
		}
		if resp.StatusCode == 429 && attempt < maxRetries {
			wait := c.retryDefault << attempt
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
			c.pause(min(wait, maxRetryAfter))
			continue
		}
		return b, resp.StatusCode, nil
	}
}

// Get fetches one REST resource into out and returns its pagination info.
func (c *Client) Get(ctx context.Context, path string, q url.Values, out any) (*ResultInfo, error) {
	b, status, err := c.do(ctx, http.MethodGet, path, q, nil)
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil {
		if status >= 400 {
			return nil, &APIError{Status: status}
		}
		return nil, fmt.Errorf("cloudflare %d: unreadable response", status)
	}
	if status >= 400 || !env.Success {
		e := &APIError{Status: status, OthersOK: c.okCount.Load() > 0}
		if e.Status < 400 {
			e.Status = 400
		}
		for _, m := range env.Errors {
			e.Codes = append(e.Codes, m.Code)
			e.Messages = append(e.Messages, fmt.Sprintf("%s (%d)", m.Message, m.Code))
		}
		return nil, e
	}
	c.okCount.Add(1)
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return env.Info, nil
}

// GetAll walks every page of a paginated list. maxItems <= 0 means no limit.
func GetAll[T any](ctx context.Context, c *Client, path string, q url.Values, perPage, maxItems int) ([]T, error) {
	if q == nil {
		q = url.Values{}
	}
	var all []T
	for page := 1; page <= 1000; page++ {
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(perPage))
		var items []T
		info, err := c.Get(ctx, path, q, &items)
		if err != nil {
			return all, err
		}
		all = append(all, items...)
		if maxItems > 0 && len(all) >= maxItems {
			return all[:maxItems], nil
		}
		if len(items) == 0 || info == nil || (info.TotalPages > 0 && page >= info.TotalPages) ||
			(info.TotalPages == 0 && len(items) < perPage) {
			break
		}
	}
	return all, nil
}

// GraphQL runs a read-only Analytics query and decodes data into out.
func (c *Client) GraphQL(ctx context.Context, query string, vars map[string]any, out any) error {
	if mutationRe.MatchString(query) {
		return ErrReadOnly
	}
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	b, status, err := c.do(ctx, http.MethodPost, "/graphql", nil, body)
	if err != nil {
		return err
	}
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors []gqlError      `json:"errors"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return fmt.Errorf("graphql %d: unreadable response", status)
	}
	if len(resp.Errors) > 0 {
		var msgs []string
		for _, e := range resp.Errors {
			msgs = append(msgs, e.Message)
		}
		return &APIError{Status: max(status, 400), Messages: msgs}
	}
	if status >= 400 {
		return &APIError{Status: status}
	}
	if out != nil {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}
