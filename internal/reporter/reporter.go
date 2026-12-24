package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

type Reporter struct {
	apiURL     string
	apiKey     string
	httpClient *http.Client
	userAgent  string
	retryDelay time.Duration
	logger     *slog.Logger

	// probe is what the last Register call sent, and registered whether
	// the API accepted it. A Reporter is used by one goroutine at a time.
	probe      *ProbeInfo
	registered bool
}

func New(apiURL, apiKey, version, goos, goarch string) *Reporter {
	return &Reporter{
		apiURL: apiURL,
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: newTransport(),
		},
		userAgent:  fmt.Sprintf("krakenkey-probe/%s (%s/%s)", version, goos, goarch),
		retryDelay: 5 * time.Second,
		logger:     slog.New(slog.DiscardHandler),
	}
}

// newTransport returns the transport used for KrakenKey API calls. It starts
// from a clone of http.DefaultTransport so it keeps the standard dial, idle
// and keep-alive settings, and it sets Proxy explicitly: a hand-built
// http.Transport has a nil Proxy and silently ignores HTTPS_PROXY, HTTP_PROXY
// and NO_PROXY, which breaks connected and hosted probes on networks that
// only allow outbound HTTPS through a proxy.
//
// Only API traffic goes through the proxy. The scanner dials endpoints
// directly (see scanner.ScanEndpoint).
func newTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyFromEnvironment
	t.TLSHandshakeTimeout = 10 * time.Second
	return t
}

// SetLogger sets where the reporter logs what it does on its own, such as
// registering again.
func (r *Reporter) SetLogger(logger *slog.Logger) { r.logger = logger }

// Register registers the probe with the API. The reporter remembers probe,
// so that EnsureRegistered can try again, and registers it again when the
// API says that it doesn't know the probe.
func (r *Reporter) Register(ctx context.Context, probe ProbeInfo) error {
	r.probe = &probe
	r.registered = false
	if err := r.post(ctx, "/probes/register", probe); err != nil {
		return err
	}
	r.registered = true
	return nil
}

// EnsureRegistered registers the probe if an earlier Register call failed.
func (r *Reporter) EnsureRegistered(ctx context.Context) error {
	if r == nil || r.probe == nil || r.registered {
		return nil
	}
	if err := r.Register(ctx, *r.probe); err != nil {
		return err
	}
	r.logger.Info("registered with API")
	return nil
}

// registerIfUnknown registers the probe again when err is the API's answer
// for a probe it doesn't know (404), for example because the probe was
// deleted there. It reports whether the request is worth repeating.
func (r *Reporter) registerIfUnknown(ctx context.Context, err error) bool {
	if statusCode(err) != http.StatusNotFound || r.probe == nil {
		return false
	}
	r.logger.Warn("the API does not know this probe, registering again")
	r.registered = false
	if err := r.EnsureRegistered(ctx); err != nil {
		r.logger.Warn("failed to register with API", "error", err)
		return false
	}
	return true
}

// statusCode returns the HTTP status of an APIError in err's chain, or 0.
func statusCode(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// FetchHostedConfig retrieves the endpoint configuration for a connected or
// hosted probe. If the API doesn't know the probe, it is registered again.
func (r *Reporter) FetchHostedConfig(ctx context.Context, probeID string) (*HostedConfig, error) {
	cfg, err := r.fetchConfig(ctx, probeID)
	if err != nil && r.registerIfUnknown(ctx, err) {
		return r.fetchConfig(ctx, probeID)
	}
	return cfg, err
}

func (r *Reporter) fetchConfig(ctx context.Context, probeID string) (*HostedConfig, error) {
	url := r.apiURL + "/probes/" + probeID + "/config"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	r.setHeaders(req)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching hosted config: %w", err)
	}
	defer resp.Body.Close()

	if err := checkResponse(resp); err != nil {
		return nil, fmt.Errorf("fetching hosted config: %w", err)
	}

	var cfg HostedConfig
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decoding hosted config: %w", err)
	}
	return &cfg, nil
}

func (r *Reporter) post(ctx context.Context, path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling payload: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if err := wait(ctx, r.retryDelay); err != nil {
				return lastErr
			}
		}

		lastErr = r.doPost(ctx, path, body)
		if lastErr == nil {
			return nil
		}

		// Only retry on 5xx errors
		if apiErr, ok := lastErr.(*APIError); ok {
			if apiErr.StatusCode >= 500 {
				continue
			}
			return lastErr
		}
		// Network errors: retry once
	}
	return lastErr
}

// wait sleeps for d, or until ctx is done.
func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *Reporter) doPost(ctx context.Context, path string, body []byte) error {
	url := r.apiURL + path

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	r.setHeaders(req)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	return checkResponse(resp)
}

func (r *Reporter) setHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+r.apiKey)
	req.Header.Set("User-Agent", r.userAgent)
}

func checkResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Body:       string(bodyBytes),
	}

	if resp.StatusCode == 429 {
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil {
				apiErr.RetryAfter = time.Duration(secs) * time.Second
			}
		}
	}

	return apiErr
}

// APIError represents a non-2xx response from the KrakenKey API.
type APIError struct {
	StatusCode int
	Body       string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	switch e.StatusCode {
	case 401:
		return "API authentication failed (HTTP 401): check your API key"
	case 429:
		if e.RetryAfter > 0 {
			return fmt.Sprintf("API rate limited (HTTP 429): retry after %s", e.RetryAfter)
		}
		return "API rate limited (HTTP 429)"
	default:
		return fmt.Sprintf("API error (HTTP %d): %s", e.StatusCode, e.Body)
	}
}
