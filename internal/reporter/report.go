package reporter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/krakenkey/probe/internal/scanner"
)

const (
	// maxReportBytes bounds the results in one request. API versions before
	// December 2026 refuse a body over 100 kB (102,400 bytes) with 413; the
	// rest of the body is a few hundred bytes.
	maxReportBytes = 90_000
	// maxReportResults bounds the number of results in one request.
	maxReportResults = 200
	// maxSplits is how many times one report's refused requests are split
	// in two to find the results the API doesn't accept.
	maxSplits = 20
	// maxFailuresInARow is how many requests in a row may get no usable
	// answer before the rest of the report is given up.
	maxFailuresInARow = 2
	// maxRateLimitWait is the longest one report waits for the API's rate
	// limit, in total.
	maxRateLimitWait = 2 * time.Minute
)

// ReportError says that some results of a report did not reach the API. Err
// is the first problem.
type ReportError struct {
	Lost  int
	Total int
	Err   error
}

func (e *ReportError) Error() string {
	return fmt.Sprintf("%d of %d results were not delivered: %s", e.Lost, e.Total, e.Err)
}

func (e *ReportError) Unwrap() error { return e.Err }

// IsAuthError reports whether the API refused the key (401) or what it may
// do (403).
func IsAuthError(err error) bool {
	code := statusCode(err)
	return code == http.StatusUnauthorized || code == http.StatusForbidden
}

// encodedReport is a ScanReport whose results are already encoded.
type encodedReport struct {
	ProbeID   string            `json:"probeId"`
	Mode      string            `json:"mode"`
	Region    string            `json:"region,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Results   []json.RawMessage `json:"results"`
}

// Report sends scan results to the API. Results that don't fit in one
// request of bounded size are sent in several, and one request that fails
// doesn't stop the others: endpoints of different customers share a hosted
// probe's reports, and what a scanned server sends must not cost the others
// their results. A request the API refuses is split to deliver the results
// that are fine.
//
// The error is a *ReportError if the results were split over several
// requests, and the error of the one request otherwise.
func (r *Reporter) Report(ctx context.Context, report ScanReport) error {
	results := make([]json.RawMessage, 0, len(report.Results))
	var firstErr error
	for _, res := range report.Results {
		data, err := encodeResult(res)
		if err != nil {
			firstErr = firstOf(firstErr, fmt.Errorf("encoding the result for %s:%d: %w", res.Endpoint.Host, res.Endpoint.Port, err))
			continue
		}
		results = append(results, data)
	}
	total := len(report.Results)
	lost := total - len(results)

	parts := splitResults(results)
	single := len(parts) == 1 && lost == 0
	splits := 0
	failuresInARow := 0
	rateLimitWait := time.Duration(0)
	reregistered := false
	sent := false

	for len(parts) > 0 {
		part := parts[0]
		if sent && ctx.Err() != nil {
			lost += countResults(parts)
			firstErr = firstOf(firstErr, ctx.Err())
			break
		}
		err := r.post(ctx, "/probes/report", encodedReport{
			ProbeID:   report.ProbeID,
			Mode:      report.Mode,
			Region:    report.Region,
			Timestamp: report.Timestamp,
			Results:   part,
		})
		sent = true
		if err == nil {
			failuresInARow = 0
			parts = parts[1:]
			continue
		}

		code := statusCode(err)
		switch {
		case code == http.StatusNotFound && !reregistered:
			reregistered = true
			if r.registerIfUnknown(ctx, err) {
				continue
			}
		case code == http.StatusTooManyRequests && !single:
			d := err.(*APIError).RetryAfter
			if d <= 0 {
				d = time.Minute
			}
			if rateLimitWait+d <= maxRateLimitWait {
				rateLimitWait += d
				r.logger.Info("rate limited, waiting to send the rest of the report", "wait", d.String())
				if wait(ctx, d) == nil {
					continue
				}
			}
		case isRefused(code) && len(part) > 1 && splits < maxSplits:
			// One of these results is not acceptable, or the request is
			// too big for something on the way.
			splits++
			single = false
			firstErr = firstOf(firstErr, err)
			half := len(part) / 2
			parts = append([][]json.RawMessage{part[:half], part[half:]}, parts[1:]...)
			continue
		}

		if single {
			return err
		}
		firstErr = firstOf(firstErr, err)
		if code == 0 || code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout {
			failuresInARow++
		} else {
			failuresInARow = 0
		}
		if IsAuthError(err) || code == http.StatusNotFound || code == http.StatusTooManyRequests || failuresInARow >= maxFailuresInARow {
			// The other requests would fail the same way.
			lost += countResults(parts)
			break
		}
		lost += len(part)
		parts = parts[1:]
	}

	if lost > 0 {
		return &ReportError{Lost: lost, Total: total, Err: firstErr}
	}
	return nil
}

// isRefused reports whether a status means that the API doesn't accept the
// content or the size of a request.
func isRefused(code int) bool {
	return code == http.StatusBadRequest || code == http.StatusRequestEntityTooLarge || code == http.StatusUnprocessableEntity
}

func firstOf(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

func countResults(parts [][]json.RawMessage) int {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	return n
}

// encodeResult encodes one result in at most maxReportBytes, reporting fewer
// subject alternative names if it has to.
func encodeResult(res scanner.ScanResult) (json.RawMessage, error) {
	for {
		data, err := json.Marshal(res)
		if err != nil {
			return nil, err
		}
		if len(data) <= maxReportBytes {
			return data, nil
		}
		if res.Certificate == nil || len(res.Certificate.SANs) == 0 {
			return nil, errors.New("the result is too large to report")
		}
		cert := *res.Certificate
		cert.SANs = cert.SANs[:len(cert.SANs)/2]
		res.Certificate = &cert
	}
}

// splitResults divides results into requests of bounded size. There is
// always at least one, also without results. If they need more than one, the
// smallest results go first, so that a few very large ones can't use up the
// API's rate limit ahead of the others.
func splitResults(results []json.RawMessage) [][]json.RawMessage {
	size := 0
	for _, res := range results {
		size += len(res) + 1
	}
	if size <= maxReportBytes && len(results) <= maxReportResults {
		return [][]json.RawMessage{results}
	}

	results = slices.Clone(results)
	slices.SortStableFunc(results, func(a, b json.RawMessage) int { return len(a) - len(b) })
	var parts [][]json.RawMessage
	start, size := 0, 0
	for i, res := range results {
		if i > start && (size+len(res)+1 > maxReportBytes || i-start == maxReportResults) {
			parts = append(parts, results[start:i])
			start, size = i, 0
		}
		size += len(res) + 1
	}
	return append(parts, results[start:])
}
