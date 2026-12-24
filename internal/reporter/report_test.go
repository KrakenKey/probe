package reporter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krakenkey/probe/internal/scanner"
)

// reportAPI is a fake API that refuses bodies over Express's default limit
// and answers a report with what answer returns for its hosts (0: 201).
type reportAPI struct {
	rep       *Reporter
	answer    func(hosts []string, w http.ResponseWriter) int
	got       []string // hosts delivered
	requests  int
	largest   int
	registers int
}

func newReportAPI(t *testing.T) *reportAPI {
	t.Helper()
	a := &reportAPI{answer: func([]string, http.ResponseWriter) int { return 0 }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probes/register" {
			a.registers++
			return
		}
		body, _ := io.ReadAll(r.Body)
		a.requests++
		a.largest = max(a.largest, len(body))
		if len(body) > 100*1024 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var report ScanReport
		if err := json.Unmarshal(body, &report); err != nil || report.ProbeID != "probe" || report.Mode != "hosted" || report.Region != "r" || report.Timestamp.IsZero() {
			t.Errorf("bad report: %v, %.200s", err, body)
		}
		var hosts []string
		for _, res := range report.Results {
			hosts = append(hosts, res.Endpoint.Host)
		}
		if code := a.answer(hosts, w); code != 0 {
			w.WriteHeader(code)
			return
		}
		a.got = append(a.got, hosts...)
	}))
	t.Cleanup(srv.Close)
	a.rep = New(srv.URL, "kk_test", "0", "linux", "amd64")
	a.rep.retryDelay = time.Millisecond
	return a
}

func scanResults(n, sans int) []scanner.ScanResult {
	// A fixed time: reports are ordered by size, and the current time doesn't
	// always take the same number of digits.
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	out := make([]scanner.ScanResult, n)
	for i := range out {
		names := make([]string, sans)
		for j := range names {
			names[j] = fmt.Sprintf("name%05d.host%d.example.com", j, i)
		}
		out[i] = scanner.ScanResult{
			Endpoint:    scanner.EndpointResult{Host: fmt.Sprintf("host%d", i), Port: 443, SNI: "x"},
			Connection:  scanner.ConnectionResult{Success: true, TLSVersion: "TLS 1.3"},
			Certificate: &scanner.CertificateResult{SANs: names, NotBefore: at, NotAfter: at},
		}
	}
	return out
}

func (a *reportAPI) send(results []scanner.ScanResult) error {
	return a.rep.Report(context.Background(), ScanReport{ProbeID: "probe", Mode: "hosted", Region: "r", Timestamp: time.Now(), Results: results})
}

func TestReportSplitsLargeReports(t *testing.T) {
	a := newReportAPI(t)
	// 1,000 ordinary certificates, and one that alone is over the limit
	results := append(scanResults(1, 6000), scanResults(1000, 5)...)
	if err := a.send(results); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if len(a.got) != len(results) {
		t.Errorf("delivered %d results, want %d", len(a.got), len(results))
	}
	if a.largest > 100*1000 {
		t.Errorf("largest request = %d bytes", a.largest)
	}
	if a.got[len(a.got)-1] != "host0" {
		t.Error("the largest result should go last")
	}
	if len(results[0].Certificate.SANs) != 6000 {
		t.Error("Report changed the caller's result")
	}
}

func TestReportSmallReportIsOneRequest(t *testing.T) {
	a := newReportAPI(t)
	if err := a.send(scanResults(50, 3)); err != nil {
		t.Fatal(err)
	}
	if a.requests != 1 || a.got[0] != "host0" || a.got[49] != "host49" {
		t.Errorf("requests = %d, order = %v", a.requests, a.got)
	}
}

func TestReportDeliversTheOthersWhenResultsAreRefused(t *testing.T) {
	for _, code := range []int{400, 413, 422} {
		a := newReportAPI(t)
		a.answer = func(hosts []string, _ http.ResponseWriter) int {
			if slices.Contains(hosts, "host7") {
				return code
			}
			return 0
		}
		err := a.send(scanResults(100, 2))
		var re *ReportError
		if !errors.As(err, &re) || re.Lost != 1 || re.Total != 100 || statusCode(err) != code {
			t.Errorf("%d: err = %v, want 1 of 100 lost", code, err)
		}
		if len(a.got) != 99 {
			t.Errorf("%d: delivered %d, want 99", code, len(a.got))
		}
	}
}

// When nothing is acceptable, the probe doesn't try every result by itself.
func TestReportLimitsSplitting(t *testing.T) {
	a := newReportAPI(t)
	a.answer = func([]string, http.ResponseWriter) int { return 400 }
	if err := a.send(scanResults(1000, 1)); err == nil {
		t.Error("want an error")
	}
	if a.requests > 60 {
		t.Errorf("%d requests", a.requests)
	}
}

func TestReportContinuesAfterAServerErrorInOnePart(t *testing.T) {
	a := newReportAPI(t)
	a.answer = func(hosts []string, _ http.ResponseWriter) int {
		if slices.Contains(hosts, "host0") {
			return 500
		}
		return 0
	}
	err := a.send(scanResults(500, 5))
	var re *ReportError
	if !errors.As(err, &re) || len(a.got) != 500-re.Lost || re.Lost > maxReportResults || a.got[len(a.got)-1] != "host499" {
		t.Errorf("err = %v, delivered %d", err, len(a.got))
	}
}

func TestReportStopsWhenTheOtherRequestsWouldFailToo(t *testing.T) {
	for _, tt := range []struct{ code, maxRequests int }{
		{401, 1},     // more attempts would lock the IP out
		{403, 1},     //
		{404, 2},     // once more after registering again
		{503, 2 * 2}, // two requests in a row, each retried once
	} {
		a := newReportAPI(t)
		if err := a.rep.Register(context.Background(), ProbeInfo{ProbeID: "probe"}); err != nil {
			t.Fatal(err)
		}
		a.answer = func([]string, http.ResponseWriter) int { return tt.code }
		err := a.send(scanResults(1000, 5))
		var re *ReportError
		if !errors.As(err, &re) || re.Lost != 1000 || statusCode(err) != tt.code {
			t.Errorf("%d: err = %v", tt.code, err)
		}
		if a.requests > tt.maxRequests {
			t.Errorf("%d: %d requests, want at most %d", tt.code, a.requests, tt.maxRequests)
		}
	}
}

func TestReportWaitsForTheRateLimitBetweenParts(t *testing.T) {
	a := newReportAPI(t)
	refused := false
	a.answer = func(_ []string, w http.ResponseWriter) int {
		if a.requests == 2 {
			refused = true
			w.Header().Set("Retry-After", "1")
			return 429
		}
		return 0
	}
	if err := a.send(scanResults(500, 5)); err != nil || !refused || len(a.got) != 500 {
		t.Errorf("err = %v, delivered %d", err, len(a.got))
	}
}

func TestReportRegistersAgainWhenTheProbeIsUnknown(t *testing.T) {
	a := newReportAPI(t)
	if err := a.rep.Register(context.Background(), ProbeInfo{ProbeID: "probe"}); err != nil {
		t.Fatal(err)
	}
	a.answer = func([]string, http.ResponseWriter) int {
		if a.registers < 2 {
			return 404
		}
		return 0
	}
	if err := a.send(scanResults(3, 1)); err != nil || len(a.got) != 3 || a.registers != 2 {
		t.Errorf("err = %v, delivered %d, registered %d time(s)", err, len(a.got), a.registers)
	}
}

func TestReportStopsOnShutdown(t *testing.T) {
	a := newReportAPI(t)
	a.rep.retryDelay = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	a.answer = func([]string, http.ResponseWriter) int { cancel(); return 503 }
	start := time.Now()
	err := a.rep.Report(ctx, ScanReport{ProbeID: "probe", Mode: "hosted", Region: "r", Timestamp: start, Results: scanResults(1000, 5)})
	if err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("err = %v after %s", err, time.Since(start))
	}
}

func TestEncodeResultTooLargeWithoutNames(t *testing.T) {
	msg := strings.Repeat("x", 2*maxReportBytes)
	if _, err := encodeResult(scanner.ScanResult{Connection: scanner.ConnectionResult{Error: &msg}}); err == nil {
		t.Error("want an error")
	}
}
