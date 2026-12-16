package health

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/krakenkey/probe/internal/config"
	"github.com/krakenkey/probe/internal/netguard"
	"github.com/krakenkey/probe/internal/scanner"
)

const testScanSecret = "0123456789abcdef0123456789abcdef"

// loopbackTLSPort starts a TLS server on 127.0.0.1 and returns its port.
func loopbackTLSPort(t *testing.T) int {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	return port
}

func postScan(t *testing.T, blockPrivate bool, body any) *httptest.ResponseRecorder {
	t.Helper()
	s := New(0, "0.1.0", "test-uuid", "hosted", "us-east-1",
		config.ScanAPIConfig{Enabled: true, Secret: testScanSecret}, blockPrivate)

	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+testScanSecret)
	rec := httptest.NewRecorder()
	s.server.Handler.ServeHTTP(rec, req)
	return rec
}

func TestScanHandlerBlockPrivate(t *testing.T) {
	port := loopbackTLSPort(t)
	body := map[string]any{"host": "127.0.0.1", "port": port, "sni": "example.com"}

	tests := []struct {
		name         string
		blockPrivate bool
		wantSuccess  bool
	}{
		{"guard off", false, true},
		{"guard on", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postScan(t, tt.blockPrivate, body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
			}
			var result scanner.ScanResult
			if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
				t.Fatalf("decode error: %v", err)
			}
			if result.Connection.Success != tt.wantSuccess {
				t.Fatalf("success = %v, want %v (error %v)", result.Connection.Success, tt.wantSuccess, result.Connection.Error)
			}
			if tt.wantSuccess {
				return
			}
			if result.Certificate != nil {
				t.Error("expected no certificate details for a refused destination")
			}
			if got, want := *result.Connection.Error, netguard.ErrDestinationNotAllowed.Error(); got != want {
				t.Errorf("error = %q, want %q", got, want)
			}
		})
	}
}

func TestScanHandlerRejectsInvalidSNI(t *testing.T) {
	for _, body := range []map[string]any{
		{"host": "example.com", "port": 443, "sni": "example.com\r\nX-Injected: 1"},
		{"host": "example.com", "port": 443, "sni": strings.Repeat("a", 254)},
		// The SNI defaults to the host, so a host that is not a valid
		// name is refused too.
		{"host": "bad host", "port": 443},
	} {
		rec := postScan(t, true, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %v: status = %d, want 400", body, rec.Code)
		}
	}
}
