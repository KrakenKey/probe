package reporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// TestNewTransportUsesProxyFromEnvironment pins the production wiring: the
// API client must take its proxy from the environment. A hand-built
// http.Transport has a nil Proxy, which is how the probe came to ignore
// HTTPS_PROXY.
func TestNewTransportUsesProxyFromEnvironment(t *testing.T) {
	rep := New("https://api.krakenkey.io", "kk_testkey", "0.1.0", "linux", "amd64")

	tr, ok := rep.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T, want *http.Transport", rep.httpClient.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("Transport.Proxy is nil; HTTPS_PROXY and NO_PROXY would be ignored")
	}
	if got, want := reflect.ValueOf(tr.Proxy).Pointer(), reflect.ValueOf(http.ProxyFromEnvironment).Pointer(); got != want {
		t.Error("Transport.Proxy is not http.ProxyFromEnvironment")
	}
}

// TestReporterSendsAPIRequestsThroughHTTPSProxy points HTTPS_PROXY at a
// CONNECT proxy that tunnels to a fake API and checks that a Register call
// goes through the proxy and arrives intact, using the production transport
// and its http.ProxyFromEnvironment unchanged.
//
// http.ProxyFromEnvironment reads the environment once per process, so
// t.Setenv can't reach it after any earlier test has made a request. The
// test therefore runs the client half in a fresh copy of the test binary
// (see TestProxyHelperProcess) with HTTPS_PROXY set from the start.
func TestReporterSendsAPIRequestsThroughHTTPSProxy(t *testing.T) {
	var (
		mu           sync.Mutex
		connectHosts []string
		apiAuth      string
		apiPath      string
	)

	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		apiAuth = r.Header.Get("Authorization")
		apiPath = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "this proxy only handles CONNECT", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		connectHosts = append(connectHosts, r.Host)
		mu.Unlock()

		upstream, err := net.Dial("tcp", api.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		client, _, err := hj.Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			client.Close()
			upstream.Close()
			return
		}
		go func() {
			_, _ = io.Copy(upstream, client)
			upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
		client.Close()
	}))
	defer proxy.Close()

	caFile := filepath.Join(t.TempDir(), "api-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		"KK_PROBE_PROXY_HELPER=1",
		"KK_PROBE_PROXY_HELPER_CA="+caFile,
		"HTTPS_PROXY="+proxy.URL,
		"https_proxy=",
		"NO_PROXY=",
		"no_proxy=",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper process: %v\n%s", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(connectHosts) != 1 || connectHosts[0] != proxyHelperAPIHost+":443" {
		t.Errorf("proxy CONNECT requests = %q, want [%q]", connectHosts, proxyHelperAPIHost+":443")
	}
	if apiPath != "/probes/register" {
		t.Errorf("API path = %q, want /probes/register", apiPath)
	}
	if apiAuth != "Bearer kk_testkey" {
		t.Errorf("API Authorization = %q, want %q", apiAuth, "Bearer kk_testkey")
	}
}

// proxyHelperAPIHost never resolves (.test is reserved), so a request to it
// can only succeed through the proxy. Loopback targets would not do here:
// http.ProxyFromEnvironment never proxies localhost or 127.0.0.1.
const proxyHelperAPIHost = "api.krakenkey.test"

// TestProxyHelperProcess is the client half of
// TestReporterSendsAPIRequestsThroughHTTPSProxy. It does nothing unless that
// test started it with KK_PROBE_PROXY_HELPER=1.
func TestProxyHelperProcess(t *testing.T) {
	if os.Getenv("KK_PROBE_PROXY_HELPER") != "1" {
		t.Skip("helper process for TestReporterSendsAPIRequestsThroughHTTPSProxy")
	}
	caPEM, err := os.ReadFile(os.Getenv("KK_PROBE_PROXY_HELPER_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("no certificate in KK_PROBE_PROXY_HELPER_CA")
	}

	rep := New("https://"+proxyHelperAPIHost, "kk_testkey", "0.1.0", "linux", "amd64")
	defer rep.httpClient.CloseIdleConnections()
	// Only trust and name checking change: Proxy stays http.ProxyFromEnvironment.
	// httptest's certificate is issued for example.com, not the .test host.
	tr := rep.httpClient.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}

	if err := rep.Register(context.Background(), ProbeInfo{ProbeID: "test-uuid"}); err != nil {
		t.Fatalf("Register() through proxy: %v", err)
	}
}
