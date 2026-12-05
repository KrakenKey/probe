package reporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync"
	"testing"

	"golang.org/x/net/http/httpproxy"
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
// goes through the proxy and arrives intact.
//
// http.ProxyFromEnvironment reads the environment once per process, so after
// any earlier test it no longer sees t.Setenv. The test therefore swaps in a
// proxy function built from the environment as it is now, with the same
// HTTPS_PROXY/NO_PROXY rules; TestNewTransportUsesProxyFromEnvironment covers
// the production wiring.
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

	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	// The .test host never resolves, so the call can only succeed through
	// the proxy. Loopback targets would not do here: proxy selection always
	// skips localhost and 127.0.0.1.
	const apiHost = "api.krakenkey.test"
	rep := New("https://"+apiHost, "kk_testkey", "0.1.0", "linux", "amd64")
	defer rep.httpClient.CloseIdleConnections()

	tr := rep.httpClient.Transport.(*http.Transport)
	proxyFor := httpproxy.FromEnvironment().ProxyFunc()
	tr.Proxy = func(req *http.Request) (*url.URL, error) { return proxyFor(req.URL) }

	roots := x509.NewCertPool()
	roots.AddCert(api.Certificate())
	// httptest's certificate is issued for example.com, not the .test host.
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}

	if err := rep.Register(context.Background(), ProbeInfo{ProbeID: "test-uuid"}); err != nil {
		t.Fatalf("Register() through proxy: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(connectHosts) != 1 || connectHosts[0] != apiHost+":443" {
		t.Errorf("proxy CONNECT requests = %q, want [%q]", connectHosts, apiHost+":443")
	}
	if apiPath != "/probes/register" {
		t.Errorf("API path = %q, want /probes/register", apiPath)
	}
	if apiAuth != "Bearer kk_testkey" {
		t.Errorf("API Authorization = %q, want %q", apiAuth, "Bearer kk_testkey")
	}
}
