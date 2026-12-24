package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krakenkey/probe/internal/config"
	"github.com/krakenkey/probe/internal/reporter"
)

// registerAPI only knows a probe once it has registered.
type registerAPI struct {
	refuse     int // status for POST /probes/register, 0 to accept
	registered bool
	registers  int
	configs    int
	reports    int
}

func newRegisterScheduler(t *testing.T, a *registerAPI) (*Scheduler, *reporter.Reporter) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/probes/register":
			a.registers++
			if a.refuse != 0 {
				w.WriteHeader(a.refuse)
				return
			}
			a.registered = true
		case !a.registered:
			if r.Method == http.MethodGet {
				a.configs++
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet:
			a.configs++
			_, _ = w.Write([]byte(`{"endpoints":[{"host":"127.0.0.1","port":19991,"userId":"u","interval":"1m"}],"interval":"1m"}`))
		default:
			a.reports++
		}
	}))
	t.Cleanup(srv.Close)
	rep := reporter.New(srv.URL, "kk_test", "0", "linux", "amd64")
	cfg := &config.Config{Probe: config.ProbeConfig{Mode: "connected", Interval: time.Minute, Timeout: time.Second}}
	return New(cfg, "id", rep, nil, quietLogger(), "0"), rep
}

func TestPollKeepsTryingToRegister(t *testing.T) {
	a := &registerAPI{refuse: http.StatusTooManyRequests}
	s, rep := newRegisterScheduler(t, a)
	ctx, now := context.Background(), time.Now()
	if err := rep.Register(ctx, reporter.ProbeInfo{ProbeID: "id"}); err == nil {
		t.Fatal("want an error at start")
	}

	s.pollConfig(ctx, now)
	if a.reports != 0 {
		t.Fatal("reported without being registered")
	}
	a.refuse = 0
	s.pollConfig(ctx, now.Add(time.Minute))
	if a.reports != 1 {
		t.Errorf("reports = %d after the API came back, want 1", a.reports)
	}
	n := a.registers
	s.pollConfig(ctx, now.Add(2*time.Minute))
	if a.registers != n {
		t.Error("registered again without need")
	}
}

func TestPollRegistersAgainWhenTheProbeWasDeleted(t *testing.T) {
	a := &registerAPI{}
	s, rep := newRegisterScheduler(t, a)
	ctx, now := context.Background(), time.Now()
	if err := rep.Register(ctx, reporter.ProbeInfo{ProbeID: "id"}); err != nil {
		t.Fatal(err)
	}
	s.pollConfig(ctx, now)
	a.registered = false
	s.pollConfig(ctx, now.Add(time.Minute))
	if a.registers != 2 || a.reports != 2 {
		t.Errorf("registers = %d, reports = %d, want 2 and 2", a.registers, a.reports)
	}
}

// Ten failed attempts lock an IP out of the API, so a refused key costs one
// request per poll.
func TestPollMakesOneRequestWithARefusedKey(t *testing.T) {
	a := &registerAPI{refuse: http.StatusUnauthorized}
	s, rep := newRegisterScheduler(t, a)
	_ = rep.Register(context.Background(), reporter.ProbeInfo{ProbeID: "id"})
	s.pollConfig(context.Background(), time.Now())
	if a.registers != 2 || a.configs != 0 {
		t.Errorf("registers = %d, config fetches = %d, want 2 and 0", a.registers, a.configs)
	}
}
