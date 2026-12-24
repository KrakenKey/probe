package scheduler

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/krakenkey/probe/internal/config"
	"github.com/krakenkey/probe/internal/health"
	"github.com/krakenkey/probe/internal/reporter"
	"github.com/krakenkey/probe/internal/scanner"
)

const (
	// configPollInterval is how often connected and hosted probes fetch
	// their endpoint list from the API.
	configPollInterval = 60 * time.Second

	// scanTick is how often connected and hosted probes check which
	// endpoints are due. It is half the shortest interval the API hands
	// out (1m), so a 1m endpoint is scanned on every second tick. A tick
	// with nothing due makes no network calls.
	scanTick = 30 * time.Second

	// dueSlack lets an endpoint count as due slightly before its interval
	// has fully elapsed. Ticks and scan start times jitter by a few
	// milliseconds; without slack an endpoint scanned at T would be
	// checked at T+interval-1ms, look not yet due, and wait a whole extra
	// tick. It is kept well below scanTick so scans are never a tick early.
	dueSlack = 5 * time.Second

	// minEndpointInterval and maxEndpointInterval are the bounds the probe
	// accepts for its own interval setting; API-provided intervals are
	// clamped to the same range.
	minEndpointInterval = time.Minute
	maxEndpointInterval = 24 * time.Hour

	defaultInterval = 60 * time.Minute
)

type Scheduler struct {
	cfg      *config.Config
	probeID  string
	reporter *reporter.Reporter
	health   *health.Server
	logger   *slog.Logger
	version  string

	// State for connected and hosted modes. Only the Run goroutine
	// touches it, so it needs no locking.

	// remote is the deduplicated endpoint list from the last successful
	// config fetch. It is kept when a fetch fails.
	remote []remoteEndpoint
	// configLoaded is true once a config fetch has succeeded.
	configLoaded bool
	// lastScan holds the start time of the last scan per endpoint key,
	// or the API's lastScanAt for an endpoint the probe has not scanned
	// itself yet. Endpoints that leave the config are removed.
	lastScan map[string]time.Time
	// scanNowDone marks endpoints already scanned for their current
	// scanNow request. It is cleared once a config fetch shows scanNow
	// false, so a stale true in the cached config does not cause a scan
	// on every tick.
	scanNowDone map[string]bool
	// lastCycle is the start time of the most recent scan cycle, for the
	// health endpoint.
	lastCycle time.Time
	// loggedOnce remembers which config problems were already logged so a
	// bad or missing value is reported once, not on every poll.
	loggedOnce map[string]bool
}

// remoteEndpoint is an endpoint from the API config together with the
// interval the probe scans it on.
type remoteEndpoint struct {
	key      string
	endpoint scanner.EndpointResult
	interval time.Duration
	// scanNow is true while a user-requested scan is waiting for a result
	// from this probe.
	scanNow bool
}

func New(cfg *config.Config, probeID string, rep *reporter.Reporter, h *health.Server, logger *slog.Logger, version string) *Scheduler {
	return &Scheduler{
		cfg:         cfg,
		probeID:     probeID,
		reporter:    rep,
		health:      h,
		logger:      logger,
		version:     version,
		lastScan:    make(map[string]time.Time),
		scanNowDone: make(map[string]bool),
		loggedOnce:  make(map[string]bool),
	}
}

func (s *Scheduler) Run(ctx context.Context) {
	if s.usesRemoteConfig() {
		s.runRemote(ctx)
		return
	}
	s.runStandalone(ctx)
}

// runStandalone scans every local endpoint on the local interval.
func (s *Scheduler) runStandalone(ctx context.Context) {
	s.runCycle(ctx)

	if s.health != nil {
		s.health.SetReady()
	}

	scanTicker := time.NewTicker(s.localInterval())
	defer scanTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("scheduler stopping")
			return
		case <-scanTicker.C:
			s.runCycle(ctx)
		}
	}
}

// runRemote handles connected and hosted modes. Each endpoint has its own
// interval (see effectiveInterval). Every scanTick the probe scans the
// endpoints that are due; every configPollInterval it refreshes the endpoint
// list and scans whatever became due: new endpoints and endpoints with a
// pending scanNow request.
func (s *Scheduler) runRemote(ctx context.Context) {
	s.refreshConfig(ctx, time.Now())
	s.runDue(ctx, time.Now())

	if s.health != nil {
		s.health.SetReady()
	}

	scanTicker := time.NewTicker(scanTick)
	defer scanTicker.Stop()
	configTicker := time.NewTicker(configPollInterval)
	defer configTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("scheduler stopping")
			return
		case <-scanTicker.C:
			s.runDue(ctx, time.Now())
		case <-configTicker.C:
			s.pollConfig(ctx, time.Now())
		}
	}
}

// pollConfig refreshes the endpoint list and scans what became due. It
// registers the probe first if that has not worked yet, so a probe that
// started while the API was unreachable catches up.
func (s *Scheduler) pollConfig(ctx context.Context, now time.Time) {
	if err := s.reporter.EnsureRegistered(ctx); err != nil {
		s.logger.Warn("failed to register with API (will retry on next config poll)", "error", err)
		if reporter.IsAuthError(err) {
			// The config fetch would be refused as well, and failed
			// attempts count toward the API's lockout.
			return
		}
	}
	if added := s.refreshConfig(ctx, now); added > 0 {
		s.logger.Info("endpoint config changed", "new", added)
	}
	s.runDue(ctx, now)
}

func (s *Scheduler) usesRemoteConfig() bool {
	return s.cfg.Probe.Mode == "connected" || s.cfg.Probe.Mode == "hosted"
}

func (s *Scheduler) localInterval() time.Duration {
	if s.cfg.Probe.Interval <= 0 {
		return defaultInterval
	}
	return s.cfg.Probe.Interval
}

func endpointKey(ep scanner.EndpointResult) string {
	return ep.Host + ":" + strconv.Itoa(ep.Port) + ":" + ep.SNI
}

// refreshConfig fetches the endpoint list from the API and replaces the
// cached list. On failure the cached list is kept. Scan state for endpoints
// that are no longer listed is dropped. It returns the number of endpoints
// the probe did not know before.
//
// A new endpoint takes the API's lastScanAt as its last scan time, so a
// restart does not rescan everything at once. Without a usable lastScanAt
// it counts as never scanned and is due at once. The API value never
// replaces a time the probe recorded itself.
func (s *Scheduler) refreshConfig(ctx context.Context, now time.Time) int {
	if s.reporter == nil {
		return 0
	}

	cfg, err := s.reporter.FetchHostedConfig(ctx, s.probeID)
	if err != nil {
		if len(s.remote) > 0 {
			s.logger.Warn("failed to fetch config from API, using cached endpoints", "error", err, "mode", s.cfg.Probe.Mode)
		} else {
			s.logger.Error("failed to fetch config from API", "error", err, "mode", s.cfg.Probe.Mode)
		}
		return 0
	}

	// Warn about an empty list on the first fetch and whenever the list
	// becomes empty, not on every poll.
	if len(cfg.Endpoints) == 0 && (!s.configLoaded || len(s.remote) > 0) {
		s.logger.Warn("API config returned empty endpoint list", "mode", s.cfg.Probe.Mode)
	}
	s.configLoaded = true

	// The same host:port:sni can appear more than once in hosted mode
	// (different users monitoring the same endpoint). The API applies one
	// result to every matching endpoint, so scan it once, on the shortest
	// interval among the duplicates, and when any of them asks for scanNow.
	// The seed is the earliest lastScanAt among them, and there is no seed
	// when any of them lacks one, so no duplicate waits longer than its own
	// interval.
	endpoints := make([]remoteEndpoint, 0, len(cfg.Endpoints))
	index := make(map[string]int, len(cfg.Endpoints))
	seeds := make(map[string]time.Time, len(cfg.Endpoints))
	unseeded := make(map[string]bool)
	for _, ep := range cfg.Endpoints {
		sni := ep.SNI
		if sni == "" {
			sni = ep.Host
		}
		res := scanner.EndpointResult{Host: ep.Host, Port: ep.Port, SNI: sni}
		key := endpointKey(res)
		interval := s.effectiveInterval(ep.Interval)

		if seed, ok := s.parseLastScanAt(ep.LastScanAt, now); ok {
			if prev, seen := seeds[key]; !seen || seed.Before(prev) {
				seeds[key] = seed
			}
		} else {
			unseeded[key] = true
		}

		if i, ok := index[key]; ok {
			if interval < endpoints[i].interval {
				endpoints[i].interval = interval
			}
			endpoints[i].scanNow = endpoints[i].scanNow || ep.ScanNow
			continue
		}
		index[key] = len(endpoints)
		endpoints = append(endpoints, remoteEndpoint{key: key, endpoint: res, interval: interval, scanNow: ep.ScanNow})
	}

	for key := range s.lastScan {
		if _, ok := index[key]; !ok {
			delete(s.lastScan, key)
		}
	}
	for key := range s.scanNowDone {
		if _, ok := index[key]; !ok {
			delete(s.scanNowDone, key)
		}
	}

	added := 0
	for _, ep := range endpoints {
		if !ep.scanNow {
			// The API has the result for the last scanNow request (or
			// there was none), so the next request triggers a scan again.
			delete(s.scanNowDone, ep.key)
		}
		if _, ok := s.lastScan[ep.key]; ok {
			continue
		}
		added++
		if seed, ok := seeds[ep.key]; ok && !unseeded[ep.key] {
			s.lastScan[ep.key] = seed
		}
	}

	s.remote = endpoints
	return added
}

// effectiveInterval turns the interval the API sent for one endpoint into
// the interval the probe scans it on.
//
//   - hosted: the API value, since KrakenKey runs the probe and the value
//     reflects the endpoint owner's plan.
//   - connected: the API value is the shortest interval the owner's plan
//     allows (the API drops results that arrive sooner), so it is a floor:
//     the local interval applies when it is slower.
//
// A missing, unparseable or non-positive value falls back to the local
// interval. Values outside 1m..24h are clamped. The top-level "interval"
// in the config response is ignored, so a probe talking to an API without
// per-endpoint intervals behaves as before.
func (s *Scheduler) effectiveInterval(raw string) time.Duration {
	local := s.localInterval()

	if raw == "" {
		s.logOnce("missing", slog.LevelDebug,
			"API config has no per-endpoint interval, using the local interval",
			"interval", local.String())
		return local
	}

	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		s.logOnce("invalid:"+raw, slog.LevelWarn,
			"ignoring invalid endpoint interval from API, using the local interval",
			"value", raw, "interval", local.String())
		return local
	}

	if clamped := min(max(d, minEndpointInterval), maxEndpointInterval); clamped != d {
		s.logOnce("clamped:"+raw, slog.LevelDebug,
			"endpoint interval from API out of range, clamping",
			"value", raw, "interval", clamped.String())
		d = clamped
	}

	if s.cfg.Probe.Mode == "connected" && local > d {
		return local
	}
	return d
}

// parseLastScanAt parses an endpoint's lastScanAt (RFC 3339). It reports
// false when the value is missing or unparseable. A time in the future
// (clock skew between probe and API) is capped at now.
func (s *Scheduler) parseLastScanAt(raw string, now time.Time) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		s.logOnce("lastScanAt:"+raw, slog.LevelWarn,
			"ignoring invalid lastScanAt from API, treating endpoint as never scanned",
			"value", raw)
		return time.Time{}, false
	}
	if t.After(now) {
		t = now
	}
	return t.UTC(), true
}

func (s *Scheduler) logOnce(key string, level slog.Level, msg string, args ...any) {
	if s.loggedOnce[key] {
		return
	}
	s.loggedOnce[key] = true
	s.logger.Log(context.Background(), level, msg, args...)
}

// isDue reports whether an endpoint should be scanned at now: it has a
// scanNow request not yet served, has never been scanned, or its interval
// (minus dueSlack) has passed since its last scan.
func (s *Scheduler) isDue(ep remoteEndpoint, now time.Time) bool {
	if ep.scanNow && !s.scanNowDone[ep.key] {
		return true
	}
	last, ok := s.lastScan[ep.key]
	if !ok {
		return true
	}
	return now.Sub(last) >= ep.interval-dueSlack
}

// dueEndpoints returns the cached endpoints that are due at now.
func (s *Scheduler) dueEndpoints(now time.Time) []remoteEndpoint {
	var due []remoteEndpoint
	for _, ep := range s.remote {
		if s.isDue(ep, now) {
			due = append(due, ep)
		}
	}
	return due
}

// nextDue returns the earliest time any cached endpoint becomes due. It
// returns the zero time when there are no endpoints.
func (s *Scheduler) nextDue(now time.Time) time.Time {
	var next time.Time
	for _, ep := range s.remote {
		at := now
		if last, ok := s.lastScan[ep.key]; ok && (!ep.scanNow || s.scanNowDone[ep.key]) {
			at = last.Add(ep.interval)
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return next
}

// runDue scans and reports the endpoints that are due at now.
func (s *Scheduler) runDue(ctx context.Context, now time.Time) {
	now = now.UTC()
	due := s.dueEndpoints(now)
	if len(due) == 0 {
		s.updateHealth(now)
		return
	}

	endpoints := make([]scanner.EndpointResult, len(due))
	requested := 0
	for i, ep := range due {
		endpoints[i] = ep.endpoint
		s.lastScan[ep.key] = now
		if ep.scanNow {
			s.scanNowDone[ep.key] = true
			requested++
		}
	}

	s.logger.Info("scan cycle starting", "time", now.Format(time.RFC3339), "due", len(due), "requested", requested, "total", len(s.remote))

	s.scanAndReport(ctx, now, endpoints)
	s.lastCycle = now
	s.updateHealth(now)
}

func (s *Scheduler) updateHealth(now time.Time) {
	if s.health == nil || s.lastCycle.IsZero() {
		return
	}
	next := s.nextDue(now)
	if next.IsZero() {
		next = now.Add(scanTick)
	}
	s.health.UpdateScanTimes(s.lastCycle, next)
}

// runCycle scans every local endpoint once (standalone mode).
func (s *Scheduler) runCycle(ctx context.Context) {
	now := time.Now().UTC()
	s.logger.Info("scan cycle starting", "time", now.Format(time.RFC3339))

	endpoints := s.resolveEndpoints()
	if len(endpoints) == 0 {
		s.logger.Warn("no endpoints to scan, skipping cycle")
		return
	}

	s.scanAndReport(ctx, now, endpoints)

	if s.health != nil {
		s.health.UpdateScanTimes(now, now.Add(s.localInterval()))
	}
}

func (s *Scheduler) scanAndReport(ctx context.Context, now time.Time, endpoints []scanner.EndpointResult) {
	results := scanner.ScanAll(ctx, endpoints, scanner.Options{
		Timeout:      s.cfg.Probe.Timeout,
		BlockPrivate: s.cfg.BlockPrivateTargets(),
	})

	for _, r := range results {
		if r.Connection.Success {
			days := 0
			key := ""
			if r.Certificate != nil {
				days = r.Certificate.DaysUntilExpiry
				key = describeKey(r.Certificate)
			}
			s.logger.Info("endpoint scanned",
				"host", r.Endpoint.Host,
				"port", r.Endpoint.Port,
				"tls", r.Connection.TLSVersion,
				"keyExchange", r.Connection.KeyExchange,
				"postQuantum", r.Connection.PostQuantum,
				"key", key,
				"daysUntilExpiry", days,
			)
		} else {
			errMsg := ""
			if r.Connection.Error != nil {
				errMsg = *r.Connection.Error
			}
			s.logger.Warn("endpoint scan failed",
				"host", r.Endpoint.Host,
				"port", r.Endpoint.Port,
				"error", errMsg,
			)
		}
	}

	if s.cfg.Probe.Mode != "standalone" && s.reporter != nil {
		report := reporter.ScanReport{
			ProbeID:   s.probeID,
			Mode:      s.cfg.Probe.Mode,
			Region:    s.cfg.Probe.Region,
			Timestamp: now,
			Results:   results,
		}

		if err := s.reporter.Report(ctx, report); err != nil {
			s.logger.Error("failed to send report", "endpoints", len(results), "error", err)
		} else {
			s.logger.Info("report sent", "endpoints", len(results))
		}
	} else {
		s.logger.Info("scan cycle complete (standalone, no API report)", "endpoints", len(results))
	}
}

// resolveEndpoints returns the local endpoints (standalone mode).
func (s *Scheduler) resolveEndpoints() []scanner.EndpointResult {
	endpoints := make([]scanner.EndpointResult, len(s.cfg.Endpoints))
	for i, ep := range s.cfg.Endpoints {
		endpoints[i] = scanner.EndpointFromConfig(ep)
	}
	return endpoints
}

// describeKey formats the leaf key for logs: "RSA 2048", "ECDSA P-256",
// "Ed25519".
func describeKey(c *scanner.CertificateResult) string {
	switch {
	case c.KeyCurve != "":
		return c.KeyType + " " + c.KeyCurve
	case c.KeyType == "RSA" && c.KeySize > 0:
		return "RSA " + strconv.Itoa(c.KeySize)
	default:
		return c.KeyType
	}
}
