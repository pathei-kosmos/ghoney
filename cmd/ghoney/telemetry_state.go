package main

import (
	"context"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// LogEntry is the bounded event shown in the dashboard
type LogEntry struct {
	Timestamp   time.Time  `json:"timestamp"`
	IP          string     `json:"ip"`
	UserAgent   string     `json:"userAgent"`
	Path        string     `json:"path"`
	AttackType  string     `json:"attackType"`
	Confidence  confidence `json:"confidence,omitempty"`
	Details     string     `json:"details"`
	RawQuery    string     `json:"rawQuery"`
	BodySnippet string     `json:"bodySnippet"`
	Method      string     `json:"method,omitempty"`
	Source      string     `json:"source,omitempty"`
	Sample      string     `json:"sample,omitempty"`
}

// app owns runtime telemetry, log buffers, and handler configuration
type app struct {
	logMutex                 sync.Mutex
	recentLogs               []LogEntry
	stdoutEvents             *eventWriter
	metricsRegistry          *prometheus.Registry
	httpRequestsTotal        *prometheus.CounterVec
	honeypotAttacksTotal     *prometheus.CounterVec
	honeypotDetectionsTotal  *prometheus.CounterVec
	stdoutEventsDroppedTotal *prometheus.CounterVec
	eventsDroppedTotal       *prometheus.CounterVec
	trustedProxies           []netip.Prefix
	gitConfigToken           string
}

// newApp initializes an isolated runtime state for one server instance
func newApp(output io.Writer, trustedProxies []netip.Prefix) (*app, error) {
	if output == nil {
		output = os.Stdout
	}
	token, err := randomToken("glpat-", 15)
	if err != nil {
		return nil, err
	}
	registry := prometheus.NewRegistry()
	instance := &app{
		metricsRegistry: registry,
		httpRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ghoney_http_requests_total",
				Help: "Total HTTP requests grouped by bounded route, method, and status.",
			},
			[]string{"route", "method", "status"},
		),
		honeypotAttacksTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ghoney_honeypot_attacks_total",
				Help: "Total detection events grouped by bounded attack type and route.",
			},
			[]string{"attack_type", "route"},
		),
		honeypotDetectionsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ghoney_honeypot_detections_total",
				Help: "Total detection events grouped by bounded attack type, route, and confidence.",
			},
			[]string{"attack_type", "route", "confidence"},
		),
		stdoutEventsDroppedTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ghoney_stdout_events_dropped_total",
				Help: "Total stdout events lost to queue saturation, shutdown, or write errors.",
			},
			[]string{"reason"},
		),
		eventsDroppedTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ghoney_events_dropped_total",
				Help: "Total dashboard events evicted from the bounded in-memory buffer.",
			},
			[]string{"confidence"},
		),
		trustedProxies: slices.Clone(trustedProxies),
		gitConfigToken: token,
	}
	registry.MustRegister(
		instance.httpRequestsTotal,
		instance.honeypotAttacksTotal,
		instance.honeypotDetectionsTotal,
		instance.eventsDroppedTotal,
		instance.stdoutEventsDroppedTotal,
	)
	instance.stdoutEvents = newEventWriter(log.New(output, "", 0), stdoutQueueCapacity, func(reason string) {
		instance.stdoutEventsDroppedTotal.WithLabelValues(reason).Inc()
	})
	return instance, nil
}

// Flush pending stdout records until the deadline
func (a *app) shutdown(ctx context.Context) {
	if a.stdoutEvents != nil {
		a.stdoutEvents.shutdown(ctx)
	}
}

// Return a newest-first copy of buffered dashboard events
func (a *app) recentLogsSnapshot() []LogEntry {
	a.logMutex.Lock()
	logsCopy := make([]LogEntry, len(a.recentLogs))
	for i, j := 0, len(a.recentLogs)-1; i < len(a.recentLogs); i, j = i+1, j-1 {
		logsCopy[i] = a.recentLogs[j]
	}
	a.logMutex.Unlock()
	return logsCopy
}
