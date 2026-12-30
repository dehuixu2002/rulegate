package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

type event struct {
	Artifact     string     `json:"artifact_digest,omitempty"`
	Instance     string     `json:"instance,omitempty"`
	Truncated    bool       `json:"truncated,omitempty"`
	Build        string     `json:"build_sha256,omitempty"`
	Routes       string     `json:"routes_sha256,omitempty"`
	Trace        string     `json:"trace_id"`
	Node         string     `json:"node"`
	Version      string     `json:"policy_version"`
	Method       string     `json:"method"`
	Route        string     `json:"route"`
	Verdict      string     `json:"verdict"`
	Micros       int64      `json:"waf_eval_us"`
	Rules        []int      `json:"rule_ids"`
	RunID        string     `json:"run_id,omitempty"`
	AnomalyScore *int       `json:"inbound_anomaly_score,omitempty"`
	RuleMeta     []ruleMeta `json:"rule_meta,omitempty"`
}

type telemetryStats struct {
	batches, attempts, retried, inflight, high atomic.Uint64
	enqueued                                   atomic.Uint64
	queueFull                                  atomic.Uint64
	sentOK                                     atomic.Uint64
	sendFailed                                 atomic.Uint64
	sendRejected                               atomic.Uint64
	sendConflict                               atomic.Uint64
	reloadOK                                   atomic.Uint64
	reloadRejected                             atomic.Uint64
}

type statsSnapshot struct {
	Artifact             string `json:"artifact_digest"`
	High                 uint64 `json:"queue_high"`
	Inflight             uint64 `json:"inflight"`
	Retried              uint64 `json:"retried"`
	Attempts             uint64 `json:"attempts"`
	Batches              uint64 `json:"batches"`
	Modules              string `json:"modules"`
	Routes               string `json:"routes_sha256"`
	Build                string `json:"build_sha256"`
	Instance             string `json:"instance"`
	Node                 string `json:"node"`
	PolicyVersion        string `json:"policy_version"`
	Enqueued             uint64 `json:"enqueued"`
	QueueFull            uint64 `json:"queue_full"`
	SentOK               uint64 `json:"sent_ok"`
	SendFailed           uint64 `json:"send_failed"`
	SendRejected         uint64 `json:"send_rejected"`
	SendConflict         uint64 `json:"send_conflict"`
	PolicyReloadOK       uint64 `json:"policy_reload_ok"`
	PolicyReloadRejected uint64 `json:"policy_reload_rejected"`
}

func (s *telemetryStats) snapshot(node, version string) statsSnapshot {
	return statsSnapshot{
		High:     s.high.Load(),
		Inflight: s.inflight.Load(),
		Retried:  s.retried.Load(),
		Attempts: s.attempts.Load(),
		Batches:  s.batches.Load(),
		Modules:  modules,
		Routes:   routeHash,
		Build:    buildHash, Artifact: artifact,
		Instance:             instance,
		Node:                 node,
		PolicyVersion:        version,
		Enqueued:             s.enqueued.Load(),
		QueueFull:            s.queueFull.Load(),
		SentOK:               s.sentOK.Load(),
		SendFailed:           s.sendFailed.Load(),
		SendRejected:         s.sendRejected.Load(),
		SendConflict:         s.sendConflict.Load(),
		PolicyReloadOK:       s.reloadOK.Load(),
		PolicyReloadRejected: s.reloadRejected.Load(),
	}
}

var validTrace = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")

func gateway(node string, e *engine, events chan<- event, stats *telemetryStats, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace := r.Header.Get("X-Trace-ID")
		if trace == "" {
			trace = r.Header.Get("X-Request-ID")
		}
		if !validTrace.MatchString(trace) || len(r.Header.Values("X-Trace-ID")) > 1 {
			http.Error(w, "invalid trace", 400)
			return
		}
		runID := r.Header.Get("X-RuleGate-Run")
		if len(r.Header.Values("X-RuleGate-Run")) > 1 || (runID != "" && !validTrace.MatchString(runID)) {
			http.Error(w, "invalid run id", 400)
			return
		}
		w.Header().Set("X-Trace-ID", trace)
		r.Header.Del("X-Corpus-Label")
		r.Header.Del("X-RuleGate-Shape")
		r.Header.Del("X-RuleGate-Run")
		route := routes[r.Method+" "+r.URL.EscapedPath()].id
		if route == "" {
			route = "other"
		}
		ev := event{
			Routes: routeHash, Build: buildHash, Artifact: artifact, Instance: instance,
			Trace:   trace,
			Node:    node,
			Method:  r.Method,
			Route:   route,
			Rules:   []int{},
			Verdict: "error",
			RunID:   runID,
		}
		snapshot := e.current.Load()
		ev.Version = snapshot.version
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			snapshot.inspect(r, body, &ev)
		}
		select {
		case events <- ev:
			stats.enqueued.Add(1)
			depth := uint64(len(events))
			for high := stats.high.Load(); depth > high; high = stats.high.Load() {
				if stats.high.CompareAndSwap(high, depth) {
					break
				}
			}
		default:
			stats.queueFull.Add(1)
			log.Print("telemetry queue full")
		}
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "body rejected", 413)
			} else {
				http.Error(w, "body interrupted", 400)
			}
			return
		}
		switch ev.Verdict {
		case "block":
			http.Error(w, "blocked", 403)
		case "allow":
			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
		default:
			http.Error(w, "inspection failed", 500)
		}
	})
}

func adminHandler(node, path string, e *engine, stats *telemetryStats) http.Handler {
	admin := http.NewServeMux()
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, e.current.Load().version)
	})
	admin.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(stats.snapshot(node, e.current.Load().version))
	})
	if node == "canary" {
		admin.HandleFunc("POST /_/reload", func(w http.ResponseWriter, r *http.Request) {
			if err := e.load(path); err != nil {
				stats.reloadRejected.Add(1)
				log.Print("policy rejected")
				http.Error(w, "policy rejected", 422)
				return
			}
			stats.reloadOK.Add(1)
			io.WriteString(w, e.current.Load().version)
		})
	}
	return admin
}

func newUpstreamProxy(dest *url.URL, cpuMax []byte) (*httputil.ReverseProxy, func()) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// A larger idle pool increased tail latency under the lab's CPU quota.
	// Keep the default transport settings if the local quota is unknown.
	if fields := bytes.Fields(cpuMax); len(fields) == 2 && string(fields[0]) == "max" {
		if period, err := strconv.ParseUint(string(fields[1]), 10, 64); err == nil && period > 0 {
			transport.MaxIdleConnsPerHost = 8
			transport.IdleConnTimeout = 3 * time.Second
		}
	}
	proxy := httputil.NewSingleHostReverseProxy(dest)
	proxy.Transport = transport
	return proxy, transport.CloseIdleConnections
}

func main() {
	node := os.Getenv("NODE")
	target := map[string]string{"baseline": "http://app:8000", "canary": "http://sink:8000"}[node]
	if target == "" {
		log.Fatal("set NODE to baseline or canary")
	}
	if fingerprint() != nil || identityError != nil || loadRoutes("/config/routes.json") != nil {
		log.Fatal("invalid build or routes")
	}
	const path = "/policy/policy.conf"
	var e engine
	if err := e.load(path); err != nil {
		log.Fatal("initial policy rejected")
	}
	var stats telemetryStats
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	events := make(chan event, 1024)
	// Keep telemetry alive after SIGTERM until all producers have exited.
	deliveryCtx, stopDelivery := context.WithCancel(context.Background())
	defer stopDelivery()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		send(deliveryCtx, events, &stats, "http://control:8000/v1/events/batch")
	}()
	dest, _ := url.Parse(target)
	cpuMax, err := os.ReadFile("/sys/fs/cgroup/cpu.max")
	if err != nil {
		cpuMax = nil
	}
	proxy, closeIdle := newUpstreamProxy(dest, cpuMax)
	data := &http.Server{Addr: ":8080", Handler: gateway(node, &e, events, &stats, proxy), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	admin := &http.Server{Addr: "127.0.0.1:9090", Handler: adminHandler(node, path, &e, &stats), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	failed := make(chan error, 2)
	for _, server := range []*http.Server{data, admin} {
		go func() { failed <- server.ListenAndServe() }()
	}
	bad := false
	select {
	case <-ctx.Done():
	case <-failed:
		bad = true
		log.Print("listener failed")
	}
	deadline, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	drainedOK := shutdown(deadline, data, admin, events, drained, stopDelivery)
	closeIdle()
	queued, delivered := stats.enqueued.Load(), stats.sentOK.Load()
	log.Printf("shutdown enqueued=%d delivered=%d undelivered=%d queue_full=%d", queued, delivered, queued-delivered, stats.queueFull.Load())
	if bad || !drainedOK || delivered != queued || stats.queueFull.Load() != 0 {
		os.Exit(2)
	}
}

// Only close the producer channel after Shutdown has waited for all handlers.
// On expiry cancel the in-flight POST and any retry delay. A forced close
// does not guarantee that an existing handler has stopped using the channel.
func shutdown(ctx context.Context, data, admin *http.Server, events chan event, drained <-chan struct{}, stopDelivery context.CancelFunc) bool {
	defer stopDelivery()
	ok := data.Shutdown(ctx) == nil
	if ok {
		close(events)
		select {
		case <-drained:
		case <-ctx.Done():
			ok = false
		}
	} else {
		data.Close()
	}
	if !ok {
		stopDelivery()
	}
	if admin.Shutdown(ctx) != nil {
		admin.Close()
		ok = false
	}
	return ok && ctx.Err() == nil
}
