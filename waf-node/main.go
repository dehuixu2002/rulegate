package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type event struct {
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
	enqueued       atomic.Uint64
	queueFull      atomic.Uint64
	sentOK         atomic.Uint64
	sendFailed     atomic.Uint64
	sendRejected   atomic.Uint64
	sendConflict   atomic.Uint64
	reloadOK       atomic.Uint64
	reloadRejected atomic.Uint64
}

type statsSnapshot struct {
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

func send(events <-chan event, stats *telemetryStats, endpoint string) {
	client := http.Client{Timeout: 2 * time.Second}
	for ev := range events {
		payload, err := json.Marshal(ev)
		if err != nil {
			stats.sendFailed.Add(1)
			log.Print("telemetry marshal failed")
			continue
		}
		resp, err := client.Post(endpoint, "application/json", bytes.NewReader(payload))
		if err != nil {
			stats.sendFailed.Add(1)
			log.Print("telemetry unavailable")
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			stats.sentOK.Add(1)
			continue
		}
		stats.sendRejected.Add(1)
		if resp.StatusCode == http.StatusConflict {
			stats.sendConflict.Add(1)
		}
		log.Printf("telemetry rejected (%d)", resp.StatusCode)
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
		r.Header.Del("X-RuleGate-Run")
		route := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		switch route {
		case "articles", "orders", "search", "profile":
		default:
			route = "other"
		}
		ev := event{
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
		default:
			stats.queueFull.Add(1)
			log.Print("telemetry queue full")
		}
		if err != nil {
			http.Error(w, "body rejected", 413)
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
				log.Print(err)
				http.Error(w, "policy rejected", 422)
				return
			}
			stats.reloadOK.Add(1)
			io.WriteString(w, e.current.Load().version)
		})
	}
	return admin
}

func serve(addr string, h http.Handler) {
	server := http.Server{Addr: addr, Handler: h, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}

func main() {
	node := os.Getenv("NODE")
	target := map[string]string{"baseline": "http://app:8000", "canary": "http://sink:8000"}[node]
	if target == "" {
		log.Fatal("set NODE to baseline or canary")
	}
	const path = "/policy/policy.conf"
	var e engine
	if err := e.load(path); err != nil {
		log.Fatal(err)
	}
	var stats telemetryStats
	go serve("127.0.0.1:9090", adminHandler(node, path, &e, &stats))
	events := make(chan event, 1024)
	go send(events, &stats, "http://control:8000/v1/events")
	dest, _ := url.Parse(target)
	serve(":8080", gateway(node, &e, events, &stats, httputil.NewSingleHostReverseProxy(dest)))
}
