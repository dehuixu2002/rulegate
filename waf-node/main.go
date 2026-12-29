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
	"time"
)

type event struct {
	Trace   string `json:"trace_id"`
	Node    string `json:"node"`
	Version string `json:"policy_version"`
	Method  string `json:"method"`
	Route   string `json:"route"`
	Verdict string `json:"verdict"`
	Micros  int64  `json:"waf_eval_us"`
	Rules   []int  `json:"rule_ids"`
}

func send(events <-chan event) {
	client := http.Client{Timeout: 2 * time.Second}
	for ev := range events {
		payload, _ := json.Marshal(ev)
		resp, err := client.Post("http://control:8000/v1/events", "application/json", bytes.NewReader(payload))
		if err != nil {
			log.Print("telemetry unavailable")
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			log.Printf("telemetry rejected (%d)", resp.StatusCode)
		}
	}
}

var validTrace = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")

func gateway(node string, e *engine, events chan<- event, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace := r.Header.Get("X-Trace-ID")
		if trace == "" {
			trace = r.Header.Get("X-Request-ID")
		}
		if !validTrace.MatchString(trace) || len(r.Header.Values("X-Trace-ID")) > 1 {
			http.Error(w, "invalid trace", 400)
			return
		}
		w.Header().Set("X-Trace-ID", trace)
		r.Header.Del("X-Corpus-Label")
		route := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		switch route {
		case "articles", "orders", "search", "profile":
		default:
			route = "other"
		}
		ev := event{Trace: trace, Node: node, Method: r.Method, Route: route, Rules: []int{}, Verdict: "error"}
		snapshot := e.current.Load()
		ev.Version = snapshot.version
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			snapshot.inspect(r, body, &ev)
		}
		select {
		case events <- ev:
		default:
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
	admin := http.NewServeMux()
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, e.current.Load().version)
	})
	if node == "canary" {
		admin.HandleFunc("POST /_/reload", func(w http.ResponseWriter, r *http.Request) {
			if err := e.load(path); err != nil {
				log.Print(err)
				http.Error(w, "policy rejected", 422)
				return
			}
			io.WriteString(w, e.current.Load().version)
		})
	}
	go serve("127.0.0.1:9090", admin)
	events := make(chan event, 1024)
	go send(events)
	dest, _ := url.Parse(target)
	serve(":8080", gateway(node, &e, events, httputil.NewSingleHostReverseProxy(dest)))
}
