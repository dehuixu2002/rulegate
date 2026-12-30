package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeliveryMatrix(t *testing.T) {
	const good = `[{"index":0,"status":200,"node":"baseline","trace_id":"a"}]`
	for _, tc := range []struct {
		name                               string
		status                             int
		body                               string
		tries, confirmed, rejected, failed int
	}{
		{"lost-ack", 0, "", 2, 1, 0, 0}, {"rate", 429, "", 2, 1, 0, 0}, {"server", 503, "", 2, 1, 0, 0},
		{"malformed", 200, "{", 2, 1, 0, 0}, {"wrong-slot", 200, strings.Replace(good, "index\":0", "index\":1", 1), 2, 1, 0, 0},
		{"unknown", 200, strings.Replace(good, "200", "299", 1), 2, 1, 0, 0},
		{"oversize", 200, good + strings.Repeat(" ", 65536), 2, 1, 0, 0},
		{"conflict", 200, strings.Replace(good, "200", "409", 1), 1, 0, 1, 0},
		{"invalid", 422, "", 1, 0, 1, 0}, {"offline", 0, "", 3, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			var stored string
			client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				raw, _ := io.ReadAll(r.Body)
				r.Body.Close()
				if attempts == 0 {
					stored = string(raw)
				} else if string(raw) != stored {
					t.Fatal("retry changed identity")
				}
				attempts++
				code, body := tc.status, tc.body
				if attempts > 1 && tc.name != "offline" {
					code, body = 200, good
				}
				if code == 0 {
					return nil, errors.New("interrupted")
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			stats := new(telemetryStats)
			deliver(context.Background(), client, "http://localhost/", []event{{Trace: "a", Node: "baseline"}}, stats)
			if attempts != tc.tries || int(stats.sentOK.Load()) != tc.confirmed || int(stats.sendRejected.Load()) != tc.rejected || int(stats.sendFailed.Load()) != tc.failed || stats.inflight.Load() != 0 {
				t.Fatal("unstable accounting")
			}
			if (tc.name == "conflict") != (stats.sendConflict.Load() == 1) {
				t.Fatal("conflict classification")
			}
		})
	}
}

func TestFullAndTail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []event
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch) > 32 {
			t.Error("bad batch")
		}
		replies := []receipt{}
		for i, e := range batch {
			replies = append(replies, receipt{Index: &i, Trace: e.Trace, Node: e.Node, Status: 200})
		}
		json.NewEncoder(w).Encode(replies)
	}))
	defer server.Close()
	events := make(chan event, 35)
	for i := range 35 {
		events <- event{Trace: fmt.Sprint(i), Node: "canary"}
	}
	close(events)
	stats := new(telemetryStats)
	send(context.Background(), events, stats, server.URL)
	if stats.sentOK.Load() != 35 || stats.batches.Load() < 2 || stats.inflight.Load() != 0 {
		t.Fatal("tail was not drained")
	}
}

func TestShapeHeaderIsolation(t *testing.T) {
	engine, _ := loadTempEngine(t, `SecAction "id:100001,phase:1,pass,nolog"`)
	r := httptest.NewRequest("GET", "/api/v1/profile", nil)
	r.Header.Set("X-Trace-ID", "opaque")
	r.Header.Set("X-RuleGate-Shape", "POST:/api/v1/articles:body")
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if len(r.Header.Values("X-RuleGate-Shape")) > 0 {
			t.Fatal("private shape forwarded")
		}
	})
	gateway("baseline", engine, make(chan event, 1), new(telemetryStats), next).ServeHTTP(httptest.NewRecorder(), r)
	if !called {
		t.Fatal("not forwarded")
	}
}

func TestAmbiguousReceipt(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate-status": `[{"index":0,"trace_id":"a","node":"baseline","status":409,"status":200}]`,
		"case-alias":       `[{"index":0,"trace_id":"a","node":"baseline","status":409,"Status":200}]`,
		"wrong-inserted":   `[{"index":0,"trace_id":"a","node":"baseline","status":200,"inserted":"yes"}]`,
		"unknown-field":    `[{"index":0,"trace_id":"a","node":"baseline","status":200,"extra":0}]`,
		"duplicate-trace":  `[{"index":0,"trace_id":"b","trace_id":"a","node":"baseline","status":200}]`,
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				r.Body.Close()
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			stats := new(telemetryStats)
			deliver(context.Background(), client, "http://localhost/", []event{{Trace: "a", Node: "baseline"}}, stats)
			if stats.sentOK.Load() != 0 || stats.sendFailed.Load() != 1 || stats.attempts.Load() != 3 {
				t.Fatalf("confirmed=%d failed=%d attempts=%d", stats.sentOK.Load(), stats.sendFailed.Load(), stats.attempts.Load())
			}
		})
	}
}

func TestShutdownWithCollector(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprintf("slow=%t", slow), func(t *testing.T) {
			requested := make(chan struct{})
			release := make(chan struct{})
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				close(requested)
				select {
				case <-release:
					io.WriteString(w, `[{"index":0,"node":"baseline","trace_id":"one","status":200}]`)
				case <-r.Context().Done():
				}
			}))
			defer collector.Close()
			events := make(chan event, 1)
			events <- event{Node: "baseline", Trace: "one"}
			stats := new(telemetryStats)
			stats.enqueued.Add(1)
			delivery, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); send(delivery, events, stats, collector.URL) }()
			select {
			case <-requested:
			case <-time.After(3 * time.Second):
				t.Fatal("no telemetry POST")
			}
			if stats.inflight.Load() != 1 {
				t.Fatal("lost active batch")
			}
			limit, expire := context.WithTimeout(t.Context(), 3*time.Second)
			defer expire()
			if slow {
				expire()
			} else {
				close(release)
			}
			ok := shutdown(limit, new(http.Server), new(http.Server), events, done, cancel)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("sender did not stop")
			}
			got := stats.snapshot("baseline", "test")
			if ok == slow || got.Inflight != 0 || got.Attempts != 1 || got.SentOK+got.SendFailed != 1 || (got.SentOK == 1) == slow {
				t.Fatalf("shutdown=%v sent=%d failed=%d attempts=%d", ok, got.SentOK, got.SendFailed, got.Attempts)
			}
		})
	}
}

func TestShutdownWaitsForHandler(t *testing.T) {
	events := make(chan event, 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	data := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		events <- event{Trace: "tail"}
	}))
	defer data.Close()
	draining := make(chan struct{})
	data.Config.RegisterOnShutdown(func() { close(draining) })
	go func() {
		resp, err := data.Client().Get(data.URL)
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	done := make(chan struct{})
	count := 0
	go func() {
		defer close(done)
		for range events {
			count++
		}
	}()
	limit, expire := context.WithTimeout(t.Context(), 3*time.Second)
	defer expire()
	go func() { <-draining; close(release) }()
	if !shutdown(limit, data.Config, new(http.Server), events, done, func() {}) || count != 1 {
		t.Fatal("shutdown did not wait for handler and tail")
	}
}

func TestCancelBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) { r.Body.Close(); return nil, errors.New("lost") })}
		stats := new(telemetryStats)
		done := make(chan struct{})
		go func() { defer close(done); deliver(ctx, client, "http://localhost/", []event{{Trace: "a"}}, stats) }()
		synctest.Wait()
		if stats.attempts.Load() != 1 || stats.inflight.Load() != 1 {
			t.Fatal("expected pending retry")
		}
		start := time.Now()
		cancel()
		<-done
		if time.Since(start) != 0 || stats.attempts.Load() != 1 || stats.sendFailed.Load() != 1 || stats.inflight.Load() != 0 {
			t.Fatal("retry escaped cancellation")
		}
	})
}

func TestBatchByteBoundary(t *testing.T) {
	const capBytes = 1 << 20
	first := event{Trace: "one", Node: "baseline"}
	size, _ := json.Marshal([]event{first})
	first.RunID = strings.Repeat("x", capBytes-len(size)-len(`,"run_id":""`))
	atLimit, _ := json.Marshal([]event{first})
	if len(atLimit) != capBytes {
		t.Fatalf("bad fixture: %d", len(atLimit))
	}
	stats := new(telemetryStats)
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if r.ContentLength > capBytes {
			t.Fatal("oversize POST")
		}
		var batch []event
		if json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch) != 1 {
			t.Fatal("expected single split item")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`[{"index":0,"node":"baseline","trace_id":"%s","status":200}]`, batch[0].Trace)))}, nil
	})}
	deliver(t.Context(), client, "http://localhost/", []event{first, {Trace: "two", Node: "baseline"}}, stats)
	first.RunID += "x"
	deliver(t.Context(), client, "http://localhost/", []event{first}, stats)
	if stats.sentOK.Load() != 2 || stats.attempts.Load() != 2 || stats.sendFailed.Load() != 1 {
		t.Fatal("split accounting")
	}
}
