package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func loadTempEngine(t *testing.T, rule string) (*engine, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.conf")
	if err := os.WriteFile(path, []byte(rule), 0600); err != nil {
		t.Fatal(err)
	}
	var e engine
	if err := e.load(path); err != nil {
		t.Fatal(err)
	}
	return &e, path
}

func writePolicyAtomic(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestTelemetryDelivery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []event
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
		}
		receipts := []receipt{}
		for i, ev := range batch {
			code := map[string]int{"ok": 200, "conflict": 409, "invalid": 422}[ev.Trace]
			receipts = append(receipts, receipt{Index: &i, Trace: ev.Trace, Node: ev.Node, Status: code})
		}
		json.NewEncoder(w).Encode(receipts)
	}))
	defer server.Close()
	var stats telemetryStats
	deliver := func(traces ...string) {
		events := make(chan event, len(traces))
		for _, trace := range traces {
			events <- event{Trace: trace}
		}
		close(events)
		send(context.Background(), events, &stats, server.URL)
	}
	deliver("ok", "conflict", "invalid")
	server.Close()
	deliver("unavailable")
	got := stats.snapshot("canary", "test")
	if got.SentOK != 1 || got.SendRejected != 2 || got.SendConflict != 1 || got.SendFailed != 1 {
		t.Fatalf("unexpected delivery counters: %+v", got)
	}
}

func TestReloadAndBody(t *testing.T) {
	e, path := loadTempEngine(t, `SecRule REQUEST_HEADERS:X-RuleGate-Demo "@streq block" "id:100002,phase:1,deny,status:403,log"`)
	before := e.current.Load()
	if err := os.WriteFile(path, []byte("NotAValidDirective abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if e.load(path) == nil || e.current.Load() != before {
		t.Fatal("bad policy replaced active snapshot")
	}
	events := make(chan event, 2)
	var stats telemetryStats
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	})
	h := gateway("canary", e, events, &stats, next)
	for _, block := range []bool{true, false} {
		req := httptest.NewRequest("POST", "/api/v1/orders", strings.NewReader("{}"))
		req.Host = "lab.example"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "RuleGate/1")
		req.Header.Set("X-Trace-ID", "test")
		if block {
			req.Header.Set("X-RuleGate-Demo", "block")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		ev := <-events
		if block && (w.Code != 403 || ev.Verdict != "block") {
			t.Fatalf("missing block: %+v", ev)
		}
		if !block && (w.Body.String() != "{}" || ev.Verdict != "allow") {
			t.Fatalf("body not forwarded: %+v", ev)
		}
	}
}

func TestPL1VsPL2(t *testing.T) {
	pl1, _ := loadTempEngine(t, `SecAction "id:100001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.detection_paranoia_level=1"`)
	pl2, _ := loadTempEngine(t, `SecAction "id:100001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=2,setvar:tx.detection_paranoia_level=2"`)
	var s1, s2 telemetryStats
	e1, e2 := make(chan event, 1), make(chan event, 1)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })

	// Two double-encoded query params trigger CRS PL2 rule 920230 (WARNING=3 each => score 6 >= 5).
	makeReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/api/v1/search?a=%2520&b=%2520", nil)
		req.Host = "lab.example"
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "RuleGate/1")
		req.Header.Set("X-Trace-ID", "pl-check")
		return req
	}

	w1 := httptest.NewRecorder()
	gateway("baseline", pl1, e1, &s1, ok).ServeHTTP(w1, makeReq())
	ev1 := <-e1

	w2 := httptest.NewRecorder()
	gateway("canary", pl2, e2, &s2, ok).ServeHTTP(w2, makeReq())
	ev2 := <-e2

	if ev1.Verdict != "allow" || slices.Contains(ev1.Rules, 920230) {
		t.Fatalf("PL1 unexpectedly blocked or hit 920230: verdict=%s rules=%v", ev1.Verdict, ev1.Rules)
	}
	if ev2.Verdict != "block" || !slices.Contains(ev2.Rules, 920230) || !slices.Contains(ev2.Rules, 949110) {
		t.Fatalf("PL2 failed to block via CRS 920230/949110: verdict=%s rules=%v", ev2.Verdict, ev2.Rules)
	}
	if ev2.AnomalyScore == nil || *ev2.AnomalyScore < 5 {
		t.Fatalf("expected PL2 inbound anomaly score >= 5, got %v", ev2.AnomalyScore)
	}
	// Ensure redacted metadata contains no query string payload.
	encoded, err := json.Marshal(ev2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "%2520") {
		t.Fatalf("telemetry leaked query payload: %s", encoded)
	}
}

func TestHeadersBodyLimitsAndRedaction(t *testing.T) {
	e, _ := loadTempEngine(t, `SecAction "id:100001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.detection_paranoia_level=1"`)
	events := make(chan event, 4)
	var stats telemetryStats
	var seenHost, seenLabel, seenRun, seenBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenLabel = r.Header.Get("X-Corpus-Label")
		seenRun = r.Header.Get("X-RuleGate-Run")
		b, _ := io.ReadAll(r.Body)
		seenBody = string(b)
		w.WriteHeader(200)
	})
	h := gateway("baseline", e, events, &stats, next)

	req := httptest.NewRequest("POST", "/api/v1/orders?secret=should-not-appear", strings.NewReader(`{"note":"private-body"}`))
	req.Host = "lab.example"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "RuleGate/1")
	req.Header.Set("Cookie", "session=super-secret-cookie")
	req.Header.Set("X-Trace-ID", "hdr-check")
	req.Header.Set("X-Corpus-Label", "benign")
	req.Header.Set("X-RuleGate-Run", "run_123")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	ev := <-events
	if w.Code != 200 || seenHost != "lab.example" || seenLabel != "" || seenRun != "" || seenBody != `{"note":"private-body"}` {
		t.Fatalf("unexpected forwarding: code=%d host=%q label=%q run=%q body=%q", w.Code, seenHost, seenLabel, seenRun, seenBody)
	}
	if ev.RunID != "run_123" || len(ev.RuleMeta) == 0 {
		t.Fatalf("missing run_id or rule_meta: run=%q meta=%d", ev.RunID, len(ev.RuleMeta))
	}
	raw, _ := json.Marshal(ev)
	for _, secret := range []string{"private-body", "super-secret-cookie", "should-not-appear"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("event leaked %q: %s", secret, raw)
		}
	}

	// Duplicate X-Trace-ID => 400.
	dup := httptest.NewRequest("GET", "/api/v1/profile", nil)
	dup.Header.Add("X-Trace-ID", "a")
	dup.Header.Add("X-Trace-ID", "b")
	wd := httptest.NewRecorder()
	h.ServeHTTP(wd, dup)
	if wd.Code != 400 {
		t.Fatalf("expected 400 for duplicate X-Trace-ID, got %d", wd.Code)
	}

	// >1 MiB body => 413 and verdict=error.
	big := httptest.NewRequest("POST", "/api/v1/orders", strings.NewReader(strings.Repeat("x", (1<<20)+1)))
	big.Header.Set("X-Trace-ID", "too-big")
	wb := httptest.NewRecorder()
	h.ServeHTTP(wb, big)
	evBig := <-events
	if wb.Code != 413 || evBig.Verdict != "error" {
		t.Fatalf("expected 413/error for oversized body, got %d/%s", wb.Code, evBig.Verdict)
	}
}

func TestConcurrentReloadAndStats(t *testing.T) {
	v1 := `SecRule REQUEST_HEADERS:X-RuleGate-Demo "@streq v1" "id:100002,phase:1,deny,status:403,log"`
	v2 := `SecRule REQUEST_HEADERS:X-RuleGate-Demo "@streq v2" "id:100002,phase:1,deny,status:403,log"`
	e, path := loadTempEngine(t, v1)
	ver1 := e.current.Load().version
	var stats telemetryStats
	admin := adminHandler("canary", path, e, &stats)
	events := make(chan event, 2) // Intentionally tiny to trigger queue_full under burst.
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := gateway("canary", e, events, &stats, ok)

	// Invalid reload increments policy_reload_rejected and preserves ver1.
	writePolicyAtomic(t, path, "BadDirective xyz")
	rwBad := httptest.NewRecorder()
	admin.ServeHTTP(rwBad, httptest.NewRequest("POST", "/_/reload", nil))
	if rwBad.Code != 422 || e.current.Load().version != ver1 {
		t.Fatalf("invalid reload did not return 422 and keep version: code=%d", rwBad.Code)
	}

	writePolicyAtomic(t, path, v2)
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 8 {
				req := httptest.NewRequest("GET", "/api/v1/profile", nil)
				req.Host = "lab.example"
				req.Header.Set("X-Trace-ID", fmt.Sprintf("g%d-%d", id, i))
				req.Header.Set("X-RuleGate-Demo", "v2")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 && w.Code != 403 {
					errs <- fmt.Errorf("unexpected status %d", w.Code)
				}
			}
		}(g)
	}
	rwOK := httptest.NewRecorder()
	admin.ServeHTTP(rwOK, httptest.NewRequest("POST", "/_/reload", nil))
	if rwOK.Code != 200 || e.current.Load().version == ver1 {
		t.Fatalf("valid reload failed: code=%d", rwOK.Code)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	sw := httptest.NewRecorder()
	admin.ServeHTTP(sw, httptest.NewRequest("GET", "/stats", nil))
	var snap statsSnapshot
	if err := json.Unmarshal(sw.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.PolicyReloadOK != 1 || snap.PolicyReloadRejected != 1 || snap.QueueFull == 0 {
		t.Fatalf("unexpected stats snapshot: %+v", snap)
	}
}

func TestConfiguredShape(t *testing.T) {
	old, hash := routes, routeHash
	t.Cleanup(func() { routes, routeHash = old, hash })
	path := filepath.Join(t.TempDir(), "routes.json")
	raw := `{"version":1,"routes":[
		{"id":"notes","method":"PATCH","path":"/api/v1/notes","media":["application/json"],"fields":["text","summary"],"status":200},
		{"id":"form","method":"PATCH","path":"/api/v1/form","media":["application/x-www-form-urlencoded"],"fields":["text"],"status":200}
	]}`
	configure := func(config string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		if err := loadRoutes(path); err != nil {
			t.Fatal(err)
		}
	}
	configure(raw)
	base := "/api/v1/notes"
	good := `{"text":"ok"}`
	for _, tc := range []struct{ method, path, body, want string }{
		{"PATCH", base, good, "PATCH:/api/v1/notes:text"},
		{"PATCH", base, `{"summary":"ok"}`, "PATCH:/api/v1/notes:summary"},
		{"POST", base, good, "other"},
		{"PATCH", base + "?", good, "other"},
		{"PATCH", "/api/v1/%6eotes", good, "other"},
		{"PATCH", "/api/v1/form", good, "other"},
		{"PATCH", base, `{"unknown":"ok"}`, "other"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Content-Type", "application/json")
		if got := requestShape(r, []byte(tc.body)); got != tc.want {
			t.Errorf("shape %q, want %q", got, tc.want)
		}
	}
	configure(strings.Replace(raw, `"text","summary"`, `"detail"`, 1))
	r := httptest.NewRequest("PATCH", base, nil)
	r.Header.Set("Content-Type", "application/json")
	if requestShape(r, []byte(good)) != "other" || requestShape(r, []byte(`{"detail":"ok"}`)) != "PATCH:/api/v1/notes:detail" {
		t.Error("field change did not follow config")
	}

	// A policy can consume the token without a route-specific Go branch.
	e, _ := loadTempEngine(t, `SecRule TX:rulegate_shape "@streq PATCH:/api/v1/notes:detail" "id:100090,phase:1,deny,status:403,nolog"`)
	r.Header.Set("X-RuleGate-Shape", "PATCH:/api/v1/notes:detail")
	for _, tc := range []struct {
		body  string
		match bool
	}{
		{good, false}, {`{"detail":"ok"}`, true}, {good, false},
	} {
		var ev event
		e.current.Load().inspect(r, []byte(tc.body), &ev)
		if slices.Contains(ev.Rules, 100090) != tc.match {
			t.Fatal("transaction shape missing, spoofed or reused")
		}
	}
}

func TestStrictShape(t *testing.T) {
	old, hash := routes, routeHash
	t.Cleanup(func() { routes, routeHash = old, hash })
	path := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"routes":[{"id":"articles","method":"POST","path":"/api/v1/articles","media":["application/json"],"fields":["body"],"status":200}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := loadRoutes(path); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/v1/articles", nil)
	r.Header.Set("Content-Type", "application/json")
	shape := func(body string) string { return requestShape(r, []byte(body)) }
	const good = `{"body":"ok"}`
	if shape(good) != "POST:/api/v1/articles:body" {
		t.Fatal("valid shape rejected")
	}
	for _, s := range []string{`{"body":1}`, `{"body":{}}`, `{"body":"ok","body":"ok"}`, good + "{}", `{"body":"ok","title":""}`, `{"body":"ok"`} {
		if shape(s) != "other" {
			t.Fatal("ambiguous shape accepted")
		}
	}
	r.URL.RawQuery = "q=x"
	if shape(good) != "other" {
		t.Fatal("query accepted")
	}
	r.URL.RawQuery = ""
	r.Header.Add("Content-Type", "application/json")
	if shape(good) != "other" {
		t.Fatal("duplicate type accepted")
	}
}

func TestRouteKeysAndDependencyIdentity(t *testing.T) {
	for _, raw := range []string{`{"routes":[],"routes":[]}`, `{"Version":1}`, `{"routes":[{"id":"a","id":"b"}]}`} {
		if routeKeys(json.NewDecoder(strings.NewReader(raw)), 0) == nil {
			t.Fatal("invalid key accepted")
		}
	}
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/corazawaf/coraza/v3", Version: "v3.0.0", Sum: "h1:test"},
		{Path: "github.com/corazawaf/coraza-coreruleset/v4", Version: "v4.0.0", Sum: "h1:test"},
	}}
	old, err := moduleIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	info.Deps[0].Version = "v3.0.1"
	next, err := moduleIdentity(info)
	if err != nil || old == next {
		t.Fatal("dependency drift was missed")
	}
	info.Deps[0].Replace = &debug.Module{Path: "local"}
	if _, err := moduleIdentity(info); err == nil {
		t.Fatal("unverified replacement")
	}
}

func TestMalformedReceiptRetriesSameBatch(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []event
		if json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch) != 1 || batch[0].Trace != "opaque" {
			t.Error("batch changed")
		}
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 2:
			io.WriteString(w, `[{"index":0,"node":"canary","trace_id":"wrong","status":200}]`)
		default:
			io.WriteString(w, `[{"index":0,"node":"canary","trace_id":"opaque","status":200,"inserted":false}]`)
		}
	}))
	defer server.Close()
	stats := &telemetryStats{}
	deliver(context.Background(), server.Client(), server.URL, []event{{Trace: "opaque", Node: "canary"}}, stats)
	if attempts.Load() != 3 || stats.retried.Load() != 1 || stats.sentOK.Load() != 1 || stats.sendFailed.Load() != 0 {
		t.Fatal("retry accounting")
	}
}
