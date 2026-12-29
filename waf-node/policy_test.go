package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestReloadAndBody(t *testing.T) {
	path := t.TempDir() + "/policy.conf"
	var e engine
	load := func(rule string) error {
		if err := os.WriteFile(path, []byte(rule), 0600); err != nil {
			t.Fatal(err)
		}
		return e.load(path)
	}
	if err := load("SecRule REQUEST_HEADERS:X-RuleGate-Demo \"@streq block\" \"id:100002,phase:1,deny,status:403,log\""); err != nil {
		t.Fatal(err)
	}
	before := e.current.Load()
	if load("NotAValidDirective abc") == nil || e.current.Load() != before {
		t.Fatal("bad policy replaced active snapshot")
	}
	events := make(chan event, 2)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	})
	h := gateway("canary", &e, events, next)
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
