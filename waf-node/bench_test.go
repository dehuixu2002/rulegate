package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func BenchmarkInspect(b *testing.B) {
	var e engine
	if err := e.load("/policy/policy.conf"); err != nil {
		b.Skip("mount lab policy")
	}
	r := httptest.NewRequest("GET", "/api/v1/profile", nil)
	b.ResetTimer()
	for b.Loop() {
		e.current.Load().inspect(r, nil, &event{})
	}
}
func BenchmarkEncodeBatch(b *testing.B) {
	batch := make([]event, 32)
	for i := range batch {
		batch[i] = event{Trace: "opaque", Node: "canary"}
	}
	for _, twice := range []bool{false, true} {
		name := "single"
		if twice {
			name = "double"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if twice {
					json.Marshal(batch)
				}
				json.Marshal(batch)
			}
		})
	}
}

type fakeTransport struct{}

func (fakeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`[{"index":0,"trace_id":"opaque","node":"canary","status":200}]`))}, nil
}
func BenchmarkDeliver(b *testing.B) {
	client := &http.Client{Transport: fakeTransport{}}
	batch := []event{{Trace: "opaque", Node: "canary"}}
	stats := new(telemetryStats)
	for b.Loop() {
		deliver(context.Background(), client, "http://localhost/", batch, stats)
	}
}
