package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Hold all handlers in a wave until all eight connections are in use.
// No sleeps or assumptions about the order in which responses are served.
func TestUpstreamReuse(t *testing.T) {
	const width, waves = 8, 25
	arrived := make(chan struct{}, width)
	release := make(chan struct{})
	var requests, opened atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost {
			t.Error("upstream request changed")
			return
		}
		arrived <- struct{}{}
		select {
		case <-release:
			w.Write(body)
		case <-r.Context().Done():
		}
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	defer close(release)
	dest, _ := url.Parse(server.URL)
	proxy, closeIdle := newUpstreamProxy(dest, []byte("max 100000"))
	defer closeIdle()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	for i := range waves {
		var wg sync.WaitGroup
		for j := range width {
			wg.Go(func() {
				want := fmt.Sprintf("request-%d-%d", i, j)
				w := httptest.NewRecorder()
				proxy.ServeHTTP(w, httptest.NewRequest("POST", "/echo", strings.NewReader(want)))
				if w.Code != 200 || w.Body.String() != want {
					t.Error("wrong response")
				}
			})
		}
		for range width {
			select {
			case <-arrived:
			case <-timeout.C:
				t.Fatal("upstream did not receive the wave")
			}
		}
		for range width {
			release <- struct{}{}
		}
		wg.Wait()
	}
	t.Logf("requests=%d connections=%d", requests.Load(), opened.Load())
	if requests.Load() != waves*width || opened.Load() != width {
		t.Fatal("unexpected request count or connection churn")
	}
}

func TestProxyCopy(t *testing.T) {
	dest, _ := url.Parse("http://localhost")
	proxy, closeIdle := newUpstreamProxy(dest, []byte("max 100000"))
	defer closeIdle()
	for _, n := range []int{0, 1, 32768, 65537, 7} {
		body := bytes.Repeat([]byte("a"), n)
		proxy.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 201, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(n)}, nil
		})
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 201 || !bytes.Equal(body, w.Body.Bytes()) {
			t.Fatalf("bad copy of %d bytes", n)
		}
	}
}

func TestUpstreamLostResponse(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Drop the response after reading the entire POST on a reused socket.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer server.Close()
	dest, _ := url.Parse(server.URL)
	proxy, closeIdle := newUpstreamProxy(dest, []byte("max 100000"))
	defer closeIdle()
	proxy.ErrorLog = log.New(io.Discard, "", 0)
	for _, want := range []int{http.StatusNoContent, http.StatusBadGateway} {
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader("test")))
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
	}
	if requests.Load() != 2 {
		t.Fatal("ambiguous POST replayed")
	}
}

func TestUpstreamLimit(t *testing.T) {
	dest, _ := url.Parse("http://localhost")
	defaults := http.DefaultTransport.(*http.Transport)
	for _, tc := range []struct {
		cpuMax string
		expand bool
	}{
		{"max 100000\n", true}, {"max 20000", true},
		{"100000 100000", false}, {"20000 20000", false}, {"200000 100000", false},
		{"", false}, {"max", false}, {"max 0", false}, {"max invalid", false}, {"max 100000 extra", false},
	} {
		proxy, release := newUpstreamProxy(dest, []byte(tc.cpuMax))
		idle, timeout := defaults.MaxIdleConnsPerHost, defaults.IdleConnTimeout
		if tc.expand {
			idle, timeout = 8, 3*time.Second
		}
		tr := proxy.Transport.(*http.Transport)
		if tr == defaults || tr.MaxIdleConnsPerHost != idle || tr.IdleConnTimeout != timeout {
			t.Errorf("unexpected pool for cpu.max %q", tc.cpuMax)
		}
		release()
	}
}
