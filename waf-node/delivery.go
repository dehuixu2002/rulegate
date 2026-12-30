package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"time"
)

type receipt struct {
	Index  *int   `json:"index"`
	Trace  string `json:"trace_id"`
	Node   string `json:"node"`
	Status int    `json:"status"`
}

// Consume the exact batch ACK schema before changing any counters. Decoding
// directly into a struct would silently accept repeated keys and case aliases.
func acknowledged(data []byte, batch []event) ([]int, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	expect := func(want json.Delim) bool {
		tok, err := d.Token()
		return err == nil && tok == want
	}
	if !expect('[') {
		return nil, false
	}
	codes := make([]int, len(batch))
	for i, ev := range batch {
		if !expect('{') {
			return nil, false
		}
		var index, trace, node, status, inserted bool
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, false
			}
			value, err := d.Token()
			if err != nil {
				return nil, false
			}
			switch key {
			case "index":
				if index || value != json.Number(strconv.Itoa(i)) {
					return nil, false
				}
				index = true
			case "trace_id":
				if trace || value != ev.Trace {
					return nil, false
				}
				trace = true
			case "node":
				if node || value != ev.Node {
					return nil, false
				}
				node = true
			case "status":
				if status {
					return nil, false
				}
				status = true
				switch value {
				case json.Number("200"):
					codes[i] = 200
				case json.Number("409"):
					codes[i] = 409
				case json.Number("422"):
					codes[i] = 422
				default:
					return nil, false
				}
			case "inserted":
				if _, ok := value.(bool); !ok || inserted {
					return nil, false
				}
				inserted = true
			default:
				return nil, false
			}
		}
		// An invalid input has no trusted identity. The collector only sends its index.
		if !expect('}') || !index || !status || trace != node || (!trace && codes[i] != 422) {
			return nil, false
		}
	}
	if !expect(']') {
		return nil, false
	}
	_, err := d.Token()
	return codes, err == io.EOF
}

func backoff(ctx context.Context, attempt int) bool {
	delay := time.Duration(10<<attempt)*time.Millisecond + time.Duration(rand.IntN(10))*time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func deliver(ctx context.Context, client *http.Client, endpoint string, batch []event, stats *telemetryStats) {
	payload, err := json.Marshal(batch)
	if err == nil && len(payload) > 1<<20 && len(batch) > 1 {
		mid := len(batch) / 2
		deliver(ctx, client, endpoint, batch[:mid], stats)
		deliver(ctx, client, endpoint, batch[mid:], stats)
		return
	}
	n := uint64(len(batch))
	if err != nil || len(payload) > 1<<20 {
		stats.sendFailed.Add(n)
		return
	}
	stats.batches.Add(1)
	stats.inflight.Store(n)
	defer stats.inflight.Store(0)
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil || (attempt > 0 && !backoff(ctx, attempt)) {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", "application/json")
		stats.attempts.Add(1)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<16)+1))
		resp.Body.Close()
		if err != nil || resp.StatusCode == 429 || resp.StatusCode >= 500 {
			continue
		}
		if resp.StatusCode != 200 {
			stats.sendRejected.Add(n)
			return
		}
		if len(data) > 1<<16 {
			continue
		}
		codes, ok := acknowledged(data, batch)
		if !ok {
			continue
		}
		for _, code := range codes {
			if code == 200 {
				stats.sentOK.Add(1)
				if attempt > 0 {
					stats.retried.Add(1)
				}
			} else {
				stats.sendRejected.Add(1)
				if code == 409 {
					stats.sendConflict.Add(1)
				}
			}
		}
		return
	}
	stats.sendFailed.Add(n)
}

func send(ctx context.Context, events <-chan event, stats *telemetryStats, endpoint string) {
	client := http.Client{Timeout: 1200 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	limit := 32
	if os.Getenv("RULEGATE_SINGLE_BATCH") == "1" {
		limit = 1
	}
	for {
		var first event
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			first = ev
		}
		batch := []event{first}
		timer := time.NewTimer(4 * time.Millisecond)
	collect:
		for len(batch) < limit {
			select {
			case <-ctx.Done():
				break collect
			case ev, ok := <-events:
				if !ok {
					break collect
				}
				batch = append(batch, ev)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		deliver(ctx, &client, endpoint, batch, stats)
	}
}
