package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	crs "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const (
	maxRuleMetaEntries = 512
	maxRuleTags        = 16
)

// Matches control-plane/api.py SAFE_TAG_RE so only static taxonomy tags leave the WAF node.
var safeTagRe = regexp.MustCompile(`^(?:paranoia-level/[1-4]|attack-[a-z0-9-]+|OWASP_CRS(?:/[A-Z0-9_-]+)?|capec/[0-9/]+)$`)

type ruleMeta struct {
	ID       int      `json:"id"`
	Phase    int      `json:"phase"`
	Severity int      `json:"severity"`
	Tags     []string `json:"tags"`
}

type policy struct {
	waf     coraza.WAF
	version string
}

// engine swaps compiled policy snapshots atomically.
// coraza.WAF exposes no Close method (only types.Transaction implements io.Closer),
// so retired *policy instances are reclaimed by Go's GC once all in-flight
// transactions holding that snapshot pointer finish and call tx.Close().
type engine struct {
	current atomic.Pointer[policy]
	reload  sync.Mutex
}

func (e *engine) load(path string) error {
	e.reload.Lock()
	defer e.reload.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("empty policy")
	}
	directives := "Include @coraza.conf-recommended\nSecRuleEngine On\n" +
		"SecRequestBodyAccess On\nSecAuditEngine Off\nInclude @crs-setup.conf.example\n" +
		string(raw) + "\nInclude @owasp_crs/*.conf\n"
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(directives))
	if err != nil {
		return err
	}
	version := fmt.Sprintf("%x", sha256.Sum256([]byte("coraza-3.9.0/crs-4.25.0\n"+directives)))
	e.current.Store(&policy{waf, version})
	return nil
}

func filterSafeTags(tags []string) []string {
	out := make([]string, 0, min(len(tags), maxRuleTags))
	for _, tag := range tags {
		if safeTagRe.MatchString(tag) {
			out = append(out, tag)
			if len(out) >= maxRuleTags {
				break
			}
		}
	}
	return out
}

func readInboundAnomalyScore(tx any) *int {
	ts, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil
	}
	vals := ts.Variables().TX().Get("blocking_inbound_anomaly_score")
	if len(vals) == 0 {
		return nil
	}
	score, err := strconv.Atoi(vals[0])
	if err != nil || score < 0 {
		return nil
	}
	return &score
}

func (p *policy) inspect(r *http.Request, body []byte, ev *event) {
	start := time.Now()
	tx := p.waf.NewTransaction()
	defer tx.Close()
	defer func() {
		ev.Micros = time.Since(start).Microseconds()
		ev.AnomalyScore = readInboundAnomalyScore(tx)
		// Never copy Message(), Data(), URI(), MatchedDatas(), AuditLog(), or Raw() into telemetry.
		for _, match := range tx.MatchedRules() {
			rMeta := match.Rule()
			id := rMeta.ID()
			ev.Rules = append(ev.Rules, id)
			if len(ev.RuleMeta) < maxRuleMetaEntries {
				phase := int(rMeta.Phase())
				if phase < 0 || phase > 5 {
					phase = 0
				}
				sev := rMeta.Severity().Int()
				if sev < 0 || sev > 7 {
					sev = 0
				}
				ev.RuleMeta = append(ev.RuleMeta, ruleMeta{
					ID:       id,
					Phase:    phase,
					Severity: sev,
					Tags:     filterSafeTags(rMeta.Tags()),
				})
			}
		}
	}()
	ev.Version = p.version
	ev.Verdict = "error"
	ip, port, _ := net.SplitHostPort(r.RemoteAddr)
	var remotePort int
	fmt.Sscan(port, &remotePort)
	tx.ProcessConnection(ip, remotePort, "127.0.0.1", 8080)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	tx.SetServerName(host)
	tx.AddRequestHeader("Host", r.Host)
	for key, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(key, v)
		}
	}
	if tx.ProcessRequestHeaders() != nil {
		ev.Verdict = "block"
		return
	}
	if len(body) > 0 {
		stop, n, err := tx.WriteRequestBody(body)
		if err != nil {
			return
		}
		if stop != nil {
			ev.Verdict = "block"
			return
		}
		if n != len(body) {
			return
		}
	}
	stop, err := tx.ProcessRequestBody()
	if err != nil {
		return
	}
	ev.Verdict = "allow"
	if stop != nil {
		ev.Verdict = "block"
	}
}
