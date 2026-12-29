package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	crs "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

type policy struct {
	waf     coraza.WAF
	version string
}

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

func (p *policy) inspect(r *http.Request, body []byte, ev *event) {
	start := time.Now()
	tx := p.waf.NewTransaction()
	defer tx.Close()
	defer func() {
		ev.Micros = time.Since(start).Microseconds()
		for _, match := range tx.MatchedRules() {
			ev.Rules = append(ev.Rules, match.Rule().ID())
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
