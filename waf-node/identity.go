package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
)

type routeInfo struct {
	id         string
	jsonShapes map[string]string
}

var routes = map[string]routeInfo{}
var routeHash string
var instance = fmt.Sprintf("%x", randomID())

func randomID() [16]byte {
	var id [16]byte
	rand.Read(id[:])
	return id
}

func moduleIdentity(info *debug.BuildInfo) (string, error) {
	modules := map[string]string{}
	for _, dep := range info.Deps {
		if dep.Path != "github.com/corazawaf/coraza/v3" && dep.Path != "github.com/corazawaf/coraza-coreruleset/v4" {
			continue
		}
		effective := dep
		if dep.Replace != nil {
			effective = dep.Replace
		}
		if effective.Version == "" || effective.Version == "(devel)" || effective.Sum == "" {
			return "", fmt.Errorf("unverified dependency")
		}
		modules[dep.Path] = effective.Path + "@" + effective.Version + " " + effective.Sum
	}
	if len(modules) != 2 {
		return "", fmt.Errorf("missing dependency metadata")
	}
	encoded, err := json.Marshal(modules)
	return string(encoded), err
}

var modules, identityError = func() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", fmt.Errorf("build metadata unavailable")
	}
	return moduleIdentity(info)
}()
var buildHash = fmt.Sprintf("%x", sha256.Sum256([]byte(modules)))

func loadRoutes(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := routeKeys(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return err
	}
	var config struct {
		Version int
		Routes  []struct {
			ID, Method, Path string
			Fields, Media    []string
			Status           int
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF || config.Version != 1 || len(config.Routes) == 0 {
		return fmt.Errorf("invalid routes")
	}
	ids := map[string]bool{"other": true}
	paths := map[string]bool{}
	table := map[string]routeInfo{}
	for _, r := range config.Routes {
		if ids[r.ID] || paths[r.Path] || !regexp.MustCompile("^[a-z][a-z0-9_]{0,39}$").MatchString(r.ID) ||
			!regexp.MustCompile("^/api/v1/[a-z0-9_-]+$").MatchString(r.Path) ||
			!regexp.MustCompile("^(GET|POST|PUT|PATCH|DELETE)$").MatchString(r.Method) ||
			r.Status < 100 || r.Status > 599 || r.Fields == nil || r.Media == nil {
			return fmt.Errorf("ambiguous route")
		}
		seen := map[string]bool{}
		for _, field := range r.Fields {
			if seen[field] || !regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$").MatchString(field) {
				return fmt.Errorf("invalid field")
			}
			seen[field] = true
		}
		for _, media := range r.Media {
			if seen[media] || (media != "application/json" && media != "application/x-www-form-urlencoded") {
				return fmt.Errorf("invalid media")
			}
			seen[media] = true
		}
		ids[r.ID] = true
		paths[r.Path] = true
		entry := routeInfo{id: r.ID}
		if seen["application/json"] && len(r.Fields) > 0 {
			entry.jsonShapes = make(map[string]string, len(r.Fields))
			for _, field := range r.Fields {
				entry.jsonShapes[field] = r.Method + ":" + r.Path + ":" + field
			}
		}
		table[r.Method+" "+r.Path] = entry
	}
	routeHash = fmt.Sprintf("%x", sha256.Sum256(data))
	routes = table
	return nil
}

// Check exact keys before encoding/json can merge duplicates or case aliases.
func routeKeys(d *json.Decoder, depth int) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] || (depth == 0 && name != "version" && name != "routes") ||
				(depth == 2 && !regexp.MustCompile("^(id|path|method|fields|media|status)$").MatchString(name)) || (depth != 0 && depth != 2) {
				return fmt.Errorf("invalid route key")
			}
			seen[name] = true
			if err := routeKeys(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case json.Delim('['):
		if depth != 1 && depth != 3 {
			return fmt.Errorf("invalid array")
		}
		for d.More() {
			if err := routeKeys(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	}
	return err
}

var artifact string

func fingerprint() error {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	artifact = fmt.Sprintf("%x", h.Sum(nil))
	return nil
}
