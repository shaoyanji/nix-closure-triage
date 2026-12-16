package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func seedOfflineCache(t *testing.T, withKEV bool) string {
	t.Helper()
	dir := t.TempDir()

	// Seed KEV catalog
	kevFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "kev-sample.json"))
	if err != nil {
		t.Fatalf("read kev fixture: %v", err)
	}
	kevPath := filepath.Join(dir, "kev", "known_exploited_vulnerabilities.json")
	if err := os.MkdirAll(filepath.Dir(kevPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kevPath, kevFixture, 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed OSV query cache for curl, openssl, requests
	writeQuery := func(eco, name, ver string, ids []string) {
		h := sha256.Sum256([]byte(eco + "\x00" + name + "\x00" + ver))
		p := filepath.Join(dir, "osv", "queries", hex.EncodeToString(h[:])+".json")
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		b, _ := json.Marshal(map[string]interface{}{"vulnIds": ids})
		_ = os.WriteFile(p, b, 0o644)
	}

	if withKEV {
		writeQuery("", "curl", "8.11.0", []string{"GHSA-curl-kev1"})
	} else {
		writeQuery("", "curl", "8.11.0", nil)
	}
	writeQuery("", "openssl", "3.3.2", nil)
	writeQuery("PyPI", "requests", "2.32.3", nil)

	// Seed OSV vuln record
	vulnsRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "osv-vulns-sample.json"))
	if err != nil {
		t.Fatalf("read osv vulns fixture: %v", err)
	}
	var vulnsMap map[string]json.RawMessage
	if err := json.Unmarshal(vulnsRaw, &vulnsMap); err != nil {
		t.Fatal(err)
	}
	for id, raw := range vulnsMap {
		p := filepath.Join(dir, "osv", "vulns", id+".json")
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, raw, 0o644)
	}

	return dir
}

func TestCLI_ExitCodes(t *testing.T) {
	pathInfo := filepath.Join("..", "..", "testdata", "fixtures", "path-info-sample.json")
	allowlist := filepath.Join("..", "..", "testdata", "fixtures", "allowlist-sample.toml")

	// --help -> exit 0
	var out, errBuf bytes.Buffer
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help expected exit 0, got %d", code)
	}

	// Missing target -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{}, &out, &errBuf); code != 2 {
		t.Fatalf("missing target expected exit 2, got %d", code)
	}

	// Invalid --fail-on -> exit 2
	if code := run([]string{"--fail-on", "bogus", "--path-info-json", pathInfo}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid --fail-on expected exit 2, got %d", code)
	}

	// Offline missing cache -> exit 2
	if code := run([]string{"--offline", "--no-deriver", "--cache-dir", t.TempDir(), "--path-info-json", pathInfo}, &out, &errBuf); code != 2 {
		t.Fatalf("offline missing cache expected exit 2, got %d", code)
	}

	// Clean closure offline -> exit 0
	cleanCache := seedOfflineCache(t, false)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--offline", "--no-deriver", "--cache-dir", cleanCache, "--path-info-json", pathInfo}, &out, &errBuf); code != 0 {
		t.Fatalf("clean closure expected exit 0, got %d (stderr: %s)", code, errBuf.String())
	}

	// KEV affected offline -> exit 1
	kevCache := seedOfflineCache(t, true)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--offline", "--no-deriver", "--cache-dir", kevCache, "--path-info-json", pathInfo}, &out, &errBuf); code != 1 {
		t.Fatalf("KEV affected expected exit 1, got %d (stderr: %s)", code, errBuf.String())
	}

	// KEV allowlisted offline -> exit 0
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--offline", "--no-deriver", "--cache-dir", kevCache, "--allowlist", allowlist, "--path-info-json", pathInfo}, &out, &errBuf); code != 0 {
		t.Fatalf("KEV allowlisted expected exit 0, got %d (stderr: %s)", code, errBuf.String())
	}
}
