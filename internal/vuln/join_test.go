package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
)

func loadFixtureClosure(t *testing.T) *inventory.Closure {
	t.Helper()
	piData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "path-info-sample.json"))
	if err != nil {
		t.Fatalf("read path-info fixture: %v", err)
	}
	drvData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "drv-sample.json"))
	if err != nil {
		t.Fatalf("read drv fixture: %v", err)
	}
	entries, err := inventory.ParsePathInfoJSON(piData)
	if err != nil {
		t.Fatalf("parse path-info: %v", err)
	}
	// Add a second output for openssl (e.g. -dev) to verify transitive/multi-output deduplication.
	entries = append(entries, inventory.PathInfoEntry{
		Path:    "/nix/store/ffffffffffffffffffffffffffffffff-openssl-3.3.2-dev",
		Deriver: "/nix/store/22222222222222222222222222222222-openssl-3.3.2.drv",
		NarHash: "sha256-CRZ2hLf42xJqrVlGMwPSque0dN1l5rAWs+oEOa02qZ8=",
	})
	drvs, err := inventory.ParseDerivationJSON(drvData)
	if err != nil {
		t.Fatalf("parse drv: %v", err)
	}
	return inventory.BuildClosure("nixpkgs#curl", entries, drvs)
}

func startMockServers(t *testing.T) (*httptest.Server, *httptest.Server) {
	t.Helper()
	kevData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "kev-sample.json"))
	if err != nil {
		t.Fatalf("read kev fixture: %v", err)
	}
	vulnsRaw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "osv-vulns-sample.json"))
	if err != nil {
		t.Fatalf("read osv vulns fixture: %v", err)
	}
	var vulnsMap map[string]json.RawMessage
	if err := json.Unmarshal(vulnsRaw, &vulnsMap); err != nil {
		t.Fatalf("unmarshal osv vulns fixture: %v", err)
	}

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(kevData)
	}))

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" && r.Method == http.MethodPost {
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var resp osvBatchResponse
			for _, q := range req.Queries {
				var vulns []struct {
					ID       string `json:"id"`
					Modified string `json:"modified"`
				}
				switch q.Package.Name {
				case "curl":
					vulns = append(vulns, struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					}{ID: "GHSA-curl-kev1", Modified: "2026-01-01T00:00:00Z"})
				case "requests":
					vulns = append(vulns, struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					}{ID: "PYSEC-2024-99992", Modified: "2026-01-01T00:00:00Z"})
				case "openssl":
					// Return two distro mirrors of the same CVE to verify representative collapse + dedupe.
					vulns = append(vulns,
						struct {
							ID       string `json:"id"`
							Modified string `json:"modified"`
						}{ID: "DEBIAN-CVE-2024-99993", Modified: "2026-01-01T00:00:00Z"},
						struct {
							ID       string `json:"id"`
							Modified string `json:"modified"`
						}{ID: "ALPINE-CVE-2024-99993", Modified: "2026-01-01T00:00:00Z"},
					)
				}
				resp.Results = append(resp.Results, struct {
					Vulns []struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					} `json:"vulns"`
				}{Vulns: vulns})
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") && r.Method == http.MethodGet {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			if raw, ok := vulnsMap[id]; ok {
				_, _ = w.Write(raw)
				return
			}
			http.NotFound(w, r)
			return
		}
		http.NotFound(w, r)
	}))

	return osvSrv, kevSrv
}

func TestJoin_OnlineAndOfflineReproducibility(t *testing.T) {
	closure := loadFixtureClosure(t)
	osvSrv, kevSrv := startMockServers(t)
	cacheDir := t.TempDir()

	// 1. Online run populates disk cache.
	onlineRes, err := Join(context.Background(), closure, JoinOptions{
		CacheDir:   cacheDir,
		Offline:    false,
		OSVBaseURL: osvSrv.URL,
		KEVURL:     kevSrv.URL,
		HTTPClient: osvSrv.Client(),
	})
	if err != nil {
		t.Fatalf("online Join failed: %v", err)
	}

	if onlineRes.TotalPackages != 6 {
		t.Fatalf("expected 6 total packages, got %d", onlineRes.TotalPackages)
	}
	// openssl-lib + openssl-dev deduplicated into 1 query -> 3 queried packages (curl, openssl, requests).
	if onlineRes.QueriedPackages != 3 {
		t.Fatalf("expected 3 deduplicated queried packages, got %d", onlineRes.QueriedPackages)
	}
	if len(onlineRes.Unmatched) != 2 {
		t.Fatalf("expected 2 unmatched packages, got %d", len(onlineRes.Unmatched))
	}
	if len(onlineRes.Findings) != 3 {
		t.Fatalf("expected 3 deduplicated findings, got %d", len(onlineRes.Findings))
	}

	// KEV-present finding must sort first!
	f0 := onlineRes.Findings[0]
	if f0.ID != "CVE-2024-99991" || !f0.KEV || f0.KEVDateAdded != "2024-11-15" || f0.Severity != "CRITICAL" || f0.FixedVersion != "8.11.1" {
		t.Fatalf("unexpected first (KEV) finding: %+v", f0)
	}
	if f0.MatchConfidence != ConfidenceFuzzy {
		t.Fatalf("expected fuzzy match confidence for ecosystem-less curl, got %q", f0.MatchConfidence)
	}

	// OpenSSL finding must carry both store paths (-lib and -dev).
	f1 := onlineRes.Findings[1]
	if f1.ID != "CVE-2024-99993" || f1.Package != "openssl" || len(f1.StorePaths) != 2 {
		t.Fatalf("expected deduplicated openssl finding with 2 store paths, got %+v", f1)
	}

	// PyPI requests finding must have exact match confidence.
	f2 := onlineRes.Findings[2]
	if f2.ID != "CVE-2024-99992" || f2.MatchConfidence != ConfidenceExact || f2.FixedVersion != "2.32.4" {
		t.Fatalf("unexpected requests finding: %+v", f2)
	}

	// 2. Shut down both servers and run in --offline mode using only disk cache.
	osvSrv.Close()
	kevSrv.Close()

	offlineRes, err := Join(context.Background(), closure, JoinOptions{
		CacheDir:   cacheDir,
		Offline:    true,
		OSVBaseURL: "http://127.0.0.1:1", // unreachable
		KEVURL:     "http://127.0.0.1:1", // unreachable
	})
	if err != nil {
		t.Fatalf("offline Join failed: %v", err)
	}

	bOnline, _ := json.MarshalIndent(onlineRes, "", "  ")
	bOffline, _ := json.MarshalIndent(offlineRes, "", "  ")
	if !bytes.Equal(bOnline, bOffline) {
		t.Fatalf("offline mode did not reproduce identical report:\nONLINE:\n%s\nOFFLINE:\n%s", bOnline, bOffline)
	}
}

func TestJoin_OfflineEmptyCacheFailsCleanly(t *testing.T) {
	closure := loadFixtureClosure(t)
	_, err := Join(context.Background(), closure, JoinOptions{
		CacheDir: t.TempDir(),
		Offline:  true,
	})
	if err == nil {
		t.Fatalf("expected error in offline mode with empty cache, got nil")
	}
}
