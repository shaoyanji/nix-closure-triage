package triage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
	"github.com/shaoyanji/nix-closure-triage/internal/vuln"
)

func sampleJoinResult() *vuln.JoinResult {
	return &vuln.JoinResult{
		Target:            "nixpkgs#curl",
		TotalPackages:     5,
		QueriedPackages:   3,
		KEVCatalogVersion: "2026.12.16-fixture",
		Findings: []vuln.Finding{
			{
				ID:              "CVE-2024-99991",
				OSVIDs:          []string{"GHSA-curl-kev1"},
				Aliases:         []string{"GHSA-curl-kev1"},
				Package:         "curl",
				Version:         "8.11.0",
				StorePaths:      []string{"/nix/store/aaa-curl-8.11.0"},
				Severity:        "CRITICAL",
				KEV:             true,
				KEVDateAdded:    "2024-11-15",
				FixedVersion:    "8.11.1",
				MatchConfidence: vuln.ConfidenceFuzzy,
			},
			{
				ID:              "CVE-2024-99993",
				OSVIDs:          []string{"DEBIAN-CVE-2024-99993"},
				Package:         "openssl",
				Version:         "3.3.2",
				StorePaths:      []string{"/nix/store/bbb-openssl-3.3.2-lib"},
				Severity:        "HIGH",
				KEV:             false,
				FixedVersion:    "3.3.3",
				MatchConfidence: vuln.ConfidenceFuzzy,
			},
			{
				ID:              "CVE-2024-99992",
				OSVIDs:          []string{"PYSEC-2024-99992"},
				Package:         "requests",
				Version:         "2.32.3",
				Ecosystem:       "PyPI",
				StorePaths:      []string{"/nix/store/ccc-python3.12-requests-2.32.3"},
				Severity:        "MEDIUM",
				KEV:             false,
				FixedVersion:    "2.32.4",
				MatchConfidence: vuln.ConfidenceExact,
			},
		},
		Unmatched: []inventory.Package{
			{StoreName: "mirrors-list", Identified: false, UnidentifiedReason: "no version boundary found in store path name"},
		},
	}
}

func TestLoadAllowlist_TOMLAndYAML(t *testing.T) {
	tomlPath := filepath.Join("..", "..", "testdata", "fixtures", "allowlist-sample.toml")
	alToml, err := LoadAllowlist(tomlPath)
	if err != nil {
		t.Fatalf("LoadAllowlist TOML: %v", err)
	}
	if len(alToml.Entries) != 2 || alToml.Entries[0].State != StateNotAffected {
		t.Fatalf("unexpected TOML allowlist: %+v", alToml)
	}

	yamlPath := filepath.Join("..", "..", "testdata", "fixtures", "allowlist-sample.yaml")
	alYaml, err := LoadAllowlist(yamlPath)
	if err != nil {
		t.Fatalf("LoadAllowlist YAML: %v", err)
	}
	if len(alYaml.Entries) != 2 || alYaml.Entries[1].State != StateFixed {
		t.Fatalf("unexpected YAML allowlist: %+v", alYaml)
	}
}

func TestAllowlistValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		toml string
	}{
		{"missing id", "[[entries]]\nstate = 'not_affected'\njustification = 'ok'\n"},
		{"invalid state", "[[entries]]\nid = 'CVE-1'\nstate = 'ignored'\njustification = 'ok'\n"},
		{"missing justification", "[[entries]]\nid = 'CVE-1'\nstate = 'not_affected'\n"},
		{"bad expires", "[[entries]]\nid = 'CVE-1'\nstate = 'fixed'\njustification = 'ok'\nexpires = '12/31/2026'\n"},
		{"unknown field", "[[entries]]\nid = 'CVE-1'\nstate = 'affected'\nbogus = true\n"},
	}
	for _, tc := range cases {
		if _, err := ParseAllowlistTOML([]byte(tc.toml)); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestGateExitCodes_Clean_KEV_Allowlisted_Policies(t *testing.T) {
	fixedTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// 1. Clean closure -> exit 0
	clean := &vuln.JoinResult{Target: "nixpkgs#hello", TotalPackages: 2, QueriedPackages: 2}
	repClean := BuildReport(clean, BuildOptions{Policy: FailOnAny, Timestamp: fixedTime})
	if repClean.Gate.ExitCode != 0 || !repClean.Gate.Passed {
		t.Fatalf("clean closure expected exit 0, got %+v", repClean.Gate)
	}

	// 2. KEV present and affected -> exit 1 under --fail-on kev
	repKEV := BuildReport(sampleJoinResult(), BuildOptions{Policy: FailOnKEV, Timestamp: fixedTime})
	if repKEV.Gate.ExitCode != 1 || repKEV.Gate.Passed || repKEV.Summary.KEVAffected != 1 {
		t.Fatalf("KEV affected expected exit 1, got gate=%+v summary=%+v", repKEV.Gate, repKEV.Summary)
	}

	// 3. KEV allowlisted as not_affected -> exit 0 under --fail-on kev, exit 1 under --fail-on high
	tomlPath := filepath.Join("..", "..", "testdata", "fixtures", "allowlist-sample.toml")
	al, err := LoadAllowlist(tomlPath)
	if err != nil {
		t.Fatalf("load allowlist: %v", err)
	}
	repAllowKEV := BuildReport(sampleJoinResult(), BuildOptions{Allowlist: al, Policy: FailOnKEV, Timestamp: fixedTime})
	if repAllowKEV.Gate.ExitCode != 0 || !repAllowKEV.Gate.Passed {
		t.Fatalf("allowlisted KEV expected exit 0 under kev policy, got %+v", repAllowKEV.Gate)
	}
	if repAllowKEV.Summary.ByState[StateNotAffected] != 1 || repAllowKEV.Summary.ByState[StateUnderInvestigation] != 1 || repAllowKEV.Summary.ByState[StateAffected] != 1 {
		t.Fatalf("unexpected VEX state counts: %+v", repAllowKEV.Summary.ByState)
	}

	repAllowHigh := BuildReport(sampleJoinResult(), BuildOptions{Allowlist: al, Policy: FailOnHigh, Timestamp: fixedTime})
	if repAllowHigh.Gate.ExitCode != 1 {
		t.Fatalf("expected exit 1 under --fail-on high (openssl HIGH still affected), got %+v", repAllowHigh.Gate)
	}

	// 4. Expired allowlist entry does NOT suppress KEV -> exit 1
	afterExpiry := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	repExpired := BuildReport(sampleJoinResult(), BuildOptions{Allowlist: al, Policy: FailOnKEV, Timestamp: afterExpiry})
	if repExpired.Gate.ExitCode != 1 {
		t.Fatalf("expired allowlist entry should not suppress KEV, got %+v", repExpired.Gate)
	}

	// 5. Markdown rendering puts KEV-Present section before Other OSV Findings and includes state counts.
	md := repAllowKEV.RenderMarkdown()
	kevIdx := strings.Index(md, "## CISA KEV-Present Findings")
	otherIdx := strings.Index(md, "## Other OSV Findings")
	if kevIdx < 0 || otherIdx < 0 || kevIdx > otherIdx {
		t.Fatalf("expected KEV-Present section before Other OSV Findings in Markdown:\n%s", md)
	}
	if !strings.Contains(md, "State: `not_affected` | 1") || !strings.Contains(md, "mirrors-list") {
		t.Fatalf("expected state counts and unmatched store path in Markdown:\n%s", md)
	}

	// Ensure YAML allowlist can also suppress both KEV and HIGH -> exit 0 under --fail-on high, exit 1 under --fail-on any.
	yamlData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "allowlist-sample.yaml"))
	if err != nil {
		t.Fatalf("read yaml fixture: %v", err)
	}
	alYaml, err := ParseAllowlistYAML(yamlData)
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}
	if r := BuildReport(sampleJoinResult(), BuildOptions{Allowlist: alYaml, Policy: FailOnHigh, Timestamp: fixedTime}); r.Gate.ExitCode != 0 {
		t.Fatalf("expected exit 0 under --fail-on high with YAML allowlist, got %+v", r.Gate)
	}
	if r := BuildReport(sampleJoinResult(), BuildOptions{Allowlist: alYaml, Policy: FailOnAny, Timestamp: fixedTime}); r.Gate.ExitCode != 1 {
		t.Fatalf("expected exit 1 under --fail-on any (requests MEDIUM still affected), got %+v", r.Gate)
	}
}
