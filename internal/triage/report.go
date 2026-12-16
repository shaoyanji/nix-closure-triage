package triage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
	"github.com/shaoyanji/nix-closure-triage/internal/vuln"
)

// TriagedFinding combines a vulnerability finding with its VEX triage state and justification.
type TriagedFinding struct {
	vuln.Finding
	State         VEXState `json:"state"`
	Justification string   `json:"justification,omitempty"`
	Allowlisted   bool     `json:"allowlisted"`
}

// Summary holds aggregate counts for a triage report.
type Summary struct {
	TotalPackages     int              `json:"totalPackages"`
	QueriedPackages   int              `json:"queriedPackages"`
	UnmatchedPackages int              `json:"unmatchedPackages"`
	TotalFindings     int              `json:"totalFindings"`
	KEVTotal          int              `json:"kevTotal"`
	KEVAffected       int              `json:"kevAffected"`
	ByState           map[VEXState]int `json:"byState"`
}

// Report is the full VEX-style triage report.
type Report struct {
	SchemaVersion     string              `json:"schemaVersion"`
	GeneratedAt       string              `json:"generatedAt"`
	Target            string              `json:"target"`
	Offline           bool                `json:"offline"`
	KEVCatalogVersion string              `json:"kevCatalogVersion,omitempty"`
	Summary           Summary             `json:"summary"`
	Gate              GateResult          `json:"gate"`
	Findings          []TriagedFinding    `json:"findings"`
	Unmatched         []inventory.Package `json:"unmatched,omitempty"`
}

// BuildOptions controls report construction.
type BuildOptions struct {
	Allowlist *Allowlist
	Policy    FailOnPolicy
	Offline   bool
	Timestamp time.Time
}

// BuildReport applies the VEX allowlist, computes summary counts, and evaluates the CI gate.
func BuildReport(joined *vuln.JoinResult, opts BuildOptions) *Report {
	ts := opts.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	policy := opts.Policy
	if policy == "" {
		policy = FailOnKEV
	}

	byState := map[VEXState]int{
		StateAffected:           0,
		StateNotAffected:        0,
		StateFixed:              0,
		StateUnderInvestigation: 0,
	}

	triaged := make([]TriagedFinding, 0, len(joined.Findings))
	kevTotal := 0
	kevAffected := 0

	for _, f := range joined.Findings {
		tf := TriagedFinding{
			Finding: f,
			State:   StateAffected,
		}
		if entry, ok := opts.Allowlist.Match(f, ts); ok {
			tf.State = entry.State
			tf.Justification = entry.Justification
			tf.Allowlisted = true
		}
		byState[tf.State]++
		if tf.KEV {
			kevTotal++
			if tf.State == StateAffected {
				kevAffected++
			}
		}
		triaged = append(triaged, tf)
	}

	gate := EvaluateGate(triaged, policy)

	return &Report{
		SchemaVersion:     "1.0",
		GeneratedAt:       ts.UTC().Format(time.RFC3339),
		Target:            joined.Target,
		Offline:           opts.Offline,
		KEVCatalogVersion: joined.KEVCatalogVersion,
		Summary: Summary{
			TotalPackages:     joined.TotalPackages,
			QueriedPackages:   joined.QueriedPackages,
			UnmatchedPackages: len(joined.Unmatched),
			TotalFindings:     len(triaged),
			KEVTotal:          kevTotal,
			KEVAffected:       kevAffected,
			ByState:           byState,
		},
		Gate:      gate,
		Findings:  triaged,
		Unmatched: joined.Unmatched,
	}
}

// MarshalJSONIndent serializes the report as formatted JSON with a trailing newline.
func (r *Report) MarshalJSONIndent() ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// RenderMarkdown renders a human-readable Markdown triage summary with counts by VEX state
// and the CISA KEV-present list first.
func (r *Report) RenderMarkdown() string {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Nix Closure Triage Report\n\n")
	fmt.Fprintf(&buf, "- **Target:** `%s`\n", r.Target)
	fmt.Fprintf(&buf, "- **Generated:** `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&buf, "- **Offline mode:** `%t`\n", r.Offline)
	if r.KEVCatalogVersion != "" {
		fmt.Fprintf(&buf, "- **CISA KEV catalog:** `%s`\n", r.KEVCatalogVersion)
	}
	verdict := "PASS"
	if !r.Gate.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&buf, "- **CI Gate (`--fail-on %s`):** **%s** (exit `%d` — %s)\n\n",
		r.Gate.Policy, verdict, r.Gate.ExitCode, r.Gate.Reason)

	fmt.Fprintf(&buf, "## Summary\n\n")
	fmt.Fprintf(&buf, "| Metric | Count |\n")
	fmt.Fprintf(&buf, "| --- | ---: |\n")
	fmt.Fprintf(&buf, "| Closure store paths | %d |\n", r.Summary.TotalPackages)
	fmt.Fprintf(&buf, "| Queried unique packages | %d |\n", r.Summary.QueriedPackages)
	fmt.Fprintf(&buf, "| Unmatched / unidentified paths | %d |\n", r.Summary.UnmatchedPackages)
	fmt.Fprintf(&buf, "| Total deduplicated findings | %d |\n", r.Summary.TotalFindings)
	fmt.Fprintf(&buf, "| CISA KEV findings (affected / total) | %d / %d |\n", r.Summary.KEVAffected, r.Summary.KEVTotal)
	fmt.Fprintf(&buf, "| State: `affected` | %d |\n", r.Summary.ByState[StateAffected])
	fmt.Fprintf(&buf, "| State: `not_affected` | %d |\n", r.Summary.ByState[StateNotAffected])
	fmt.Fprintf(&buf, "| State: `fixed` | %d |\n", r.Summary.ByState[StateFixed])
	fmt.Fprintf(&buf, "| State: `under_investigation` | %d |\n\n", r.Summary.ByState[StateUnderInvestigation])

	// KEV-present list FIRST.
	var kevFindings, otherFindings []TriagedFinding
	for _, f := range r.Findings {
		if f.KEV {
			kevFindings = append(kevFindings, f)
		} else {
			otherFindings = append(otherFindings, f)
		}
	}

	fmt.Fprintf(&buf, "## CISA KEV-Present Findings (%d)\n\n", len(kevFindings))
	if len(kevFindings) == 0 {
		fmt.Fprintf(&buf, "None.\n\n")
	} else {
		fmt.Fprintf(&buf, "| ID | Package | Version | Severity | KEV Added | State | Fixed | Confidence | Justification |\n")
		fmt.Fprintf(&buf, "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range kevFindings {
			fmt.Fprintf(&buf, "| `%s` | `%s` | `%s` | %s | %s | `%s` | %s | %s | %s |\n",
				f.ID, f.Package, f.Version, f.Severity, dashIfEmpty(f.KEVDateAdded),
				f.State, dashIfEmpty(f.FixedVersion), f.MatchConfidence, escapePipe(dashIfEmpty(f.Justification)))
		}
		fmt.Fprintf(&buf, "\n")
	}

	fmt.Fprintf(&buf, "## Other OSV Findings (%d)\n\n", len(otherFindings))
	if len(otherFindings) == 0 {
		fmt.Fprintf(&buf, "None.\n\n")
	} else {
		fmt.Fprintf(&buf, "| ID | Package | Version | Severity | State | Fixed | Confidence | Justification |\n")
		fmt.Fprintf(&buf, "| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range otherFindings {
			fmt.Fprintf(&buf, "| `%s` | `%s` | `%s` | %s | `%s` | %s | %s | %s |\n",
				f.ID, f.Package, f.Version, f.Severity, f.State,
				dashIfEmpty(f.FixedVersion), f.MatchConfidence, escapePipe(dashIfEmpty(f.Justification)))
		}
		fmt.Fprintf(&buf, "\n")
	}

	fmt.Fprintf(&buf, "## Unmatched / Unidentified Store Paths (%d)\n\n", len(r.Unmatched))
	if len(r.Unmatched) == 0 {
		fmt.Fprintf(&buf, "None.\n")
	} else {
		for _, u := range r.Unmatched {
			fmt.Fprintf(&buf, "- `%s` — %s\n", u.StoreName, dashIfEmpty(u.UnidentifiedReason))
		}
	}

	return buf.String()
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}
