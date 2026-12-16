package triage

import (
	"fmt"
	"strings"
)

// FailOnPolicy determines which affected findings trigger a non-zero CI gate exit code.
type FailOnPolicy string

const (
	FailOnKEV  FailOnPolicy = "kev"
	FailOnHigh FailOnPolicy = "high"
	FailOnAny  FailOnPolicy = "any"
)

// ParseFailOn parses a --fail-on flag value.
func ParseFailOn(raw string) (FailOnPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "kev":
		return FailOnKEV, nil
	case "high":
		return FailOnHigh, nil
	case "any":
		return FailOnAny, nil
	default:
		return "", fmt.Errorf("invalid --fail-on value %q (must be kev, high, or any)", raw)
	}
}

// GateResult summarizes the CI gate evaluation.
type GateResult struct {
	Policy       FailOnPolicy `json:"policy"`
	Passed       bool         `json:"passed"`
	ExitCode     int          `json:"exitCode"`
	TriggerCount int          `json:"triggerCount"`
	TriggerIDs   []string     `json:"triggerIds,omitempty"`
	Reason       string       `json:"reason"`
}

// EvaluateGate checks triaged findings against policy and returns exit code 0 (clean) or 1 (triggered).
func EvaluateGate(findings []TriagedFinding, policy FailOnPolicy) GateResult {
	var triggers []string
	for _, f := range findings {
		if f.State != StateAffected {
			continue
		}
		triggered := false
		switch policy {
		case FailOnKEV:
			triggered = f.KEV
		case FailOnHigh:
			sev := strings.ToUpper(f.Severity)
			triggered = f.KEV || sev == "CRITICAL" || sev == "HIGH"
		case FailOnAny:
			triggered = true
		}
		if triggered {
			triggers = append(triggers, fmt.Sprintf("%s (%s@%s)", f.ID, f.Package, f.Version))
		}
	}

	if len(triggers) == 0 {
		return GateResult{
			Policy:   policy,
			Passed:   true,
			ExitCode: 0,
			Reason:   fmt.Sprintf("clean under --fail-on %s", policy),
		}
	}

	return GateResult{
		Policy:       policy,
		Passed:       false,
		ExitCode:     1,
		TriggerCount: len(triggers),
		TriggerIDs:   triggers,
		Reason:       fmt.Sprintf("%d affected finding(s) triggered --fail-on %s", len(triggers), policy),
	}
}
