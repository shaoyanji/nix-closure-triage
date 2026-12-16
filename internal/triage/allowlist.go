package triage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/shaoyanji/nix-closure-triage/internal/vuln"
	"gopkg.in/yaml.v3"
)

// VEXState represents a VEX-style vulnerability triage state.
type VEXState string

const (
	StateAffected           VEXState = "affected"
	StateNotAffected        VEXState = "not_affected"
	StateFixed              VEXState = "fixed"
	StateUnderInvestigation VEXState = "under_investigation"
)

// ValidState reports whether s is a supported VEX state.
func ValidState(s VEXState) bool {
	switch s {
	case StateAffected, StateNotAffected, StateFixed, StateUnderInvestigation:
		return true
	default:
		return false
	}
}

// AllowlistEntry is a single operator-asserted VEX statement.
type AllowlistEntry struct {
	ID            string   `toml:"id" yaml:"id" json:"id"`
	Package       string   `toml:"package" yaml:"package" json:"package,omitempty"`
	Version       string   `toml:"version" yaml:"version" json:"version,omitempty"`
	State         VEXState `toml:"state" yaml:"state" json:"state"`
	Justification string   `toml:"justification" yaml:"justification" json:"justification"`
	Expires       string   `toml:"expires" yaml:"expires" json:"expires,omitempty"`
}

// Allowlist holds operator-asserted VEX entries loaded from TOML or YAML.
type Allowlist struct {
	Entries []AllowlistEntry `toml:"entries" yaml:"entries"`
}

// LoadAllowlist reads and validates a TOML (.toml) or YAML (.yaml, .yml) allowlist file.
func LoadAllowlist(path string) (*Allowlist, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read allowlist %s: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".toml":
		return ParseAllowlistTOML(data)
	case ".yaml", ".yml":
		return ParseAllowlistYAML(data)
	default:
		return nil, fmt.Errorf("unsupported allowlist extension %q (use .toml, .yaml, or .yml)", ext)
	}
}

// ParseAllowlistTOML parses and validates a TOML allowlist.
func ParseAllowlistTOML(data []byte) (*Allowlist, error) {
	var al Allowlist
	md, err := toml.Decode(string(data), &al)
	if err != nil {
		return nil, fmt.Errorf("parse TOML allowlist: %w", err)
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		return nil, fmt.Errorf("unknown field(s) in TOML allowlist: %v", undec)
	}
	if err := al.Validate(); err != nil {
		return nil, err
	}
	return &al, nil
}

// ParseAllowlistYAML parses and validates a YAML allowlist.
func ParseAllowlistYAML(data []byte) (*Allowlist, error) {
	var al Allowlist
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&al); err != nil {
		return nil, fmt.Errorf("parse YAML allowlist: %w", err)
	}
	if err := al.Validate(); err != nil {
		return nil, err
	}
	return &al, nil
}

// Validate checks every entry in the allowlist for required fields and valid VEX states.
func (a *Allowlist) Validate() error {
	for i, e := range a.Entries {
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("allowlist entry %d: missing required field 'id'", i)
		}
		if !ValidState(e.State) {
			return fmt.Errorf("allowlist entry %d (%s): invalid state %q (must be affected, not_affected, fixed, or under_investigation)", i, e.ID, e.State)
		}
		if e.State != StateAffected && strings.TrimSpace(e.Justification) == "" {
			return fmt.Errorf("allowlist entry %d (%s): state %q requires a non-empty justification", i, e.ID, e.State)
		}
		if e.Expires != "" {
			if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
				return fmt.Errorf("allowlist entry %d (%s): invalid expires date %q (expected YYYY-MM-DD)", i, e.ID, e.Expires)
			}
		}
	}
	return nil
}

// Match returns the first active (non-expired) allowlist entry matching finding f.
func (a *Allowlist) Match(f vuln.Finding, now time.Time) (AllowlistEntry, bool) {
	if a == nil {
		return AllowlistEntry{}, false
	}
	for _, e := range a.Entries {
		if e.Expires != "" {
			exp, err := time.Parse("2006-01-02", e.Expires)
			if err == nil && !now.IsZero() && now.UTC().After(exp.Add(24*time.Hour)) {
				continue
			}
		}
		if !idMatchesFinding(e.ID, f) {
			continue
		}
		if e.Package != "" && !strings.EqualFold(e.Package, f.Package) {
			continue
		}
		if e.Version != "" && e.Version != f.Version {
			continue
		}
		return e, true
	}
	return AllowlistEntry{}, false
}

func idMatchesFinding(wantID string, f vuln.Finding) bool {
	want := strings.ToUpper(strings.TrimSpace(wantID))
	if want == "" {
		return false
	}
	if strings.ToUpper(f.ID) == want {
		return true
	}
	for _, a := range f.Aliases {
		if strings.ToUpper(a) == want {
			return true
		}
	}
	for _, oid := range f.OSVIDs {
		if strings.ToUpper(oid) == want {
			return true
		}
	}
	return false
}
