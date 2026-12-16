package sbom

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
)

// BOM represents a CycloneDX 1.5 JSON Bill of Materials.
type BOM struct {
	Schema       string       `json:"$schema,omitempty"`
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp  string      `json:"timestamp"`
	Tools      *Tools      `json:"tools,omitempty"`
	Component  *Component  `json:"component,omitempty"`
	Properties []Property  `json:"properties,omitempty"`
}

type Tools struct {
	Components []Component `json:"components,omitempty"`
}

type Component struct {
	BOMRef             string              `json:"bom-ref,omitempty"`
	Type               string              `json:"type"`
	Name               string              `json:"name"`
	Version            string              `json:"version,omitempty"`
	PURL               string              `json:"purl,omitempty"`
	CPE                string              `json:"cpe,omitempty"`
	Hashes             []Hash              `json:"hashes,omitempty"`
	Licenses           []LicenseChoice     `json:"licenses,omitempty"`
	ExternalReferences []ExternalReference `json:"externalReferences,omitempty"`
	Properties         []Property          `json:"properties,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type LicenseChoice struct {
	License    *License `json:"license,omitempty"`
	Expression string   `json:"expression,omitempty"`
}

type License struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type ExternalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Options controls SBOM generation.
type Options struct {
	ToolVersion string
	Timestamp   time.Time
}

// BuildCycloneDX15 converts a Nix Closure into a valid CycloneDX 1.5 BOM.
// Unidentified/unmatched packages are explicitly included with
// `nix-closure-triage:identified=false` and never silently dropped.
func BuildCycloneDX15(closure *inventory.Closure, opts Options) *BOM {
	ts := opts.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	toolVer := opts.ToolVersion
	if toolVer == "" {
		toolVer = "0.1.0"
	}

	serial := deterministicURNUUID(closure)

	bom := &BOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.5.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: serial,
		Version:      1,
		Metadata: Metadata{
			Timestamp: ts.UTC().Format(time.RFC3339),
			Tools: &Tools{
				Components: []Component{
					{
						Type:    "application",
						Name:    "nix-closure-triage",
						Version: toolVer,
					},
				},
			},
			Component: &Component{
				BOMRef: "root:" + closure.Target,
				Type:   "application",
				Name:   closure.Target,
			},
			Properties: []Property{
				{Name: "nix-closure-triage:target", Value: closure.Target},
				{Name: "nix-closure-triage:totalPackages", Value: fmt.Sprintf("%d", len(closure.Packages))},
				{Name: "nix-closure-triage:unidentifiedPackages", Value: fmt.Sprintf("%d", len(closure.Unidentified))},
			},
		},
		Components: make([]Component, 0, len(closure.Packages)),
	}

	knownRefs := make(map[string]struct{}, len(closure.Packages))
	for _, pkg := range closure.Packages {
		knownRefs[pkg.StorePath] = struct{}{}
	}

	for _, pkg := range closure.Packages {
		name := pkg.PName
		if name == "" {
			name = pkg.StoreName
		}
		comp := Component{
			BOMRef:  pkg.StorePath,
			Type:    "library",
			Name:    name,
			Version: pkg.Version,
			PURL:    pkg.PURL,
			CPE:     pkg.CPE,
		}

		if h, ok := narHashToCycloneDXHash(pkg.NarHash); ok {
			comp.Hashes = append(comp.Hashes, h)
		}

		if pkg.License != "" {
			comp.Licenses = append(comp.Licenses, makeLicenseChoice(pkg.License))
		}

		if pkg.OriginURL != "" && isValidRefURL(pkg.OriginURL) {
			comp.ExternalReferences = append(comp.ExternalReferences, ExternalReference{
				Type: "distribution",
				URL:  pkg.OriginURL,
			})
		}
		if pkg.Homepage != "" && isValidRefURL(pkg.Homepage) {
			comp.ExternalReferences = append(comp.ExternalReferences, ExternalReference{
				Type: "website",
				URL:  pkg.Homepage,
			})
		}

		props := []Property{
			{Name: "nix:storePath", Value: pkg.StorePath},
			{Name: "nix-closure-triage:identified", Value: fmt.Sprintf("%t", pkg.Identified)},
			{Name: "nix-closure-triage:metadataSource", Value: pkg.MetadataSource},
		}
		if pkg.NarHash != "" {
			props = append(props, Property{Name: "nix:narHash", Value: pkg.NarHash})
		}
		if pkg.Deriver != "" {
			props = append(props, Property{Name: "nix:deriver", Value: pkg.Deriver})
		}
		if pkg.Output != "" {
			props = append(props, Property{Name: "nix:output", Value: pkg.Output})
		}
		if pkg.OriginURL != "" && !isValidRefURL(pkg.OriginURL) {
			// Preserve non-HTTP mirror:// URLs as properties so CycloneDX URI validation stays strict.
			props = append(props, Property{Name: "nix:originUrl", Value: pkg.OriginURL})
		}
		if !pkg.Identified && pkg.UnidentifiedReason != "" {
			props = append(props, Property{Name: "nix-closure-triage:unidentifiedReason", Value: pkg.UnidentifiedReason})
		}
		comp.Properties = props

		bom.Components = append(bom.Components, comp)

		var deps []string
		for _, ref := range pkg.References {
			if ref == pkg.StorePath {
				continue
			}
			if _, ok := knownRefs[ref]; ok {
				deps = append(deps, ref)
			}
		}
		sort.Strings(deps)
		bom.Dependencies = append(bom.Dependencies, Dependency{
			Ref:       pkg.StorePath,
			DependsOn: deps,
		})
	}

	return bom
}

// MarshalJSONIndent serializes the BOM as formatted JSON with a trailing newline.
func (b *BOM) MarshalJSONIndent() ([]byte, error) {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func makeLicenseChoice(lic string) LicenseChoice {
	lic = strings.TrimSpace(lic)
	if strings.Contains(lic, " OR ") || strings.Contains(lic, " AND ") {
		return LicenseChoice{Expression: lic}
	}
	// Use Name unless it's clearly a simple SPDX token without spaces; CycloneDX validates `license.id`
	// against the strict SPDX enum in spdx.schema.json, so putting unknown strings in `license.name`
	// guarantees schema validity while preserving the exact license value.
	return LicenseChoice{License: &License{Name: lic}}
}

func isValidRefURL(u string) bool {
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

// narHashToCycloneDXHash converts Nix SRI hashes (`sha256-<base64>`) into CycloneDX hex hashes.
func narHashToCycloneDXHash(narHash string) (Hash, bool) {
	if strings.HasPrefix(narHash, "sha256-") {
		b64 := strings.TrimPrefix(narHash, "sha256-")
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err == nil && len(raw) == 32 {
			return Hash{
				Alg:     "SHA-256",
				Content: hex.EncodeToString(raw),
			}, true
		}
	}
	return Hash{}, false
}

// deterministicURNUUID creates a deterministic RFC 4122 v5-shaped URN UUID from the closure contents.
func deterministicURNUUID(closure *inventory.Closure) string {
	h := sha256.New()
	h.Write([]byte("nix-closure-triage:cdx15:"))
	h.Write([]byte(closure.Target))
	for _, p := range closure.Packages {
		h.Write([]byte("\n"))
		h.Write([]byte(p.StorePath))
		h.Write([]byte("|"))
		h.Write([]byte(p.NarHash))
	}
	sum := h.Sum(nil)
	// Set UUID version 5 and RFC 4122 variant bits.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}
