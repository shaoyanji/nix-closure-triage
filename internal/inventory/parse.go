package inventory

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Package represents a single Nix store path in a closure along with extracted metadata.
type Package struct {
	StorePath          string   `json:"storePath"`
	StoreName          string   `json:"storeName"`
	PName              string   `json:"pname"`
	Version            string   `json:"version,omitempty"`
	Output             string   `json:"output,omitempty"`
	OriginURL          string   `json:"originUrl,omitempty"`
	Homepage           string   `json:"homepage,omitempty"`
	License            string   `json:"license,omitempty"`
	CPE                string   `json:"cpe,omitempty"`
	PURL               string   `json:"purl,omitempty"`
	Ecosystem          string   `json:"ecosystem,omitempty"`
	NarHash            string   `json:"narHash,omitempty"`
	NarSize            int64    `json:"narSize,omitempty"`
	Deriver            string   `json:"deriver,omitempty"`
	References         []string `json:"references,omitempty"`
	Identified         bool     `json:"identified"`
	UnidentifiedReason string   `json:"unidentifiedReason,omitempty"`
	MetadataSource     string   `json:"metadataSource"`
}

// Closure is the inventory of all store paths reachable from a Nix target.
type Closure struct {
	Target       string    `json:"target"`
	Packages     []Package `json:"packages"`
	Unidentified []Package `json:"unidentified,omitempty"`
}

// PathInfoEntry represents one entry from `nix path-info -r --json`.
type PathInfoEntry struct {
	Path       string   `json:"path"`
	Deriver    string   `json:"deriver"`
	NarHash    string   `json:"narHash"`
	NarSize    int64    `json:"narSize"`
	References []string `json:"references"`
}

// DerivationInfo holds the subset of derivation metadata we extract from `nix derivation show`.
type DerivationInfo struct {
	DrvPath   string
	Name      string
	PName     string
	Version   string
	Src       string
	URLs      []string
	Homepage  string
	License   string
	CPE       string
	PURL      string
	InputDrvs []string
}

// ParsePathInfoJSON parses `nix path-info -r --json` output across Nix 2.x formats
// (both the legacy array format and the modern map-keyed-by-store-path format).
func ParsePathInfoJSON(data []byte) ([]PathInfoEntry, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("empty path-info JSON")
	}

	var entries []PathInfoEntry
	if strings.HasPrefix(trimmed, "[") {
		var raw []struct {
			Path       string   `json:"path"`
			Deriver    *string  `json:"deriver"`
			NarHash    string   `json:"narHash"`
			NarSize    int64    `json:"narSize"`
			References []string `json:"references"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("parse path-info JSON array: %w", err)
		}
		for _, r := range raw {
			e := PathInfoEntry{
				Path:       normalizeStorePath(r.Path),
				NarHash:    r.NarHash,
				NarSize:    r.NarSize,
				References: normalizeStorePaths(r.References),
			}
			if r.Deriver != nil && *r.Deriver != "" {
				e.Deriver = normalizeStorePath(*r.Deriver)
			}
			entries = append(entries, e)
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var raw map[string]struct {
			Path       string   `json:"path"`
			Deriver    *string  `json:"deriver"`
			NarHash    string   `json:"narHash"`
			NarSize    int64    `json:"narSize"`
			References []string `json:"references"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("parse path-info JSON object: %w", err)
		}
		for k, r := range raw {
			p := r.Path
			if p == "" {
				p = k
			}
			e := PathInfoEntry{
				Path:       normalizeStorePath(p),
				NarHash:    r.NarHash,
				NarSize:    r.NarSize,
				References: normalizeStorePaths(r.References),
			}
			if r.Deriver != nil && *r.Deriver != "" {
				e.Deriver = normalizeStorePath(*r.Deriver)
			}
			entries = append(entries, e)
		}
	} else {
		return nil, fmt.Errorf("unexpected path-info JSON root token")
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return entries, nil
}

func normalizeStorePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "/nix/store/") {
		return p
	}
	if !strings.Contains(p, "/") {
		return "/nix/store/" + p
	}
	return p
}

func normalizeStorePaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if np := normalizeStorePath(p); np != "" {
			out = append(out, np)
		}
	}
	sort.Strings(out)
	return out
}

// ParseDerivationJSON parses `nix derivation show` output across Nix 2.x formats
// (both v4 `{"derivations": {...}}` and legacy top-level `{ "/nix/store/...drv": {...} }`).
func ParseDerivationJSON(data []byte) (map[string]DerivationInfo, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parse derivation JSON: %w", err)
	}

	drvsMap := top
	if rawDrvs, ok := top["derivations"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(rawDrvs, &nested); err == nil {
			drvsMap = nested
		}
	}

	result := make(map[string]DerivationInfo, len(drvsMap))
	for k, rawVal := range drvsMap {
		if k == "version" {
			continue
		}
		var obj struct {
			Name            string                 `json:"name"`
			Env             map[string]string      `json:"env"`
			StructuredAttrs map[string]interface{} `json:"structuredAttrs"`
			InputDrvs       map[string]interface{} `json:"inputDrvs"`
			Inputs          *struct {
				Drvs map[string]interface{} `json:"drvs"`
			} `json:"inputs"`
		}
		if err := json.Unmarshal(rawVal, &obj); err != nil {
			continue
		}

		drvPath := normalizeStorePath(k)
		info := DerivationInfo{
			DrvPath: drvPath,
			Name:    obj.Name,
		}

		if obj.Env != nil {
			if info.Name == "" {
				info.Name = obj.Env["name"]
			}
			info.PName = obj.Env["pname"]
			info.Version = obj.Env["version"]
			info.Src = normalizeStorePath(obj.Env["src"])
			info.Homepage = obj.Env["homepage"]
			info.License = obj.Env["license"]
			info.CPE = obj.Env["cpe"]
			info.PURL = obj.Env["purl"]
			if u := strings.TrimSpace(obj.Env["urls"]); u != "" {
				info.URLs = append(info.URLs, strings.Fields(u)...)
			}
			if u := strings.TrimSpace(obj.Env["url"]); u != "" {
				info.URLs = append(info.URLs, u)
			}
			if rawJSON, ok := obj.Env["__json"]; ok && rawJSON != "" {
				var sa map[string]interface{}
				if err := json.Unmarshal([]byte(rawJSON), &sa); err == nil {
					applyStructuredAttrs(&info, sa)
				}
			}
		}

		if obj.StructuredAttrs != nil {
			applyStructuredAttrs(&info, obj.StructuredAttrs)
		}

		for inDrv := range obj.InputDrvs {
			info.InputDrvs = append(info.InputDrvs, normalizeStorePath(inDrv))
		}
		if obj.Inputs != nil {
			for inDrv := range obj.Inputs.Drvs {
				info.InputDrvs = append(info.InputDrvs, normalizeStorePath(inDrv))
			}
		}
		sort.Strings(info.InputDrvs)

		result[drvPath] = info
	}
	return result, nil
}

func applyStructuredAttrs(info *DerivationInfo, sa map[string]interface{}) {
	if info.Name == "" {
		if s, ok := sa["name"].(string); ok {
			info.Name = s
		}
	}
	if info.PName == "" {
		if s, ok := sa["pname"].(string); ok {
			info.PName = s
		}
	}
	if info.Version == "" {
		if s, ok := sa["version"].(string); ok {
			info.Version = s
		}
	}
	if info.Src == "" {
		if s, ok := sa["src"].(string); ok {
			info.Src = normalizeStorePath(s)
		}
	}
	if info.Homepage == "" {
		if s, ok := sa["homepage"].(string); ok {
			info.Homepage = s
		}
	}
	if info.License == "" {
		if s, ok := sa["license"].(string); ok {
			info.License = s
		}
	}
	if urls, ok := sa["urls"].([]interface{}); ok {
		for _, u := range urls {
			if s, ok := u.(string); ok && strings.TrimSpace(s) != "" {
				info.URLs = append(info.URLs, strings.TrimSpace(s))
			}
		}
	}
	if u, ok := sa["url"].(string); ok && strings.TrimSpace(u) != "" {
		info.URLs = append(info.URLs, strings.TrimSpace(u))
	}
}

var (
	nixHashPrefixRe = regexp.MustCompile(`^[0-9a-z]{32}-(.+)$`)
	langPrefixRe    = regexp.MustCompile(`^(python3(?:\.\d+)?|python2(?:\.\d+)?|perl\d+(?:\.\d+)*|ruby\d+(?:\.\d+)*|lua\d+(?:\.\d+)*|php\d+(?:\.\d+)*|nodePackages)-(.+)$`)
	outputSuffixes  = []string{
		"-devdoc", "-dev", "-lib", "-bin", "-man", "-doc", "-out",
		"-static", "-info", "-debug", "-scripts", "-include", "-data", "-terminfo",
	}
)

// ParseStorePathName extracts pname, version, optional output suffix, ecosystem hint,
// and whether the store path could be cleanly identified as a versioned package.
func ParseStorePathName(storePath string) (storeName, pname, version, output, ecosystem string, identified bool, reason string) {
	base := filepath.Base(storePath)
	if m := nixHashPrefixRe.FindStringSubmatch(base); len(m) == 2 {
		storeName = m[1]
	} else {
		storeName = base
	}

	work := storeName
	if m := langPrefixRe.FindStringSubmatch(work); len(m) == 3 {
		prefix := m[1]
		work = m[2]
		switch {
		case strings.HasPrefix(prefix, "python"):
			ecosystem = "PyPI"
		case strings.HasPrefix(prefix, "ruby"):
			ecosystem = "RubyGems"
		case prefix == "nodePackages":
			ecosystem = "npm"
		}
	}

	// Strip trailing known Nix output suffixes, e.g. `-dev`, `-lib`, `-man`.
	for _, suf := range outputSuffixes {
		if strings.HasSuffix(work, suf) && len(work) > len(suf) {
			candidate := strings.TrimSuffix(work, suf)
			if hasVersionBoundary(candidate) {
				output = strings.TrimPrefix(suf, "-")
				work = candidate
				break
			}
		}
	}

	p, v := splitDrvName(work)
	if p == "" || v == "" {
		return storeName, work, "", output, ecosystem, false, "no version boundary found in store path name"
	}

	// Reject raw source scripts or patch files that happen to contain digits only in extension/date without a real package version.
	lower := strings.ToLower(work)
	for _, ext := range []string{".sh", ".patch", ".diff", ".conf", ".json", ".toml", ".yaml", ".yml", ".txt"} {
		if strings.HasSuffix(lower, ext) {
			return storeName, work, "", output, ecosystem, false, "store path appears to be a script or config file, not a package"
		}
	}

	return storeName, p, v, output, ecosystem, true, ""
}

func hasVersionBoundary(s string) bool {
	_, v := splitDrvName(s)
	return v != ""
}

// splitDrvName implements Nix's `builtins.parseDrvName` split rule:
// the version starts after the first `-` that is immediately followed by a digit.
func splitDrvName(s string) (string, string) {
	for i := 0; i < len(s)-1; i++ {
		if s[i] == '-' && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

// InferEcosystemFromURL attempts to infer an OSV ecosystem from an origin/source URL.
func InferEcosystemFromURL(rawURL string) string {
	u := strings.ToLower(strings.TrimSpace(rawURL))
	switch {
	case strings.Contains(u, "pypi.org"), strings.Contains(u, "files.pythonhosted.org"), strings.HasPrefix(u, "mirror://pypi/"):
		return "PyPI"
	case strings.Contains(u, "crates.io"):
		return "crates.io"
	case strings.Contains(u, "registry.npmjs.org"), strings.Contains(u, "registry.yarnpkg.com"):
		return "npm"
	case strings.Contains(u, "proxy.golang.org"), strings.Contains(u, "sum.golang.org"):
		return "Go"
	case strings.Contains(u, "hackage.haskell.org"), strings.HasPrefix(u, "mirror://hackage/"):
		return "Hackage"
	case strings.Contains(u, "rubygems.org"):
		return "RubyGems"
	case strings.Contains(u, "repo1.maven.org"), strings.Contains(u, "repo.maven.apache.org"):
		return "Maven"
	case strings.Contains(u, "packagist.org"):
		return "Packagist"
	case strings.Contains(u, "nuget.org"):
		return "NuGet"
	default:
		return ""
	}
}

// BuildPURL constructs a Package URL (PURL) for an identified package.
func BuildPURL(pkg Package) string {
	if pkg.PURL != "" {
		return pkg.PURL
	}
	if !pkg.Identified || pkg.PName == "" || pkg.Version == "" {
		return ""
	}

	purlType := "nix"
	switch pkg.Ecosystem {
	case "PyPI":
		purlType = "pypi"
	case "crates.io":
		purlType = "cargo"
	case "npm":
		purlType = "npm"
	case "Go":
		purlType = "golang"
	case "Hackage":
		purlType = "hackage"
	case "RubyGems":
		purlType = "gem"
	case "Maven":
		purlType = "maven"
	case "NuGet":
		purlType = "nuget"
	case "Packagist":
		purlType = "composer"
	}

	name := url.PathEscape(pkg.PName)
	ver := url.PathEscape(pkg.Version)
	return fmt.Sprintf("pkg:%s/%s@%s", purlType, name, ver)
}

// BuildClosure combines path-info entries with optional derivation metadata to produce a Closure.
func BuildClosure(target string, entries []PathInfoEntry, drvs map[string]DerivationInfo) *Closure {
	// Index src derivations by their output or basename so we can find origin URLs.
	srcURLByDrv := make(map[string]string, len(drvs))
	for drvPath, d := range drvs {
		if len(d.URLs) > 0 {
			srcURLByDrv[drvPath] = d.URLs[0]
		}
	}

	c := &Closure{
		Target: target,
	}

	for _, e := range entries {
		storeName, pname, version, output, ecosystem, identified, reason := ParseStorePathName(e.Path)
		pkg := Package{
			StorePath:          e.Path,
			StoreName:          storeName,
			PName:              pname,
			Version:            version,
			Output:             output,
			Ecosystem:          ecosystem,
			NarHash:            e.NarHash,
			NarSize:            e.NarSize,
			Deriver:            e.Deriver,
			References:         e.References,
			Identified:         identified,
			UnidentifiedReason: reason,
			MetadataSource:     "store-path",
		}

		if e.Deriver != "" {
			if drv, ok := drvs[e.Deriver]; ok {
				if drv.PName != "" {
					pkg.PName = drv.PName
					pkg.MetadataSource = "derivation"
				}
				if drv.Version != "" {
					pkg.Version = drv.Version
					pkg.MetadataSource = "derivation"
				}
				if pkg.PName != "" && pkg.Version != "" {
					pkg.Identified = true
					pkg.UnidentifiedReason = ""
				}
				if drv.Homepage != "" {
					pkg.Homepage = drv.Homepage
				}
				if drv.License != "" {
					pkg.License = drv.License
				}
				if drv.CPE != "" {
					pkg.CPE = drv.CPE
				}
				if drv.PURL != "" {
					pkg.PURL = drv.PURL
				}
				if len(drv.URLs) > 0 {
					pkg.OriginURL = drv.URLs[0]
				} else {
					// Check input derivations for a source tarball/fetchurl derivation with URLs.
					for _, inDrv := range drv.InputDrvs {
						if u, ok := srcURLByDrv[inDrv]; ok {
							pkg.OriginURL = u
							break
						}
					}
				}
			}
		}

		if pkg.Ecosystem == "" && pkg.OriginURL != "" {
			pkg.Ecosystem = InferEcosystemFromURL(pkg.OriginURL)
		}
		if pkg.Ecosystem == "" && pkg.Homepage != "" {
			pkg.Ecosystem = InferEcosystemFromURL(pkg.Homepage)
		}

		pkg.PURL = BuildPURL(pkg)

		c.Packages = append(c.Packages, pkg)
		if !pkg.Identified {
			c.Unidentified = append(c.Unidentified, pkg)
		}
	}

	return c
}
