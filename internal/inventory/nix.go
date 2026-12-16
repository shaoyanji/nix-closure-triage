package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// CollectOptions configures how a Nix closure inventory is gathered.
type CollectOptions struct {
	Target       string
	PathInfoJSON string // optional pre-captured `nix path-info -r --json` file
	SkipDeriver  bool
}

// Collect gathers closure inventory from a flake reference, store path, or pre-captured path-info JSON.
func Collect(ctx context.Context, opts CollectOptions) (*Closure, error) {
	if opts.Target == "" && opts.PathInfoJSON == "" {
		return nil, fmt.Errorf("a flake reference, store path, or --path-info-json is required")
	}

	var rawPathInfo []byte
	var err error
	if opts.PathInfoJSON != "" {
		rawPathInfo, err = os.ReadFile(opts.PathInfoJSON)
		if err != nil {
			return nil, fmt.Errorf("read path-info JSON %s: %w", opts.PathInfoJSON, err)
		}
	} else {
		rawPathInfo, err = runNix(ctx, "path-info", "-r", "--json", opts.Target)
		if err != nil {
			return nil, fmt.Errorf("nix path-info failed for %q: %w", opts.Target, err)
		}
	}

	entries, err := ParsePathInfoJSON(rawPathInfo)
	if err != nil {
		return nil, err
	}

	drvs := make(map[string]DerivationInfo)
	if !opts.SkipDeriver {
		drvPaths := collectExistingDrvPaths(entries)
		if len(drvPaths) > 0 {
			fetched, ferr := fetchDerivations(ctx, drvPaths)
			if ferr == nil {
				for k, v := range fetched {
					drvs[k] = v
				}
				// Second pass: fetch any existing source inputDrvs (e.g. fetchurl/source tarballs)
				// to recover origin URLs without evaluating nixpkgs.
				srcDrvs := collectExistingSrcInputDrvs(fetched, drvs)
				if len(srcDrvs) > 0 {
					if srcFetched, serr := fetchDerivations(ctx, srcDrvs); serr == nil {
						for k, v := range srcFetched {
							drvs[k] = v
						}
					}
				}
			}
		}
	}

	target := opts.Target
	if target == "" {
		target = opts.PathInfoJSON
	}
	closure := BuildClosure(target, entries, drvs)

	// Best-effort single-target flake `.meta` enrichment (never evaluates full nixpkgs).
	if opts.PathInfoJSON == "" && opts.Target != "" && !strings.HasPrefix(opts.Target, "/nix/store/") {
		enrichRootFromFlakeMeta(ctx, opts.Target, closure)
	}

	return closure, nil
}

func runNix(ctx context.Context, args ...string) ([]byte, error) {
	fullArgs := append([]string{"--extra-experimental-features", "nix-command flakes"}, args...)
	cmd := exec.CommandContext(ctx, "nix", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func collectExistingDrvPaths(entries []PathInfoEntry) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, e := range entries {
		if e.Deriver == "" {
			continue
		}
		if _, ok := seen[e.Deriver]; ok {
			continue
		}
		if _, err := os.Stat(e.Deriver); err == nil {
			seen[e.Deriver] = struct{}{}
			out = append(out, e.Deriver)
		}
	}
	sort.Strings(out)
	return out
}

func collectExistingSrcInputDrvs(fetched map[string]DerivationInfo, existing map[string]DerivationInfo) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, d := range fetched {
		if len(d.URLs) > 0 {
			continue
		}
		for _, inDrv := range d.InputDrvs {
			if _, ok := existing[inDrv]; ok {
				continue
			}
			if _, ok := seen[inDrv]; ok {
				continue
			}
			// Heuristic: only inspect likely source fetcher derivations (tarballs, source, fetchurl)
			// to keep derivation inspection fast.
			lower := strings.ToLower(inDrv)
			if !strings.Contains(lower, "source") &&
				!strings.Contains(lower, ".tar") &&
				!strings.Contains(lower, ".tgz") &&
				!strings.Contains(lower, ".zip") &&
				!strings.Contains(lower, ".crate") &&
				!strings.Contains(lower, ".whl") {
				continue
			}
			if _, err := os.Stat(inDrv); err == nil {
				seen[inDrv] = struct{}{}
				out = append(out, inDrv)
			}
		}
	}
	sort.Strings(out)
	return out
}

func fetchDerivations(ctx context.Context, drvPaths []string) (map[string]DerivationInfo, error) {
	const batchSize = 64
	out := make(map[string]DerivationInfo, len(drvPaths))
	for i := 0; i < len(drvPaths); i += batchSize {
		end := i + batchSize
		if end > len(drvPaths) {
			end = len(drvPaths)
		}
		args := append([]string{"derivation", "show"}, drvPaths[i:end]...)
		raw, err := runNix(ctx, args...)
		if err != nil {
			return out, err
		}
		parsed, err := ParseDerivationJSON(raw)
		if err != nil {
			return out, err
		}
		for k, v := range parsed {
			out[k] = v
		}
	}
	return out, nil
}

type flakeMeta struct {
	Homepage    string          `json:"homepage"`
	License     json.RawMessage `json:"license"`
	Identifiers *struct {
		CPEParts *struct {
			Vendor  string `json:"vendor"`
			Product string `json:"product"`
			Version string `json:"version"`
		} `json:"cpeParts"`
	} `json:"identifiers"`
}

func enrichRootFromFlakeMeta(ctx context.Context, flakeRef string, closure *Closure) {
	evalCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Resolve exact root store path for this flakeRef.
	rootOut, err := runNix(evalCtx, "path-info", "--json", flakeRef)
	if err != nil {
		return
	}
	rootEntries, err := ParsePathInfoJSON(rootOut)
	if err != nil || len(rootEntries) == 0 {
		return
	}
	rootPath := rootEntries[0].Path

	metaOut, err := runNix(evalCtx, "eval", "--json", flakeRef+".meta")
	if err != nil {
		return
	}
	var m flakeMeta
	if err := json.Unmarshal(metaOut, &m); err != nil {
		return
	}

	lic := extractSPDXLicense(m.License)
	var cpe string
	if m.Identifiers != nil && m.Identifiers.CPEParts != nil {
		cp := m.Identifiers.CPEParts
		if cp.Vendor != "" && cp.Product != "" {
			v := cp.Version
			if v == "" {
				v = "*"
			}
			cpe = fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*", cp.Vendor, cp.Product, v)
		}
	}

	for i := range closure.Packages {
		if closure.Packages[i].StorePath != rootPath {
			continue
		}
		if closure.Packages[i].Homepage == "" && m.Homepage != "" {
			closure.Packages[i].Homepage = m.Homepage
		}
		if closure.Packages[i].License == "" && lic != "" {
			closure.Packages[i].License = lic
		}
		if closure.Packages[i].CPE == "" && cpe != "" {
			closure.Packages[i].CPE = cpe
		}
		break
	}
}

func extractSPDXLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var single struct {
		SPDXID   string `json:"spdxId"`
		FullName string `json:"fullName"`
	}
	if err := json.Unmarshal(raw, &single); err == nil {
		if single.SPDXID != "" {
			return single.SPDXID
		}
		if single.FullName != "" {
			return single.FullName
		}
	}
	var list []struct {
		SPDXID   string `json:"spdxId"`
		FullName string `json:"fullName"`
	}
	if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		var ids []string
		for _, l := range list {
			if l.SPDXID != "" {
				ids = append(ids, l.SPDXID)
			} else if l.FullName != "" {
				ids = append(ids, l.FullName)
			}
		}
		return strings.Join(ids, " OR ")
	}
	return ""
}
