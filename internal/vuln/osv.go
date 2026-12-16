package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const DefaultOSVBaseURL = "https://api.osv.dev"

// OSVClient queries OSV.dev with on-disk caching and offline mode support.
type OSVClient struct {
	BaseURL string
	HTTP    *http.Client
	Cache   *Cache
	Offline bool
}

// PackageQuery identifies a package+version to query against OSV.
type PackageQuery struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// OSVVuln represents the fields of an OSV vulnerability record we use.
type OSVVuln struct {
	ID               string                 `json:"id"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Aliases          []string               `json:"aliases"`
	Severity         []OSVSeverity          `json:"severity"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
	Affected         []OSVAffected          `json:"affected"`
}

type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type OSVAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced,omitempty"`
			Fixed      string `json:"fixed,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type osvBatchRequest struct {
	Queries []osvSingleQuery `json:"queries"`
}

type osvSingleQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem,omitempty"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
	} `json:"results"`
}

type cachedQueryResult struct {
	VulnIDs []string `json:"vulnIds"`
}

func (c *OSVClient) baseURL() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultOSVBaseURL
}

func (c *OSVClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// QueryBatch returns matching OSV vulnerability IDs for each query, using disk cache where available.
func (c *OSVClient) QueryBatch(ctx context.Context, queries []PackageQuery) ([][]string, error) {
	results := make([][]string, len(queries))
	var missingIdx []int

	for i, q := range queries {
		path := c.Cache.osvQueryPath(q.Ecosystem, q.Name, q.Version)
		data, ok, err := c.Cache.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read OSV query cache: %w", err)
		}
		if ok {
			var cached cachedQueryResult
			if err := json.Unmarshal(data, &cached); err != nil {
				return nil, fmt.Errorf("parse OSV query cache %s: %w", path, err)
			}
			results[i] = cached.VulnIDs
		} else {
			missingIdx = append(missingIdx, i)
		}
	}

	if len(missingIdx) == 0 {
		return results, nil
	}
	if c.Offline {
		q := queries[missingIdx[0]]
		return nil, fmt.Errorf("offline mode: missing OSV cache for %s@%s (ecosystem=%q) and %d other package(s)",
			q.Name, q.Version, q.Ecosystem, len(missingIdx)-1)
	}

	const chunkSize = 100
	for start := 0; start < len(missingIdx); start += chunkSize {
		end := start + chunkSize
		if end > len(missingIdx) {
			end = len(missingIdx)
		}
		chunk := missingIdx[start:end]

		reqBody := osvBatchRequest{Queries: make([]osvSingleQuery, len(chunk))}
		for j, idx := range chunk {
			q := queries[idx]
			reqBody.Queries[j].Package.Name = q.Name
			reqBody.Queries[j].Package.Ecosystem = q.Ecosystem
			reqBody.Queries[j].Version = q.Version
		}

		payload, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/v1/querybatch", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "nix-closure-triage/0.1")

		resp, err := c.httpClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("OSV querybatch request failed: %w", err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read OSV querybatch response: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("OSV querybatch HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var batchResp osvBatchResponse
		if err := json.Unmarshal(body, &batchResp); err != nil {
			return nil, fmt.Errorf("parse OSV querybatch response: %w", err)
		}
		if len(batchResp.Results) != len(chunk) {
			return nil, fmt.Errorf("OSV querybatch returned %d results for %d queries", len(batchResp.Results), len(chunk))
		}

		for j, idx := range chunk {
			var ids []string
			for _, v := range batchResp.Results[j].Vulns {
				if v.ID != "" {
					ids = append(ids, v.ID)
				}
			}
			sort.Strings(ids)
			results[idx] = ids

			q := queries[idx]
			cachedBytes, _ := json.Marshal(cachedQueryResult{VulnIDs: ids})
			if err := c.Cache.WriteFile(c.Cache.osvQueryPath(q.Ecosystem, q.Name, q.Version), cachedBytes); err != nil {
				return nil, err
			}
		}
	}

	return results, nil
}

// FetchVulns hydrates full OSV vulnerability records for the given IDs using disk cache + bounded concurrency.
func (c *OSVClient) FetchVulns(ctx context.Context, ids []string) (map[string]OSVVuln, error) {
	unique := dedupeSortedStrings(ids)
	out := make(map[string]OSVVuln, len(unique))
	var missing []string

	for _, id := range unique {
		path := c.Cache.osvVulnPath(id)
		data, ok, err := c.Cache.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read OSV vuln cache %s: %w", id, err)
		}
		if ok {
			var v OSVVuln
			if err := json.Unmarshal(data, &v); err != nil {
				return nil, fmt.Errorf("parse OSV vuln cache %s: %w", id, err)
			}
			out[id] = v
		} else {
			missing = append(missing, id)
		}
	}

	if len(missing) == 0 {
		return out, nil
	}
	if c.Offline {
		return nil, fmt.Errorf("offline mode: missing cached OSV vulnerability record %s (and %d more)", missing[0], len(missing)-1)
	}

	const workers = 8
	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error

	for _, id := range missing {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			v, raw, err := c.fetchSingleVuln(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			out[id] = v
			if werr := c.Cache.WriteFile(c.Cache.osvVulnPath(id), raw); werr != nil && firstErr == nil {
				firstErr = werr
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (c *OSVClient) fetchSingleVuln(ctx context.Context, id string) (OSVVuln, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL()+"/v1/vulns/"+id, nil)
	if err != nil {
		return OSVVuln{}, nil, err
	}
	req.Header.Set("User-Agent", "nix-closure-triage/0.1")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return OSVVuln{}, nil, fmt.Errorf("fetch OSV vuln %s: %w", id, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return OSVVuln{}, nil, fmt.Errorf("read OSV vuln %s: %w", id, err)
	}
	if resp.StatusCode != http.StatusOK {
		return OSVVuln{}, nil, fmt.Errorf("fetch OSV vuln %s: HTTP %d", id, resp.StatusCode)
	}

	var v OSVVuln
	if err := json.Unmarshal(body, &v); err != nil {
		return OSVVuln{}, nil, fmt.Errorf("parse OSV vuln %s: %w", id, err)
	}
	return v, body, nil
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// ExtractCVEFromID extracts an embedded CVE ID from a distro-prefixed OSV ID (e.g. ALPINE-CVE-2024-1234).
func ExtractCVEFromID(id string) string {
	return cveRe.FindString(strings.ToUpper(id))
}

// SelectRepresentativeIDs collapses distro-mirrored OSV IDs that embed the same CVE ID
// so we fetch one authoritative OSV record per CVE rather than 5 distro copies.
func SelectRepresentativeIDs(ids []string) []string {
	byKey := make(map[string]string)
	for _, id := range ids {
		cve := ExtractCVEFromID(id)
		key := id
		if cve != "" {
			key = cve
		}
		cur, exists := byKey[key]
		if !exists || idPriority(id) < idPriority(cur) || (idPriority(id) == idPriority(cur) && id < cur) {
			byKey[key] = id
		}
	}
	out := make([]string, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func idPriority(id string) int {
	upper := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(upper, "CVE-"):
		return 0
	case strings.HasPrefix(upper, "GHSA-"):
		return 1
	case strings.HasPrefix(upper, "PYSEC-"), strings.HasPrefix(upper, "RUSTSEC-"), strings.HasPrefix(upper, "GO-"):
		return 2
	case strings.HasPrefix(upper, "DEBIAN-"):
		return 3
	case strings.HasPrefix(upper, "UBUNTU-"):
		return 4
	case strings.HasPrefix(upper, "ALPINE-"):
		return 5
	default:
		return 6
	}
}

// ExtractSeverity derives a normalized severity label (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN)
// and optional numeric CVSS score from an OSV record.
func ExtractSeverity(v OSVVuln) (string, float64) {
	// 1. Check database_specific.severity if present (common on GHSA / distro advisories).
	if v.DatabaseSpecific != nil {
		if s, ok := v.DatabaseSpecific["severity"].(string); ok {
			if norm := normalizeSeverity(s); norm != "UNKNOWN" {
				return norm, scoreFromLabel(norm)
			}
		}
	}
	for _, aff := range v.Affected {
		if aff.DatabaseSpecific != nil {
			if s, ok := aff.DatabaseSpecific["severity"].(string); ok {
				if norm := normalizeSeverity(s); norm != "UNKNOWN" {
					return norm, scoreFromLabel(norm)
				}
			}
		}
	}

	// 2. Check numeric or CVSS v3 vector in severity[].score.
	for _, sev := range v.Severity {
		if f, err := strconv.ParseFloat(strings.TrimSpace(sev.Score), 64); err == nil && f >= 0 && f <= 10 {
			return labelFromCVSS(f), f
		}
		if strings.HasPrefix(sev.Score, "CVSS:3.") {
			score := estimateCVSS3BaseScore(sev.Score)
			if score > 0 {
				return labelFromCVSS(score), score
			}
		}
	}

	return "UNKNOWN", 0
}

func normalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH", "IMPORTANT":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func labelFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func scoreFromLabel(label string) float64 {
	switch label {
	case "CRITICAL":
		return 9.5
	case "HIGH":
		return 7.5
	case "MEDIUM":
		return 5.5
	case "LOW":
		return 2.5
	default:
		return 0
	}
}

// estimateCVSS3BaseScore computes an approximate CVSS v3.x base score from a vector string
// when only the vector is provided by OSV (no external dependency needed).
func estimateCVSS3BaseScore(vec string) float64 {
	parts := strings.Split(vec, "/")
	m := make(map[string]string, len(parts))
	for _, p := range parts {
		if kv := strings.SplitN(p, ":", 2); len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	// Impact sub-metrics C, I, A
	impactWeight := func(v string) float64 {
		switch v {
		case "H":
			return 0.56
		case "L":
			return 0.22
		default:
			return 0.0
		}
	}
	iss := 1.0 - (1.0-impactWeight(m["C"]))*(1.0-impactWeight(m["I"]))*(1.0-impactWeight(m["A"]))
	if iss <= 0 {
		return 0
	}

	var impact float64
	changed := m["S"] == "C"
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}

	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	var pr float64
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[m["PR"]]
	} else {
		pr = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	}
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	if av == 0 || ac == 0 || pr == 0 || ui == 0 {
		return 0
	}

	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if changed {
		base = 1.08 * (impact + exploitability)
	} else {
		base = impact + exploitability
	}
	if base > 10.0 {
		base = 10.0
	}
	// CVSS v3 roundup to 1 decimal place
	return float64(int(base*10+0.999999)) / 10.0
}

func pow(x float64, n int) float64 {
	res := 1.0
	for i := 0; i < n; i++ {
		res *= x
	}
	return res
}

// ExtractFixedVersion returns the first fixed version for the given package name/ecosystem if present.
func ExtractFixedVersion(v OSVVuln, pname, ecosystem string) string {
	pnameLower := strings.ToLower(pname)
	ecoLower := strings.ToLower(ecosystem)

	// Prefer exact package+ecosystem match, then package name match, then any fixed event.
	for pass := 0; pass < 3; pass++ {
		for _, aff := range v.Affected {
			nameMatch := strings.ToLower(aff.Package.Name) == pnameLower
			ecoMatch := ecoLower == "" || strings.ToLower(aff.Package.Ecosystem) == ecoLower
			if pass == 0 && !(nameMatch && ecoMatch) {
				continue
			}
			if pass == 1 && !nameMatch {
				continue
			}
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					if ev.Fixed != "" {
						return ev.Fixed
					}
				}
			}
		}
	}
	return ""
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
