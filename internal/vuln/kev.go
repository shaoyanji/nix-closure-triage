package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEntry represents a single entry in the CISA Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

// KEVCatalog holds the parsed CISA KEV catalog indexed by uppercase CVE ID.
type KEVCatalog struct {
	CatalogVersion string
	DateReleased   string
	ByCVE          map[string]KEVEntry
}

type kevFeedRaw struct {
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// ParseKEVJSON parses raw CISA KEV catalog JSON.
func ParseKEVJSON(data []byte) (*KEVCatalog, error) {
	var raw kevFeedRaw
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse CISA KEV JSON: %w", err)
	}
	cat := &KEVCatalog{
		CatalogVersion: raw.CatalogVersion,
		DateReleased:   raw.DateReleased,
		ByCVE:          make(map[string]KEVEntry, len(raw.Vulnerabilities)),
	}
	for _, v := range raw.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id != "" {
			cat.ByCVE[id] = v
		}
	}
	return cat, nil
}

// Lookup checks if a CVE ID is present in the CISA KEV catalog.
func (k *KEVCatalog) Lookup(cveID string) (KEVEntry, bool) {
	if k == nil {
		return KEVEntry{}, false
	}
	e, ok := k.ByCVE[strings.ToUpper(strings.TrimSpace(cveID))]
	return e, ok
}

// LoadKEV loads the CISA KEV catalog from cache, or downloads and caches it when online.
func LoadKEV(ctx context.Context, cache *Cache, client *http.Client, kevURL string, offline bool) (*KEVCatalog, error) {
	if kevURL == "" {
		kevURL = DefaultKEVURL
	}
	path := cache.kevPath()
	if data, ok, err := cache.ReadFile(path); err != nil {
		return nil, fmt.Errorf("read KEV cache: %w", err)
	} else if ok {
		return ParseKEVJSON(data)
	}

	if offline {
		return nil, fmt.Errorf("offline mode: CISA KEV catalog not found in cache (%s)", path)
	}

	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, kevURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nix-closure-triage/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download CISA KEV catalog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download CISA KEV catalog: HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read CISA KEV response: %w", err)
	}

	cat, err := ParseKEVJSON(data)
	if err != nil {
		return nil, err
	}
	if err := cache.WriteFile(path, data); err != nil {
		return nil, err
	}
	return cat, nil
}
