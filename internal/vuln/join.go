package vuln

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
)

// MatchConfidence indicates how strongly a Nix package matched an OSV package identity.
type MatchConfidence string

const (
	ConfidenceExact MatchConfidence = "exact"
	ConfidenceFuzzy MatchConfidence = "fuzzy"
)

// Finding is a deduplicated vulnerability matched against one or more store paths in a closure.
type Finding struct {
	ID               string          `json:"id"`
	OSVIDs           []string        `json:"osvIds"`
	Aliases          []string        `json:"aliases,omitempty"`
	Package          string          `json:"package"`
	Version          string          `json:"version"`
	Ecosystem        string          `json:"ecosystem,omitempty"`
	StorePaths       []string        `json:"storePaths"`
	Summary          string          `json:"summary,omitempty"`
	Severity         string          `json:"severity"`
	CVSSScore        float64         `json:"cvssScore,omitempty"`
	KEV              bool            `json:"kev"`
	KEVDateAdded     string          `json:"kevDateAdded,omitempty"`
	KEVDueDate       string          `json:"kevDueDate,omitempty"`
	KEVRansomwareUse string          `json:"kevRansomwareUse,omitempty"`
	FixedVersion     string          `json:"fixedVersion,omitempty"`
	MatchConfidence  MatchConfidence `json:"matchConfidence"`
	MatchReason      string          `json:"matchReason"`
}

// JoinResult holds the deduplicated vulnerability findings plus explicitly unmatched packages.
type JoinResult struct {
	Target            string              `json:"target"`
	TotalPackages     int                 `json:"totalPackages"`
	QueriedPackages   int                 `json:"queriedPackages"`
	KEVCatalogVersion string              `json:"kevCatalogVersion,omitempty"`
	Findings          []Finding           `json:"findings"`
	Unmatched         []inventory.Package `json:"unmatched,omitempty"`
}

// JoinOptions configures OSV + CISA KEV vulnerability joining.
type JoinOptions struct {
	CacheDir   string
	Offline    bool
	OSVBaseURL string
	KEVURL     string
	HTTPClient *http.Client
}

type pkgGroup struct {
	Query      PackageQuery
	StorePaths []string
	Confidence MatchConfidence
	Reason     string
}

// Join queries OSV + CISA KEV for every identified package in closure, deduplicating across
// transitive dependencies and multiple Nix outputs, and preserving unmatched packages explicitly.
func Join(ctx context.Context, closure *inventory.Closure, opts JoinOptions) (*JoinResult, error) {
	cache := NewCache(opts.CacheDir)

	kevCat, err := LoadKEV(ctx, cache, opts.HTTPClient, opts.KEVURL, opts.Offline)
	if err != nil {
		return nil, err
	}

	// Group identified store paths by (Ecosystem, PName, Version) to avoid duplicate OSV queries
	// across multi-output derivations (e.g. openssl-lib, openssl-dev) and transitive references.
	groupOrder := make([]string, 0)
	groups := make(map[string]*pkgGroup)
	var unmatched []inventory.Package

	for _, pkg := range closure.Packages {
		if !pkg.Identified || pkg.PName == "" || pkg.Version == "" {
			unmatched = append(unmatched, pkg)
			continue
		}
		key := pkg.Ecosystem + "\x00" + pkg.PName + "\x00" + pkg.Version
		g, ok := groups[key]
		if !ok {
			conf := ConfidenceFuzzy
			reason := "cross-ecosystem pname+version match (no Nix ecosystem in OSV)"
			if pkg.Ecosystem != "" {
				conf = ConfidenceExact
				reason = "exact ecosystem+pname+version match (" + pkg.Ecosystem + ")"
			}
			g = &pkgGroup{
				Query: PackageQuery{
					Ecosystem: pkg.Ecosystem,
					Name:      pkg.PName,
					Version:   pkg.Version,
				},
				Confidence: conf,
				Reason:     reason,
			}
			groups[key] = g
			groupOrder = append(groupOrder, key)
		}
		g.StorePaths = append(g.StorePaths, pkg.StorePath)
	}
	sort.Strings(groupOrder)

	queries := make([]PackageQuery, len(groupOrder))
	for i, k := range groupOrder {
		queries[i] = groups[k].Query
	}

	osvClient := &OSVClient{
		BaseURL: opts.OSVBaseURL,
		HTTP:    opts.HTTPClient,
		Cache:   cache,
		Offline: opts.Offline,
	}

	batchIDs, err := osvClient.QueryBatch(ctx, queries)
	if err != nil {
		return nil, err
	}

	// Select one representative OSV ID per embedded CVE to hydrate quickly.
	var toFetch []string
	repByGroup := make([][]string, len(groupOrder))
	for i, ids := range batchIDs {
		reps := SelectRepresentativeIDs(ids)
		repByGroup[i] = reps
		toFetch = append(toFetch, reps...)
	}

	vulnsByID, err := osvClient.FetchVulns(ctx, toFetch)
	if err != nil {
		return nil, err
	}

	// Dedupe findings by (CanonicalID, PName, Version).
	deduped := make(map[string]*Finding)
	for i, key := range groupOrder {
		g := groups[key]
		for _, osvID := range repByGroup[i] {
			v, ok := vulnsByID[osvID]
			if !ok {
				continue
			}

			canonicalID, allAliases := canonicalizeVulnID(v)
			fKey := canonicalID + "\x00" + g.Query.Name + "\x00" + g.Query.Version
			sev, score := ExtractSeverity(v)
			fixed := ExtractFixedVersion(v, g.Query.Name, g.Query.Ecosystem)
			kevEntry, inKEV := lookupKEV(kevCat, canonicalID, allAliases)

			existing, exists := deduped[fKey]
			if !exists {
				deduped[fKey] = &Finding{
					ID:               canonicalID,
					OSVIDs:           []string{v.ID},
					Aliases:          allAliases,
					Package:          g.Query.Name,
					Version:          g.Query.Version,
					Ecosystem:        g.Query.Ecosystem,
					StorePaths:       dedupeSortedStrings(g.StorePaths),
					Summary:          v.Summary,
					Severity:         sev,
					CVSSScore:        score,
					KEV:              inKEV,
					KEVDateAdded:     kevEntry.DateAdded,
					KEVDueDate:       kevEntry.DueDate,
					KEVRansomwareUse: kevEntry.KnownRansomwareCampaignUse,
					FixedVersion:     fixed,
					MatchConfidence:  g.Confidence,
					MatchReason:      g.Reason,
				}
			} else {
				existing.OSVIDs = dedupeSortedStrings(append(existing.OSVIDs, v.ID))
				existing.Aliases = dedupeSortedStrings(append(existing.Aliases, allAliases...))
				existing.StorePaths = dedupeSortedStrings(append(existing.StorePaths, g.StorePaths...))
				if severityRank(sev) < severityRank(existing.Severity) {
					existing.Severity = sev
					existing.CVSSScore = score
				}
				if existing.FixedVersion == "" && fixed != "" {
					existing.FixedVersion = fixed
				}
				if existing.Summary == "" && v.Summary != "" {
					existing.Summary = v.Summary
				}
				if !existing.KEV && inKEV {
					existing.KEV = true
					existing.KEVDateAdded = kevEntry.DateAdded
					existing.KEVDueDate = kevEntry.DueDate
					existing.KEVRansomwareUse = kevEntry.KnownRansomwareCampaignUse
				}
				if g.Confidence == ConfidenceExact && existing.MatchConfidence != ConfidenceExact {
					existing.MatchConfidence = ConfidenceExact
					existing.MatchReason = g.Reason
				}
			}
		}
	}

	findings := make([]Finding, 0, len(deduped))
	for _, f := range deduped {
		findings = append(findings, *f)
	}
	sortFindings(findings)

	return &JoinResult{
		Target:            closure.Target,
		TotalPackages:     len(closure.Packages),
		QueriedPackages:   len(groupOrder),
		KEVCatalogVersion: kevCat.CatalogVersion,
		Findings:          findings,
		Unmatched:         unmatched,
	}, nil
}

func canonicalizeVulnID(v OSVVuln) (string, []string) {
	all := make([]string, 0, len(v.Aliases)+2)
	all = append(all, v.Aliases...)
	if cve := ExtractCVEFromID(v.ID); cve != "" {
		all = append(all, cve)
	}

	var cves []string
	for _, a := range all {
		up := strings.ToUpper(strings.TrimSpace(a))
		if strings.HasPrefix(up, "CVE-") {
			cves = append(cves, up)
		}
	}
	sort.Strings(cves)

	canonical := v.ID
	if len(cves) > 0 {
		canonical = cves[0]
	}

	aliases := make([]string, 0, len(all))
	for _, a := range all {
		if a != "" && a != canonical {
			aliases = append(aliases, a)
		}
	}
	if v.ID != canonical {
		aliases = append(aliases, v.ID)
	}
	return canonical, dedupeSortedStrings(aliases)
}

func lookupKEV(cat *KEVCatalog, canonicalID string, aliases []string) (KEVEntry, bool) {
	if e, ok := cat.Lookup(canonicalID); ok {
		return e, true
	}
	for _, a := range aliases {
		if e, ok := cat.Lookup(a); ok {
			return e, true
		}
	}
	return KEVEntry{}, false
}

func severityRank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].KEV != findings[j].KEV {
			return findings[i].KEV
		}
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		if findings[i].Package != findings[j].Package {
			return findings[i].Package < findings[j].Package
		}
		return findings[i].Version < findings[j].Version
	})
}
