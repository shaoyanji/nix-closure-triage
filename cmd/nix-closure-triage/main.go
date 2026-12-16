package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
	"github.com/shaoyanji/nix-closure-triage/internal/sbom"
	"github.com/shaoyanji/nix-closure-triage/internal/triage"
	"github.com/shaoyanji/nix-closure-triage/internal/vuln"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nix-closure-triage", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		sbomOut      string
		sbomOnly     bool
		jsonOut      string
		mdOut        string
		allowlist    string
		cacheDir     string
		offline      bool
		failOn       string
		pathInfoJSON string
		noDeriver    bool
		showVersion  bool
	)

	fs.StringVar(&sbomOut, "sbom-out", "", "Write CycloneDX 1.5 JSON SBOM to path ('-' for stdout)")
	fs.BoolVar(&sbomOnly, "sbom-only", false, "Emit only the CycloneDX 1.5 SBOM and exit")
	fs.StringVar(&jsonOut, "json-out", "", "Write VEX triage report JSON to path ('-' for stdout)")
	fs.StringVar(&mdOut, "md-out", "", "Write human-readable Markdown triage summary to path ('-' for stdout)")
	fs.StringVar(&allowlist, "allowlist", "", "Path to VEX allowlist file (.toml, .yaml, or .yml)")
	fs.StringVar(&cacheDir, "cache-dir", vuln.DefaultCacheDir(), "Disk cache directory for OSV and CISA KEV")
	fs.BoolVar(&offline, "offline", false, "Use cached OSV and CISA KEV data only (no network requests)")
	fs.StringVar(&failOn, "fail-on", "kev", "CI gate policy: kev, high, or any")
	fs.StringVar(&pathInfoJSON, "path-info-json", "", "Read pre-captured 'nix path-info -r --json' file instead of invoking nix")
	fs.BoolVar(&noDeriver, "no-deriver", false, "Skip 'nix derivation show' metadata enrichment")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: nix-closure-triage [flags] <flake-ref-or-store-path>\n\n")
		fmt.Fprintf(stderr, "Collects a Nix closure inventory, emits a CycloneDX 1.5 SBOM, joins against OSV + CISA KEV,\n")
		fmt.Fprintf(stderr, "and produces a VEX-style triage report with a CI gate.\n\n")
		fmt.Fprintf(stderr, "Exit codes:\n")
		fmt.Fprintf(stderr, "  0  Clean (CI gate passed)\n")
		fmt.Fprintf(stderr, "  1  CI gate triggered (e.g. KEV-present-and-affected)\n")
		fmt.Fprintf(stderr, "  2  Tool or configuration error\n\n")
		fmt.Fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if showVersion {
		fmt.Fprintf(stdout, "nix-closure-triage %s\n", version)
		return 0
	}

	policy, err := triage.ParseFailOn(failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" && pathInfoJSON == "" {
		fmt.Fprintf(stderr, "error: missing target <flake-ref-or-store-path> (or --path-info-json)\n\n")
		fs.Usage()
		return 2
	}

	var al *triage.Allowlist
	if allowlist != "" {
		al, err = triage.LoadAllowlist(allowlist)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	closure, err := inventory.Collect(ctx, inventory.CollectOptions{
		Target:       target,
		PathInfoJSON: pathInfoJSON,
		SkipDeriver:  noDeriver,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	now := time.Now().UTC()
	if sbomOnly && sbomOut == "" {
		sbomOut = "-"
	}
	if sbomOut != "" {
		bom := sbom.BuildCycloneDX15(closure, sbom.Options{
			ToolVersion: version,
			Timestamp:   now,
		})
		data, err := bom.MarshalJSONIndent()
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal SBOM: %v\n", err)
			return 2
		}
		if err := writeOutput(sbomOut, data, stdout); err != nil {
			fmt.Fprintf(stderr, "error: write SBOM: %v\n", err)
			return 2
		}
	}

	if sbomOnly {
		return 0
	}

	joined, err := vuln.Join(ctx, closure, vuln.JoinOptions{
		CacheDir: cacheDir,
		Offline:  offline,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	report := triage.BuildReport(joined, triage.BuildOptions{
		Allowlist: al,
		Policy:    policy,
		Offline:   offline,
		Timestamp: now,
	})

	if jsonOut != "" {
		data, err := report.MarshalJSONIndent()
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal JSON report: %v\n", err)
			return 2
		}
		if err := writeOutput(jsonOut, data, stdout); err != nil {
			fmt.Fprintf(stderr, "error: write JSON report: %v\n", err)
			return 2
		}
	}

	// Default to printing human-readable Markdown summary to stdout if nothing else was sent to stdout.
	if mdOut == "" && jsonOut != "-" && sbomOut != "-" {
		mdOut = "-"
	}
	if mdOut != "" {
		if err := writeOutput(mdOut, []byte(report.RenderMarkdown()), stdout); err != nil {
			fmt.Fprintf(stderr, "error: write Markdown report: %v\n", err)
			return 2
		}
	}

	return report.Gate.ExitCode
}

func writeOutput(dest string, data []byte, stdout io.Writer) error {
	if dest == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(dest, data, 0o644)
}
