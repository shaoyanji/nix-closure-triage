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
		pathInfoJSON string
		noDeriver    bool
		showVersion  bool
	)

	fs.StringVar(&sbomOut, "sbom-out", "-", "Write CycloneDX 1.5 JSON SBOM to path ('-' for stdout)")
	fs.BoolVar(&sbomOnly, "sbom-only", false, "Emit only the CycloneDX 1.5 SBOM and exit")
	fs.StringVar(&pathInfoJSON, "path-info-json", "", "Read pre-captured 'nix path-info -r --json' file instead of invoking nix")
	fs.BoolVar(&noDeriver, "no-deriver", false, "Skip 'nix derivation show' metadata enrichment")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: nix-closure-triage [flags] <flake-ref-or-store-path>\n\n")
		fmt.Fprintf(stderr, "Collects a Nix closure inventory, emits a CycloneDX 1.5 SBOM, joins against OSV + CISA KEV,\n")
		fmt.Fprintf(stderr, "and produces a VEX-style triage report with a CI gate.\n\n")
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

	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" && pathInfoJSON == "" {
		fmt.Fprintf(stderr, "error: missing target <flake-ref-or-store-path> (or --path-info-json)\n\n")
		fs.Usage()
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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

	bom := sbom.BuildCycloneDX15(closure, sbom.Options{
		ToolVersion: version,
		Timestamp:   time.Now().UTC(),
	})

	data, err := bom.MarshalJSONIndent()
	if err != nil {
		fmt.Fprintf(stderr, "error: marshal SBOM: %v\n", err)
		return 2
	}

	if sbomOut == "-" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "error: write SBOM: %v\n", err)
			return 2
		}
	} else if sbomOut != "" {
		if err := os.WriteFile(sbomOut, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write SBOM to %s: %v\n", sbomOut, err)
			return 2
		}
	}

	if sbomOnly {
		return 0
	}

	return 0
}
