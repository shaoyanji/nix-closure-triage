# nix-closure-triage

A single-binary Go CLI that turns a Nix flake or store-path closure into a **CycloneDX 1.5 JSON SBOM**, joins it against **OSV** and the **CISA KEV** catalog (with disk caching and `--offline` mode), and emits a **VEX-style triage report** with a **CI gate**.

## Problem

Nix closures are self-contained and hash-addressed, which makes them straightforward to inventory via `nix path-info -r --json` and derivation metadata — without evaluating all of `nixpkgs`. Turning that closure into an actionable CI signal still requires:

1. Emitting a standards-compliant CycloneDX 1.5 SBOM without silently dropping unidentified store paths.
2. Joining closure packages against OSV advisories and CISA's Known Exploited Vulnerabilities (KEV) catalog, deduplicated across transitive references and multi-output derivations.
3. Recording operator-asserted VEX decisions (`affected`, `not_affected`, `fixed`, `under_investigation`) with justifications and enforcing a deterministic CI exit code.

## Install

### With Nix (recommended)

```bash
nix run github:shaoyanji/nix-closure-triage -- --help
```

Or build from a local checkout:

```bash
nix build
./result/bin/nix-closure-triage --help
```

### With Go

```bash
go build -o nix-closure-triage ./cmd/nix-closure-triage
./nix-closure-triage --help
```

## Usage

Realise the target closure first if it is not already in your local Nix store, then run `nix-closure-triage`:

```bash
nix build --no-link github:NixOS/nixpkgs/0e38b80e89954d74990f056730ca713b6d95cdd6#curl

nix run . -- \
  --sbom-out sbom.cdx.json \
  --json-out report.json \
  --md-out report.md \
  --fail-on kev \
  github:NixOS/nixpkgs/0e38b80e89954d74990f056730ca713b6d95cdd6#curl
```

### Key Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--sbom-out <path>` | *(none)* | Write CycloneDX 1.5 JSON SBOM (`-` for stdout) |
| `--sbom-only` | `false` | Emit only the CycloneDX 1.5 SBOM and exit |
| `--json-out <path>` | *(none)* | Write VEX triage report JSON (`-` for stdout) |
| `--md-out <path>` | stdout (default) | Write human-readable Markdown summary (`-` for stdout) |
| `--allowlist <path>` | *(none)* | Operator VEX allowlist file (`.toml`, `.yaml`, or `.yml`) |
| `--cache-dir <path>` | `$XDG_CACHE_HOME/nix-closure-triage` | Disk cache directory for OSV and CISA KEV |
| `--offline` | `false` | Use disk cache only; make no network requests |
| `--fail-on <policy>` | `kev` | CI gate policy: `kev`, `high`, or `any` |
| `--path-info-json <path>` | *(none)* | Read pre-captured `nix path-info -r --json` file instead of invoking `nix` |
| `--no-deriver` | `false` | Skip `nix derivation show` metadata enrichment |

### Exit Codes

- `0` — Clean (CI gate passed under `--fail-on`)
- `1` — CI gate triggered (e.g. KEV-present-and-affected under `--fail-on kev`)
- `2` — Tool or configuration error (invalid flags, Nix failure, invalid allowlist, missing offline cache)

### VEX Allowlist (TOML or YAML)

Operator assertions override the default `affected` state and require a non-empty `justification` for any non-`affected` state (`not_affected`, `fixed`, `under_investigation`). Optional `expires` (`YYYY-MM-DD`) prevents stale suppressions from silently persisting.

```toml
[[entries]]
id = "CVE-2016-9841"
package = "zlib"
version = "1.4"
state = "not_affected"
justification = "Cross-ecosystem false positive: Debian epoch range miscompares against upstream zlib 1.4."
expires = "2027-06-01"
```

YAML (`.yaml` / `.yml`) uses the same fields under a top-level `entries:` list.

### Offline Reproducibility

Any online run populates `--cache-dir` with the CISA KEV catalog, OSV batch query results, and hydrated OSV records. Re-running with `--offline` makes zero network calls and reproduces the same findings from cache:

```bash
nix run . -- --offline --json-out report.json --md-out report.md \
  github:NixOS/nixpkgs/0e38b80e89954d74990f056730ca713b6d95cdd6#curl
```

## Reproducing the Committed Demo

The committed example reports in [`examples/report.json`](examples/report.json), [`examples/report.md`](examples/report.md), and [`examples/sbom.cdx.json`](examples/sbom.cdx.json) were generated from a pinned public `nixpkgs` closure (`curl`) with:

```bash
nix build --no-link "github:NixOS/nixpkgs/0e38b80e89954d74990f056730ca713b6d95cdd6#curl"

nix run . -- \
  --sbom-out examples/sbom.cdx.json \
  --json-out examples/report.json \
  --md-out examples/report.md \
  --fail-on kev \
  "github:NixOS/nixpkgs/0e38b80e89954d74990f056730ca713b6d95cdd6#curl"
```

## Comparison with Existing Tools

| Tool | Primary Focus | Vulnerability Sources | SBOM / VEX / CI Gate | Notes |
| --- | --- | --- | --- | --- |
| **vulnix** | Nix derivation scanning & whitelist triage | NVD (CVE/CPE) | TOML whitelist, exit codes; no CycloneDX SBOM or CISA KEV join | Mature Nix-native scanner; inspects `.drv` patches (`knownVulnerabilities`, `patches`) directly. |
| **sbomnix** | Nix closure SBOM generation + vulnerability lookup (`vulnxscan`) | NVD / OSV (via external scanners) | CycloneDX & SPDX SBOMs; Python-based | Rich Nix graph tooling (`sbomnix`, `nixgraph`, `vulnxscan`). |
| **OSV-Scanner** | General lockfile, container, and SBOM vulnerability scanning | OSV | Reads CycloneDX/SPDX SBOMs; TOML ignore file | Strong multi-ecosystem scanner; does not inspect Nix closures directly or join CISA KEV out of the box. |
| **nix-closure-triage** | Single-binary Nix closure → CycloneDX 1.5 → OSV + CISA KEV → VEX CI gate | OSV + CISA KEV (cached, `--offline`) | CycloneDX 1.5 JSON, VEX TOML/YAML allowlist, `--fail-on kev\|high\|any` | Focused, lightweight pipeline; trades deep nixpkgs patch inspection for zero-eval closure scanning and KEV-first gating. |

## Limitations

- **Present ≠ reachable:** Inclusion in a Nix closure only proves a store path is referenced on disk. It does not perform static or dynamic reachability analysis and does not prove that a vulnerable function is called or exposed at runtime.
- **Identity-matching false positives:** OSV does not currently define a native `Nixpkgs` ecosystem. Packages whose language ecosystem can be inferred (e.g. `PyPI`, `crates.io`, `npm`, `Go`, `Hackage`, `RubyGems`) are queried with `matchConfidence: "exact"`. Generic C/system packages (`curl`, `openssl`, `zlib`, `glibc`) fall back to cross-ecosystem `matchConfidence: "fuzzy"` queries, which can produce false positives when distro advisories use epoch-prefixed versions (such as Debian `1:1.2.8.dfsg-4` vs. upstream `1.4`) or when `nixpkgs` has already backported a security patch without bumping the upstream version.
- **Derivation metadata availability:** When a closure is fetched from a binary cache without local `.drv` files, `nix-closure-triage` falls back to store-path name parsing. Store paths without a parseable version are always reported explicitly under `unmatched` rather than silently dropped.
- **No `nixpkgs` patch-file parsing:** Unlike `vulnix`, `nix-closure-triage` does not inspect `nixpkgs` `patches` lists to auto-suppress backported CVEs; operators record those as `fixed` or `not_affected` in the VEX allowlist.

## Development & Tests

All unit tests run completely offline using committed fixtures (including validation of generated SBOMs against the committed official CycloneDX 1.5 JSON Schema):

```bash
go test -v ./...
nix build
```

## License

[MIT](LICENSE)
