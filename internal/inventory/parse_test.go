package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePathInfoJSON_MapAndArray(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "path-info-sample.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	entries, err := ParsePathInfoJSON(data)
	if err != nil {
		t.Fatalf("ParsePathInfoJSON map: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(entries))
	}
	if entries[0].Path != "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.11.0" {
		t.Fatalf("unexpected first path: %s", entries[0].Path)
	}

	// Legacy array format
	arrayJSON := `[{"path":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.11.0","deriver":null,"narHash":"sha256-abc=","narSize":10,"references":[]}]`
	arrEntries, err := ParsePathInfoJSON([]byte(arrayJSON))
	if err != nil {
		t.Fatalf("ParsePathInfoJSON array: %v", err)
	}
	if len(arrEntries) != 1 || arrEntries[0].Path != "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.11.0" {
		t.Fatalf("unexpected array parse result: %+v", arrEntries)
	}
}

func TestParseStorePathName(t *testing.T) {
	cases := []struct {
		path       string
		wantPName  string
		wantVer    string
		wantOut    string
		wantEco    string
		wantIdent  bool
	}{
		{
			path:      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.11.0",
			wantPName: "curl", wantVer: "8.11.0", wantIdent: true,
		},
		{
			path:      "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-openssl-3.3.2-lib",
			wantPName: "openssl", wantVer: "3.3.2", wantOut: "lib", wantIdent: true,
		},
		{
			path:      "/nix/store/cccccccccccccccccccccccccccccccc-python3.12-requests-2.32.3",
			wantPName: "requests", wantVer: "2.32.3", wantEco: "PyPI", wantIdent: true,
		},
		{
			path:      "/nix/store/dddddddddddddddddddddddddddddddd-source-stdenv.sh",
			wantPName: "source-stdenv.sh", wantVer: "", wantIdent: false,
		},
		{
			path:      "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-mirrors-list",
			wantPName: "mirrors-list", wantVer: "", wantIdent: false,
		},
	}

	for _, tc := range cases {
		_, pname, ver, out, eco, ident, _ := ParseStorePathName(tc.path)
		if pname != tc.wantPName || ver != tc.wantVer || out != tc.wantOut || eco != tc.wantEco || ident != tc.wantIdent {
			t.Errorf("ParseStorePathName(%s) = (%q,%q,%q,%q,%v), want (%q,%q,%q,%q,%v)",
				tc.path, pname, ver, out, eco, ident,
				tc.wantPName, tc.wantVer, tc.wantOut, tc.wantEco, tc.wantIdent)
		}
	}
}

func TestBuildClosure_DerivationEnrichmentAndUnidentified(t *testing.T) {
	piData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "path-info-sample.json"))
	if err != nil {
		t.Fatalf("read path-info fixture: %v", err)
	}
	drvData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "drv-sample.json"))
	if err != nil {
		t.Fatalf("read drv fixture: %v", err)
	}

	entries, err := ParsePathInfoJSON(piData)
	if err != nil {
		t.Fatalf("parse path-info: %v", err)
	}
	drvs, err := ParseDerivationJSON(drvData)
	if err != nil {
		t.Fatalf("parse drv: %v", err)
	}

	closure := BuildClosure("nixpkgs#curl", entries, drvs)
	if len(closure.Packages) != 5 {
		t.Fatalf("expected 5 packages, got %d", len(closure.Packages))
	}
	if len(closure.Unidentified) != 2 {
		t.Fatalf("expected 2 unidentified packages, got %d", len(closure.Unidentified))
	}

	curl := closure.Packages[0]
	if curl.PName != "curl" || curl.Version != "8.11.0" {
		t.Fatalf("unexpected curl pkg: %+v", curl)
	}
	if curl.OriginURL != "https://curl.se/download/curl-8.11.0.tar.xz" {
		t.Fatalf("expected curl origin URL from src drv, got %q", curl.OriginURL)
	}
	if curl.CPE == "" || curl.License != "curl" || curl.PURL != "pkg:nix/curl@8.11.0" {
		t.Fatalf("unexpected curl metadata: cpe=%q lic=%q purl=%q", curl.CPE, curl.License, curl.PURL)
	}

	reqs := closure.Packages[2]
	if reqs.PURL != "pkg:pypi/requests@2.32.3" {
		t.Fatalf("expected pypi purl for requests, got %q", reqs.PURL)
	}
}
