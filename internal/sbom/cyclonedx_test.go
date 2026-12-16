package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/shaoyanji/nix-closure-triage/internal/inventory"
)

func TestBuildCycloneDX15_ValidatesAgainstOfficialSchema(t *testing.T) {
	piData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "path-info-sample.json"))
	if err != nil {
		t.Fatalf("read path-info fixture: %v", err)
	}
	drvData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "drv-sample.json"))
	if err != nil {
		t.Fatalf("read drv fixture: %v", err)
	}

	entries, err := inventory.ParsePathInfoJSON(piData)
	if err != nil {
		t.Fatalf("parse path-info: %v", err)
	}
	drvs, err := inventory.ParseDerivationJSON(drvData)
	if err != nil {
		t.Fatalf("parse drv: %v", err)
	}
	closure := inventory.BuildClosure("nixpkgs#curl", entries, drvs)

	fixedTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	bom := BuildCycloneDX15(closure, Options{
		ToolVersion: "0.1.0-test",
		Timestamp:   fixedTime,
	})

	raw, err := bom.MarshalJSONIndent()
	if err != nil {
		t.Fatalf("marshal BOM: %v", err)
	}

	// Validate against committed official CycloneDX 1.5 JSON schema completely offline.
	schemaDir := filepath.Join("..", "..", "testdata", "schemas")
	compiler := jsonschema.NewCompiler()
	for _, pair := range []struct {
		url  string
		file string
	}{
		{"http://cyclonedx.org/schema/bom-1.5.schema.json", "bom-1.5.schema.json"},
		{"http://cyclonedx.org/schema/spdx.schema.json", "spdx.schema.json"},
		{"http://cyclonedx.org/schema/jsf-0.82.schema.json", "jsf-0.82.schema.json"},
	} {
		b, err := os.ReadFile(filepath.Join(schemaDir, pair.file))
		if err != nil {
			t.Fatalf("read schema %s: %v", pair.file, err)
		}
		if err := compiler.AddResource(pair.url, bytes.NewReader(b)); err != nil {
			t.Fatalf("add schema resource %s: %v", pair.url, err)
		}
	}

	schema, err := compiler.Compile("http://cyclonedx.org/schema/bom-1.5.schema.json")
	if err != nil {
		t.Fatalf("compile CycloneDX 1.5 schema: %v", err)
	}

	var doc interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal generated BOM: %v", err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("generated SBOM failed CycloneDX 1.5 schema validation:\n%v", err)
	}

	// Verify unidentified packages are explicitly present and never dropped.
	if len(bom.Components) != 5 {
		t.Fatalf("expected all 5 components (including 2 unidentified), got %d", len(bom.Components))
	}
	unidentifiedCount := 0
	for _, c := range bom.Components {
		for _, p := range c.Properties {
			if p.Name == "nix-closure-triage:identified" && p.Value == "false" {
				unidentifiedCount++
			}
		}
	}
	if unidentifiedCount != 2 {
		t.Fatalf("expected 2 components marked identified=false, got %d", unidentifiedCount)
	}

	// Verify deterministic serialNumber and output on repeated builds.
	bom2 := BuildCycloneDX15(closure, Options{
		ToolVersion: "0.1.0-test",
		Timestamp:   fixedTime,
	})
	raw2, err := bom2.MarshalJSONIndent()
	if err != nil {
		t.Fatalf("marshal BOM2: %v", err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatalf("expected deterministic SBOM output across identical runs")
	}
}
