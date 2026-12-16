package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Cache manages on-disk caching for OSV query results, OSV vulnerability records, and CISA KEV.
type Cache struct {
	Dir string
}

// DefaultCacheDir returns $XDG_CACHE_HOME/nix-closure-triage or ~/.cache/nix-closure-triage.
func DefaultCacheDir() string {
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "nix-closure-triage")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "nix-closure-triage")
	}
	return filepath.Join(os.TempDir(), "nix-closure-triage-cache")
}

// NewCache creates a Cache rooted at dir.
func NewCache(dir string) *Cache {
	if dir == "" {
		dir = DefaultCacheDir()
	}
	return &Cache{Dir: dir}
}

func (c *Cache) kevPath() string {
	return filepath.Join(c.Dir, "kev", "known_exploited_vulnerabilities.json")
}

func (c *Cache) osvQueryPath(ecosystem, name, version string) string {
	h := sha256.Sum256([]byte(ecosystem + "\x00" + name + "\x00" + version))
	return filepath.Join(c.Dir, "osv", "queries", hex.EncodeToString(h[:])+".json")
}

func (c *Cache) osvVulnPath(id string) string {
	safe := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(id)
	return filepath.Join(c.Dir, "osv", "vulns", safe+".json")
}

func (c *Cache) ReadFile(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func (c *Cache) WriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write cache temp file: %w", err)
	}
	return os.Rename(tmp, path)
}
