package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A replay cut mid-write leaves the cache ending in half a line. The next
// open must skip that half-line, and the next entry written must start on a
// line of its own, so that a cut costs one verdict and never two.
func TestScanCacheSurvivesACut(t *testing.T) {
	dir := t.TempDir()
	c, err := openScanCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.put("surface-a|host-a", map[string]scanHit{"OVERRIDE-1": {Tool: "t"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.put("surface-b|host-b", map[string]scanHit{}); err != nil {
		t.Fatal(err)
	}
	if err := c.close(); err != nil {
		t.Fatal(err)
	}

	// Cut the file inside the last line, as a kill between two writes would.
	path := c.path
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cut := b[:len(b)-7]
	if err := os.WriteFile(path, cut, 0o644); err != nil {
		t.Fatal(err)
	}

	c2, err := openScanCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c2.loaded != 1 {
		t.Fatalf("loaded %d entries from a cut file, want 1 (the whole line)", c2.loaded)
	}
	if _, ok := c2.get("surface-a|host-a"); !ok {
		t.Fatal("the intact entry was not loaded")
	}
	if _, ok := c2.get("surface-b|host-b"); ok {
		t.Fatal("the cut entry was loaded")
	}
	if err := c2.put("surface-c|host-c", map[string]scanHit{"STEER-3": {Tool: "u"}}); err != nil {
		t.Fatal(err)
	}
	if err := c2.close(); err != nil {
		t.Fatal(err)
	}

	// Every line but the cut one parses, and the new entry is its own line.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var keys []string
	bad := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e cacheEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			bad++
			continue
		}
		keys = append(keys, e.Key)
	}
	if bad != 1 {
		t.Errorf("%d unreadable lines, want exactly the cut one", bad)
	}
	if len(keys) != 2 || keys[0] != "surface-a|host-a" || keys[1] != "surface-c|host-c" {
		t.Errorf("keys = %v, want a then c", keys)
	}

	c3, err := openScanCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.close()
	if c3.loaded != 2 {
		t.Errorf("third open loaded %d, want 2", c3.loaded)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.Base(path))); err != nil {
		t.Error(err)
	}
}
