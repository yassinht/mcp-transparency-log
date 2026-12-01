package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/yassinht/mcp-transparency-log/pkg/canon"
	"github.com/yassinht/mcp-transparency-log/pkg/store"
)

// A server that lists several tools under one name (crowvault lists ten
// called server_health) must keep every one of them: the peer-list digest
// covers the whole list, and every description is scanned.
func TestToolsOfKeepsRepeatedNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dir, "20261201T000000Z")
	if err != nil {
		t.Fatal(err)
	}
	page := `{"jsonrpc":"2.0","id":2,"result":{"tools":[` +
		`{"name":"server_health","description":"Check security MCP server health","inputSchema":{"type":"object"}},` +
		`{"name":"search","description":"Search","inputSchema":{"type":"object"}},` +
		`{"name":"server_health","description":"Check billing MCP server health","inputSchema":{"type":"object"}}` +
		`]}}`
	sum, err := st.PutBlob([]byte(page))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	tl, err := toolsOf(dir, []string{sum})
	if err != nil {
		t.Fatal(err)
	}
	if len(tl) != 3 {
		t.Fatalf("toolsOf returned %d tools, want 3", len(tl))
	}

	m := toolMap(tl)
	if len(m) != 3 {
		t.Fatalf("toolMap has %d keys, want 3: %v", len(m), keysOf(m))
	}
	for _, k := range []string{"server_health", "server_health (2)", "search"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("toolMap lacks %q: %v", k, keysOf(m))
		}
	}

	// The digest over the list as sent differs from the digest the old map
	// produced, which is the disagreement HISTOR saw.
	full, _, err := canon.JCSToolsDigest(tl)
	if err != nil || full == "" {
		t.Fatalf("digest: %v", err)
	}
	var dropped []json.RawMessage
	for _, raw := range map[string]json.RawMessage{"server_health": tl[2], "search": tl[1]} {
		dropped = append(dropped, raw)
	}
	lossy, _, _ := canon.JCSToolsDigest(dropped)
	if lossy == full {
		t.Fatal("dropping a repeated tool did not change the digest; the test proves nothing")
	}
}

func keysOf(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
