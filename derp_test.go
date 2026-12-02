package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	tskey "tailscale.com/types/key"
)

// nodeKey returns a fresh node public key, as a host's or client's.
func nodeKey() tskey.NodePublic {
	return tskey.NewNode().Public()
}

// writeAllowed writes a derp-allowed.json of the given entries.
func writeAllowed(t *testing.T, file string, entries []map[string]string) {
	t.Helper()
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAllowlistAdmit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	k1, k2 := nodeKey(), nodeKey()
	writeAllowed(t, file, []map[string]string{{"key": k1.String(), "name": "alice-laptop"}})
	a := &allowlist{file: file}
	if !a.admit(k1) {
		t.Fatal("listed key refused")
	}
	if a.admit(k2) {
		t.Fatal("unlisted key admitted")
	}
}

func TestAllowlistMissingFailsClosed(t *testing.T) {
	a := &allowlist{file: filepath.Join(t.TempDir(), "gone.json")}
	if a.admit(nodeKey()) {
		t.Fatal("admitted with no allowlist file")
	}
}

func TestAllowlistBadJSONFailsClosed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	if err := os.WriteFile(file, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	a := &allowlist{file: file}
	if a.admit(nodeKey()) {
		t.Fatal("admitted with an unparseable allowlist")
	}
}

func TestAllowlistReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	k1, k2 := nodeKey(), nodeKey()
	writeAllowed(t, file, []map[string]string{{"key": k1.String(), "name": "alice-laptop"}})
	a := &allowlist{file: file}
	if !a.admit(k1) {
		t.Fatal("listed key refused")
	}
	// The operator edits the file; no restart.
	writeAllowed(t, file, []map[string]string{{"key": k2.String(), "name": "bob-macbook"}})
	if a.admit(k1) {
		t.Fatal("removed key still admitted")
	}
	if !a.admit(k2) {
		t.Fatal("new key refused")
	}
}

func TestAllowlistSkipsMalformed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	k1 := nodeKey()
	if err := os.WriteFile(file, []byte(`[
		{"key":"not-a-key","name":"bad"},
		{"name":"no-key"},
		{"key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000","name":"zero"},
		{"key":"`+k1.String()+`","name":"alice-laptop"}
	]`), 0600); err != nil {
		t.Fatal(err)
	}
	a := &allowlist{file: file}
	if !a.admit(k1) {
		t.Fatal("valid entry refused after malformed ones")
	}
	if a.admit(nodeKey()) {
		t.Fatal("unlisted key admitted")
	}
}

func TestAllowlistOpen(t *testing.T) {
	a := &allowlist{open: true}
	if !a.admit(nodeKey()) {
		t.Fatal("open allowlist refused a key")
	}
}

// admitProbeGet runs GET /derp/admit?key=<raw> against the probe.
func admitProbeGet(t *testing.T, a *allowlist, raw string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	a.admitProbe(w, httptest.NewRequest(http.MethodGet, "/derp/admit?key="+raw, nil))
	return w
}

func TestAdmitProbeListed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	k1 := nodeKey()
	writeAllowed(t, file, []map[string]string{{"key": k1.String(), "name": "alice-laptop"}})
	a := &allowlist{file: file}
	w := admitProbeGet(t, a, k1.String())
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q, want application/json", ct)
	}
	var resp struct {
		Allow bool `json:"allow"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || !resp.Allow {
		t.Fatalf("body %s, want {\"allow\":true}", w.Body.Bytes())
	}
}

func TestAdmitProbeUnlisted(t *testing.T) {
	file := filepath.Join(t.TempDir(), "derp-allowed.json")
	writeAllowed(t, file, []map[string]string{{"key": nodeKey().String(), "name": "alice-laptop"}})
	a := &allowlist{file: file}
	w := admitProbeGet(t, a, nodeKey().String())
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
	var resp struct {
		Allow bool `json:"allow"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Allow {
		t.Fatalf("body %s, want {\"allow\":false}", w.Body.Bytes())
	}
}

func TestAdmitProbeBadKey(t *testing.T) {
	a := &allowlist{open: true} // open, so only the parse can refuse
	for _, raw := range []string{"", "not-a-key"} {
		w := admitProbeGet(t, a, raw)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("key %q: status %d, want 400", raw, w.Code)
		}
	}
}

func TestAdmitProbeNonGet(t *testing.T) {
	a := &allowlist{open: true}
	w := httptest.NewRecorder()
	a.admitProbe(w, httptest.NewRequest(http.MethodPost,
		"/derp/admit?key="+nodeKey().String(), nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
}

func TestAdmitProbeCORS(t *testing.T) {
	a := &allowlist{open: true}
	w := admitProbeGet(t, a, nodeKey().String())
	if h := w.Header().Get("Access-Control-Allow-Origin"); h != "*" {
		t.Fatalf("Access-Control-Allow-Origin %q, want *", h)
	}
	// Errors carry it too: a browser reads the refusal as well.
	w = admitProbeGet(t, a, "not-a-key")
	if h := w.Header().Get("Access-Control-Allow-Origin"); h != "*" {
		t.Fatalf("400 Access-Control-Allow-Origin %q, want *", h)
	}
}

func TestAdmitProbeExactMatchWins(t *testing.T) {
	// The mux the relay builds: /derp/admit must not fall to the
	// /derp/ subtree handler.
	a := &allowlist{open: true}
	mux := http.NewServeMux()
	mux.Handle("/derp/", http.NotFoundHandler())
	mux.HandleFunc("/derp/admit", a.admitProbe)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/derp/admit?key="+nodeKey().String(), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
}
