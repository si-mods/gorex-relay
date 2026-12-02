package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// key returns a fresh P-256 key and its SPKI base64 form.
func key(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, base64.StdEncoding.EncodeToString(der)
}

// signed signs a body like a GoRex host or phone does.
func signed(t *testing.T, k *ecdsa.PrivateKey, method, url string, b []byte) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-Gorex-Sig", base64.StdEncoding.EncodeToString(sig))
	return r
}

// fixture is a server pointed at a fake APNs endpoint.
type fixture struct {
	srv    *server
	rec    *httptest.Server
	mu     sync.Mutex
	got    []apnsCall
	status int
	reason string
}

type apnsCall struct {
	token     string
	pushType  string
	topic     string
	priority  string
	body      string
	hasBearer bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{status: 200}
	f.rec = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		f.mu.Lock()
		f.got = append(f.got, apnsCall{
			token:     r.URL.Path[len("/3/device/"):],
			pushType:  r.Header.Get("apns-push-type"),
			topic:     r.Header.Get("apns-topic"),
			priority:  r.Header.Get("apns-priority"),
			body:      string(b),
			hasBearer: r.Header.Get("authorization") != "",
		})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		if f.status != 200 {
			_ = json.NewEncoder(w).Encode(map[string]string{"reason": f.reason})
		}
	}))
	t.Cleanup(f.rec.Close)

	// A real .p8 for the JWT path, loaded through loadKey.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	kf := filepath.Join(t.TempDir(), "k.p8")
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	ek, err := loadKey(kf, "KEYID12345", f.rec.URL)
	if err != nil {
		t.Fatal(err)
	}
	sig := &signer{teamID: "TEAMID1234", topic: "dev.gorex.ios.push-type.liveactivity", keys: map[string]*envKey{
		"production": ek, "sandbox": ek,
	}}
	st, err := loadStore(filepath.Join(t.TempDir(), "bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	f.srv = &server{store: st, apns: sig, client: f.rec.Client()}
	return f
}

func (f *fixture) do(r *http.Request) int {
	w := httptest.NewRecorder()
	switch r.URL.Path {
	case "/v1/bind":
		f.srv.bind(w, r)
	case "/v1/unbind":
		f.srv.unbind(w, r)
	case "/v1/push":
		f.srv.push(w, r)
	default:
		w.WriteHeader(404)
	}
	return w.Code
}

func (f *fixture) bindDevice(t *testing.T, devKey *ecdsa.PrivateKey, dev, host, token, env string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"token": token, "device": dev, "host": host, "env": env})
	if code := f.do(signed(t, devKey, "POST", "/v1/bind", b)); code != 204 {
		t.Fatalf("bind: %d", code)
	}
}

// bindStart binds the phone's push-to-start token of attributesType for
// host, kind "start" (NET-003).
func (f *fixture) bindStart(t *testing.T, devKey *ecdsa.PrivateKey, dev, host, token, attributesType, env string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"token": token, "device": dev, "host": host, "env": env,
		"kind": "start", "attributes_type": attributesType})
	if code := f.do(signed(t, devKey, "POST", "/v1/bind", b)); code != 204 {
		t.Fatalf("bind start: %d", code)
	}
}

func TestBindPushUnbind(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-abc", "production")

	push, _ := json.Marshal(map[string]any{
		"device":         devB64,
		"event":          "update",
		"content_state":  map[string]any{"title": "alice-laptop", "line": "ls -la", "connected": true},
		"stale_date":     1730000000,
		"dismissal_date": 0,
		"priority":       10,
	})
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("push: %d", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) != 1 {
		t.Fatalf("apns calls: %d", len(f.got))
	}
	c := f.got[0]
	if c.token != "tok-abc" || c.pushType != "liveactivity" || c.topic != "dev.gorex.ios.push-type.liveactivity" || !c.hasBearer || c.priority != "10" {
		t.Fatalf("bad apns call: %+v", c)
	}
	var p struct {
		Aps struct {
			Event        string         `json:"event"`
			StaleDate    int64          `json:"stale-date"`
			ContentState map[string]any `json:"content-state"`
		} `json:"aps"`
	}
	if err := json.Unmarshal([]byte(c.body), &p); err != nil {
		t.Fatal(err)
	}
	if p.Aps.Event != "update" || p.Aps.StaleDate != 1730000000 || p.Aps.ContentState["line"] != "ls -la" {
		t.Fatalf("bad payload: %s", c.body)
	}
}

func TestPushRejectsForeignHost(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64 := key(t)
	other, _ := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-abc", "production")

	push, _ := json.Marshal(map[string]any{"device": devB64, "event": "update"})
	if code := f.do(signed(t, other, "POST", "/v1/push", push)); code != 403 {
		t.Fatalf("foreign host accepted: %d", code)
	}
}

func TestBindRejectsBadSig(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64 := key(t)
	b, _ := json.Marshal(map[string]string{"token": "tok", "device": devB64, "host": hostB64, "env": "production"})
	r := signed(t, dev, "POST", "/v1/bind", b)
	r.Header.Set("X-Gorex-Sig", base64.StdEncoding.EncodeToString([]byte("not-a-signature")))
	if code := f.do(r); code != 403 {
		t.Fatalf("bad signature accepted: %d", code)
	}
}

func TestUnbind(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-abc", "production")

	b, _ := json.Marshal(map[string]string{"token": "tok-abc"})
	if code := f.do(signed(t, dev, "POST", "/v1/unbind", b)); code != 204 {
		t.Fatalf("unbind: %d", code)
	}
	push, _ := json.Marshal(map[string]any{"device": devB64, "event": "update"})
	other, _ := key(t)
	if code := f.do(signed(t, other, "POST", "/v1/push", push)); code != 404 {
		t.Fatalf("push after unbind: %d", code)
	}
}

func TestAPNsUnregisteredDropsBinding(t *testing.T) {
	f := newFixture(t)
	f.status, f.reason = 410, "Unregistered"
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-dead", "production")

	push, _ := json.Marshal(map[string]any{"device": devB64, "event": "update"})
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("push: %d", code)
	}
	if _, ok := f.srv.store.get("tok-dead"); ok {
		t.Fatal("dead token still bound")
	}
}

// TestBindStartNeedsType: a start binding without attributes_type is
// refused; the token starts one attributes type.
func TestBindStartNeedsType(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64 := key(t)
	b, _ := json.Marshal(map[string]string{"token": "st", "device": devB64, "host": hostB64, "env": "production", "kind": "start"})
	if code := f.do(signed(t, dev, "POST", "/v1/bind", b)); code != 400 {
		t.Fatalf("start bind without attributes_type: %d", code)
	}
}

// TestStartPush: a start push goes to the push-to-start token of the
// attributes type it names, with attributes, content-state, the alert
// Apple requires, and the input-push-token the host asked for; an
// update token of the same device is not it.
func TestStartPush(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-act", "production")
	f.bindStart(t, dev, devB64, hostB64, "tok-start", "TerminalActivity", "production")

	push, _ := json.Marshal(map[string]any{
		"device":           devB64,
		"event":            "start",
		"attributes_type":  "TerminalActivity",
		"attributes":       map[string]any{"host": "9B1D…", "hostName": "alice-laptop", "session": "s", "block": "b"},
		"content_state":    map[string]any{"title": "build", "line": "Allow it?", "connected": true},
		"alert":            map[string]any{"title": "claude needs input", "body": "Allow it?"},
		"input_push_token": true,
		"stale_date":       1730000000,
		"priority":         10,
	})
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("start push: %d", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) != 1 {
		t.Fatalf("apns calls: %d, want the start token only", len(f.got))
	}
	c := f.got[0]
	if c.token != "tok-start" || c.pushType != "liveactivity" || c.priority != "10" {
		t.Fatalf("bad apns call: %+v", c)
	}
	var p struct {
		Aps struct {
			Event          string         `json:"event"`
			AttributesType string         `json:"attributes-type"`
			Attributes     map[string]any `json:"attributes"`
			ContentState   map[string]any `json:"content-state"`
			Alert          map[string]any `json:"alert"`
			InputPushToken int            `json:"input-push-token"`
			StaleDate      int64          `json:"stale-date"`
		} `json:"aps"`
	}
	if err := json.Unmarshal([]byte(c.body), &p); err != nil {
		t.Fatal(err)
	}
	if p.Aps.Event != "start" || p.Aps.AttributesType != "TerminalActivity" ||
		p.Aps.Attributes["hostName"] != "alice-laptop" || p.Aps.ContentState["line"] != "Allow it?" ||
		p.Aps.Alert["title"] != "claude needs input" || p.Aps.InputPushToken != 1 ||
		p.Aps.StaleDate != 1730000000 {
		t.Fatalf("bad start payload: %s", c.body)
	}
}

// TestStartPushNeedsFields: a start push without what APNs needs —
// attributes type, attributes, content-state and the alert — is refused.
func TestStartPushNeedsFields(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindStart(t, dev, devB64, hostB64, "tok-start", "TerminalActivity", "production")
	for _, drop := range []string{"attributes_type", "attributes", "content_state", "alert"} {
		req := map[string]any{
			"device":          devB64,
			"event":           "start",
			"attributes_type": "TerminalActivity",
			"attributes":      map[string]any{"host": "h", "hostName": "n", "session": "s", "block": "b"},
			"content_state":   map[string]any{"connected": true},
			"alert":           map[string]any{"title": "t"},
		}
		delete(req, drop)
		push, _ := json.Marshal(req)
		if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 400 {
			t.Fatalf("start push without %s: %d", drop, code)
		}
	}
}

// TestStartPushPicksTheSigningHost: of a device's two start bindings —
// the one token bound once for each host — a push reaches only the
// binding of the host that signed it.
func TestStartPushPicksTheSigningHost(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	hostA, hostB64A := key(t)
	_, hostB64B := key(t)
	f.bindStart(t, dev, devB64, hostB64A, "tok-shared", "TerminalActivity", "production")
	f.bindStart(t, dev, devB64, hostB64B, "tok-shared", "TerminalActivity", "production")

	push, _ := json.Marshal(map[string]any{
		"device": devB64, "event": "start", "attributes_type": "TerminalActivity",
		"attributes": map[string]any{"host": "h"}, "content_state": map[string]any{"connected": true},
		"alert": map[string]any{"title": "t"}, "priority": 10,
	})
	if code := f.do(signed(t, hostA, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("start push: %d", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) != 1 || f.got[0].token != "tok-shared" {
		t.Fatalf("apns calls: %+v", f.got)
	}
}

// TestStartPushRejectsForeignHost: a host that bound no start token for
// the attributes type cannot start its activities.
func TestStartPushRejectsForeignHost(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64 := key(t)
	other, _ := key(t)
	f.bindStart(t, dev, devB64, hostB64, "tok-start", "TerminalActivity", "production")
	push, _ := json.Marshal(map[string]any{
		"device": devB64, "event": "start", "attributes_type": "TerminalActivity",
		"attributes": map[string]any{"host": "h"}, "content_state": map[string]any{"connected": true},
		"alert": map[string]any{"title": "t"},
	})
	if code := f.do(signed(t, other, "POST", "/v1/push", push)); code != 403 {
		t.Fatalf("foreign host's start push: %d", code)
	}
}

// TestUnbindStart: unbinding the push-to-start token with a host drops
// that pairing's binding and no other's.
func TestUnbindStart(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	_, hostB64A := key(t)
	hostB, hostB64B := key(t)
	f.bindStart(t, dev, devB64, hostB64A, "tok-shared", "TerminalActivity", "production")
	f.bindStart(t, dev, devB64, hostB64B, "tok-shared", "TerminalActivity", "production")

	b, _ := json.Marshal(map[string]string{"token": "tok-shared", "kind": "start",
		"attributes_type": "TerminalActivity", "host": hostB64A})
	if code := f.do(signed(t, dev, "POST", "/v1/unbind", b)); code != 204 {
		t.Fatalf("unbind start: %d", code)
	}
	if got := f.srv.store.startTokens("tok-shared", "TerminalActivity", ""); len(got) != 1 || got[0].Host != hostB64B {
		t.Fatalf("start bindings left: %+v", got)
	}
	// Host B still pushes.
	push, _ := json.Marshal(map[string]any{
		"device": devB64, "event": "start", "attributes_type": "TerminalActivity",
		"attributes": map[string]any{"host": "h"}, "content_state": map[string]any{"connected": true},
		"alert": map[string]any{"title": "t"},
	})
	if code := f.do(signed(t, hostB, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("the other host's start push: %d", code)
	}
}

// TestUpdatePushIgnoresStartTokens: an update push goes to the
// activity's token, not to the push-to-start token of the same device.
func TestUpdatePushIgnoresStartTokens(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-act", "production")
	f.bindStart(t, dev, devB64, hostB64, "tok-start", "TerminalActivity", "production")
	push, _ := json.Marshal(map[string]any{"device": devB64, "event": "update"})
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("update push: %d", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) != 1 || f.got[0].token != "tok-act" {
		t.Fatalf("apns calls: %+v", f.got)
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t)
	dev, devB64 := key(t)
	host, hostB64 := key(t)
	f.bindDevice(t, dev, devB64, hostB64, "tok-abc", "production")
	push, _ := json.Marshal(map[string]any{"device": devB64, "event": "update"})
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 204 {
		t.Fatalf("first push: %d", code)
	}
	if code := f.do(signed(t, host, "POST", "/v1/push", push)); code != 429 {
		t.Fatalf("second push not limited: %d", code)
	}
}
