package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

// server wires the three endpoints of NET-003 to the store and APNs.
type server struct {
	store  *store
	apns   *signer
	client *http.Client

	mu   sync.Mutex
	last map[string]time.Time // device → last accepted push
}

const (
	bindBodyMax = 8 << 10
	pushBodyMax = 48 << 10
	pushMinGap  = time.Second // coalesce floor below the host's 2s tick
)

// pushRequest is the body a host posts to /v1/push. It names a device,
// never a token; content passes through untouched. A start push also
// carries the attributes type and the attributes it starts with, and it
// asks iOS for the new activity's update token (input_push_token).
type pushRequest struct {
	Device         string          `json:"device"`
	Event          string          `json:"event"`
	ContentState   json.RawMessage `json:"content_state"`
	AttributesType string          `json:"attributes_type"`
	Attributes     json.RawMessage `json:"attributes"`
	InputPushToken bool            `json:"input_push_token"`
	StaleDate      int64           `json:"stale_date"`
	DismissalDate  int64           `json:"dismissal_date"`
	Alert          json.RawMessage `json:"alert"`
	Priority       int             `json:"priority"`
}

// body reads a request body capped at n bytes.
func body(r *http.Request, n int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, n+1))
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// bind: {token, device, host, env, kind, attributes_type}, signed by the
// device key carried in the body — the binding is what introduces it, so
// it is self-signed. kind is "update" (also when left out) or "start":
// the push-to-start token of an attributes type, which needs
// attributes_type and binds once for each host the phone pairs with.
func (s *server) bind(w http.ResponseWriter, r *http.Request) {
	b, err := body(r, bindBodyMax)
	if err != nil || len(b) == 0 || len(b) > bindBodyMax {
		fail(w, 400, "bad body")
		return
	}
	var req struct {
		Token          string `json:"token"`
		Device         string `json:"device"`
		Host           string `json:"host"`
		Env            string `json:"env"`
		Kind           string `json:"kind"`
		AttributesType string `json:"attributes_type"`
	}
	if err := json.Unmarshal(b, &req); err != nil || req.Token == "" || req.Device == "" || req.Host == "" {
		fail(w, 400, "bad fields")
		return
	}
	if req.Kind == "" {
		req.Kind = kindUpdate
	}
	if req.Kind != kindUpdate && req.Kind != kindStart {
		fail(w, 400, "bad kind")
		return
	}
	if req.Kind == kindStart && req.AttributesType == "" {
		fail(w, 400, "a start binding needs attributes_type")
		return
	}
	if req.Env != "production" && req.Env != "sandbox" {
		fail(w, 400, "bad env")
		return
	}
	pub, err := publicKey(req.Device)
	if err != nil {
		fail(w, 400, "bad device key")
		return
	}
	if _, err := publicKey(req.Host); err != nil {
		fail(w, 400, "bad host key")
		return
	}
	if err := verify(pub, r.Header.Get("X-Gorex-Sig"), b); err != nil {
		fail(w, 403, "bad signature")
		return
	}
	bi := binding{Token: req.Token, Kind: req.Kind, Device: req.Device, Host: req.Host, Env: req.Env,
		Bound: time.Now().Unix(), AttributesType: req.AttributesType}
	if err := s.store.set(bi); err != nil {
		fail(w, 500, "store")
		return
	}
	w.WriteHeader(204)
}

// unbind: {token} for an update token, or {token, kind: "start",
// attributes_type, host} for the push-to-start token — host narrows it
// to one pairing's binding, since the token is the app's, shared by
// every host. Signed by the device key the token is bound to.
func (s *server) unbind(w http.ResponseWriter, r *http.Request) {
	b, err := body(r, bindBodyMax)
	if err != nil || len(b) == 0 || len(b) > bindBodyMax {
		fail(w, 400, "bad body")
		return
	}
	var req struct {
		Token          string `json:"token"`
		Kind           string `json:"kind"`
		AttributesType string `json:"attributes_type"`
		Host           string `json:"host"`
	}
	if err := json.Unmarshal(b, &req); err != nil || req.Token == "" {
		fail(w, 400, "bad fields")
		return
	}
	if req.Kind == kindStart {
		s.unbindStart(w, r, req.Token, req.AttributesType, req.Host, b)
		return
	}
	bi, ok := s.store.get(req.Token)
	if !ok {
		w.WriteHeader(204) // already gone: unbind is idempotent
		return
	}
	pub, err := publicKey(bi.Device)
	if err != nil {
		_ = s.store.del(req.Token)
		w.WriteHeader(204)
		return
	}
	if err := verify(pub, r.Header.Get("X-Gorex-Sig"), b); err != nil {
		fail(w, 403, "bad signature")
		return
	}
	_ = s.store.del(req.Token)
	w.WriteHeader(204)
}

// unbindStart drops the device's start bindings that match token,
// attributes type and host, signed by the device they belong to.
func (s *server) unbindStart(w http.ResponseWriter, r *http.Request, token, attributesType, host string, b []byte) {
	// The device key is not in the request; the bindings themselves
	// name it. One device signs for its own bindings only.
	found := s.store.startTokens(token, attributesType, host)
	if len(found) == 0 {
		w.WriteHeader(204)
		return
	}
	device := found[0].Device
	pub, err := publicKey(device)
	if err != nil {
		w.WriteHeader(204)
		return
	}
	if err := verify(pub, r.Header.Get("X-Gorex-Sig"), b); err != nil {
		fail(w, 403, "bad signature")
		return
	}
	var drop []binding
	for _, bi := range found {
		if bi.Device == device {
			drop = append(drop, bi)
		}
	}
	_ = s.store.delStart(drop)
	w.WriteHeader(204)
}

// push: signed by a host key the device's tokens are bound to. "update"
// and "end" go to the device's activity tokens, "start" to the
// push-to-start binding of the attributes type the request names.
func (s *server) push(w http.ResponseWriter, r *http.Request) {
	b, err := body(r, pushBodyMax)
	if err != nil || len(b) == 0 || len(b) > pushBodyMax {
		fail(w, 400, "bad body")
		return
	}
	var req pushRequest
	if err := json.Unmarshal(b, &req); err != nil || req.Device == "" || req.Event == "" {
		fail(w, 400, "bad fields")
		return
	}
	if req.Event != "update" && req.Event != "end" && req.Event != "start" {
		fail(w, 400, "bad event")
		return
	}
	// APNs starts no activity without these; Apple needs an alert on a
	// start push.
	if req.Event == "start" && (req.AttributesType == "" || len(req.Attributes) == 0 ||
		len(req.ContentState) == 0 || len(req.Alert) == 0) {
		fail(w, 400, "a start push needs attributes_type, attributes, content_state and alert")
		return
	}
	kind := kindUpdate
	if req.Event == "start" {
		kind = kindStart
	}
	cands := s.store.bindingsFor(req.Device, kind, req.AttributesType)
	if len(cands) == 0 {
		fail(w, 404, "no bindings")
		return
	}
	// The bound host key authenticates the push. A device can bind a
	// host for each pairing (start) or activity (update); only the
	// bindings whose host signed this request are pushed to.
	var targets []binding
	for _, bi := range cands {
		pub, err := publicKey(bi.Host)
		if err == nil && verify(pub, r.Header.Get("X-Gorex-Sig"), b) == nil {
			targets = append(targets, bi)
		}
	}
	if len(targets) == 0 {
		fail(w, 403, "bad signature")
		return
	}
	if !s.admit(req.Device) {
		fail(w, 429, "too fast")
		return
	}
	payload, err := apsPayload(req)
	if err != nil {
		fail(w, 400, "bad payload")
		return
	}
	sent := map[string]bool{}
	for _, tb := range targets {
		if sent[tb.Token] {
			continue
		}
		sent[tb.Token] = true
		status, reason, err := s.apns.send(s.client, tb.Env, tb.Token, payload, req.Priority)
		if err != nil {
			// Never log the payload; the token is a secret too.
			log.Printf("apns %d %s", status, reason)
			if status == 400 && (reason == "BadDeviceToken" || reason == "Unregistered") ||
				status == 410 {
				if kind == kindStart {
					_ = s.store.delStart([]binding{tb})
				} else {
					_ = s.store.del(tb.Token)
				}
			}
		}
	}
	w.WriteHeader(204)
}

// admit rate-limits pushes to one device, below the host's own cadence
// so a buggy or hostile host cannot spend the relay's APNs budget.
func (s *server) admit(device string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]time.Time{}
	}
	now := time.Now()
	if last, ok := s.last[device]; ok && now.Sub(last) < pushMinGap {
		return false
	}
	s.last[device] = now
	return true
}

// apsPayload wraps the host's fields in the aps object APNs expects.
func apsPayload(req pushRequest) ([]byte, error) {
	aps := map[string]any{
		"timestamp": time.Now().Unix(),
		"event":     req.Event,
	}
	if req.Event == "start" {
		aps["attributes-type"] = req.AttributesType
		aps["attributes"] = req.Attributes
	}
	if len(req.ContentState) > 0 {
		aps["content-state"] = req.ContentState
	}
	if req.InputPushToken {
		aps["input-push-token"] = 1
	}
	if req.StaleDate > 0 {
		aps["stale-date"] = req.StaleDate
	}
	if req.DismissalDate > 0 {
		aps["dismissal-date"] = req.DismissalDate
	}
	if len(req.Alert) > 0 {
		aps["alert"] = req.Alert
	}
	return json.Marshal(map[string]any{"aps": aps})
}
