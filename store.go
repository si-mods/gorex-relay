package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Kinds of binding: an activity's push token updates one activity; the
// push-to-start token is of the attributes type, not of an activity, so
// the phone binds it once for each host it pairs with.
const (
	kindUpdate = "update"
	kindStart  = "start"
)

// binding is what a token is bound to: the phone's device key, the host
// push key allowed to push to it, and the APNs environment. A "start"
// binding also names the attributes type the token starts.
type binding struct {
	Token string `json:"token"`
	// Kind is "update" or "start"; files from before kind existed are
	// update bindings of the key they were stored under.
	Kind           string `json:"kind"`
	Device         string `json:"device"`
	Host           string `json:"host"`
	Env            string `json:"env"`
	Bound          int64  `json:"bound"`
	AttributesType string `json:"attributes_type,omitempty"`
}

// bindingKey is the map key a binding lives under: the token for an
// update binding; device, host and attributes type for a start binding,
// so that every host's bind of the one push-to-start token is its own
// record.
func bindingKey(b binding) string {
	if b.Kind == kindStart {
		return "start\x00" + b.Device + "\x00" + b.Host + "\x00" + b.AttributesType
	}
	return b.Token
}

// store keeps key → binding on disk as JSON. Tokens are secrets: the
// file is 0600 and never logged.
type store struct {
	mu   sync.Mutex
	file string
	m    map[string]binding
}

func loadStore(file string) (*store, error) {
	s := &store{file: file, m: map[string]binding{}}
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.m); err != nil {
		return nil, err
	}
	// Bindings from before Token and Kind existed were keyed by the
	// token and all of kind update.
	for k, b := range s.m {
		if b.Kind == "" {
			b.Kind = kindUpdate
		}
		if b.Token == "" {
			b.Token = k
		}
		s.m[k] = b
	}
	return s, nil
}

func (s *store) get(token string) (binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[token]
	return b, ok
}

// bindingsFor returns the bindings of device of the kind — for "start",
// of the attributes type the push names — capped by count.
func (s *store) bindingsFor(device, kind, attributesType string) []binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []binding
	for _, b := range s.m {
		if b.Device == device && b.Kind == kind && (kind != kindStart || b.AttributesType == attributesType) {
			out = append(out, b)
		}
	}
	return out
}

// startTokens returns the start bindings of the token whose host and
// attributes type match; an empty host or type matches every one. It
// serves unbind, whose body carries no device.
func (s *store) startTokens(token, attributesType, host string) []binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []binding
	for _, b := range s.m {
		if b.Kind == kindStart && b.Token == token &&
			(host == "" || b.Host == host) && (attributesType == "" || b.AttributesType == attributesType) {
			out = append(out, b)
		}
	}
	return out
}

func (s *store) set(b binding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[bindingKey(b)] = b
	return s.saveLocked()
}

func (s *store) del(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, token)
	return s.saveLocked()
}

// delStart drops the start bindings bs, each under its own key.
func (s *store) delStart(bs []binding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range bs {
		delete(s.m, bindingKey(b))
	}
	return s.saveLocked()
}

func (s *store) saveLocked() error {
	b, err := json.MarshalIndent(s.m, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Clean(s.file))
}

// gc drops update bindings older than Live Activities can possibly live
// (8h by the system, plus margin). A start binding outlives any activity
// — the push-to-start token is the app's — so it stays until APNs
// reports it dead or the device unbinds it.
func (s *store) gc(maxAge time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-maxAge).Unix()
	for t, b := range s.m {
		if b.Kind != kindStart && b.Bound < cut {
			delete(s.m, t)
		}
	}
	return s.saveLocked()
}
