package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// signer holds one .p8 per environment and mints ES256 provider JWTs,
// cached for 50 minutes (Apple accepts up to an hour).
type signer struct {
	teamID, topic string
	keys          map[string]*envKey
}

type envKey struct {
	keyID  string
	key    *ecdsa.PrivateKey
	url    string
	mu     sync.Mutex
	jwt    string
	jwtEnd time.Time
}

func newSigner(c config) (*signer, error) {
	if c.apnsTeamID == "" {
		return nil, errors.New("APNS_TEAM_ID unset")
	}
	s := &signer{teamID: c.apnsTeamID, topic: c.apnsTopic, keys: map[string]*envKey{}}
	k, err := loadKey(c.apnsKeyFile, c.apnsKeyID, "https://api.push.apple.com")
	if err != nil {
		return nil, err
	}
	s.keys["production"] = k
	if c.apnsSandKeyFile != "" {
		k, err := loadKey(c.apnsSandKeyFile, c.apnsSandKeyID, "https://api.sandbox.push.apple.com")
		if err != nil {
			return nil, fmt.Errorf("sandbox key: %w", err)
		}
		s.keys["sandbox"] = k
	}
	return s, nil
}

func loadKey(file, keyID, url string) (*envKey, error) {
	if file == "" || keyID == "" {
		return nil, fmt.Errorf("key file/id unset for %s", url)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("not a PEM file")
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return &envKey{keyID: keyID, key: ec, url: url}, nil
}

// token returns a cached ES256 provider JWT, minting a new one when the
// cache is empty or within a minute of expiring.
func (e *envKey) token(teamID string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.jwt != "" && time.Now().Before(e.jwtEnd) {
		return e.jwt, nil
	}
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": e.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": teamID, "iat": time.Now().Unix()})
	head64 := base64.RawURLEncoding.EncodeToString(head)
	claims64 := base64.RawURLEncoding.EncodeToString(claims)
	h := sha256.Sum256([]byte(head64 + "." + claims64))
	sig, err := ecdsa.SignASN1(rand.Reader, e.key, h[:])
	if err != nil {
		return "", err
	}
	e.jwt = head64 + "." + claims64 + "." + base64.RawURLEncoding.EncodeToString(sig)
	e.jwtEnd = time.Now().Add(50 * time.Minute)
	return e.jwt, nil
}

// send posts one Live Activity push to APNs. Status, Apple's reason
// string on error, and a Go error (always set for non-200).
func (s *signer) send(client *http.Client, env, token string, payload []byte, priority int) (status int, reason string, err error) {
	e, ok := s.keys[env]
	if !ok {
		return 0, "", fmt.Errorf("no key for env %q", env)
	}
	jwt, err := e.token(s.teamID)
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequest("POST", e.url+"/3/device/"+token, bytes.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", s.topic)
	req.Header.Set("apns-push-type", "liveactivity")
	if priority > 0 {
		req.Header.Set("apns-priority", fmt.Sprint(priority))
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode == 200 {
		return 200, "", nil
	}
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(b, &r)
	return resp.StatusCode, r.Reason, fmt.Errorf("apns %d: %s", resp.StatusCode, r.Reason)
}
