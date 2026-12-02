// Command gorex-relay is the push relay of docs/NET-003-push-relay.md
// (si-mods/gorex): it binds the Live Activity tokens of phones to the
// device key and the host push key, and forwards the hosts' signed push
// requests to APNs. It holds the app's .p8 key; hosts hold none. With
// the DERP_* variables set it also runs the private DERP relay of
// docs/NET-004-public-relay.md, on a second listener (derp.go).
package main

import (
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"time"
)

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		rev, dirty := "", ""
		for _, st := range bi.Settings {
			switch st.Key {
			case "vcs.revision":
				rev = st.Value
			case "vcs.modified":
				dirty = st.Value
			}
		}
		if rev != "" {
			mark := ""
			if dirty == "true" {
				mark = "+dirty"
			}
			log.Printf("gorex-relay: build %.12s%s", rev, mark)
		}
	}
	cfg := configFromEnv()
	store, err := loadStore(cfg.storeFile)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	signer, err := newSigner(cfg)
	if err != nil {
		log.Fatalf("apns: %v", err)
	}
	s := &server{store: store, apns: signer, client: &http.Client{Timeout: 20 * time.Second}}
	go func() { // bindings older than 24h cannot point at a live activity
		for range time.Tick(time.Hour) {
			_ = store.gc(24 * time.Hour)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/bind", s.bind)
	mux.HandleFunc("POST /v1/unbind", s.unbind)
	mux.HandleFunc("POST /v1/push", s.push)
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	if _, err := startDERP(derpConfigFromEnv()); err != nil {
		log.Fatalf("derp: %v", err)
	}
	log.Printf("gorex-relay: listening on %s, store %s", cfg.addr, cfg.storeFile)
	log.Fatal(http.ListenAndServe(cfg.addr, mux))
}

// config is the relay's configuration, from the environment.
type config struct {
	addr            string
	storeFile       string
	apnsKeyFile     string // production .p8
	apnsKeyID       string
	apnsSandKeyFile string // sandbox .p8; empty shares none
	apnsSandKeyID   string
	apnsTeamID      string
	apnsTopic       string
}

func configFromEnv() config {
	c := config{
		addr:            envOr("LISTEN_ADDR", ":8443"),
		storeFile:       envOr("STORE_FILE", "bindings.json"),
		apnsKeyFile:     os.Getenv("APNS_KEY_FILE"),
		apnsKeyID:       os.Getenv("APNS_KEY_ID"),
		apnsSandKeyFile: os.Getenv("APNS_SANDBOX_KEY_FILE"),
		apnsSandKeyID:   os.Getenv("APNS_SANDBOX_KEY_ID"),
		apnsTeamID:      os.Getenv("APNS_TEAM_ID"),
		apnsTopic:       envOr("APNS_TOPIC", "dev.gorex.ios.push-type.liveactivity"),
	}
	return c
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	log.Printf("%s=%q is not a positive number; using %d", name, v, def)
	return def
}
