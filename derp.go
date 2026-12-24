package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	tskey "tailscale.com/types/key" // aliased: server_test.go has a func key
)

// The private DERP relay of docs/NET-004-public-relay.md (si-mods/gorex):
// a second listener next to the push API, direct — never behind the
// tunnel, whose proxy cannot carry the long Upgrade connection or UDP.
// It admits only the node keys of the operator's allowlist. With
// DERP_LISTEN_ADDR unset the service is exactly the push relay.

// derpIdle is how long a non-DERP request may hold one of the limited
// connections in silence; derpserver sets its own deadlines once a
// client is its own.
const (
	derpIdle           = 10 * time.Second
	derpTCPKeepAlive   = 30 * time.Second
	derpTCPUserTimeout = 30 * time.Second
	limitLogInterval   = 10 * time.Second
)

// derpConfig is the DERP half's configuration, from the environment.
type derpConfig struct {
	listenAddr  string // DERP_LISTEN_ADDR; "" keeps the service push-only
	hostname    string // DERP_HOSTNAME → autocert
	certFile    string // DERP_CERT_FILE — with keyFile, wins over hostname
	keyFile     string // DERP_KEY_FILE
	certCache   string // DERP_CERT_CACHE
	stunAddr    string // DERP_STUN_ADDR; "off" for none
	allowedFile string // DERP_ALLOWED_FILE
	allowedSet  bool   // the variable was set ("" runs open)
	httpAddr    string // DERP_HTTP_ADDR: HTTP-01 endpoint for autocert
	perSource   int    // DERP_MAX_PER_SOURCE
	total       int    // DERP_MAX_TOTAL
}

func derpConfigFromEnv() derpConfig {
	c := derpConfig{
		listenAddr: os.Getenv("DERP_LISTEN_ADDR"),
		hostname:   os.Getenv("DERP_HOSTNAME"),
		certFile:   os.Getenv("DERP_CERT_FILE"),
		keyFile:    os.Getenv("DERP_KEY_FILE"),
		certCache:  envOr("DERP_CERT_CACHE", "data/derp-certs"),
		stunAddr:   envOr("DERP_STUN_ADDR", ":3478"),
		httpAddr:   os.Getenv("DERP_HTTP_ADDR"),
		perSource:  envInt("DERP_MAX_PER_SOURCE", 64),
		total:      envInt("DERP_MAX_TOTAL", 1024),
	}
	c.allowedFile, c.allowedSet = os.LookupEnv("DERP_ALLOWED_FILE")
	if !c.allowedSet {
		c.allowedFile = "data/derp-allowed.json"
	}
	return c
}

// derpRelay is the running DERP half: the derpserver, its TLS listener,
// the loopback admission endpoint and the STUN responder.
type derpRelay struct {
	d       *derpserver.Server
	hs      *http.Server
	ln      *limitListener
	verify  *http.Server
	acme    *http.Server // nil unless DERP_HTTP_ADDR serves HTTP-01
	stun    context.CancelFunc
	allowed *allowlist
}

// startDERP starts the DERP relay and its STUN responder in the
// background. It returns a nil relay when there is no TLS material:
// the operator asked for DERP but gave neither a name nor a
// certificate, and the log line says why the listener is off.
func startDERP(cfg derpConfig) (*derpRelay, error) {
	if cfg.listenAddr == "" {
		return nil, nil
	}
	tlsCfg, acme, err := derpTLS(cfg)
	if err != nil {
		return nil, err
	}
	if tlsCfg == nil {
		log.Printf("derp: DERP_LISTEN_ADDR set but neither DERP_HOSTNAME nor DERP_CERT_FILE/DERP_KEY_FILE; DERP listener off")
		return nil, nil
	}
	r := &derpRelay{allowed: &allowlist{
		file: cfg.allowedFile,
		open: cfg.allowedSet && cfg.allowedFile == "",
	}}
	if r.allowed.open {
		log.Printf("derp: DERP_ALLOWED_FILE is empty — relay is OPEN, any node key is admitted")
	} else if _, err := os.Stat(cfg.allowedFile); err != nil {
		log.Printf("derp: cannot read %s (%v) — admitting NOBODY until it exists", cfg.allowedFile, err)
	}

	// derpserver asks a URL whether to admit a key: one on the loopback,
	// with a path no other process knows.
	vln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 16)
	_, _ = rand.Read(secret)
	vpath := "/" + hex.EncodeToString(secret)
	r.verify = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var adm tailcfg.DERPAdmitClientRequest
		if req.URL.Path != vpath || json.NewDecoder(io.LimitReader(req.Body, 4<<10)).Decode(&adm) != nil {
			http.NotFound(w, req)
			return
		}
		_ = json.NewEncoder(w).Encode(tailcfg.DERPAdmitClientResponse{Allow: r.allowed.admit(adm.NodePublic)})
	})}
	go func() { _ = r.verify.Serve(vln) }()
	r.d = derpserver.New(tskey.NewNode(), log.Printf)
	r.d.SetVerifyClientURL("http://" + vln.Addr().String() + vpath)
	r.d.SetVerifyClientURLFailOpen(false)

	lc := net.ListenConfig{
		KeepAlive: derpTCPKeepAlive,
		Control:   derpSocketControl,
	}
	tln, err := lc.Listen(context.Background(), "tcp", cfg.listenAddr)
	if err != nil {
		r.close()
		return nil, fmt.Errorf("derp: listening on %s: %w", cfg.listenAddr, err)
	}
	r.ln = &limitListener{Listener: tln, perSource: cfg.perSource, total: cfg.total,
		per: map[netip.Addr]int{}, conns: map[*limitConn]bool{}}
	mux := http.NewServeMux()
	// AddWebSocketSupport wraps the plain handler: browsers cannot open
	// the raw Upgrade connection, only a WebSocket (si-mods/gorex
	// docs/WEB-006 — the web client's tailcat engine relays this way).
	h := derpserver.AddWebSocketSupport(r.d, derpserver.Handler(r.d))
	mux.Handle("/derp", h)
	mux.Handle("/derp/", h) // probe and latency-check paths netcheck asks
	// The exact pattern wins over the /derp/ subtree for this one path.
	mux.HandleFunc("/derp/admit", r.allowed.admitProbe)
	r.hs = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: derpIdle,
		ReadTimeout:       derpIdle,
		IdleTimeout:       derpIdle,
		TLSConfig:         tlsCfg,
		// DERP upgrades an HTTP/1.1 connection: no HTTP/2.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     log.New(io.Discard, "", 0), // strangers' failed handshakes
	}
	go func() { _ = r.hs.ServeTLS(r.ln, "", "") }()
	log.Printf("gorex-relay: derp listening on %s", cfg.listenAddr)

	// The ACME HTTP-01 endpoint, for a name whose TLS-ALPN answer cannot
	// be on port 443. Optional: TLS-ALPN needs only the DERP port.
	if acme != nil && cfg.httpAddr != "" {
		if hln, err := net.Listen("tcp", cfg.httpAddr); err != nil {
			log.Printf("derp: no HTTP-01 endpoint on %s: %v", cfg.httpAddr, err)
		} else {
			r.acme = &http.Server{Handler: acme.HTTPHandler(nil), ReadHeaderTimeout: derpIdle}
			go func() { _ = r.acme.Serve(hln) }()
			log.Printf("gorex-relay: acme http-01 on %s", cfg.httpAddr)
		}
	}

	// STUN on UDP, as derper serves: without it netcheck still works,
	// only slower and without direct-path discovery.
	if cfg.stunAddr != "" && cfg.stunAddr != "off" {
		sctx, stop := context.WithCancel(context.Background())
		su := stunserver.New(sctx)
		if err := su.Listen(cfg.stunAddr); err != nil {
			stop()
			log.Printf("derp: STUN on %s unavailable: %v — continuing without it", cfg.stunAddr, err)
		} else {
			r.stun = stop
			go func() { _ = su.Serve() }()
		}
	}
	return r, nil
}

func (r *derpRelay) close() {
	if r.hs != nil {
		r.hs.Close()
		r.ln.closeAll()
	}
	if r.acme != nil {
		r.acme.Close()
	}
	if r.stun != nil {
		r.stun()
	}
	if r.verify != nil {
		r.verify.Close()
	}
	if r.d != nil {
		r.d.Close()
	}
}

// derpTLS returns the TLS configuration for the DERP listener: the
// static certificate of DERP_CERT_FILE/DERP_KEY_FILE when set, else an
// autocert manager for DERP_HOSTNAME. All nil when neither is
// configured — the caller leaves the listener off.
func derpTLS(cfg derpConfig) (*tls.Config, *autocert.Manager, error) {
	if cfg.certFile != "" || cfg.keyFile != "" {
		if cfg.certFile == "" || cfg.keyFile == "" {
			return nil, nil, errors.New("derp: DERP_CERT_FILE and DERP_KEY_FILE must be set together")
		}
		cert, err := tls.LoadX509KeyPair(cfg.certFile, cfg.keyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("derp: loading certificate: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil, nil
	}
	if cfg.hostname == "" {
		return nil, nil, nil
	}
	if err := os.MkdirAll(cfg.certCache, 0700); err != nil {
		return nil, nil, fmt.Errorf("derp: %s: %w", cfg.certCache, err)
	}
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.hostname),
		Cache:      autocert.DirCache(cfg.certCache),
	}
	return m.TLSConfig(), m, nil
}

// allowlist admits the node keys of the operator's file, read on each
// admission — it is small and an edit needs no restart. When open,
// every key is admitted (DERP_ALLOWED_FILE set to "" explicitly). A
// file that is missing or unreadable admits nobody: a private relay
// fails closed.
type allowlist struct {
	file string
	open bool
	last atomic.Int64 // last fail-closed warning, unix time
}

type allowlistEntry struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

func (a *allowlist) admit(k tskey.NodePublic) bool {
	if a.open {
		return true
	}
	b, err := os.ReadFile(a.file)
	if err != nil {
		a.warnf("cannot read allowlist %s: %v", a.file, err)
		return false
	}
	var entries []allowlistEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		a.warnf("cannot parse allowlist %s: %v", a.file, err)
		return false
	}
	for _, e := range entries {
		var nk tskey.NodePublic
		if err := nk.UnmarshalText([]byte(e.Key)); err != nil {
			log.Printf("derp: skipping malformed allowlist entry %q", e.Key)
			continue
		}
		if nk == k {
			return true
		}
	}
	return false
}

// admitProbe answers GET /derp/admit?key=<nodekey>: whether admit
// would admit that key — the same question the admission controller
// answers, asked by a client the relay refused, which otherwise sees
// only a bare connection close and cannot tell why. It deliberately
// reveals whether one queried key is on the list: the pairing flow
// needs the answer anyway, and node keys are public values. The CORS
// header lets a page on another origin — the web client — read the
// answer; the JSON body spells "allow" lowercase, as allowlistEntry
// does.
func (a *allowlist) admitProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	var k tskey.NodePublic
	if r.Method != http.MethodGet ||
		k.UnmarshalText([]byte(r.URL.Query().Get("key"))) != nil {
		http.Error(w, "usage: GET /derp/admit?key=<nodekey>", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Allow bool `json:"allow"`
	}{Allow: a.admit(k)})
}

// warnf logs a fail-closed reason at most once a minute: a relay whose
// list is unreadable refuses every client, and one line a minute
// says it.
func (a *allowlist) warnf(format string, args ...any) {
	now := time.Now().Unix()
	if last := a.last.Load(); now-last >= 60 && a.last.CompareAndSwap(last, now) {
		log.Printf("derp: "+format+" — refusing clients", args...)
	}
}

// limitListener accepts at most perSource connections from one address
// and total in all, closing the others at once — the ownrelay.go
// scheme, with the limits env-tuned for a shared service.
type limitListener struct {
	net.Listener
	perSource, total int
	mu               sync.Mutex
	per              map[netip.Addr]int
	conns            map[*limitConn]bool
	lastLog          atomic.Int64 // last reject log, unix nanoseconds
	logf             func(string, ...any)
}

type limitConn struct {
	net.Conn
	l    *limitListener
	src  netip.Addr
	once sync.Once
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		src := ap.Addr().Unmap()
		l.mu.Lock()
		totalCount := len(l.conns)
		srcCount := l.per[src]
		if totalCount >= l.total || srcCount >= l.perSource {
			l.mu.Unlock()
			l.logRejected(src, srcCount, totalCount)
			c.Close()
			continue
		}
		lc := &limitConn{Conn: c, l: l, src: src}
		l.per[src]++
		l.conns[lc] = true
		l.mu.Unlock()
		tuneDERPConn(c)
		return lc, nil
	}
}

func (l *limitListener) logRejected(src netip.Addr, srcCount, totalCount int) {
	now := time.Now().UnixNano()
	last := l.lastLog.Load()
	if now-last < int64(limitLogInterval) || !l.lastLog.CompareAndSwap(last, now) {
		return
	}
	fn := l.logf
	if fn == nil {
		fn = log.Printf
	}
	fn("derp: connection limit reached for %s (per_source=%d/%d total=%d/%d)",
		src, srcCount, l.perSource, totalCount, l.total)
}

func (c *limitConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		delete(c.l.conns, c)
		if c.l.per[c.src]--; c.l.per[c.src] <= 0 {
			delete(c.l.per, c.src)
		}
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

func (l *limitListener) closeAll() {
	l.mu.Lock()
	cs := make([]*limitConn, 0, len(l.conns))
	for c := range l.conns {
		cs = append(cs, c)
	}
	l.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}
