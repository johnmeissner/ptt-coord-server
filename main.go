// ptt-coord-server: coordination and relay server for the Radiomesh mesh PTT app.
//
// Phones connect over HTTPS (WebSocket /v1/ws). The server authenticates each phone's identity
// key, keeps one namespace per mesh network ID, relays encrypted frames between phones that
// can't reach each other directly, tells phones their public UDP address (for NAT hole
// punching), caches announces, stores messages for offline phones and federates with other
// coordination servers. It never holds a mesh or talkgroup key.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var version = "dev"

type Config struct {
	Listen       string
	TLSCert      string
	TLSKey       string
	UDPListen    string
	UDPPort      int
	ServerID     string
	PublicURL    string
	FedPeers     []string
	FedSecret    string
	FedInsecure  bool
	FedListen    string       // separate plain-HTTP listener for /v1/fed (e.g. NetBird only)
	FedURL       string       // how other servers reach this one's /v1/fed
	FedAllow     []*net.IPNet // federation only to/from these networks (e.g. NetBird 100.64.0.0/10)
	AccessToken  string
	AllowedNets  map[ID16]bool
	PingInterval time.Duration
	StoreTTL     time.Duration
	StoreMax     int
	AnnounceTTL  time.Duration
	Verbose      bool
	fedDeny      map[string]bool // tests: server IDs to refuse links with
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envDur(k string, def time.Duration) time.Duration {
	v := env(k, "")
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Fatalf("%s: %v", k, err)
	}
	return d
}

// splitList splits a list given as one env value: separated by commas, semicolons, spaces or
// newlines, optionally wrapped in quotes or brackets (FED_PEERS="a, b" or ["a","b"]).
func splitList(s string) []string {
	var out []string
	sep := func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	}
	for _, p := range strings.FieldsFunc(s, sep) {
		if p = strings.Trim(strings.TrimSpace(p), "\"'`[]"); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadConfig() *Config {
	host, _ := os.Hostname()
	c := &Config{
		Listen:       env("LISTEN", ":"+DefaultPort),
		TLSCert:      env("TLS_CERT", ""),
		TLSKey:       env("TLS_KEY", ""),
		UDPListen:    env("UDP_LISTEN", ":7480"),
		ServerID:     env("SERVER_ID", host),
		PublicURL:    env("PUBLIC_URL", ""),
		FedPeers:     splitList(env("FED_PEERS", "")),
		FedSecret:    env("FED_SECRET", ""),
		FedInsecure:  env("FED_INSECURE", "false") == "true",
		FedListen:    env("FED_LISTEN", ""),
		FedURL:       env("FED_URL", ""),
		AccessToken:  env("ACCESS_TOKEN", ""),
		AllowedNets:  map[ID16]bool{},
		PingInterval: envDur("PING_INTERVAL", 240*time.Second),
		StoreTTL:     envDur("STORE_TTL", 24*time.Hour),
		AnnounceTTL:  envDur("ANNOUNCE_TTL", 48*time.Hour),
		Verbose:      env("VERBOSE", "false") == "true",
	}
	c.StoreMax, _ = strconv.Atoi(env("STORE_MAX", "200"))
	if _, p, err := net.SplitHostPort(c.UDPListen); err == nil {
		c.UDPPort, _ = strconv.Atoi(p)
	}
	if v := env("UDP_PUBLIC_PORT", ""); v != "" {
		c.UDPPort, _ = strconv.Atoi(v)
	}
	for _, n := range splitList(env("ALLOWED_NETWORKS", "")) {
		b, err := hex.DecodeString(n)
		if err != nil || len(b) != 16 {
			log.Fatalf("ALLOWED_NETWORKS: %q is not a 32-hex-digit network ID", n)
		}
		var id ID16
		copy(id[:], b)
		c.AllowedNets[id] = true
	}
	allow := env("FED_ALLOW_NETS", "")
	if allow == "" && c.FedListen != "" {
		allow = "100.64.0.0/10" // NetBird's address range
	}
	if allow != "none" {
		for _, s := range splitList(allow) {
			_, n, err := net.ParseCIDR(s)
			if err != nil {
				log.Fatalf("FED_ALLOW_NETS: %q: %v", s, err)
			}
			c.FedAllow = append(c.FedAllow, n)
		}
	}
	if c.PingInterval < 10*time.Second {
		c.PingInterval = 10 * time.Second
	}
	return c
}

// certReloader serves the certificate files and picks up renewals (e.g. from the certbot
// container) without a restart.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mod               time.Time
	checked           time.Time
	diag              *tlsDiag
}

func (r *certReloader) leaf() *x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert == nil || len(r.cert.Certificate) == 0 {
		return nil
	}
	l, _ := x509.ParseCertificate(r.cert.Certificate[0])
	return l
}

func (r *certReloader) get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r.diag != nil {
		r.diag.hello(h)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.checked) < time.Minute {
		return r.cert, nil
	}
	r.checked = time.Now()
	st, err := os.Stat(r.certFile)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, err
	}
	if r.cert == nil || st.ModTime().After(r.mod) {
		c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
		if err != nil {
			if r.cert != nil {
				return r.cert, nil
			}
			return nil, err
		}
		r.cert, r.mod = &c, st.ModTime()
		log.Printf("tls: loaded certificate %s", r.certFile)
		describeCert(&c)
	}
	return r.cert, nil
}

// udpReflector answers "what is my public address" probes used for NAT hole punching:
// request 0xB0 + nonce(8); reply 0xB1 + nonce + family(4|6) + ip + port(2).
func udpReflector(addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Printf("udp: %v (hole punching disabled)", err)
		return
	}
	log.Printf("udp: address reflector on %s", addr)
	buf := make([]byte, 64)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		if n != 9 || buf[0] != 0xB0 {
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		reply := []byte{0xB1}
		reply = append(reply, buf[1:9]...)
		if ip4 := ua.IP.To4(); ip4 != nil {
			reply = append(append(reply, 4), ip4...)
		} else {
			reply = append(append(reply, 6), ua.IP.To16()...)
		}
		reply = appendU16(reply, uint16(ua.Port))
		pc.WriteTo(reply, from)
	}
}

func main() {
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		println(version)
		return
	}
	cfg := loadConfig()
	hub := NewHub(cfg)
	var fed *Federation
	if cfg.FedSecret != "" {
		fed = NewFederation(hub, cfg)
		if cfg.PublicURL == "" {
			log.Printf("warning: PUBLIC_URL is not set; phones won't learn this server's address from other servers")
		}
		where := "on " + cfg.Listen
		if cfg.FedListen != "" {
			where = "on " + cfg.FedListen + " (plain HTTP inside the federation network)"
		}
		log.Printf("federation: enabled %s, only with %s; FED_PEERS: %s", where, netsString(cfg.FedAllow),
			strings.Join(cfg.FedPeers, ", "))
		if len(cfg.FedPeers) == 0 {
			log.Printf("federation: FED_PEERS is empty: this server waits for others to connect to it")
		}
	} else if len(cfg.FedPeers) > 0 || cfg.FedListen != "" {
		log.Printf("warning: FED_PEERS/FED_LISTEN are set but FED_SECRET is empty: federation is OFF")
	}
	go udpReflector(cfg.UDPListen)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ws", hub.ServeClient)
	if fed != nil && cfg.FedListen == "" {
		mux.HandleFunc("/v1/fed", fed.ServeFed)
	}
	if fed != nil && cfg.FedListen != "" {
		// Federation on its own listener, reachable only over the federation network (NetBird
		// encrypts it; the shared secret authenticates it).
		fm := http.NewServeMux()
		fm.HandleFunc("/v1/fed", fed.ServeFed)
		fs := &http.Server{Addr: cfg.FedListen, Handler: fm, ReadHeaderTimeout: 10 * time.Second}
		go func() { log.Fatal(fs.ListenAndServe()) }()
	}
	// Latency probe: apps time this to pick the nearest server.
	mux.HandleFunc("/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		resp := map[string]any{"server": cfg.ServerID, "time": time.Now().UnixMilli(), "udp_port": cfg.UDPPort}
		if fed != nil {
			resp["federated"] = fed.connectedCount()
			resp["federation_known"] = len(fed.status())
		}
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		if cfg.AccessToken != "" && r.Header.Get("Authorization") != "Bearer "+cfg.AccessToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		st := hub.stats()
		if fed != nil {
			st.Federation = fed.status()
		}
		json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("Radiomesh PTT coordination server " + version + "\n"))
	})

	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("ptt-coord-server %s as %q on %s (ping interval %s)", version, cfg.ServerID, cfg.Listen, cfg.PingInterval)
	if cfg.AccessToken != "" {
		log.Printf("ACCESS_TOKEN is set: apps must have the same token in their server entry")
	}
	if cfg.TLSCert != "" {
		r := &certReloader{certFile: cfg.TLSCert, keyFile: cfg.TLSKey}
		r.diag = newTLSDiag(r.leaf)
		srv.ErrorLog = log.New(r.diag, "", 0)
		srv.TLSConfig = &tls.Config{GetCertificate: r.get, MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"}} // WebSockets need HTTP/1.1
		// Wait for the first certificate (certbot may still be issuing it).
		for i := 0; ; i++ {
			if _, err := r.get(nil); err == nil {
				break
			} else if i%12 == 0 {
				log.Printf("tls: waiting for certificate (not accepting connections yet): %v", err)
				log.Printf("tls: check the certbot container's log, DOMAIN and CLOUDFLARE_API_TOKEN in .env")
			}
			time.Sleep(5 * time.Second)
		}
		log.Fatal(srv.ListenAndServeTLS("", ""))
	}
	log.Printf("TLS_CERT not set: serving plain HTTP (put a TLS reverse proxy in front)")
	log.Fatal(srv.ListenAndServe())
}
