package main

// Federation: coordination servers link to each other over WebSockets (/v1/fed), share which
// nodes are connected where, flood group/broadcast frames between them (with duplicate
// suppression), route unicast frames to the server hosting the recipient, and gossip each
// other's URLs so the server mesh fills itself in and heals when links drop.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type Federation struct {
	hub     *Hub
	cfg     *Config
	mu      sync.Mutex
	known   map[string]bool      // base URLs of servers (config + gossip)
	dialing map[string]bool      // URLs with a dial loop running
	selfURL map[string]bool      // URLs that turned out to be this server
	peers   map[string]*FedPeer  // server ID -> live link
	byURL   map[string]time.Time // last successful contact per URL
	tlsConf *tls.Config
}

type FedPeer struct {
	fed      *Federation
	ws       *wsConn
	id       string
	url      string
	outgoing bool
	send     chan []byte
}

func NewFederation(h *Hub, cfg *Config) *Federation {
	f := &Federation{hub: h, cfg: cfg, known: map[string]bool{}, dialing: map[string]bool{},
		selfURL: map[string]bool{}, peers: map[string]*FedPeer{}, byURL: map[string]time.Time{},
		tlsConf: &tls.Config{InsecureSkipVerify: cfg.FedInsecure}}
	h.fed = f
	for _, u := range cfg.FedPeers {
		f.addURL(u)
	}
	return f
}

func normURL(u string) string {
	u = strings.TrimSpace(strings.TrimRight(u, "/"))
	if u == "" {
		return ""
	}
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	// An https URL without a port means the default coordination port.
	if pu, err := url.Parse(u); err == nil && pu.Port() == "" && pu.Host != "" &&
		(pu.Scheme == "https" || pu.Scheme == "wss") {
		pu.Host = net.JoinHostPort(pu.Hostname(), DefaultPort)
		u = pu.String()
	}
	return u
}

func (f *Federation) addURL(u string) {
	u = normURL(u)
	if u == "" || u == normURL(f.cfg.PublicURL) {
		return
	}
	f.mu.Lock()
	if f.known[u] || f.selfURL[u] {
		f.mu.Unlock()
		return
	}
	f.known[u] = true
	start := !f.dialing[u]
	f.dialing[u] = true
	f.mu.Unlock()
	if start {
		go f.dialLoop(u)
	}
}

func fedWSURL(base string) string {
	u := normURL(base)
	u = strings.Replace(u, "https://", "wss://", 1)
	u = strings.Replace(u, "http://", "ws://", 1)
	return u + "/v1/fed"
}

func (f *Federation) dialLoop(u string) {
	backoff := 5 * time.Second
	for {
		f.mu.Lock()
		self := f.selfURL[u]
		f.mu.Unlock()
		if self {
			return
		}
		if f.connectedToURL(u) {
			time.Sleep(30 * time.Second)
			continue
		}
		ws, err := wsDial(fedWSURL(u), nil, f.tlsConf, 15*time.Second)
		if err == nil {
			backoff = 5 * time.Second
			f.run(ws, u, true)
		} else if f.cfg.Verbose {
			log.Printf("federation: %s: %v", u, err)
		}
		time.Sleep(backoff)
		if backoff < 2*time.Minute {
			backoff *= 2
		}
	}
}

func (f *Federation) connectedToURL(u string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.peers {
		if p.url == u {
			return true
		}
	}
	return false
}

func (f *Federation) ServeFed(w http.ResponseWriter, r *http.Request) {
	if f.cfg.FedSecret == "" {
		http.Error(w, "federation disabled", http.StatusNotFound)
		return
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		return
	}
	f.run(ws, "", false)
}

// hello: id, url, ts, nonce, mac = HMAC(secret, "PTTFED1"|id|url|ts|nonce)
func (f *Federation) helloMsg() []byte {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	ts := uint64(time.Now().Unix())
	b := []byte{fHello}
	b = appendStr8(b, f.cfg.ServerID)
	b = appendStr8(b, normURL(f.cfg.PublicURL))
	b = binary.BigEndian.AppendUint64(b, ts)
	b = append(b, nonce...)
	return append(b, f.mac(f.cfg.ServerID, normURL(f.cfg.PublicURL), ts, nonce)...)
}

func (f *Federation) mac(id, u string, ts uint64, nonce []byte) []byte {
	m := hmac.New(sha256.New, []byte(f.cfg.FedSecret))
	m.Write([]byte("PTTFED1"))
	m.Write([]byte(id))
	m.Write([]byte{0})
	m.Write([]byte(u))
	m.Write(binary.BigEndian.AppendUint64(nil, ts))
	m.Write(nonce)
	return m.Sum(nil)
}

func readStr8(b []byte) (string, []byte, error) {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return "", nil, errors.New("short")
	}
	return string(b[1 : 1+int(b[0])]), b[1+int(b[0]):], nil
}

func (f *Federation) checkHello(b []byte) (id, u string, err error) {
	if len(b) < 1 || b[0] != fHello {
		return "", "", errors.New("expected hello")
	}
	id, rest, err := readStr8(b[1:])
	if err != nil {
		return
	}
	u, rest, err = readStr8(rest)
	if err != nil {
		return
	}
	if len(rest) != 8+16+32 {
		return "", "", errors.New("bad hello")
	}
	ts := binary.BigEndian.Uint64(rest[:8])
	if d := time.Now().Unix() - int64(ts); d > 300 || d < -300 {
		return "", "", errors.New("clock skew too large")
	}
	if !hmac.Equal(rest[24:], f.mac(id, u, ts, rest[8:24])) {
		return "", "", errors.New("bad federation secret")
	}
	return id, u, nil
}

func (f *Federation) run(ws *wsConn, dialURL string, outgoing bool) {
	defer ws.Close()
	if ws.WriteBinary(f.helloMsg()) != nil {
		return
	}
	_, m, err := ws.ReadMessage(15 * time.Second)
	if err != nil {
		return
	}
	id, theirURL, err := f.checkHello(m)
	if err != nil {
		log.Printf("federation: rejected %s: %v", dialURL, err)
		return
	}
	if id == f.cfg.ServerID {
		if dialURL != "" {
			f.mu.Lock()
			f.selfURL[dialURL] = true
			delete(f.known, dialURL)
			f.mu.Unlock()
		}
		return
	}
	u := dialURL
	if u == "" {
		u = normURL(theirURL)
	}
	p := &FedPeer{fed: f, ws: ws, id: id, url: u, outgoing: outgoing, send: make(chan []byte, 2048)}
	f.mu.Lock()
	if old := f.peers[id]; old != nil {
		// Two links between the same pair (both dialed): keep the one dialed by the lower ID.
		keepNew := outgoing == (f.cfg.ServerID < id)
		if !keepNew {
			f.mu.Unlock()
			return
		}
		go old.ws.Close()
	}
	f.peers[id] = p
	f.byURL[u] = time.Now()
	f.mu.Unlock()
	if theirURL != "" {
		f.addURL(theirURL)
	}
	log.Printf("federation: linked with %s (%s)", id, u)
	go p.writer()
	defer f.drop(p)

	p.enqueue(f.peersMsg())
	f.broadcastPeers() // tell everyone else about the new server too
	for netID, nodes := range f.hub.localSnapshot() {
		b := []byte{fSnapshot}
		b = append(b, netID[:]...)
		b = appendU16(b, uint16(len(nodes)))
		for _, n := range nodes {
			b = append(b, n[:]...)
		}
		p.enqueue(b)
	}
	for netID, frames := range f.hub.cachedAnnounces() {
		for _, fr := range frames {
			p.sendFrame(netID, fr)
		}
	}
	ws.onPong = func() {}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ws.closed:
				return
			case <-t.C:
				if ws.Ping() != nil {
					ws.Close()
					return
				}
			}
		}
	}()
	for {
		_, m, err := ws.ReadMessage(2 * time.Minute)
		if err != nil {
			return
		}
		f.handle(p, m)
	}
}

func (f *Federation) drop(p *FedPeer) {
	f.mu.Lock()
	if f.peers[p.id] == p {
		delete(f.peers, p.id)
		f.mu.Unlock()
		f.hub.dropPeer(p)
		log.Printf("federation: lost %s", p.id)
		return
	}
	f.mu.Unlock()
}

func (f *Federation) handle(p *FedPeer, m []byte) {
	if len(m) < 1 {
		return
	}
	switch m[0] {
	case fPeers:
		rest := m[1:]
		if len(rest) < 2 {
			return
		}
		n := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		for i := 0; i < n; i++ {
			s, r, err := readStr8(rest)
			if err != nil {
				return
			}
			rest = r
			f.addURL(s)
		}
	case fSnapshot:
		if len(m) < 1+16+2 {
			return
		}
		var netID ID16
		copy(netID[:], m[1:17])
		n := int(binary.BigEndian.Uint16(m[17:19]))
		if len(m) < 19+16*n {
			return
		}
		for i := 0; i < n; i++ {
			var node ID16
			copy(node[:], m[19+16*i:])
			f.hub.remoteJoin(p, netID, node)
		}
	case fJoin, fLeave:
		if len(m) < 33 {
			return
		}
		var netID, node ID16
		copy(netID[:], m[1:17])
		copy(node[:], m[17:33])
		if m[0] == fJoin {
			f.hub.remoteJoin(p, netID, node)
		} else {
			f.hub.remoteLeave(p, netID, node)
		}
	case fFrame:
		if len(m) < 17+frameHeaderLen {
			return
		}
		var netID ID16
		copy(netID[:], m[1:17])
		f.hub.route(m[17:], nil, p, netID)
	}
}

func (p *FedPeer) writer() {
	for {
		select {
		case m := <-p.send:
			if p.ws.WriteBinary(m) != nil {
				p.ws.Close()
				return
			}
		case <-p.ws.closed:
			return
		}
	}
}

func (p *FedPeer) enqueue(m []byte) {
	select {
	case p.send <- m:
	default:
		log.Printf("federation: queue to %s full, dropping link", p.id)
		go p.ws.Close()
	}
}

func (p *FedPeer) sendFrame(netID ID16, frame []byte) {
	b := make([]byte, 0, 17+len(frame))
	b = append(b, fFrame)
	b = append(b, netID[:]...)
	p.enqueue(append(b, frame...))
}

func (f *Federation) flood(netID ID16, frame []byte, except *FedPeer) {
	f.mu.Lock()
	var ps []*FedPeer
	for _, p := range f.peers {
		if p != except {
			ps = append(ps, p)
		}
	}
	f.mu.Unlock()
	for _, p := range ps {
		p.sendFrame(netID, frame)
	}
}

func (f *Federation) broadcastPresence(op byte, netID, node ID16) {
	b := []byte{op}
	b = append(b, netID[:]...)
	b = append(b, node[:]...)
	f.mu.Lock()
	var ps []*FedPeer
	for _, p := range f.peers {
		ps = append(ps, p)
	}
	f.mu.Unlock()
	for _, p := range ps {
		p.enqueue(b)
	}
}

// allURLs: this server plus every server it knows of, for gossip and for clients' fallback lists.
func (f *Federation) allURLs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	if f.cfg.PublicURL != "" {
		out = append(out, normURL(f.cfg.PublicURL))
	}
	for u := range f.known {
		if !f.selfURL[u] {
			out = append(out, u)
		}
	}
	sort.Strings(out[min(1, len(out)):])
	return out
}

func (f *Federation) peersMsg() []byte {
	urls := f.allURLs()
	b := []byte{fPeers}
	b = appendU16(b, uint16(len(urls)))
	for _, u := range urls {
		b = appendStr8(b, u)
	}
	return b
}

func (f *Federation) broadcastPeers() {
	m := f.peersMsg()
	f.mu.Lock()
	var ps []*FedPeer
	for _, p := range f.peers {
		ps = append(ps, p)
	}
	f.mu.Unlock()
	for _, p := range ps {
		p.enqueue(m)
	}
}

// serversMsg tells a client which servers it can fall back to (only those currently linked, so
// clients aren't sent to dead servers).
func (f *Federation) serversMsg() []byte {
	var urls []string
	if f.cfg.PublicURL != "" {
		urls = append(urls, normURL(f.cfg.PublicURL))
	}
	f.mu.Lock()
	for _, p := range f.peers {
		if p.url != "" {
			urls = append(urls, p.url)
		}
	}
	f.mu.Unlock()
	b := []byte{sServers}
	b = append(b, byte(min(len(urls), 255)))
	for i, u := range urls {
		if i == 255 {
			break
		}
		b = appendStr8(b, u)
	}
	return b
}

func (f *Federation) connectedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.peers)
}
