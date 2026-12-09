package main

// Federation: coordination servers link to each other over WebSockets (/v1/fed), share which
// nodes are connected where, flood group/broadcast frames between them (with duplicate
// suppression), route unicast frames to the server hosting the recipient, and gossip each
// other's URLs so the server mesh fills itself in and heals when links drop.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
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
	known   map[string]bool      // federation URLs of servers (config + gossip)
	dialing map[string]bool      // URLs with a dial loop running
	selfURL map[string]bool      // URLs that turned out to be this server
	urlID   map[string]string    // federation URL -> server ID it reached
	peers   map[string]*FedPeer  // server ID -> live link
	byURL   map[string]time.Time // last successful contact per URL
	errs    map[string]dialErr   // last dial failure per URL (for logs and /v1/stats)
	tlsConf *tls.Config
	linked  int    // links established (for tests and stats)
	lastAdv string // last advertised own federation URL
}

type dialErr struct {
	msg    string
	at     time.Time
	logged time.Time
}

type FedPeer struct {
	fed      *Federation
	ws       *wsConn
	id       string
	url      string // federation URL (how servers reach it)
	public   string // public URL (how phones reach it)
	outgoing bool
	since    time.Time
	send     chan []byte
}

func NewFederation(h *Hub, cfg *Config) *Federation {
	f := &Federation{hub: h, cfg: cfg, known: map[string]bool{}, dialing: map[string]bool{},
		selfURL: map[string]bool{}, urlID: map[string]string{}, peers: map[string]*FedPeer{},
		byURL: map[string]time.Time{}, errs: map[string]dialErr{},
		tlsConf: &tls.Config{InsecureSkipVerify: cfg.FedInsecure}}
	h.fed = f
	for _, u := range cfg.FedPeers {
		f.addURL(u)
	}
	go f.watchSelfURL()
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

// fedSelfURL is the URL other servers use to reach this one's federation endpoint: FED_URL,
// else (with FED_LISTEN) this server's address on the federation network (e.g. its NetBird IP),
// else PUBLIC_URL.
func (f *Federation) fedSelfURL() string {
	if f.cfg.FedURL != "" {
		return normURL(f.cfg.FedURL)
	}
	if f.cfg.FedListen != "" {
		_, port, err := net.SplitHostPort(f.cfg.FedListen)
		if err != nil {
			return ""
		}
		if ip := localIPIn(f.cfg.FedAllow); ip != nil {
			return "http://" + net.JoinHostPort(ip.String(), port)
		}
		return ""
	}
	return normURL(f.cfg.PublicURL)
}

// localIPIn returns an address of this host inside one of nets (e.g. the NetBird interface).
func localIPIn(nets []*net.IPNet) net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		for _, n := range nets {
			if n.Contains(ipn.IP) {
				return ipn.IP
			}
		}
	}
	return nil
}

func ipAllowed(nets []*net.IPNet, ip net.IP) bool {
	if len(nets) == 0 {
		return true
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// watchSelfURL re-advertises this server when its federation address appears or changes (the
// NetBird interface may come up after the server starts).
func (f *Federation) watchSelfURL() {
	for {
		u := f.fedSelfURL()
		f.mu.Lock()
		changed := u != f.lastAdv
		f.lastAdv = u
		f.mu.Unlock()
		if changed {
			if u == "" {
				log.Printf("federation: no address on the federation network yet (FED_ALLOW_NETS %s); waiting for NetBird",
					netsString(f.cfg.FedAllow))
			} else {
				log.Printf("federation: other servers reach this one at %s", u)
				f.broadcastPeers()
			}
		}
		time.Sleep(15 * time.Second)
	}
}

func netsString(nets []*net.IPNet) string {
	var s []string
	for _, n := range nets {
		s = append(s, n.String())
	}
	if len(s) == 0 {
		return "any"
	}
	return strings.Join(s, ",")
}

func (f *Federation) addURL(u string) {
	u = normURL(u)
	if u == "" || u == f.fedSelfURL() {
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
		ws, err := f.dial(u)
		if err == nil {
			backoff = 5 * time.Second
			f.clearErr(u)
			f.run(ws, u, true)
		} else {
			f.noteErr(u, err)
		}
		time.Sleep(backoff)
		if backoff < 2*time.Minute {
			backoff *= 2
		}
	}
}

// dial connects to another server's federation endpoint. With FED_ALLOW_NETS set, it only
// connects to an address inside those networks (e.g. NetBird), never over the internet.
func (f *Federation) dial(u string) (*wsConn, error) {
	wsu := fedWSURL(u)
	pu, err := url.Parse(wsu)
	if err != nil {
		return nil, err
	}
	addr := ""
	if len(f.cfg.FedAllow) > 0 {
		host := pu.Hostname()
		ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
		if err != nil {
			return nil, fmt.Errorf("can't resolve %s: %v", host, err)
		}
		var pick net.IP
		for _, ip := range ips {
			if ipAllowed(f.cfg.FedAllow, ip.IP) {
				pick = ip.IP
				break
			}
		}
		if pick == nil {
			return nil, fmt.Errorf("%s is not on the federation network (%s): refusing to federate over the internet",
				host, netsString(f.cfg.FedAllow))
		}
		port := pu.Port()
		if port == "" {
			port = "80"
			if pu.Scheme == "wss" {
				port = DefaultPort
			}
		}
		addr = net.JoinHostPort(pick.String(), port)
	}
	ws, err := wsDialAddr(wsu, addr, nil, f.tlsConf, 15*time.Second)
	if err != nil && strings.Contains(err.Error(), "404") {
		err = fmt.Errorf("%v (federation is off there: FED_SECRET empty, or it federates on FED_LISTEN at another address)", err)
	}
	return ws, err
}

func (f *Federation) noteErr(u string, err error) {
	f.mu.Lock()
	e := f.errs[u]
	msg := err.Error()
	now := time.Now()
	logIt := e.msg != msg || now.Sub(e.logged) > 10*time.Minute
	e.msg, e.at = msg, now
	if logIt {
		e.logged = now
	}
	f.errs[u] = e
	f.mu.Unlock()
	if logIt {
		log.Printf("federation: can't reach %s: %v", u, err)
	}
}

func (f *Federation) clearErr(u string) {
	f.mu.Lock()
	delete(f.errs, u)
	f.mu.Unlock()
}

// connectedToURL: is the server at u (by any of its URLs) already linked?
func (f *Federation) connectedToURL(u string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id, ok := f.urlID[u]; ok && f.peers[id] != nil {
		return true
	}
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
	if len(f.cfg.FedAllow) > 0 {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ipAllowed(f.cfg.FedAllow, ip) {
			log.Printf("federation: refused %s: not on the federation network (%s)", r.RemoteAddr, netsString(f.cfg.FedAllow))
			http.Error(w, "federation only over the federation network", http.StatusForbidden)
			return
		}
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		return
	}
	f.run(ws, "", false)
}

// hello: id, fed url, public url, ts, nonce, mac = HMAC(secret, "PTTFED2"|id|0|fedurl|0|puburl|ts|nonce)
func (f *Federation) helloMsg() []byte {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	ts := uint64(time.Now().Unix())
	fu, pub := f.fedSelfURL(), normURL(f.cfg.PublicURL)
	b := []byte{fHello}
	b = appendStr8(b, f.cfg.ServerID)
	b = appendStr8(b, fu)
	b = appendStr8(b, pub)
	b = binary.BigEndian.AppendUint64(b, ts)
	b = append(b, nonce...)
	return append(b, f.mac(f.cfg.ServerID, fu, pub, ts, nonce)...)
}

func (f *Federation) mac(id, fu, pub string, ts uint64, nonce []byte) []byte {
	m := hmac.New(sha256.New, []byte(f.cfg.FedSecret))
	m.Write([]byte("PTTFED2"))
	m.Write([]byte(id))
	m.Write([]byte{0})
	m.Write([]byte(fu))
	m.Write([]byte{0})
	m.Write([]byte(pub))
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

func (f *Federation) checkHello(b []byte) (id, fu, pub string, err error) {
	if len(b) < 1 || b[0] != fHello {
		return "", "", "", errors.New("expected hello")
	}
	id, rest, err := readStr8(b[1:])
	if err == nil {
		fu, rest, err = readStr8(rest)
	}
	if err == nil {
		pub, rest, err = readStr8(rest)
	}
	if err != nil || len(rest) != 8+16+32 {
		return "", "", "", errors.New("bad hello (the other server needs ptt-coord-server 1.0.5 or later)")
	}
	ts := binary.BigEndian.Uint64(rest[:8])
	if d := time.Now().Unix() - int64(ts); d > 300 || d < -300 {
		return "", "", "", errors.New("clock skew too large (check NTP on both servers)")
	}
	if !hmac.Equal(rest[24:], f.mac(id, fu, pub, ts, rest[8:24])) {
		return "", "", "", errors.New("bad federation secret (FED_SECRET differs)")
	}
	return id, fu, pub, nil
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
	id, theirURL, theirPublic, err := f.checkHello(m)
	if err != nil {
		who := dialURL
		if who == "" {
			who = ws.RemoteAddr()
		}
		log.Printf("federation: rejected %s: %v", who, err)
		if dialURL != "" {
			f.noteErr(dialURL, err)
		}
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
	p := &FedPeer{fed: f, ws: ws, id: id, url: u, public: normURL(theirPublic), outgoing: outgoing,
		since: time.Now(), send: make(chan []byte, 2048)}
	f.mu.Lock()
	if dialURL != "" {
		f.urlID[dialURL] = id
	}
	if theirURL != "" {
		f.urlID[normURL(theirURL)] = id
	}
	if old := f.peers[id]; old != nil {
		// Already linked. Keep an established link; only when both links are brand new (both
		// servers dialed at once) pick the one dialed by the lower ID, which both sides agree on.
		keepNew := time.Since(old.since) < 10*time.Second && outgoing == (f.cfg.ServerID < id) &&
			old.outgoing != outgoing
		if !keepNew {
			f.mu.Unlock()
			return
		}
		go old.ws.Close()
	}
	f.peers[id] = p
	f.linked++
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

// allURLs: federation URLs of this server and every server it knows of, for gossip.
func (f *Federation) allURLs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	if u := f.lastAdv; u != "" {
		out = append(out, u)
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
		if p.public != "" {
			urls = append(urls, p.public)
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

// FedStatus is one entry of /v1/stats "federation".
type FedStatus struct {
	ID     string `json:"id,omitempty"`
	URL    string `json:"url"`
	Public string `json:"public_url,omitempty"`
	Since  string `json:"linked_since,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (f *Federation) status() []FedStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []FedStatus
	linked := map[string]bool{}
	for _, p := range f.peers {
		out = append(out, FedStatus{ID: p.id, URL: p.url, Public: p.public, Since: p.since.UTC().Format(time.RFC3339)})
		linked[p.url] = true
	}
	for u := range f.known {
		if linked[u] || f.selfURL[u] {
			continue
		}
		if id, ok := f.urlID[u]; ok && f.peers[id] != nil {
			continue
		}
		e := f.errs[u]
		msg := e.msg
		if msg == "" {
			msg = "connecting"
		}
		out = append(out, FedStatus{URL: u, Error: msg})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func (f *Federation) connectedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.peers)
}
