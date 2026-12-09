package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"sync"
	"time"
)

// Hub holds every mesh network ("namespace", identified by the network ID the apps derive from
// their mesh key) and routes frames between clients and federated servers. The server never
// sees keys or plaintext: frames are opaque except for their routing header.
type Hub struct {
	cfg  *Config
	mu   sync.Mutex
	nets map[ID16]*Net
	seen map[PID]time.Time
	fed  *Federation
}

type Net struct {
	id        ID16
	clients   map[ID16]*Client
	remote    map[ID16]*FedPeer // node -> federated server it's connected to
	announces map[ID16]cached   // latest announce per node (opaque, encrypted)
	stored    map[ID16][]cached // messages waiting for offline nodes
}

type cached struct {
	frame []byte
	at    time.Time
}

type Client struct {
	hub      *Hub
	ws       *wsConn
	net      *Net
	node     ID16
	tags     map[ID16]bool
	send     chan []byte
	replaced bool
}

func NewHub(cfg *Config) *Hub {
	h := &Hub{cfg: cfg, nets: map[ID16]*Net{}, seen: map[PID]time.Time{}}
	go h.janitor()
	return h
}

func (h *Hub) netLocked(id ID16) *Net {
	n := h.nets[id]
	if n == nil {
		n = &Net{id: id, clients: map[ID16]*Client{}, remote: map[ID16]*FedPeer{},
			announces: map[ID16]cached{}, stored: map[ID16][]cached{}}
		h.nets[id] = n
	}
	return n
}

// markSeen returns false if this packet was already routed (loop/duplicate suppression).
func (h *Hub) markSeenLocked(p PID) bool {
	if _, ok := h.seen[p]; ok {
		return false
	}
	h.seen[p] = time.Now()
	return true
}

func (h *Hub) janitor() {
	t := time.NewTicker(time.Minute)
	for range t.C {
		now := time.Now()
		h.mu.Lock()
		for p, at := range h.seen {
			if now.Sub(at) > 10*time.Minute {
				delete(h.seen, p)
			}
		}
		for id, n := range h.nets {
			for k, a := range n.announces {
				if now.Sub(a.at) > h.cfg.AnnounceTTL {
					delete(n.announces, k)
				}
			}
			for k, list := range n.stored {
				keep := list[:0]
				for _, m := range list {
					if now.Sub(m.at) < h.cfg.StoreTTL {
						keep = append(keep, m)
					}
				}
				if len(keep) == 0 {
					delete(n.stored, k)
				} else {
					n.stored[k] = keep
				}
			}
			if len(n.clients) == 0 && len(n.remote) == 0 && len(n.announces) == 0 && len(n.stored) == 0 {
				delete(h.nets, id)
			}
		}
		h.mu.Unlock()
	}
}

// ---------------------------------------------------------------- clients

func (h *Hub) ServeClient(w http.ResponseWriter, r *http.Request) {
	ws, err := wsAccept(w, r)
	if err != nil {
		return
	}
	defer ws.Close()
	challenge := make([]byte, 32)
	rand.Read(challenge)
	msg := []byte{sChallenge}
	msg = append(msg, challenge...)
	msg = appendU16(msg, uint16(h.cfg.PingInterval/time.Second))
	msg = appendStr8(msg, h.cfg.ServerID)
	if ws.WriteBinary(msg) != nil {
		return
	}
	op, hello, err := ws.ReadMessage(15 * time.Second)
	if err != nil || op != opBinary || len(hello) < 1 || hello[0] != cHello {
		log.Printf("client %s: no valid hello (%v)", r.RemoteAddr, err)
		return
	}
	netID, node, token, err := verifyHello(hello[1:], challenge)
	if err != nil {
		log.Printf("client %s: rejected: %v", r.RemoteAddr, err)
		ws.WriteBinary(append([]byte{sError, 1}, "authentication failed"...))
		return
	}
	if h.cfg.AccessToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(h.cfg.AccessToken)) != 1 {
		log.Printf("client %s (%s): rejected: wrong or missing access token", r.RemoteAddr, short(node))
		ws.WriteBinary(append([]byte{sError, 2}, "access token required"...))
		return
	}
	if len(h.cfg.AllowedNets) > 0 && !h.cfg.AllowedNets[netID] {
		log.Printf("client %s (%s): rejected: network %x not in ALLOWED_NETWORKS", r.RemoteAddr, short(node), netID)
		ws.WriteBinary(append([]byte{sError, 3}, "network not allowed on this server"...))
		return
	}
	c := &Client{hub: h, ws: ws, node: node, tags: map[ID16]bool{}, send: make(chan []byte, 512)}
	h.register(c, netID)
	go c.writer()
	defer h.unregister(c)

	alive := make(chan struct{}, 1)
	ws.onPong = func() {
		select {
		case alive <- struct{}{}:
		default:
		}
	}
	// The server, not the phone, sends keepalive pings: the phone wakes only to answer them, so
	// it needs no timers of its own and can sleep between pings.
	go func() {
		t := time.NewTicker(h.cfg.PingInterval)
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
		op, m, err := ws.ReadMessage(2*h.cfg.PingInterval + 30*time.Second)
		if err != nil {
			return
		}
		if op != opBinary || len(m) == 0 {
			continue
		}
		switch m[0] {
		case cSubscribe:
			h.subscribe(c, m[1:])
		case cFrame:
			h.route(m[1:], c, nil, c.net.id)
		}
	}
}

func (c *Client) writer() {
	for {
		select {
		case m, ok := <-c.send:
			if !ok {
				return
			}
			if c.ws.WriteBinary(m) != nil {
				c.ws.Close()
				return
			}
		case <-c.ws.closed:
			return
		}
	}
}

// enqueue never blocks; a client that can't keep up is disconnected.
func (c *Client) enqueue(m []byte) {
	select {
	case c.send <- m:
	default:
		log.Printf("client %s: send queue full, disconnecting", short(c.node))
		go c.ws.Close()
	}
}

func frameMsg(frame []byte) []byte { return append([]byte{sFrame}, frame...) }

func (h *Hub) register(c *Client, netID ID16) {
	h.mu.Lock()
	n := h.netLocked(netID)
	c.net = n
	if old := n.clients[c.node]; old != nil {
		old.replaced = true
		go old.ws.Close()
	}
	n.clients[c.node] = c

	welcome := []byte{sWelcome}
	welcome = appendStr8(welcome, h.cfg.ServerID)
	welcome = appendU16(welcome, uint16(h.cfg.PingInterval/time.Second))
	welcome = appendU16(welcome, uint16(h.cfg.UDPPort))
	c.enqueue(welcome)
	if h.fed != nil {
		c.enqueue(h.fed.serversMsg())
	}
	// Who else is reachable through this server (here or on federated servers).
	pres := []byte{sPresence}
	var ids []ID16
	for id := range n.clients {
		if id != c.node {
			ids = append(ids, id)
		}
	}
	for id := range n.remote {
		if id != c.node && n.clients[id] == nil {
			ids = append(ids, id)
		}
	}
	pres = appendU16(pres, uint16(len(ids)))
	for _, id := range ids {
		pres = append(pres, id[:]...)
	}
	c.enqueue(pres)
	for id, a := range n.announces {
		if id != c.node {
			c.enqueue(frameMsg(a.frame))
		}
	}
	for _, m := range n.stored[c.node] {
		c.enqueue(frameMsg(m.frame))
	}
	delete(n.stored, c.node)
	for id, o := range n.clients {
		if id != c.node {
			o.enqueue(append([]byte{sJoined}, c.node[:]...))
		}
	}
	h.mu.Unlock()
	if h.fed != nil {
		h.fed.broadcastPresence(fJoin, netID, c.node)
	}
	log.Printf("net %s: %s connected (%d local)", short(netID), short(c.node), len(n.clients))
}

func (h *Hub) unregister(c *Client) {
	h.mu.Lock()
	n := c.net
	gone := false
	if n.clients[c.node] == c {
		delete(n.clients, c.node)
		gone = true
		if n.remote[c.node] == nil {
			for _, o := range n.clients {
				o.enqueue(append([]byte{sLeft}, c.node[:]...))
			}
		}
	}
	h.mu.Unlock()
	if gone && h.fed != nil {
		h.fed.broadcastPresence(fLeave, n.id, c.node)
	}
	if gone {
		log.Printf("net %s: %s disconnected", short(n.id), short(c.node))
	}
}

func (h *Hub) subscribe(c *Client, b []byte) {
	if len(b) < 1 {
		return
	}
	cnt := int(b[0])
	if len(b) < 1+cnt*16 {
		return
	}
	tags := map[ID16]bool{}
	for i := 0; i < cnt; i++ {
		var t ID16
		copy(t[:], b[1+i*16:])
		tags[t] = true
	}
	h.mu.Lock()
	c.tags = tags
	h.mu.Unlock()
}

// ---------------------------------------------------------------- routing

// route delivers a frame that arrived from a local client (fromC) or a federated server (fromF).
func (h *Hub) route(frame []byte, fromC *Client, fromF *FedPeer, netID ID16) {
	hd, err := parseHeader(frame)
	if err != nil || hd.hops > maxHops {
		return
	}
	// A client may only originate frames as itself; frames it relays (from LAN peers) have hops > 0.
	if fromC != nil && hd.hops == 0 && hd.src != fromC.node {
		return
	}
	h.mu.Lock()
	if !h.markSeenLocked(hd.pid) {
		h.mu.Unlock()
		return
	}
	n := h.netLocked(netID)
	var fedTargets []*FedPeer
	floodFed := false
	switch {
	case hd.broadcast():
		if hd.typ == ftAnnounce {
			n.announces[hd.src] = cached{frame: frame, at: time.Now()}
		}
		for id, c := range n.clients {
			if c != fromC && id != hd.src {
				c.enqueue(frameMsg(frame))
			}
		}
		floodFed = true
	case hd.group():
		for id, c := range n.clients {
			if c != fromC && id != hd.src && c.tags[hd.dst] {
				c.enqueue(frameMsg(frame))
			}
		}
		floodFed = true
	default:
		if c := n.clients[hd.dst]; c != nil {
			if c != fromC {
				c.enqueue(frameMsg(frame))
			}
		} else if p := n.remote[hd.dst]; p != nil {
			if p != fromF {
				fedTargets = append(fedTargets, p)
			}
		} else if hd.flags&flagStore != 0 && fromF == nil {
			list := append(n.stored[hd.dst], cached{frame: frame, at: time.Now()})
			if len(list) > h.cfg.StoreMax {
				list = list[len(list)-h.cfg.StoreMax:]
			}
			n.stored[hd.dst] = list
		}
	}
	h.mu.Unlock()
	if h.fed == nil {
		return
	}
	if floodFed {
		h.fed.flood(netID, frame, fromF)
	}
	for _, p := range fedTargets {
		p.sendFrame(netID, frame)
	}
}

// remoteJoin records that a node is connected to a federated server, and hands over any
// messages stored here for it.
func (h *Hub) remoteJoin(p *FedPeer, netID ID16, node ID16) {
	h.mu.Lock()
	n := h.netLocked(netID)
	_, wasKnown := n.remote[node]
	n.remote[node] = p
	stored := n.stored[node]
	delete(n.stored, node)
	if !wasKnown && n.clients[node] == nil {
		for _, c := range n.clients {
			c.enqueue(append([]byte{sJoined}, node[:]...))
		}
	}
	h.mu.Unlock()
	for _, m := range stored {
		p.sendFrame(netID, m.frame)
	}
}

func (h *Hub) remoteLeave(p *FedPeer, netID ID16, node ID16) {
	h.mu.Lock()
	n := h.netLocked(netID)
	if n.remote[node] == p {
		delete(n.remote, node)
		if n.clients[node] == nil {
			for _, c := range n.clients {
				c.enqueue(append([]byte{sLeft}, node[:]...))
			}
		}
	}
	h.mu.Unlock()
}

// dropPeer forgets every node that was reachable through a federated server that went away.
func (h *Hub) dropPeer(p *FedPeer) {
	h.mu.Lock()
	for _, n := range h.nets {
		for node, q := range n.remote {
			if q == p {
				delete(n.remote, node)
				if n.clients[node] == nil {
					for _, c := range n.clients {
						c.enqueue(append([]byte{sLeft}, node[:]...))
					}
				}
			}
		}
	}
	h.mu.Unlock()
}

// localSnapshot lists the nodes connected here, per network, for a new federation link.
func (h *Hub) localSnapshot() map[ID16][]ID16 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[ID16][]ID16{}
	for id, n := range h.nets {
		for node := range n.clients {
			out[id] = append(out[id], node)
		}
	}
	return out
}

// announcesFor returns cached announces, so a newly federated server learns about offline nodes.
func (h *Hub) cachedAnnounces() map[ID16][][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[ID16][][]byte{}
	for id, n := range h.nets {
		for _, a := range n.announces {
			out[id] = append(out[id], a.frame)
		}
	}
	return out
}

type Stats struct {
	Networks int `json:"networks"`
	Local    int `json:"local_clients"`
	Remote   int `json:"remote_clients"`
	Stored   int `json:"stored_messages"`
	Servers  int `json:"federated_servers"`
	// Federation lists linked servers and, with "error", known servers that can't be reached.
	Federation []FedStatus `json:"federation,omitempty"`
}

func (h *Hub) stats() Stats {
	h.mu.Lock()
	var s Stats
	s.Networks = len(h.nets)
	for _, n := range h.nets {
		s.Local += len(n.clients)
		s.Remote += len(n.remote)
		for _, l := range n.stored {
			s.Stored += len(l)
		}
	}
	h.mu.Unlock()
	if h.fed != nil {
		s.Servers = h.fed.connectedCount()
	}
	return s
}

func short(id ID16) string { return hex.EncodeToString(id[:4]) }

func isZero(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }
