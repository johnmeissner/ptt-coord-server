package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testClient struct {
	t    *testing.T
	ws   *wsConn
	node ID16
	msgs chan []byte
}

func newServer(t *testing.T, id, secret string, peers ...string) (*httptest.Server, *Hub) {
	return newServerCfg(t, id, secret, nil, peers...)
}

func newServerCfg(t *testing.T, id, secret string, mut func(*Config), peers ...string) (*httptest.Server, *Hub) {
	mux := http.NewServeMux()
	s := httptest.NewUnstartedServer(mux)
	cfg := &Config{ServerID: id, PingInterval: 30 * time.Second, StoreTTL: time.Hour, StoreMax: 10,
		AnnounceTTL: time.Hour, FedSecret: secret, FedPeers: peers, AllowedNets: map[ID16]bool{},
		PublicURL: "http://" + s.Listener.Addr().String()}
	if mut != nil {
		mut(cfg)
	}
	hub := NewHub(cfg)
	mux.HandleFunc("/v1/ws", hub.ServeClient)
	if secret != "" {
		f := NewFederation(hub, cfg)
		mux.HandleFunc("/v1/fed", f.ServeFed)
	}
	s.Start()
	t.Cleanup(s.Close)
	return s, hub
}

func connect(t *testing.T, s *httptest.Server, netID ID16) *testClient {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ws, err := wsDial(strings.Replace(s.URL, "http", "ws", 1)+"/v1/ws", nil, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, ch, err := ws.ReadMessage(5 * time.Second)
	if err != nil || ch[0] != sChallenge {
		t.Fatalf("challenge: %v", err)
	}
	node := nodeIDFromKey(pub)
	msg := append([]byte("PTTSRV1"), ch[1:33]...)
	msg = append(msg, netID[:]...)
	msg = append(msg, node[:]...)
	hello := []byte{cHello, 1}
	hello = append(hello, netID[:]...)
	hello = append(hello, pub...)
	hello = append(hello, ed25519.Sign(priv, msg)...)
	hello = append(hello, 0)
	ws.WriteBinary(hello)
	c := &testClient{t: t, ws: ws, node: node, msgs: make(chan []byte, 100)}
	go func() {
		for {
			_, m, err := ws.ReadMessage(0)
			if err != nil {
				close(c.msgs)
				return
			}
			c.msgs <- m
		}
	}()
	c.expect(sWelcome)
	t.Cleanup(ws.Close)
	return c
}

// expect waits for the next message with the given op, skipping others.
func (c *testClient) expect(op byte) []byte {
	c.t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				c.t.Fatalf("connection closed waiting for op %x", op)
			}
			if m[0] == op {
				return m
			}
		case <-timeout:
			c.t.Fatalf("timeout waiting for op %x", op)
		}
	}
}

func (c *testClient) expectFrame(pid PID) {
	c.t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case m := <-c.msgs:
			if m[0] == sFrame && bytes.Equal(m[5:13], pid[:]) {
				return
			}
		case <-timeout:
			c.t.Fatalf("frame %x not delivered", pid)
		}
	}
}

func (c *testClient) expectNoFrame(pid PID) {
	c.t.Helper()
	timeout := time.After(400 * time.Millisecond)
	for {
		select {
		case m := <-c.msgs:
			if m[0] == sFrame && bytes.Equal(m[5:13], pid[:]) {
				c.t.Fatalf("frame %x delivered but shouldn't be", pid)
			}
		case <-timeout:
			return
		}
	}
}

func (c *testClient) subscribe(tags ...ID16) {
	b := []byte{cSubscribe, byte(len(tags))}
	for _, t := range tags {
		b = append(b, t[:]...)
	}
	c.ws.WriteBinary(b)
	time.Sleep(50 * time.Millisecond)
}

func (c *testClient) send(typ, flags byte, dst ID16) PID {
	var pid PID
	rand.Read(pid[:])
	f := []byte{cFrame, frameVersion, typ, 0, flags}
	f = append(f, pid[:]...)
	f = append(f, c.node[:]...)
	f = append(f, dst[:]...)
	f = append(f, []byte("payload")...)
	c.ws.WriteBinary(f)
	return pid
}

func id(s string) ID16 {
	var x ID16
	copy(x[:], s)
	return x
}

func TestGroupUnicastAndNamespaces(t *testing.T) {
	s, _ := newServer(t, "a", "")
	netA, netB := id("network-a"), id("network-b")
	a := connect(t, s, netA)
	b := connect(t, s, netA)
	c := connect(t, s, netA)
	other := connect(t, s, netB)
	tag := id("talkgroup")
	b.subscribe(tag)
	other.subscribe(tag)

	p := a.send(ftVoice, flagGroup, tag)
	b.expectFrame(p)
	c.expectNoFrame(p)     // not subscribed
	other.expectNoFrame(p) // other network

	p = a.send(ftMessage, 0, c.node)
	c.expectFrame(p)
	b.expectNoFrame(p)

	p = a.send(ftAnnounce, 0, ID16{})
	b.expectFrame(p)
	c.expectFrame(p)
	other.expectNoFrame(p)

	// A late joiner gets cached announces.
	d := connect(t, s, netA)
	d.expectFrame(p)
}

func TestSpoofedSourceDropped(t *testing.T) {
	s, _ := newServer(t, "a", "")
	n := id("net")
	a := connect(t, s, n)
	b := connect(t, s, n)
	var pid PID
	rand.Read(pid[:])
	f := []byte{cFrame, frameVersion, ftMessage, 0, 0}
	f = append(f, pid[:]...)
	fake := id("someone-else")
	f = append(f, fake[:]...)
	f = append(f, b.node[:]...)
	a.ws.WriteBinary(f)
	b.expectNoFrame(pid)
}

func TestStoreAndForward(t *testing.T) {
	s, h := newServer(t, "a", "")
	n := id("net")
	a := connect(t, s, n)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := a.send(ftMessage, flagStore, nodeIDFromKey(pub))
	p2 := a.send(ftMessage, 0, nodeIDFromKey(pub)) // not marked storable: dropped
	time.Sleep(100 * time.Millisecond)
	if h.stats().Stored != 1 {
		t.Fatalf("stored = %d, want 1", h.stats().Stored)
	}
	r := connectAs(t, s, n, pub, priv)
	r.expectFrame(p)
	r.expectNoFrame(p2)
}

func TestFederation(t *testing.T) {
	sa, ha := newServer(t, "server-a", "secret")
	sb, hb := newServer(t, "server-b", "secret", sa.URL)
	sc, _ := newServer(t, "server-c", "secret", sb.URL) // learns about A by gossip
	n := id("net")
	a := connect(t, sa, n)
	b := connect(t, sb, n)
	deadline := time.Now().Add(5 * time.Second)
	for ha.fed.connectedCount() < 2 || hb.fed.connectedCount() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("federation mesh didn't form: a=%d b=%d", ha.fed.connectedCount(), hb.fed.connectedCount())
		}
		time.Sleep(50 * time.Millisecond)
	}
	c := connect(t, sc, n)
	tag := id("tg")
	b.subscribe(tag)
	c.subscribe(tag)
	time.Sleep(200 * time.Millisecond)

	p := a.send(ftVoice, flagGroup, tag)
	b.expectFrame(p)
	c.expectFrame(p)

	p = c.send(ftMessage, 0, a.node)
	a.expectFrame(p)

	// Presence: a sees b leave.
	b.ws.Close()
	for {
		m := a.expect(sLeft)
		if bytes.Equal(m[1:17], b.node[:]) {
			break
		}
	}
}

func TestFederatedStoreAndForward(t *testing.T) {
	sa, ha := newServer(t, "fa", "s")
	sb, _ := newServer(t, "fb", "s", sa.URL)
	for ha.fed.connectedCount() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	n := id("net")
	a := connect(t, sa, n)
	// Recipient identity, offline at first.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rnode := nodeIDFromKey(pub)
	p := a.send(ftMessage, flagStore, rnode)
	time.Sleep(100 * time.Millisecond)
	if ha.stats().Stored != 1 {
		t.Fatal("not stored")
	}
	// Recipient connects to the *other* server and still gets it.
	r := connectAs(t, sb, n, pub, priv)
	r.expectFrame(p)
}

func connectAs(t *testing.T, s *httptest.Server, netID ID16, pub ed25519.PublicKey, priv ed25519.PrivateKey) *testClient {
	ws, err := wsDial(strings.Replace(s.URL, "http", "ws", 1)+"/v1/ws", nil, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, ch, _ := ws.ReadMessage(5 * time.Second)
	node := nodeIDFromKey(pub)
	msg := append([]byte("PTTSRV1"), ch[1:33]...)
	msg = append(msg, netID[:]...)
	msg = append(msg, node[:]...)
	hello := []byte{cHello, 1}
	hello = append(hello, netID[:]...)
	hello = append(hello, pub...)
	hello = append(hello, ed25519.Sign(priv, msg)...)
	hello = append(hello, 0)
	ws.WriteBinary(hello)
	c := &testClient{t: t, ws: ws, node: node, msgs: make(chan []byte, 100)}
	go func() {
		for {
			_, m, err := ws.ReadMessage(0)
			if err != nil {
				close(c.msgs)
				return
			}
			c.msgs <- m
		}
	}()
	t.Cleanup(ws.Close)
	return c
}

// A server reachable under two URLs (e.g. its NetBird address in FED_PEERS and its public name
// in PUBLIC_URL) must keep one stable link, not re-dial and replace it every few seconds.
func TestFederationAliasStable(t *testing.T) {
	sa, ha := newServer(t, "alias-z", "secret")
	alias := strings.Replace(sa.URL, "127.0.0.1", "localhost", 1)
	_, hb := newServer(t, "alias-b", "secret", alias)
	time.Sleep(14 * time.Second)
	ha.fed.mu.Lock()
	la, lb := ha.fed.linked, 0
	ha.fed.mu.Unlock()
	hb.fed.mu.Lock()
	lb = hb.fed.linked
	hb.fed.mu.Unlock()
	if la > 1 || lb > 1 {
		t.Fatalf("link was replaced: a linked %d times, b %d times", la, lb)
	}
	if ha.fed.connectedCount() != 1 || hb.fed.connectedCount() != 1 {
		t.Fatalf("not linked: a=%d b=%d", ha.fed.connectedCount(), hb.fed.connectedCount())
	}
}

func cidrs(t *testing.T, list ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// With FED_ALLOW_NETS, servers federate only over that network (NetBird), never elsewhere.
func TestFederationAllowNets(t *testing.T) {
	loop := func(c *Config) {
		c.FedAllow = cidrs(t, "127.0.0.0/8")
		c.FedURL = c.PublicURL
		c.PublicURL = "https://" + c.ServerID + ".example.com:8443"
	}
	sa, ha := newServerCfg(t, "nb-a", "s", loop)
	_, hb := newServerCfg(t, "nb-b", "s", loop, sa.URL)
	deadline := time.Now().Add(5 * time.Second)
	for ha.fed.connectedCount() < 1 || hb.fed.connectedCount() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("servers on the allowed network didn't federate")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Phones are told the other servers' public URLs, not their federation URLs.
	m := string(hb.fed.serversMsg())
	if !strings.Contains(m, "https://nb-a.example.com:8443") || strings.Contains(m, sa.URL) {
		t.Fatalf("servers message has the wrong URLs: %q", m)
	}

	// A server allowed only on NetBird's range refuses to dial a loopback address...
	nb := func(c *Config) { c.FedAllow = cidrs(t, "100.64.0.0/10") }
	_, hc := newServerCfg(t, "nb-c", "s", nb, sa.URL)
	// ...and one only accepting NetBird refuses incoming loopback links.
	sd, hd := newServerCfg(t, "nb-d", "s", nb)
	_, he := newServer(t, "nb-e", "s", sd.URL)
	time.Sleep(1500 * time.Millisecond)
	if hc.fed.connectedCount() != 0 || hd.fed.connectedCount() != 0 || he.fed.connectedCount() != 0 {
		t.Fatalf("federated outside the allowed network: c=%d d=%d e=%d",
			hc.fed.connectedCount(), hd.fed.connectedCount(), he.fed.connectedCount())
	}
	st := hc.fed.status()
	if len(st) != 1 || !strings.Contains(st[0].Error, "not on the federation network") {
		t.Fatalf("status doesn't explain the refusal: %+v", st)
	}
}

func TestSplitList(t *testing.T) {
	want := []string{"http://100.64.0.1:8444", "http://100.64.0.2:8444", "http://100.64.0.3:8444"}
	for _, in := range []string{
		`http://100.64.0.1:8444,http://100.64.0.2:8444,http://100.64.0.3:8444`,
		`"http://100.64.0.1:8444, http://100.64.0.2:8444; http://100.64.0.3:8444"`,
		`'http://100.64.0.1:8444 http://100.64.0.2:8444 http://100.64.0.3:8444'`,
		`["http://100.64.0.1:8444","http://100.64.0.2:8444","http://100.64.0.3:8444"]`,
		"http://100.64.0.1:8444\nhttp://100.64.0.2:8444\n http://100.64.0.3:8444\n",
	} {
		got := splitList(in)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("splitList(%q) = %q", in, got)
		}
	}
}

// Servers that can't reach each other directly (A and C) still share phones through a server
// both reach (B): presence, private messages and group audio all pass through B.
func TestFederationPartialMesh(t *testing.T) {
	deny := func(id string) func(*Config) {
		return func(c *Config) { c.fedDeny = map[string]bool{id: true} }
	}
	sa, ha := newServerCfg(t, "pm-a", "s", deny("pm-c"))
	sb, hb := newServer(t, "pm-b", "s", sa.URL)
	sc, hc := newServerCfg(t, "pm-c", "s", deny("pm-a"), sb.URL)
	deadline := time.Now().Add(5 * time.Second)
	for ha.fed.connectedCount() < 1 || hb.fed.connectedCount() < 2 || hc.fed.connectedCount() < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("mesh: a=%d b=%d c=%d", ha.fed.connectedCount(), hb.fed.connectedCount(), hc.fed.connectedCount())
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if ha.fed.connectedCount() != 1 || hc.fed.connectedCount() != 1 {
		t.Fatalf("A and C linked directly: a=%d c=%d", ha.fed.connectedCount(), hc.fed.connectedCount())
	}
	n := id("net")
	a := connect(t, sa, n)
	c := connect(t, sc, n)
	for {
		m := a.expect(sJoined)
		if bytes.Equal(m[1:17], c.node[:]) {
			break
		}
	}
	for {
		m := a.expect(sWhere)
		if bytes.Equal(m[3:19], c.node[:]) {
			if s, _, _ := readStr8(m[19:]); s != "pm-c" {
				t.Fatalf("where = %q, want pm-c", s)
			}
			break
		}
	}
	// Private message A -> C and back, through B.
	p := a.send(ftMessage, 0, c.node)
	c.expectFrame(p)
	p = c.send(ftMessage, 0, a.node)
	a.expectFrame(p)
	// Group audio.
	tag := id("tg")
	a.subscribe(tag)
	time.Sleep(100 * time.Millisecond)
	p = c.send(ftVoice, flagGroup, tag)
	a.expectFrame(p)
	// C's phone leaves: A hears about it through B.
	c.ws.Close()
	for {
		m := a.expect(sLeft)
		if bytes.Equal(m[1:17], c.node[:]) {
			break
		}
	}
	_ = hb
}
