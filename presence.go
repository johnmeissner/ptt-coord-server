package main

// Presence across the server mesh: which phone (node) is connected to which server, carried
// hop by hop so servers that can't reach each other directly still learn about each other's
// phones and can route private calls and messages through a server they both reach.
//
// Each entry is owned by the server the phone is connected to (its origin) and versioned by a
// timestamp from that server. Joins and leaves flood through the mesh; a server applies one only
// if it is newer than what it has, and only then passes it on, so floods stop by themselves.
// Origins refresh their entries every presenceRefresh, and entries not refreshed within
// presenceTTL expire, so nothing stale can circulate after a server or link is lost.

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	presenceRefresh = 2 * time.Minute
	presenceTTL     = 5 * time.Minute
)

type remote struct {
	peer   *FedPeer // next hop towards the origin
	origin string   // server the node is connected to
	seq    uint64   // origin's timestamp (UnixNano) of this entry
}

var seqMu sync.Mutex
var lastSeq uint64

// nowSeq returns a strictly increasing timestamp.
func nowSeq() uint64 {
	seqMu.Lock()
	defer seqMu.Unlock()
	s := uint64(time.Now().UnixNano())
	if s <= lastSeq {
		s = lastSeq + 1
	}
	lastSeq = s
	return s
}

func seqAge(seq uint64) time.Duration { return time.Since(time.Unix(0, int64(seq))) }

func presenceMsg(op byte, origin string, seq uint64, netID, node ID16) []byte {
	b := []byte{op}
	b = appendStr8(b, origin)
	b = binary.BigEndian.AppendUint64(b, seq)
	b = append(b, netID[:]...)
	return append(b, node[:]...)
}

func parsePresence(m []byte) (origin string, seq uint64, netID, node ID16, ok bool) {
	origin, rest, err := readStr8(m[1:])
	if err != nil || len(rest) != 8+16+16 {
		return "", 0, netID, node, false
	}
	seq = binary.BigEndian.Uint64(rest)
	copy(netID[:], rest[8:24])
	copy(node[:], rest[24:40])
	return origin, seq, netID, node, true
}

// applyJoin records that node is reachable through peer; reports whether it was news.
func (h *Hub) applyJoin(from *FedPeer, origin string, seq uint64, netID, node ID16) bool {
	if origin == h.cfg.ServerID || seqAge(seq) > presenceTTL {
		return false
	}
	h.mu.Lock()
	n := h.netLocked(netID)
	e := n.remote[node]
	if e != nil && seq <= e.seq {
		h.mu.Unlock()
		return false
	}
	n.remote[node] = &remote{peer: from, origin: origin, seq: seq}
	stored := n.stored[node]
	delete(n.stored, node)
	if n.clients[node] == nil && (e == nil || e.origin != origin) {
		for _, c := range n.clients {
			if e == nil {
				c.enqueue(append([]byte{sJoined}, node[:]...))
			}
			c.enqueue(whereMsg(node, origin))
		}
	}
	h.mu.Unlock()
	for _, m := range stored {
		from.sendFrame(netID, m.frame)
	}
	return true
}

// applyLeave forgets node if the leave comes from the server it's connected to.
func (h *Hub) applyLeave(origin string, seq uint64, netID, node ID16) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.netLocked(netID)
	e := n.remote[node]
	if e == nil || e.origin != origin || seq < e.seq {
		return false
	}
	delete(n.remote, node)
	h.leftLocked(n, node)
	return true
}

func (h *Hub) leftLocked(n *Net, node ID16) {
	if n.clients[node] == nil {
		for _, c := range n.clients {
			c.enqueue(append([]byte{sLeft}, node[:]...))
		}
	}
}

// presenceTable lists every node this server can reach, as presence messages for peer `to`
// (split horizon: entries learned from `to` aren't sent back to it).
func (h *Hub) presenceTable(to *FedPeer) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out [][]byte
	for netID, n := range h.nets {
		for node, c := range n.clients {
			out = append(out, presenceMsg(fJoin, h.cfg.ServerID, c.seq, netID, node))
		}
		for node, e := range n.remote {
			if e.peer != to && n.clients[node] == nil {
				out = append(out, presenceMsg(fJoin, e.origin, e.seq, netID, node))
			}
		}
	}
	return out
}

// dropPeer forgets every node reached through a server link that went away, then asks the
// remaining servers for their tables so nodes still reachable another way come back.
func (h *Hub) dropPeer(p *FedPeer) {
	h.mu.Lock()
	for _, n := range h.nets {
		for node, e := range n.remote {
			if e.peer == p {
				delete(n.remote, node)
				h.leftLocked(n, node)
			}
		}
	}
	h.mu.Unlock()
	if h.fed != nil {
		h.fed.sendAll([]byte{fTableReq}, nil)
	}
}

// presenceLoop refreshes this server's own entries and expires stale remote ones.
func (h *Hub) presenceLoop() {
	t := time.NewTicker(presenceRefresh)
	for range t.C {
		var msgs [][]byte
		h.mu.Lock()
		for netID, n := range h.nets {
			for node, c := range n.clients {
				c.seq = nowSeq()
				msgs = append(msgs, presenceMsg(fJoin, h.cfg.ServerID, c.seq, netID, node))
			}
			for node, e := range n.remote {
				if seqAge(e.seq) > presenceTTL {
					delete(n.remote, node)
					h.leftLocked(n, node)
				}
			}
		}
		h.mu.Unlock()
		if h.fed != nil {
			for _, m := range msgs {
				h.fed.sendAll(m, nil)
			}
		}
	}
}

// rebind moves routes from a replaced link to its replacement (same server).
func (h *Hub) rebind(old, p *FedPeer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, n := range h.nets {
		for _, e := range n.remote {
			if e.peer == old {
				e.peer = p
			}
		}
	}
}

// whereMsg tells phones which server a node is connected to.
func whereMsg(node ID16, server string) []byte {
	b := []byte{sWhere}
	b = appendU16(b, 1)
	b = append(b, node[:]...)
	return appendStr8(b, server)
}
