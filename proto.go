package main

// Wire constants shared with the app (see PROTOCOL.md).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

type ID16 [16]byte
type PID [8]byte

// Mesh frame header: ver(1) type(1) hops(1) flags(1) pid(8) src(16) dst(16)
const (
	frameVersion   = 1
	frameHeaderLen = 44

	ftAnnounce = 0x01
	ftVoiceKey = 0x10
	ftVoice    = 0x11
	ftMessage  = 0x20
	ftPunch    = 0x30

	flagGroup = 0x01 // dst is a talkgroup tag
	flagStore = 0x04 // unicast: may be stored for an offline recipient

	maxHops = 16
)

// Client <-> server WebSocket ops (first byte of each binary message).
const (
	cHello     = 0x01
	cSubscribe = 0x02
	cFrame     = 0x03

	sChallenge = 0x81
	sWelcome   = 0x82
	sPresence  = 0x83
	sJoined    = 0x84
	sLeft      = 0x85
	sFrame     = 0x86
	sError     = 0x87
	sServers   = 0x88
	sWhere     = 0x89 // n(2) n × [node(16) server(str8)]: which server each phone is connected to
)

// Server <-> server (federation) ops.
const (
	fHello    = 0x01
	fPeers    = 0x02
	fTableReq = 0x07 // "send me your presence table" (after losing a link)
	fJoin     = 0x04
	fLeave    = 0x05
	fFrame    = 0x06
)

type frameHdr struct {
	typ   byte
	hops  byte
	flags byte
	pid   PID
	src   ID16
	dst   ID16
}

func parseHeader(f []byte) (frameHdr, error) {
	var h frameHdr
	if len(f) < frameHeaderLen || f[0] != frameVersion {
		return h, errors.New("bad frame")
	}
	h.typ, h.hops, h.flags = f[1], f[2], f[3]
	copy(h.pid[:], f[4:12])
	copy(h.src[:], f[12:28])
	copy(h.dst[:], f[28:44])
	return h, nil
}

func (h frameHdr) broadcast() bool { return h.dst == ID16{} }
func (h frameHdr) group() bool     { return h.flags&flagGroup != 0 }

func nodeIDFromKey(pub []byte) ID16 {
	s := sha256.Sum256(pub)
	var id ID16
	copy(id[:], s[:16])
	return id
}

// verifyHello checks a client HELLO: ver(1) netId(16) edPub(32) sig(64) tokenLen(1) token.
// The signature covers "PTTSRV1" | challenge | netId | nodeId.
func verifyHello(b []byte, challenge []byte) (net ID16, node ID16, token string, err error) {
	if len(b) < 1+16+32+64+1 || b[0] != 1 {
		return net, node, "", errors.New("bad hello")
	}
	copy(net[:], b[1:17])
	pub := b[17:49]
	sig := b[49:113]
	tl := int(b[113])
	if len(b) < 114+tl {
		return net, node, "", errors.New("bad hello token")
	}
	token = string(b[114 : 114+tl])
	node = nodeIDFromKey(pub)
	msg := append([]byte("PTTSRV1"), challenge...)
	msg = append(msg, net[:]...)
	msg = append(msg, node[:]...)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return net, node, "", errors.New("bad hello signature")
	}
	return net, node, token, nil
}

func appendStr8(b []byte, s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	return append(append(b, byte(len(s))), s...)
}

func appendU16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }

// DefaultPort is the coordination port used when a URL or LISTEN gives none.
const DefaultPort = "8443"
