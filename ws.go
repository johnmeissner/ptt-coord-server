package main

// A small RFC 6455 WebSocket implementation (server accept + client dial), so the server has no
// dependencies outside the Go standard library.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	opCont   = 0x0
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA

	wsGUID        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxMessageLen = 256 * 1024
)

type wsConn struct {
	c      net.Conn
	br     *bufio.Reader
	client bool // client side masks its frames
	wmu    sync.Mutex
	onPong func()
	closed chan struct{}
	once   sync.Once
}

// RemoteAddr is the peer's address, for logs.
func (w *wsConn) RemoteAddr() string { return w.c.RemoteAddr().String() }

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsAccept upgrades an HTTP request to a WebSocket connection.
func wsAccept(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("not a websocket request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("hijack unsupported")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return nil, err
	}
	return &wsConn{c: conn, br: brw.Reader, closed: make(chan struct{})}, nil
}

// wsDial opens a client WebSocket connection to ws:// or wss:// u.
func wsDial(u string, header http.Header, tlsConf *tls.Config, timeout time.Duration) (*wsConn, error) {
	return wsDialAddr(u, "", header, tlsConf, timeout)
}

// wsDialAddr is wsDial connecting to addr (host:port) instead of u's host, if addr is set; the
// URL's host still goes in the Host header and TLS server name.
func wsDialAddr(u, addr string, header http.Header, tlsConf *tls.Config, timeout time.Duration) (*wsConn, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	host := pu.Host
	secure := pu.Scheme == "wss" || pu.Scheme == "https"
	if pu.Port() == "" {
		if secure {
			host += ":" + DefaultPort
		} else {
			host += ":80"
		}
	}
	if addr != "" {
		host = addr
	}
	d := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if secure {
		conf := tlsConf
		if conf == nil {
			conf = &tls.Config{}
		}
		conf = conf.Clone()
		if conf.ServerName == "" {
			conf.ServerName = pu.Hostname()
		}
		conn, err = tls.DialWithDialer(d, "tcp", host, conf)
	} else {
		conn, err = d.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}
	keyb := make([]byte, 16)
	rand.Read(keyb)
	key := base64.StdEncoding.EncodeToString(keyb)
	path := pu.RequestURI()
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n", path, pu.Host)
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key)
	for k, vs := range header {
		for _, v := range vs {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		conn.Close()
		return nil, fmt.Errorf("websocket handshake failed: %s", resp.Status)
	}
	conn.SetDeadline(time.Time{})
	return &wsConn{c: conn, br: br, client: true, closed: make(chan struct{})}, nil
}

func (w *wsConn) writeFrame(op byte, data []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op)
	maskBit := byte(0)
	if w.client {
		maskBit = 0x80
	}
	n := len(data)
	switch {
	case n < 126:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, maskBit|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, maskBit|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	payload := data
	if w.client {
		mask := make([]byte, 4)
		rand.Read(mask)
		hdr = append(hdr, mask...)
		payload = make([]byte, n)
		for i := range data {
			payload[i] = data[i] ^ mask[i&3]
		}
	}
	w.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := w.c.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

func (w *wsConn) WriteBinary(data []byte) error { return w.writeFrame(opBinary, data) }
func (w *wsConn) Ping() error                   { return w.writeFrame(opPing, nil) }

func (w *wsConn) Close() {
	w.once.Do(func() {
		close(w.closed)
		w.writeFrame(opClose, []byte{0x03, 0xE8})
		w.c.Close()
	})
}

// ReadMessage returns the next data message, answering pings and reporting pongs on the way.
// readTimeout bounds the wait for each frame (0 = no limit).
func (w *wsConn) ReadMessage(readTimeout time.Duration) (byte, []byte, error) {
	var msg []byte
	var msgOp byte
	for {
		if readTimeout > 0 {
			w.c.SetReadDeadline(time.Now().Add(readTimeout))
		}
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7F)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > maxMessageLen || uint64(len(msg))+n > maxMessageLen {
			return 0, nil, errors.New("websocket message too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		switch op {
		case opPing:
			w.writeFrame(opPong, payload)
			continue
		case opPong:
			if w.onPong != nil {
				w.onPong()
			}
			continue
		case opClose:
			return 0, nil, io.EOF
		case opCont:
			msg = append(msg, payload...)
		case opText, opBinary:
			msgOp = op
			msg = payload
		default:
			return 0, nil, fmt.Errorf("unknown websocket opcode %d", op)
		}
		if fin {
			return msgOp, msg, nil
		}
	}
}
