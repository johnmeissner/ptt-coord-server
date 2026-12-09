package main

// TLS diagnostics: say which names the certificate covers and whether its chain is trusted
// when it's loaded, and explain handshake failures where a phone rejected the certificate
// (the usual cause is connecting by a name or IP address the certificate doesn't cover).

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// describeCert logs what a freshly loaded certificate covers and whether clients will trust it.
func describeCert(c *tls.Certificate) {
	if c == nil || len(c.Certificate) == 0 {
		return
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		log.Printf("tls: can't parse certificate: %v", err)
		return
	}
	names := certNames(leaf)
	log.Printf("tls: certificate for %s, issued by %q, valid until %s, %d certificate(s) in the chain",
		strings.Join(names, ", "), leaf.Issuer.CommonName, leaf.NotAfter.UTC().Format("2006-01-02"), len(c.Certificate))
	if time.Now().After(leaf.NotAfter) {
		log.Printf("tls: WARNING: the certificate EXPIRED on %s: phones will reject it", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	inter := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		if ic, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(ic)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter}); err != nil {
		if leaf.Issuer.String() == leaf.Subject.String() {
			log.Printf("tls: the certificate is self-signed: apps must have its SHA-256 entered in the server entry")
		} else if len(c.Certificate) == 1 {
			log.Printf("tls: WARNING: the certificate file has no intermediate certificates, so phones can't verify it: "+
				"point TLS_CERT at fullchain.pem, not cert.pem (%v)", err)
		} else {
			log.Printf("tls: WARNING: the certificate chain isn't trusted by the standard CA list (%v): phones will reject "+
				"it unless its SHA-256 is entered in the app", err)
		}
	} else {
		log.Printf("tls: certificate chain verified; apps must connect as https://%s:<port>", names[0])
	}
}

func certNames(leaf *x509.Certificate) []string {
	names := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = append(names, leaf.Subject.CommonName)
	}
	if len(names) == 0 {
		names = []string{"(no names)"}
	}
	return names
}

// tlsDiag remembers which name each connection asked for (SNI) and explains rejected certificates.
type tlsDiag struct {
	mu     sync.Mutex
	asked  map[string]string    // remote addr -> SNI ("" = connected by IP address)
	logged map[string]time.Time // remote IP -> last explanation
	leaf   func() *x509.Certificate
}

func newTLSDiag(leaf func() *x509.Certificate) *tlsDiag {
	return &tlsDiag{asked: map[string]string{}, logged: map[string]time.Time{}, leaf: leaf}
}

func (d *tlsDiag) hello(h *tls.ClientHelloInfo) {
	if h == nil || h.Conn == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.asked) > 4096 {
		d.asked = map[string]string{}
	}
	d.asked[h.Conn.RemoteAddr().String()] = h.ServerName
}

var handshakeErr = regexp.MustCompile(`TLS handshake error from (\S+): (.*)`)

// Write receives the HTTP server's error log, passes it on, and adds an explanation when a
// client rejected the certificate.
func (d *tlsDiag) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	log.Print(line)
	m := handshakeErr.FindStringSubmatch(line)
	if m == nil {
		return len(p), nil
	}
	addr, why := m[1], m[2]
	if !strings.Contains(why, "unknown certificate") && !strings.Contains(why, "bad certificate") &&
		!strings.Contains(why, "certificate_unknown") && !strings.Contains(why, "unknown authority") {
		return len(p), nil
	}
	ip, _, _ := net.SplitHostPort(addr)
	d.mu.Lock()
	sni, seen := d.asked[addr]
	delete(d.asked, addr)
	last := d.logged[ip]
	if time.Since(last) < 10*time.Minute {
		d.mu.Unlock()
		return len(p), nil
	}
	d.logged[ip] = time.Now()
	d.mu.Unlock()
	log.Print("tls: " + d.explain(ip, sni, seen))
	return len(p), nil
}

func (d *tlsDiag) explain(ip, sni string, seen bool) string {
	var leaf *x509.Certificate
	if d.leaf != nil {
		leaf = d.leaf()
	}
	covers := "the server's name"
	if leaf != nil {
		covers = strings.Join(certNames(leaf), ", ")
	}
	switch {
	case seen && sni == "":
		return fmt.Sprintf("%s rejected the certificate because it connected by IP address; the certificate is for %s. "+
			"In the app, use https://%s:8443 as the server address.", ip, covers, strings.Split(covers, ", ")[0])
	case seen && leaf != nil && leaf.VerifyHostname(sni) != nil:
		return fmt.Sprintf("%s rejected the certificate because it connected as %q, but the certificate is for %s. "+
			"Use that name in the app (and point its DNS at this server), or set DOMAIN to %q.", ip, sni, covers, sni)
	default:
		name := sni
		if name == "" {
			name = covers
		}
		return fmt.Sprintf("%s connected as %q, which the certificate covers, but still rejected it: the app may have a "+
			"certificate SHA-256 entered that doesn't match (clear it for a Let's Encrypt certificate), the phone's "+
			"clock may be wrong, or the chain isn't trusted (see the tls: line logged when the certificate loaded).", ip, name)
	}
}
