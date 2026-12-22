package rabbit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestStationRequiresTheApprovedDirectorAndDestination(t *testing.T) {
	identity := func() (tls.Certificate, string) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"east.test"}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	director, a := identity()
	station, b := identity()
	stranger, _ := identity()
	if _, e := trusted(station, b, false); e == nil {
		t.Fatal("one key accepted for both peers")
	}
	for _, mode := range []string{"approved", "wrong-client", "wrong-server", "wrong-name"} {
		t.Run(mode, func(t *testing.T) {
			client, server := director, station
			if mode == "wrong-client" {
				client = stranger
			}
			if mode == "wrong-server" {
				server = stranger
			}
			caller, e := trusted(client, b, false)
			if e != nil {
				t.Fatal(e)
			}
			receiver, e := trusted(server, a, true)
			if e != nil {
				t.Fatal(e)
			}
			caller.ServerName = "east.test"
			if mode == "wrong-name" {
				caller.ServerName = "west.test"
			}
			near, far := net.Pipe()
			defer near.Close()
			defer far.Close()
			_ = near.SetDeadline(time.Now().Add(2 * time.Second))
			_ = far.SetDeadline(time.Now().Add(2 * time.Second))
			accepted := make(chan error, 1)
			go func() { accepted <- tls.Server(far, receiver).HandshakeContext(t.Context()); far.Close() }()
			e = tls.Client(near, caller).HandshakeContext(t.Context())
			near.Close()
			err := <-accepted
			if (err == nil && e == nil) != (mode == "approved") {
				t.Fatal("unexpected authorization", e, err)
			}
		})
	}
}

func TestStationGrantsAreBoundToReleaseSiteAndSubscription(t *testing.T) {
	ids := []string{"audit", "tenancy"}
	a, e := members("west", "team/notify/test/1", ids)
	b, _ := members("east", "team/notify/test/1", ids)
	c, _ := members("west", "team/notify/test/2", ids)
	if e != nil || a["audit"] == a["tenancy"] || a["audit"] == b["audit"] || a["audit"] == c["audit"] {
		t.Fatal("unscoped binding")
	}
	if _, e := members("west", "team/notify/test/1", []string{"audit", "audit"}); e == nil {
		t.Fatal("duplicate authority")
	}
	if _, e := (&remote{approved: a}).Prepare(t.Context(), "other"); e == nil {
		t.Fatal("unapproved subscription reached relay")
	}
}
