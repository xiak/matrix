package publication_test

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type observation struct {
	record   func()
	business sync.Map
	expected atomic.Int32
}
type sandbox struct {
	observe                  atomic.Pointer[observation]
	expected                 sync.Map
	webhook, mailbox, secret string
	up                       atomic.Bool
	attempts, mails          atomic.Int32
}

func (s *sandbox) receive(id, channel string) bool {
	if channel == "email" && id == digest("tenancy/mail") || channel == "webhook" && id == digest("audit/webhook") {
		return true
	}
	// A live upstream service generates its own reference. Only one
	// pre-authorized probe may be learned, then it is checked against Redis.
	if s.expected.CompareAndSwap(id, channel, "accepted") || s.expected.CompareAndSwap("probe/"+channel, "waiting", id) {
		return true
	}
	// Live SaaS references are generated inside their own transactions.
	// Admit only the authorized number and reconcile every signed ID
	// independently against that subscription's PostgreSQL ledger.
	v := s.observe.Load()
	if v == nil || channel != "webhook" || len(id) != 64 {
		return false
	}
	if _, exists := s.expected.Load(id); exists || v.expected.Add(-1) < 0 {
		return false
	}
	_, duplicate := v.business.LoadOrStore(id, true)
	return !duplicate
}

func (x *trial) receivers() *sandbox {
	s := &sandbox{secret: secret()}
	s.webhook = internal(x.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1024))
		mac := hmac.New(sha256.New, []byte(s.secret))
		mac.Write(body)
		if !hmac.Equal([]byte(r.Header.Get("X-Matrix-Signature")), []byte(hex.EncodeToString(mac.Sum(nil)))) || !s.receive(r.Header.Get("Idempotency-Key"), "webhook") {
			w.WriteHeader(403)
			return
		}
		s.attempts.Add(1)
		if !s.up.Load() {
			w.WriteHeader(503)
			return
		}
		if v := s.observe.Load(); v != nil {
			v.record()
		}
		w.WriteHeader(204)
	})))
	pair, e := tls.X509KeyPair(x.trust, x.private)
	check(x.t, e)
	listener, e := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	check(x.t, e)
	s.mailbox = strings.Replace(listener.Addr().String(), "127.0.0.1", "host.docker.internal", 1)
	x.t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(8 * time.Second))
				reader := bufio.NewReader(c)
				fmt.Fprint(c, "220 local test\r\n")
				recipient := ""
				for {
					line, e := reader.ReadString('\n')
					if e != nil {
						return
					}
					if strings.HasPrefix(line, "RCPT TO:") {
						recipient = ""
						if strings.Contains(line, "<sink@example.invalid>") {
							recipient = "email"
						}
						if strings.Contains(line, "<tenant@example.invalid>") {
							recipient = "tenant-mail"
						}
					}
					if line == "DATA\r\n" {
						if recipient == "" {
							return
						}
						fmt.Fprint(c, "354 send\r\n")
						seen := false
						for {
							part, e := reader.ReadString('\n')
							if e != nil {
								return
							}
							if strings.HasPrefix(part, "Message-ID: <") {
								seen = s.receive(strings.TrimSuffix(strings.TrimPrefix(part, "Message-ID: <"), "@matrix.invalid>\r\n"), recipient)
							}
							if part == ".\r\n" {
								break
							}
						}
						if !seen {
							return
						}
						s.mails.Add(1)
					}
					fmt.Fprint(c, "250 OK\r\n")
				}
			}(conn)
		}
	}()
	return s
}
func (x *trial) channels(s *sandbox, endpoint string, keys map[string]string) {
	a, b := keys["audit"], keys["tenancy"]
	msg := doc{"kind": "audit.failure", "id": "webhook", "channel": "webhook"}
	x.call(endpoint, a, "messages", msg, 200)
	x.call(endpoint, a, "messages", msg, 200)
	x.call(endpoint, b, "messages/webhook", nil, 404)
	x.call(endpoint, b, "messages", msg, 403)
	x.call(endpoint, a, "messages", doc{"kind": "audit.denied", "id": "webhook", "channel": "inbox"}, 409)
	x.call(endpoint, b, "messages", doc{"kind": "tenant.invitation", "id": "mail", "channel": "email"}, 200)
	x.waitFor(endpoint, b, "messages/mail", "delivered")
	x.waitFor(endpoint, a, "messages/webhook", "dead")
	if s.attempts.Load() != 4 || s.mails.Load() != 1 {
		x.t.Fatal("incorrect channel counts")
	}
	s.up.Store(true)
	x.call(endpoint, a, "messages/webhook/replay", true, 200)
	x.waitFor(endpoint, a, "messages/webhook", "delivered")
	x.call(endpoint, a, "messages/webhook/replay", true, 409)
	if s.attempts.Load() != 5 {
		x.t.Fatal("unexpected replays")
	}
	x.t.Log("verified one TLS SMTP handoff, signed webhook retries and dead-letter recovery")
}
