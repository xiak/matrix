// Package delivery resolves operator-bound subscriptions. No caller may supply
// a callback, recipient, tenant or routing key in the message payload.
package delivery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
)

type Subscription struct {
	MeterDigest   string   `json:"meterDigest,omitempty"`
	Tenant        string   `json:"tenant"`
	Consumer      string   `json:"consumer"`
	Digest        string   `json:"digest"`
	Kinds         []string `json:"kinds"`
	VerifyReceipt bool     `json:"verifyReceipt,omitempty"`
	Webhook       string   `json:"webhook,omitempty"`
	Secret        string   `json:"secret,omitempty"`
	Mailbox       string   `json:"mailbox,omitempty"`
}
type Routes struct {
	OperatorDigest    string                  `json:"operatorDigest,omitempty"`
	Elastic           bool                    `json:"elastic,omitempty"`
	PoolDigest        string                  `json:"poolDigest,omitempty"`
	AlternateRegistry string                  `json:"alternateRegistry,omitempty"`
	Registry          string                  `json:"registry"`
	Release           string                  `json:"release"`
	Credential        string                  `json:"credential"`
	Subscriptions     map[string]Subscription `json:"subscriptions"`
	SMTP              string                  `json:"smtp,omitempty"`
	failover          *notification.Failover
	checks            map[string][2]*accessWindow
	client            *http.Client
	webhooks          map[string]*http.Client
	usage             *usecase.Usage
}

// Count bytes accepted by the TCP socket below TLS. Never share a webhook
// transport with the registry or another subscription, even at the same host.
type outgoing struct {
	net.Conn
	sent func(int)
}

func (c outgoing) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent(n)
	return n, err
}
func (r Routes) Usage() *usecase.Usage { return r.usage }

func secure(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
func (r *Routes) Prepare() error {
	if r.Elastic && r.PoolDigest == "" {
		return domain.Invalid
	}
	if !secure(r.Registry) || len(r.Credential) < 32 || len(r.Subscriptions) == 0 || len(strings.Split(r.Release, "/")) != 4 {
		return domain.Invalid
	}
	if r.AlternateRegistry != "" && !notification.DistinctOrigins(r.Registry, r.AlternateRegistry) {
		return domain.Invalid
	}
	r.failover = new(notification.Failover)
	r.checks = map[string][2]*accessWindow{}
	r.usage = usecase.NewUsage(r.Release)
	r.webhooks = map[string]*http.Client{}
	service := sha256.Sum256([]byte(r.Credential))
	seen := map[string]bool{hex.EncodeToString(service[:]): true}
	if r.PoolDigest != "" {
		raw, e := hex.DecodeString(r.PoolDigest)
		if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != r.PoolDigest || seen[r.PoolDigest] {
			return domain.Invalid
		}
		seen[r.PoolDigest] = true
	}
	if r.OperatorDigest != "" {
		raw, e := hex.DecodeString(r.OperatorDigest)
		if !r.Elastic || e != nil || len(raw) != 32 || hex.EncodeToString(raw) != r.OperatorDigest || seen[r.OperatorDigest] {
			return domain.Invalid
		}
		seen[r.OperatorDigest] = true
	}
	for binding, s := range r.Subscriptions {
		hash, e := hex.DecodeString(s.Digest)
		if !domain.ValidKey(binding) || !domain.ValidKey(s.Tenant) || !domain.ValidKey(s.Consumer) || e != nil || len(hash) != 32 || hex.EncodeToString(hash) != s.Digest || seen[s.Digest] || len(s.Kinds) == 0 {
			return domain.Invalid
		}
		seen[s.Digest] = true
		if s.MeterDigest != "" {
			raw, err := hex.DecodeString(s.MeterDigest)
			if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != s.MeterDigest || seen[s.MeterDigest] {
				return domain.Invalid
			}
			seen[s.MeterDigest] = true
		}
		for _, kind := range s.Kinds {
			if (domain.Message{Kind: kind}).Title() == "" {
				return domain.Invalid
			}
		}
		if s.VerifyReceipt && s.Webhook == "" {
			return domain.Invalid
		}
		if r.AlternateRegistry != "" {
			r.checks[binding] = [2]*accessWindow{{}, {}}
		}
		if s.Webhook != "" && (!secure(s.Webhook) || len(s.Secret) < 32) {
			return domain.Invalid
		}
		if s.Mailbox != "" {
			a, e := mail.ParseAddress(s.Mailbox)
			host, _, err := net.SplitHostPort(r.SMTP)
			if e != nil || a.Address != s.Mailbox || err != nil || host == "" {
				return domain.Invalid
			}
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.MaxIdleConnsPerHost = 96
	r.client = &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for id, s := range r.Subscriptions {
		if s.Webhook == "" {
			continue
		}
		transport := tr.Clone()
		if r.AlternateRegistry != "" {
			transport.MaxIdleConns, transport.MaxIdleConnsPerHost = 128, 128
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, e := tr.DialContext(ctx, network, addr)
			if e != nil {
				return nil, e
			}
			return outgoing{c, func(n int) { r.usage.Sent(id, "webhook", n) }}, nil
		}
		r.webhooks[id] = &http.Client{Transport: transport, Timeout: r.client.Timeout, CheckRedirect: r.client.CheckRedirect}
	}
	return nil
}
func (r Routes) Operator(key string) bool {
	if len(key) < 32 || len(key) > 256 || r.OperatorDigest == "" {
		return false
	}
	sum := sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(r.OperatorDigest)) == 1
}

func (r Routes) PoolMeter(key string) bool {
	if len(key) < 32 || len(key) > 256 || r.PoolDigest == "" {
		return false
	}
	sum := sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(r.PoolDigest)) == 1
}
func (r Routes) Meter(key string) string {
	if len(key) < 32 || len(key) > 256 {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	for id, s := range r.Subscriptions {
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(s.MeterDigest)) == 1 {
			return id
		}
	}
	return ""
}
func (r Routes) Authenticate(key, binding, tenant string) string {
	if len(key) < 32 || len(key) > 256 {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	h := hex.EncodeToString(sum[:])
	for id, s := range r.Subscriptions {
		if subtle.ConstantTimeCompare([]byte(h), []byte(s.Digest)) == 1 && (binding == "" && tenant == "" || binding == id && tenant == s.Tenant) {
			return id
		}
	}
	return ""
}
func (r Routes) Permits(id string, m domain.Message) bool {
	s, ok := r.Subscriptions[id]
	if !ok {
		return false
	}
	for _, kind := range s.Kinds {
		if kind == m.Kind {
			return m.Channel == "inbox" || m.Channel == "webhook" && s.Webhook != "" || m.Channel == "email" && s.Mailbox != ""
		}
	}
	return false
}
func (r Routes) Limit(ctx context.Context, id string) (int64, error) {
	return r.limit(ctx, id, false)
}
func (r Routes) DispatchLimit(ctx context.Context, id string) (int64, error) {
	return r.limit(ctx, id, true)
}

// Separate admission from dispatch and every subscription from its peers.
// Seal a cohort before making its query. A later caller cannot reuse a
// response, including while the request is in flight across regions.
type accessWindow struct {
	sync.Mutex
	pending *decision
}
type decision struct {
	done  chan struct{}
	limit int64
	err   error
}

func (r Routes) limit(ctx context.Context, id string, dispatch bool) (int64, error) {
	pair, ok := r.checks[id]
	if !ok {
		return r.authorize(ctx, id, dispatch)
	}
	w := pair[0]
	if dispatch {
		w = pair[1]
	}
	w.Lock()
	d := w.pending
	if d == nil {
		d = &decision{done: make(chan struct{})}
		w.pending = d
		time.AfterFunc(2*time.Millisecond, func() {
			w.Lock()
			w.pending = nil
			w.Unlock()
			bounded, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer stop()
			d.limit, d.err = r.authorize(bounded, id, dispatch)
			close(d.done)
		})
	}
	w.Unlock()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-d.done:
		return d.limit, d.err
	}
}
func (r Routes) authorize(ctx context.Context, id string, dispatch bool) (int64, error) {
	s, ok := r.Subscriptions[id]
	if !ok {
		return 0, domain.Denied
	}
	q := map[string]any{"binding": id, "key": r.Release, "tenant": s.Tenant, "consumer": s.Consumer}
	if r.Elastic {
		q["elastic"] = true
		q["dispatch"] = dispatch
	}
	var v struct {
		PerMinute int64 `json:"perMinute"`
	}
	if e := r.query(ctx, "product-access", q, &v); e != nil {
		if dispatch && e == domain.Upgraded {
			return 0, domain.Denied
		}
		return 0, e
	}
	if v.PerMinute < 1 {
		return 0, domain.Denied
	}
	return v.PerMinute, nil
}
func (r Routes) Plan(ctx context.Context, drained string, revision int64) (notification.DispatchPlan, error) {
	var out notification.DispatchPlan
	if !r.Elastic {
		return out, domain.Denied
	}
	if client := r.webhooks[drained]; drained != "" && client != nil {
		// Never carry a retired binding's idle TLS socket into its successor's window.
		client.CloseIdleConnections()
	}
	q := notification.DispatchRequest{Release: r.Release, Revision: revision, Drained: drained}
	if err := r.query(ctx, "notification-dispatch", q, &out); err != nil {
		return out, err
	}
	if out.Release != r.Release || out.Revision < revision || out.Assignments == nil || len(out.Assignments) > 64 || out.IdleSeconds < 1 || out.IdleSeconds > 86400 {
		return out, domain.Invalid
	}
	limit := 64
	if f := out.Forecast; f != nil {
		if f.LeadMillis < 800 || f.LeadMillis > 60000 || f.BurstPerSecond < 1 || f.BurstPerSecond > 1000000 || f.ReservedPools < 0 || f.MaxPools < 1 || f.MaxPools > 64 || f.ReservedPools > f.MaxPools {
			return out, domain.Invalid
		}
		limit = f.ReservedPools
	}
	for id, v := range out.Assignments {
		s, ok := r.Subscriptions[id]
		if !ok || v.Tenant != s.Tenant || v.Consumer != s.Consumer || v.Pool < 1 || v.Pool > limit {
			return out, domain.Denied
		}
	}
	return out, nil
}
func (r Routes) query(ctx context.Context, path string, request, reply any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+r.Credential)
	plan, ok := request.(notification.DispatchRequest)
	safe := path == "product-access" || ok && plan.Drained == ""
	code, data, err := r.failover.Post(ctx, r.client, r.Registry, r.AlternateRegistry, path, headers, body, safe)
	if err != nil {
		return err
	}
	if path == "product-access" && notification.UpgradeResponse(code, data) {
		return domain.Upgraded
	}
	if code == 401 || code == 403 {
		return domain.Denied
	}
	if code != 200 || json.Unmarshal(data, reply) != nil {
		return fmt.Errorf("access unavailable")
	}
	return nil
}

// Closing an idle TLS socket can write a final record. The per-binding
// TCP counter must see those bytes before the collector takes its end reading.
func (r Routes) CloseIdleWebhooks() {
	for _, client := range r.webhooks {
		client.CloseIdleConnections()
	}
}

func (r Routes) Deliver(ctx context.Context, id string, m domain.Receipt) error {
	s := r.Subscriptions[id]
	delivery := fmt.Sprintf("%x", sha256.Sum256([]byte(id+"/"+m.ID)))
	if m.Channel == "email" {
		return r.mail(ctx, id, s.Mailbox, delivery, m.Title)
	}
	if m.Channel != "webhook" || s.Webhook == "" {
		return domain.Denied
	}
	// The last worker may have died after the receiver committed.
	if s.VerifyReceipt && (m.Reclaimed || m.Attempts > 0) && r.verified(ctx, id, delivery) {
		return nil
	}
	raw, _ := json.Marshal(map[string]string{"deliveryId": delivery, "kind": m.Kind, "title": m.Title})
	req, err := http.NewRequestWithContext(ctx, "POST", s.Webhook, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(s.Secret))
	mac.Write(raw)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", delivery)
	req.Header.Set("X-Matrix-Signature", hex.EncodeToString(mac.Sum(nil)))
	// Do not let net/http silently repeat a channel side effect on a stale socket.
	req.GetBody = nil
	res, err := r.webhooks[id].Do(req)
	if err == nil {
		res.Body.Close()
		if res.StatusCode/100 == 2 {
			return nil
		}
		err = fmt.Errorf("webhook rejected")
	}
	if s.VerifyReceipt && r.verified(ctx, id, delivery) {
		return nil
	}
	return err
}

// A delivery is confirmed only by a fresh positive proof from the
// configured recipient. Never follow a Location or an unsigned response.
func (r Routes) verified(ctx context.Context, id, delivery string) bool {
	s := r.Subscriptions[id]
	ctx, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "HEAD", s.Webhook, nil)
	if err != nil {
		return false
	}
	nonce := rand.Text()
	sign := func(purpose string) string {
		mac := hmac.New(sha256.New, []byte(s.Secret))
		fmt.Fprintf(mac, "matrix.notification.receipt.v1\n%s\n%s\n%s", purpose, delivery, nonce)
		return hex.EncodeToString(mac.Sum(nil))
	}
	req.Header.Set("Idempotency-Key", delivery)
	req.Header.Set("X-Matrix-Challenge", nonce)
	req.Header.Set("X-Matrix-Signature", sign("query"))
	req.Header.Set("Cache-Control", "no-store")
	resp, e := r.webhooks[id].Do(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	proof := resp.Header.Values("X-Matrix-Receipt")
	return resp.StatusCode == 204 && len(proof) == 1 && hmac.Equal([]byte(proof[0]), []byte(sign("delivered")))
}
func (r Routes) mail(ctx context.Context, binding, to, id, title string) error {
	host, _, _ := net.SplitHostPort(r.SMTP)
	d := net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", r.SMTP)
	if err != nil {
		return err
	}
	conn := tls.Client(outgoing{raw, func(n int) { r.usage.Sent(binding, "email", n) }}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err = conn.HandshakeContext(ctx); err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.Mail("notification@matrix.invalid"); err != nil {
		return err
	}
	if err = c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(w, "From: notification@matrix.invalid\r\nTo: %s\r\nMessage-ID: <%s@matrix.invalid>\r\nSubject: MATRIX notification\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", to, id, title); err != nil {
		return err
	}
	return w.Close()
}
