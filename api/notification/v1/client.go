// Package notificationv1 is the consumer contract for optional notification
// subscriptions. Only pseudonymous references and approved templates cross it.
package notificationv1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

type Binding struct {
	Tenant       string    `json:"tenant"`
	Subscription string    `json:"subscription"`
	Endpoint     string    `json:"endpoint"`
	Alternate    string    `json:"alternate,omitempty"`
	Credential   string    `json:"credential"`
	Channel      string    `json:"channel"`
	Since        time.Time `json:"since"`
}
type Message struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Channel string `json:"channel"`
}

func (b Binding) Valid() bool {
	if b.Alternate != "" {
		next := b
		next.Endpoint, next.Alternate = b.Alternate, ""
		if next.Endpoint == b.Endpoint || !next.Valid() {
			return false
		}
	}
	u, e := url.Parse(b.Endpoint)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.Path == "" && u.Fragment == "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && b.Tenant != "" && b.Subscription != "" && !b.Since.IsZero() && len(b.Credential) >= 32 && (b.Channel == "inbox" || b.Channel == "email" || b.Channel == "webhook")
}
func (b Binding) Message(kind, reference string) Message {
	h := sha256.Sum256([]byte(b.Subscription + "\x00" + b.Tenant + "\x00" + kind + "\x00" + reference))
	return Message{hex.EncodeToString(h[:]), kind, b.Channel}
}

type Fact struct {
	Message   Message
	Reference string
}
type Source interface {
	Pending(context.Context, Binding) ([]Fact, error)
	Accepted(context.Context, Binding, Fact) error
}

// Run reads committed facts independently of the source transaction. A lost
// acknowledgement sends the same business key and never another charge.
func (b Binding) Run(ctx context.Context, s Source) {
	if !b.Valid() {
		return
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	delay := time.Duration(0)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		batch, err := s.Pending(ctx, b)
		if err == nil {
			for _, m := range batch {
				err = b.send(ctx, client, m.Message)
				// Both endpoints are deployment inputs. Never follow a
				// redirect or accept an endpoint from a message body.
				if err != nil && b.Alternate != "" {
					next := b
					next.Endpoint = b.Alternate
					err = next.send(ctx, client, m.Message)
				}
				if err != nil {
					break
				}
				if err = s.Accepted(ctx, b, m); err != nil {
					break
				}
			}
		}
		if err != nil {
			delay = min(30*time.Second, max(time.Second, delay*2))
		} else if len(batch) > 0 {
			delay = 0
		} else {
			delay = time.Second
		}
	}
}
func (b Binding) send(ctx context.Context, client *http.Client, m Message) error {
	raw, _ := json.Marshal(m)
	req, err := http.NewRequestWithContext(ctx, "POST", b.Endpoint+"/v1/messages", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.Credential)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Matrix-Subscription", b.Subscription)
	req.Header.Set("X-Matrix-Tenant", b.Tenant)
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var receipt struct {
		Message
		State string `json:"state"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&receipt) != nil || receipt.Message != m || receipt.State == "" {
		return errors.New("notification not confirmed")
	}
	return nil
}
