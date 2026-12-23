package exchange

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
	usecase "github.com/xiak/matrix/app/service/audit/internal/usecase/exchange"
)

// Broker is installation-private. Neither the address, stream, subject nor
// consumer name comes from a user-supplied expression. Connection establishment
// never participates in Audit readiness or a database transaction.
type Broker struct {
	mu       sync.Mutex
	password string
	conn     *nats.Conn
}

func NewBroker(password string) *Broker { return &Broker{password: password} }

func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		b.conn.Close()
	}
}

func (b *Broker) connect() (jetstream.JetStream, error) {
	b.mu.Lock()
	current := b.conn
	b.mu.Unlock()
	if current != nil && !current.IsClosed() {
		return jetstream.New(current)
	}
	// NATS pre-resolution uses LookupHost without the dial timeout. Use
	// one bounded dial, including Docker DNS, outside the shared mutex.
	c, err := nats.Connect("nats://event-broker:4222", nats.UserInfo("matrix", b.password),
		nats.Name("matrix-approved-handoff"), nats.Timeout(650*time.Millisecond), nats.SkipHostLookup(),
		nats.SetCustomDialer(&net.Dialer{Timeout: 650 * time.Millisecond}), nats.NoReconnect(),
		nats.NoEcho(), nats.IgnoreDiscoveredServers(), nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}))
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.conn == nil || b.conn.IsClosed() {
		b.conn = c
	}
	current = b.conn
	b.mu.Unlock()
	if current != c {
		c.Close()
	}
	return jetstream.New(current)
}
func key(parts ...string) string {
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (b *Broker) Transfer(parent context.Context, p domain.Principal, r auditv1.ExchangeRequest, parcel usecase.Parcel, stage func([]byte) error) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	js, err := b.connect()
	if err != nil {
		return err
	}
	ref := key(p.Installation, p.Tenant, parcel.Source, domain.Name(r))
	streamName, subject := "MX_"+ref, "mx.v1."+ref
	stream, err := js.CreateStream(ctx, jetstream.StreamConfig{
		Name: streamName, Subjects: []string{subject}, Storage: jetstream.FileStorage, Replicas: 1,
		Retention: jetstream.WorkQueuePolicy, Discard: jetstream.DiscardNew, MaxAge: 24 * time.Hour,
		MaxBytes: 8 << 20, MaxMsgSize: 68 << 10, Duplicates: 2 * time.Minute, MaxConsumers: 1,
	})
	if err != nil {
		return err
	}
	consumer, err := stream.CreateConsumer(ctx, jetstream.ConsumerConfig{
		Durable: "receiver", FilterSubject: subject, AckPolicy: jetstream.AckExplicitPolicy, AckWait: time.Second,
		MaxAckPending: 16, MaxRequestBatch: 1, MaxWaiting: 16, MaxDeliver: -1,
	})
	if err != nil {
		return err
	}
	ack, err := js.Publish(ctx, subject, parcel.Content, jetstream.WithMsgID(key(parcel.Source, parcel.EventID)), jetstream.WithExpectStream(streamName))
	if err != nil {
		return err
	}
	if ack == nil || ack.Stream != streamName || ack.Sequence == 0 {
		return errors.New("unverified stream ack")
	}
	// Bound a backlog drain. An older pending message can be stored under
	// its own identity but cannot stand in for the current target.
	for range 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		msg, err := consumer.Next(jetstream.FetchMaxWait(1250 * time.Millisecond))
		if err != nil {
			return err
		}
		if msg.Subject() != subject {
			return domain.ErrConflict
		}
		if err = stage(msg.Data()); err != nil {
			_ = msg.NakWithDelay(time.Second)
			return err
		}
		if err = msg.DoubleAck(ctx); err != nil {
			return err
		}
		if bytes.Equal(msg.Data(), parcel.Content) {
			return nil
		}
	}
	return errors.New("handoff backlog")
}
