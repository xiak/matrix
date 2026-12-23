// Package rabbit is the recoverable dispatch transport. The durable Redis
// outbox owns the enqueue lease until a matching delivery is recorded.
package rabbit

import (
	"context"
	"crypto/sha256"
	"fmt"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
	"sync"
	"time"
)

// A live dispatch pool holds one broker connection. Members never share
// queues, delivery tags, publisher confirmations or unacknowledged budgets.
type Pool struct {
	URL     string
	Release string
	Router  interface {
		Ready(context.Context, string, int) ([]string, error)
		Dispatch(context.Context, string, string) error
	}
	Protected bool
	transient bool
}

// Fixed installations use the same AMQP member lifecycle, with an
// independent connection per configured binding.
func (p Pool) Run(ctx context.Context, binding string) {
	for ctx.Err() == nil {
		if c, err := p.Connect(ctx); err == nil {
			if m, err := c.Prepare(ctx, binding); err == nil {
				if m.Start() == nil {
					select {
					case <-ctx.Done():
					case <-m.Done():
					}
				}
				m.Stop()
			}
			c.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

type connection struct {
	*amqp.Connection
	pool Pool
}

// One protected subscription can occupy a single replicated batch.
// Bound its broker credit, active handoffs and next lease together.
const protectedWindow = 128

func (p Pool) Connect(ctx context.Context) (usecase.DispatchConnection, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	conn, err := amqp.DialConfig(p.URL, amqp.Config{Heartbeat: 5 * time.Second, Dial: amqp.DefaultDial(4 * time.Second)})
	if err != nil {
		return nil, err
	}
	return &connection{Connection: conn, pool: p}, nil
}
func (c *connection) Close() {
	_ = c.CloseDeadline(time.Now().Add(3 * time.Second))
}

// A prepared target has validated its queue and publisher confirmations.
// It has no consumer and cannot claim or acknowledge a delivery yet.
func (c *connection) Prepare(parent context.Context, binding string) (usecase.PreparedMember, error) {
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	ch, err := c.Channel()
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("notify.%x", sha256.Sum256([]byte(c.pool.Release+":"+binding)))
	if c.pool.transient {
		name = ""
	}
	q, err := ch.QueueDeclare(name, !c.pool.transient, c.pool.transient, c.pool.transient, false, nil)
	if err == nil {
		prefetch := 16
		if c.pool.Protected {
			prefetch = protectedWindow
		}
		err = ch.Qos(prefetch, 0, false)
	}
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	publish, err := c.Channel()
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	if err = publish.Confirm(false); err != nil {
		_ = publish.Close()
		_ = ch.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	return &member{pool: c.pool, binding: binding, queue: q.Name, ch: ch, publish: publish, ctx: ctx, cancel: cancel}, nil
}

type member struct {
	pool           Pool
	binding, queue string
	ch, publish    *amqp.Channel
	ctx            context.Context
	cancel         context.CancelFunc
	done           chan struct{}
}

func (m *member) Done() <-chan struct{} { return m.done }
func (m *member) Start() error {
	if m.ctx.Err() != nil {
		return m.ctx.Err()
	}
	list, err := m.ch.ConsumeWithContext(m.ctx, m.queue, "", false, false, false, false, nil)
	if err != nil {
		return err
	}
	m.done = make(chan struct{})
	go m.run(list)
	return nil
}
func (m *member) Stop() {
	m.cancel()
	if m.done != nil {
		<-m.done
	}
	// Closing the channel returns unclaimed prefetched tickets to the same queue.
	_ = m.ch.Close()
	_ = m.publish.Close()
}
func (m *member) run(list <-chan amqp.Delivery) {
	ctx, cancel := m.ctx, m.cancel
	p, binding, publish := m.pool, m.binding, m.publish
	var workers sync.WaitGroup
	defer close(m.done)
	defer workers.Wait()
	defer cancel()
	parallel := 4
	if p.Protected {
		parallel = protectedWindow
	}
	for range parallel {
		workers.Go(func() {
			for msg := range list {
				if ctx.Err() != nil {
					return
				}
				// Finish a claimed handoff before retiring its pool.
				job, stop := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
				// Acknowledging transport failures is safe. The lease will expire
				// and enqueue a fresh ticket without counting a channel failure.
				_ = p.Router.Dispatch(job, binding, string(msg.Body))
				stop()
				if msg.Ack(false) != nil {
					cancel()
					return
				}
			}
			cancel()
		})
	}
	// Lease only the next dispatch window. Deep broker queues renew Redis
	// tickets before the first copy reaches a worker, starving slow channels.
	readyLimit, interval := 32, 100*time.Millisecond
	// Match a protected consumer window. A long round-trip must not
	// leave half the workers waiting for the next lease.
	if p.Protected {
		readyLimit, interval = protectedWindow, 45*time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			queue, e := publish.QueueInspect(m.queue)
			if e != nil {
				return
			}
			if queue.Messages >= readyLimit || queue.Consumers == 0 {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			// A move must not strand freshly leased Redis tickets for 20s.
			// Stop waits for this bounded publication and its confirmations.
			batch, finish := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
			ids, err := p.Router.Ready(batch, binding, readyLimit-queue.Messages)
			ok := err != nil || len(ids) == 0 || publishBatch(batch, publish, m.queue, ids)
			finish()
			if !ok {
				return
			}
		}
	}
}

// A passive queue inspection can miss outstanding publications. Confirm
// the entire batch before measuring headroom again. On a negative ack or
// timeout the Redis leases recover any unconfirmed tickets.
func publishBatch(parent context.Context, ch *amqp.Channel, queue string, tickets []string) bool {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	pending := make([]*amqp.DeferredConfirmation, 0, len(tickets))
	for _, ticket := range tickets {
		confirmation, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", queue, false, false, amqp.Publishing{
			DeliveryMode: amqp.Persistent, ContentType: "text/plain", Body: []byte(ticket),
		})
		if err != nil || confirmation == nil {
			return false
		}
		pending = append(pending, confirmation)
	}
	for _, confirmation := range pending {
		if ok, err := confirmation.WaitContext(ctx); err != nil || !ok {
			return false
		}
	}
	return true
}
