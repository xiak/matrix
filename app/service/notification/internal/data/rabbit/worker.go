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
	Router  usecase.Router
}

func (p Pool) Run(ctx context.Context, bindings []string, ready func(bool)) {
	for ctx.Err() == nil {
		p.session(ctx, bindings, ready)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (p Pool) session(parent context.Context, bindings []string, ready func(bool)) {
	conn, err := amqp.DialConfig(p.URL, amqp.Config{Heartbeat: 5 * time.Second, Dial: amqp.DefaultDial(4 * time.Second)})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseDeadline(time.Now().Add(3 * time.Second)) }()
	ctx, cancel := context.WithCancel(parent)
	var group sync.WaitGroup
	defer group.Wait()
	defer cancel()
	open := make(chan struct{}, len(bindings))
	for _, binding := range bindings {
		group.Go(func() { defer cancel(); p.member(ctx, conn, binding, open) })
	}
	for range bindings {
		select {
		case <-ctx.Done():
			return
		case <-open:
		}
	}
	ready(true)
	<-ctx.Done()
	ready(false)
}
func (p Pool) member(parent context.Context, conn *amqp.Connection, binding string, open chan<- struct{}) {
	ch, err := conn.Channel()
	if err != nil {
		return
	}
	q, err := ch.QueueDeclare(fmt.Sprintf("notify.%x", sha256.Sum256([]byte(p.Release+":"+binding))), true, false, false, false, nil)
	if err != nil || ch.Qos(16, 0, false) != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	list, err := ch.ConsumeWithContext(ctx, q.Name, "", false, false, false, false, nil)
	if err != nil {
		return
	}
	for range 4 {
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
	publish, err := conn.Channel()
	if err != nil || publish.Confirm(false) != nil {
		return
	}
	open <- struct{}{}
	// Lease only the next dispatch window. Deep broker queues renew Redis
	// tickets before the first copy reaches a worker, starving slow channels.
	const readyLimit = 32
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			queue, e := publish.QueueInspect(q.Name)
			if e != nil {
				return
			}
			if queue.Messages >= readyLimit || queue.Consumers == 0 {
				continue
			}
			ids, err := p.Router.Ready(ctx, binding, readyLimit-queue.Messages)
			if err != nil {
				continue
			}
			if len(ids) > 0 && !publishBatch(ctx, publish, q.Name, ids) {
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
