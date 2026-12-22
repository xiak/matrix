// Package rabbit is the recoverable dispatch transport. The durable Redis
// outbox owns the enqueue lease until a matching delivery is recorded.
package rabbit

import (
	"context"
	"crypto/sha256"
	"fmt"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
	"time"
)

type Worker struct {
	URL     string
	Release string
	Binding string
	Router  usecase.Router
}

func (w Worker) Run(ctx context.Context) {
	for ctx.Err() == nil {
		w.session(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (w Worker) session(parent context.Context) {
	conn, err := amqp.DialConfig(w.URL, amqp.Config{Heartbeat: 5 * time.Second, Dial: amqp.DefaultDial(4 * time.Second)})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseDeadline(time.Now().Add(3 * time.Second)) }()
	ch, err := conn.Channel()
	if err != nil {
		return
	}
	q, err := ch.QueueDeclare(fmt.Sprintf("notify.%x", sha256.Sum256([]byte(w.Release+":"+w.Binding))), true, false, false, false, nil)
	if err != nil || ch.Qos(16, 0, false) != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	list, err := ch.ConsumeWithContext(ctx, q.Name, "", false, false, false, false, nil)
	if err != nil {
		return
	}
	for range 4 {
		go func() {
			for msg := range list {
				job, stop := context.WithTimeout(ctx, 8*time.Second)
				// Acknowledging transport failures is safe. The lease will expire
				// and enqueue a fresh ticket without counting a channel failure.
				_ = w.Router.Dispatch(job, w.Binding, string(msg.Body))
				stop()
				if msg.Ack(false) != nil {
					cancel()
					return
				}
			}
			cancel()
		}()
	}
	publish, err := conn.Channel()
	if err != nil || publish.Confirm(false) != nil {
		return
	}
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
			ids, err := w.Router.Ready(ctx, w.Binding, readyLimit-queue.Messages)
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
