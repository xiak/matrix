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
	if err != nil || ch.Qos(32, 0, false) != nil {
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
	if err != nil {
		return
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ids, err := w.Router.Ready(ctx, w.Binding)
			if err != nil {
				continue
			}
			for _, id := range ids {
				if publish.PublishWithContext(ctx, "", q.Name, false, false, amqp.Publishing{DeliveryMode: amqp.Persistent, ContentType: "text/plain", Body: []byte(id)}) != nil {
					return
				}
			}
		}
	}
}
