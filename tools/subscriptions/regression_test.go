package subscriptions_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
)

func TestDefaultClientSendStalledDoesNotBlock(t *testing.T) {
	b := subscriptions.NewBroker()
	c1 := subscriptions.NewDefaultClient()
	c2 := subscriptions.NewDefaultClient()
	c1.Subscribe("posts/*")
	c2.Subscribe("posts/*")
	b.Register(c1)
	b.Register(c2)

	// Push past both fast-path channel buffer and max overflow queue with no consumer.
	total := subscriptions.DefaultClientChannelBufferSize + subscriptions.DefaultClientMaxOverflowMessages + 5

	start := time.Now()
	for i := range total {
		msg := subscriptions.Message{Name: "posts/*", Data: []byte(fmt.Sprintf(`{"i":%d}`, i))}
		c1.Send(msg)
		c2.Send(msg)
	}
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("expected non-blocking send to stalled subscribers, took %v", elapsed)
	}

	if !c1.IsDiscarded() || !c2.IsDiscarded() {
		t.Fatalf("expected stalled clients to be discarded on overflow cap (c1=%v, c2=%v)", c1.IsDiscarded(), c2.IsDiscarded())
	}

	if chunks := b.ChunkedClientsByTopics(10, "posts/*"); len(chunks) != 0 {
		t.Fatalf("expected discarded stalled clients to be removed from topic index, got %d chunks", len(chunks))
	}
}

func TestDefaultClientActiveReaderBurstPreservesOrder(t *testing.T) {
	c := subscriptions.NewDefaultClient()
	defer c.Discard()

	const total = 2000
	received := make([]string, 0, total)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			msg, ok := <-c.Channel()
			if !ok {
				return
			}
			received = append(received, string(msg.Data))
			if i%50 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()

	start := time.Now()
	for i := range total {
		c.Send(subscriptions.Message{Name: "posts/*", Data: []byte(fmt.Sprintf("%d", i))})
	}
	sendElapsed := time.Since(start)

	if sendElapsed > 2*time.Second {
		t.Fatalf("expected burst Send to remain non-blocking, took %v", sendElapsed)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for burst delivery (got %d/%d)", len(received), total)
	}

	if len(received) != total {
		t.Fatalf("expected %d messages, got %d (discarded=%v)", total, len(received), c.IsDiscarded())
	}

	for i, got := range received {
		want := fmt.Sprintf("%d", i)
		if got != want {
			t.Fatalf("out-of-order message at index %d: got %q, want %q", i, got, want)
		}
	}
}

func TestBrokerConcurrentResubscribeConsistency(t *testing.T) {
	b := subscriptions.NewBroker()

	const numClients = 200
	clients := make([]*subscriptions.DefaultClient, numClients)
	for i := range numClients {
		c := subscriptions.NewDefaultClient()
		b.Register(c)
		clients[i] = c
	}

	var wg sync.WaitGroup
	for _, c := range clients {
		c := c
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 20 {
				c.Unsubscribe()
				c.Subscribe("posts/*")
			}
		}()
		go func() {
			defer wg.Done()
			for range 20 {
				c.Unsubscribe()
				c.Subscribe("posts/*")
			}
		}()
	}
	wg.Wait()

	chunks := b.ChunkedClientsByTopics(1000, "posts/*")
	indexed := map[string]bool{}
	for _, chunk := range chunks {
		for _, c := range chunk {
			indexed[c.Id()] = true
		}
	}

	for _, c := range clients {
		if c.HasSubscription("posts/*") && !indexed[c.Id()] {
			t.Fatalf("client %s has active subscription 'posts/*' but is missing from broker topic index", c.Id())
		}
	}
}

func TestBrokerUnregisterRaceNoDiscardedLeak(t *testing.T) {
	b := subscriptions.NewBroker()

	for range 200 {
		c := subscriptions.NewDefaultClient()
		b.Register(c)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.Subscribe("posts/*")
		}()
		go func() {
			defer wg.Done()
			b.Unregister(c.Id())
		}()
		wg.Wait()
	}

	if chunks := b.ChunkedClientsByTopics(100, "posts/*"); len(chunks) != 0 {
		t.Fatalf("expected 0 discarded clients in topic index, got %d chunks", len(chunks))
	}
}
