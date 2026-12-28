package subscriptions

import (
	"fmt"
	"sync"

	"ganigeorgiev.com/pocketbase/pocketbase/tools/list"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/store"
)

// Broker defines a struct for managing subscriptions clients.
type Broker struct {
	store            *store.Store[string, Client]
	topicMu          sync.RWMutex
	topicIndex       map[string]map[string]Client
	unindexedClients map[string]Client
}

// NewBroker initializes and returns a new Broker instance.
func NewBroker() *Broker {
	return &Broker{
		store:            store.New[string, Client](nil),
		topicIndex:       map[string]map[string]Client{},
		unindexedClients: map[string]Client{},
	}
}

// Clients returns a shallow copy of all registered clients indexed
// with their connection id.
func (b *Broker) Clients() map[string]Client {
	return b.store.GetAll()
}

// ChunkedClients splits the current clients into a chunked slice.
func (b *Broker) ChunkedClients(chunkSize int) [][]Client {
	return list.ToChunks(b.store.Values(), chunkSize)
}

// ChunkedClientsByTopics returns registered clients subscribed to at least one
// of the specified exact topic names (plus any custom non-DefaultClient clients),
// split into chunks of chunkSize. Returns nil without allocating when no clients match.
func (b *Broker) ChunkedClientsByTopics(chunkSize int, topics ...string) [][]Client {
	b.topicMu.RLock()

	hasMatch := len(b.unindexedClients) > 0
	if !hasMatch {
		for _, topic := range topics {
			if len(b.topicIndex[topic]) > 0 {
				hasMatch = true
				break
			}
		}
	}

	if !hasMatch {
		b.topicMu.RUnlock()
		return nil
	}

	seen := make(map[string]struct{})
	var matched []Client

	for _, topic := range topics {
		for id, client := range b.topicIndex[topic] {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				matched = append(matched, client)
			}
		}
	}

	for id, client := range b.unindexedClients {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			matched = append(matched, client)
		}
	}

	b.topicMu.RUnlock()

	return list.ToChunks(matched, chunkSize)
}

// TotalClients returns the total number of registered clients.
func (b *Broker) TotalClients() int {
	return b.store.Length()
}

// ClientById finds a registered client by its id.
//
// Returns non-nil error when client with clientId is not registered.
func (b *Broker) ClientById(clientId string) (Client, error) {
	client, ok := b.store.GetOk(clientId)
	if !ok {
		return nil, fmt.Errorf("no client associated with connection ID %q", clientId)
	}

	return client, nil
}

// Register adds a new client to the broker instance.
func (b *Broker) Register(client Client) {
	b.store.Set(client.Id(), client)

	if dc, ok := client.(*DefaultClient); ok {
		dc.attachBroker(b)
	} else {
		b.topicMu.Lock()
		b.unindexedClients[client.Id()] = client
		b.topicMu.Unlock()
	}
}

// Unregister removes a single client by its id and marks it as discarded.
//
// If client with clientId doesn't exist, this method does nothing.
func (b *Broker) Unregister(clientId string) {
	client := b.store.Get(clientId)
	if client == nil {
		return
	}

	if dc, ok := client.(*DefaultClient); ok {
		dc.detachAndDiscard(b)
	} else {
		b.topicMu.Lock()
		delete(b.unindexedClients, clientId)
		b.topicMu.Unlock()
		client.Discard()
	}

	b.store.Remove(clientId)
}

func (b *Broker) indexClientTopics(client Client, topics []string) {
	id := client.Id()

	b.topicMu.Lock()
	for _, topic := range topics {
		clients := b.topicIndex[topic]
		if clients == nil {
			clients = make(map[string]Client)
			b.topicIndex[topic] = clients
		}
		clients[id] = client
	}
	b.topicMu.Unlock()
}

func (b *Broker) unindexClientTopics(clientId string, topics []string) {
	b.topicMu.Lock()
	for _, topic := range topics {
		if clients := b.topicIndex[topic]; clients != nil {
			delete(clients, clientId)
			if len(clients) == 0 {
				delete(b.topicIndex, topic)
			}
		}
	}
	b.topicMu.Unlock()
}
