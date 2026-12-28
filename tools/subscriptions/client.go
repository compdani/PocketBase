package subscriptions

import (
	"encoding/json/v2"
	"net/url"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/tools/inflector"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"github.com/spf13/cast"
)

const (
	optionsParam = "options"

	// DefaultClientChannelBufferSize is the buffer size for each DefaultClient's
	// outbound message channel on the fast path.
	DefaultClientChannelBufferSize = 64

	// DefaultClientMaxOverflowMessages caps the ordered per-client overflow queue
	// used to absorb bursts (e.g. large transactions/cascade deletes) without
	// disconnecting healthy subscribers or allowing unbounded memory growth.
	DefaultClientMaxOverflowMessages = 8192

	// DefaultClientMaxOverflowBytes caps the total buffered payload bytes in a
	// client's overflow queue.
	DefaultClientMaxOverflowBytes = 32 << 20 // 32MB

	// DefaultClientStallTimeout is how long the per-client overflow drainer waits
	// for a consumer to make progress on a single message before discarding it.
	DefaultClientStallTimeout = 10 * time.Second
)

// SubscriptionOptions defines the request options (query params, headers, etc.)
// for a single subscription topic.
type SubscriptionOptions struct {
	Query   map[string]string `json:"query"`
	Headers map[string]string `json:"headers"`
}

// Client is an interface for a generic subscription client.
type Client interface {
	// Id Returns the unique id of the client.
	Id() string

	// Channel returns the client's communication channel.
	//
	// NB! The channel shouldn't be used after calling Discard().
	Channel() chan Message

	// Subscriptions returns a shallow copy of the client subscriptions matching the prefixes.
	// If no prefix is specified, returns all subscriptions.
	Subscriptions(prefixes ...string) map[string]SubscriptionOptions

	// Subscribe subscribes the client to the provided subscriptions list.
	//
	// Each subscription can also have "options" (json serialized SubscriptionOptions) as query parameter.
	//
	// Example:
	//
	// 	Subscribe(
	// 	    "subscriptionA",
	// 	    `subscriptionB?options={"query":{"a":1},"headers":{"x_token":"abc"}}`,
	// 	)
	Subscribe(subs ...string)

	// Unsubscribe unsubscribes the client from the provided subscriptions list.
	Unsubscribe(subs ...string)

	// HasSubscription checks if the client is subscribed to `sub`.
	HasSubscription(sub string) bool

	// Set stores any value to the client's context.
	Set(key string, value any)

	// Unset removes a single value from the client's context.
	Unset(key string)

	// Get retrieves the key value from the client's context.
	Get(key string) any

	// Discard marks the client as "discarded" (and closes its channel),
	// meaning that it shouldn't be used anymore for sending new messages.
	//
	// It is safe to call Discard() multiple times.
	Discard()

	// IsDiscarded indicates whether the client has been "discarded"
	// and should no longer be used.
	IsDiscarded() bool

	// Send sends the specified message to the client's channel (if not discarded).
	Send(m Message)
}

// ensures that DefaultClient satisfies the Client interface
var _ Client = (*DefaultClient)(nil)

// DefaultClient defines a generic subscription client.
type DefaultClient struct {
	store         map[string]any
	subscriptions map[string]SubscriptionOptions
	topicCounts   map[string]int
	broker        *Broker
	channel       chan Message
	discardCh     chan struct{}
	overflow      []Message
	overflowBytes int
	id            string
	mu            sync.RWMutex
	draining      bool
	isDiscarded   bool
}

// NewDefaultClient creates and returns a new DefaultClient instance.
func NewDefaultClient() *DefaultClient {
	return &DefaultClient{
		id:            security.RandomString(40),
		store:         map[string]any{},
		channel:       make(chan Message, DefaultClientChannelBufferSize),
		discardCh:     make(chan struct{}),
		subscriptions: map[string]SubscriptionOptions{},
		topicCounts:   map[string]int{},
	}
}

func extractSubscriptionTopic(sub string) string {
	topic, _, _ := strings.Cut(sub, "?")
	return topic
}

// attachBroker attaches the client to b and indexes its current topics while
// holding c.mu (strict lock order: client.mu -> broker.topicMu).
func (c *DefaultClient) attachBroker(b *Broker) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isDiscarded {
		return
	}

	c.broker = b
	if len(c.topicCounts) == 0 {
		return
	}

	topics := make([]string, 0, len(c.topicCounts))
	for t := range c.topicCounts {
		topics = append(topics, t)
	}
	b.indexClientTopics(c, topics)
}

// detachBrokerLocked unindexes the client from its attached broker (if any).
// If onlyBroker is non-nil, it only detaches when c.broker == onlyBroker.
// Must be called with c.mu held (strict lock order: client.mu -> broker.topicMu).
func (c *DefaultClient) detachBrokerLocked(onlyBroker *Broker) {
	if c.broker == nil || (onlyBroker != nil && c.broker != onlyBroker) {
		return
	}

	if len(c.topicCounts) > 0 {
		topics := make([]string, 0, len(c.topicCounts))
		for t := range c.topicCounts {
			topics = append(topics, t)
		}
		c.broker.unindexClientTopics(c.id, topics)
	}
	c.broker = nil
}

// detachAndDiscard unindexes the client from b (if attached) and discards it
// atomically under c.mu (strict lock order: client.mu -> broker.topicMu).
func (c *DefaultClient) detachAndDiscard(b *Broker) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.detachBrokerLocked(b)
	c.discardLocked()
}

// Id implements the [Client.Id] interface method.
func (c *DefaultClient) Id() string {
	return c.id
}

// Channel implements the [Client.Channel] interface method.
func (c *DefaultClient) Channel() chan Message {
	return c.channel
}

// Subscriptions implements the [Client.Subscriptions] interface method.
//
// It returns a shallow copy of the client subscriptions matching the prefixes.
// If no prefix is specified, returns all subscriptions.
func (c *DefaultClient) Subscriptions(prefixes ...string) map[string]SubscriptionOptions {
	c.mu.RLock()
	defer c.mu.RUnlock()

	// no prefix -> return copy of all subscriptions
	if len(prefixes) == 0 {
		result := make(map[string]SubscriptionOptions, len(c.subscriptions))

		for s, options := range c.subscriptions {
			result[s] = options
		}

		return result
	}

	if len(c.subscriptions) == 0 {
		return nil
	}

	var result map[string]SubscriptionOptions

	for _, prefix := range prefixes {
		for s, options := range c.subscriptions {
			// "?" ensures that the options query start character is always there
			// so that it can be used as an end separator when looking only for the main subscription topic
			if strings.HasPrefix(s+"?", prefix) {
				if result == nil {
					result = make(map[string]SubscriptionOptions)
				}
				result[s] = options
			}
		}
	}

	return result
}

// Subscribe implements the [Client.Subscribe] interface method.
//
// Empty subscriptions (aka. "") are ignored.
func (c *DefaultClient) Subscribe(subs ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var addedTopics []string

	for _, s := range subs {
		if s == "" {
			continue // skip empty
		}

		// extract subscription options (if any)
		rawOptions := struct {
			// note: any instead of string to minimize the breaking changes with earlier versions
			Query   map[string]any `json:"query"`
			Headers map[string]any `json:"headers"`
		}{}
		if strings.Contains(s, "?") {
			u, err := url.Parse(s)
			if err == nil {
				raw := u.Query().Get(optionsParam)
				if raw != "" {
					json.Unmarshal([]byte(raw), &rawOptions)
				}
			}
		}

		options := SubscriptionOptions{
			Query:   make(map[string]string, len(rawOptions.Query)),
			Headers: make(map[string]string, len(rawOptions.Headers)),
		}

		// normalize query
		// (currently only single string values are supported for consistency with the default routes handling)
		for k, v := range rawOptions.Query {
			options.Query[k] = cast.ToString(v)
		}

		// normalize headers name and values, eg. "X-Token" is converted to "x_token"
		// (currently only single string values are supported for consistency with the default routes handling)
		for k, v := range rawOptions.Headers {
			options.Headers[inflector.Snakecase(k)] = cast.ToString(v)
		}

		if _, existed := c.subscriptions[s]; !existed {
			topic := extractSubscriptionTopic(s)
			if c.topicCounts == nil {
				c.topicCounts = map[string]int{}
			}
			c.topicCounts[topic]++
			if c.topicCounts[topic] == 1 {
				addedTopics = append(addedTopics, topic)
			}
		}

		c.subscriptions[s] = options
	}

	// Update the broker index while still holding c.mu (strict lock order: client.mu -> broker.topicMu)
	// so concurrent Subscribe/Unsubscribe calls cannot reorder index mutations, and never index discarded clients.
	if c.broker != nil && !c.isDiscarded && len(addedTopics) > 0 {
		c.broker.indexClientTopics(c, addedTopics)
	}
}

// Unsubscribe implements the [Client.Unsubscribe] interface method.
//
// If subs is not set, this method removes all registered client's subscriptions.
func (c *DefaultClient) Unsubscribe(subs ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var removedTopics []string

	if len(subs) > 0 {
		for _, s := range subs {
			if _, existed := c.subscriptions[s]; existed {
				delete(c.subscriptions, s)
				topic := extractSubscriptionTopic(s)
				if c.topicCounts[topic] <= 1 {
					delete(c.topicCounts, topic)
					removedTopics = append(removedTopics, topic)
				} else {
					c.topicCounts[topic]--
				}
			}
		}
	} else {
		// unsubscribe all
		clear(c.subscriptions)
		if len(c.topicCounts) > 0 {
			removedTopics = make([]string, 0, len(c.topicCounts))
			for t := range c.topicCounts {
				removedTopics = append(removedTopics, t)
			}
			clear(c.topicCounts)
		}
	}

	// Update the broker index while still holding c.mu (strict lock order: client.mu -> broker.topicMu).
	if c.broker != nil && len(removedTopics) > 0 {
		c.broker.unindexClientTopics(c.id, removedTopics)
	}
}

// HasSubscription implements the [Client.HasSubscription] interface method.
func (c *DefaultClient) HasSubscription(sub string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	_, ok := c.subscriptions[sub]

	return ok
}

// Get implements the [Client.Get] interface method.
func (c *DefaultClient) Get(key string) any {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.store[key]
}

// Set implements the [Client.Set] interface method.
func (c *DefaultClient) Set(key string, value any) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.store[key] = value
}

// Unset implements the [Client.Unset] interface method.
func (c *DefaultClient) Unset(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.store, key)
}

// Discard implements the [Client.Discard] interface method.
func (c *DefaultClient) Discard() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.detachBrokerLocked(nil)
	c.discardLocked()
}

// discardLocked marks the client discarded and signals/closes channels safely.
// Must be called with c.mu held.
func (c *DefaultClient) discardLocked() {
	if c.isDiscarded {
		return
	}

	c.isDiscarded = true
	c.overflow = nil
	c.overflowBytes = 0
	close(c.discardCh)

	// If an overflow drain goroutine is running, it exclusively owns sending on
	// c.channel and will close c.channel as soon as it wakes up on c.discardCh.
	// Otherwise close c.channel immediately here.
	if !c.draining {
		close(c.channel)
	}
}

// IsDiscarded implements the [Client.IsDiscarded] interface method.
func (c *DefaultClient) IsDiscarded() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.isDiscarded
}

// Send sends the specified message to the client's channel (if not discarded).
//
// Send never blocks the caller: when the fast-path channel buffer is full during
// a burst (e.g. large transactions or cascade deletes), messages are queued in
// strict FIFO order and drained by a single per-client goroutine. The client is
// only discarded if it exceeds overflow limits or stalls with zero progress for
// DefaultClientStallTimeout.
func (c *DefaultClient) Send(m Message) {
	c.mu.Lock()
	if c.isDiscarded {
		c.mu.Unlock()
		return
	}

	// Fast path: when no overflow is draining, send directly into the buffered channel.
	if !c.draining {
		select {
		case c.channel <- m:
			c.mu.Unlock()
			return
		default:
		}
	}

	// Overflow path: enforce message count and byte caps before appending.
	if len(c.overflow) >= DefaultClientMaxOverflowMessages ||
		c.overflowBytes+len(m.Data) > DefaultClientMaxOverflowBytes {
		c.detachBrokerLocked(nil)
		c.discardLocked()
		c.mu.Unlock()
		return
	}

	c.overflow = append(c.overflow, m)
	c.overflowBytes += len(m.Data)

	if !c.draining {
		c.draining = true
		go c.drainOverflow()
	}

	c.mu.Unlock()
}

func (c *DefaultClient) drainOverflow() {
	timer := time.NewTimer(DefaultClientStallTimeout)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		c.mu.Lock()
		if c.isDiscarded {
			c.draining = false
			close(c.channel)
			c.mu.Unlock()
			return
		}
		if len(c.overflow) == 0 {
			c.overflow = nil
			c.overflowBytes = 0
			c.draining = false
			c.mu.Unlock()
			return
		}

		msg := c.overflow[0]
		c.overflow[0] = Message{}
		c.overflow = c.overflow[1:]
		c.overflowBytes -= len(msg.Data)
		if len(c.overflow) == 0 {
			c.overflow = nil
		} else if cap(c.overflow) > 128 && len(c.overflow)*4 <= cap(c.overflow) {
			compacted := make([]Message, len(c.overflow))
			copy(compacted, c.overflow)
			c.overflow = compacted
		}
		doneCh := c.discardCh
		c.mu.Unlock()

		// Non-blocking fast attempt before arming the stall timer.
		select {
		case c.channel <- msg:
			continue
		case <-doneCh:
			c.mu.Lock()
			c.draining = false
			close(c.channel)
			c.mu.Unlock()
			return
		default:
		}

		timer.Reset(DefaultClientStallTimeout)
		select {
		case c.channel <- msg:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-doneCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			c.mu.Lock()
			c.draining = false
			close(c.channel)
			c.mu.Unlock()
			return
		case <-timer.C:
			// Consumer made zero progress within DefaultClientStallTimeout: discard and exit.
			c.mu.Lock()
			c.detachBrokerLocked(nil)
			c.draining = false
			if !c.isDiscarded {
				c.isDiscarded = true
				c.overflow = nil
				c.overflowBytes = 0
				close(c.discardCh)
				close(c.channel)
			} else {
				close(c.channel)
			}
			c.mu.Unlock()
			return
		}
	}
}
