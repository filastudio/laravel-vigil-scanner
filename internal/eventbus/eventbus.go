package eventbus

import (
	"sync"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// EventType represents the type of an event.
type EventType string

const (
	EventFinding    EventType = "finding"
	EventScanStart  EventType = "scan_start"
	EventScanEnd    EventType = "scan_end"
	EventScannerStart EventType = "scanner_start"
	EventScannerEnd   EventType = "scanner_end"
)

// Event is a message passed through the event bus.
type Event struct {
	Type    EventType
	Payload interface{}
}

// FindingPayload is the payload for a finding event.
type FindingPayload struct {
	Finding models.Finding
}

// ScannerPayload is the payload for scanner start/end events.
type ScannerPayload struct {
	Name string
}

// Handler is a function that handles an event.
type Handler func(event Event)

// EventBus is a simple publish/subscribe event bus.
type EventBus struct {
	mu       sync.RWMutex
	handlers map[EventType][]Handler
}

// New creates a new EventBus.
func New() *EventBus {
	return &EventBus{
		handlers: make(map[EventType][]Handler),
	}
}

// Subscribe registers a handler for a given event type.
func (eb *EventBus) Subscribe(eventType EventType, handler Handler) {
	eb.mu.Lock()
	defer eb.mu.Unlock()
	eb.handlers[eventType] = append(eb.handlers[eventType], handler)
}

// Publish sends an event to all registered handlers.
func (eb *EventBus) Publish(event Event) {
	eb.mu.RLock()
	defer eb.mu.RUnlock()
	for _, handler := range eb.handlers[event.Type] {
		handler(event)
	}
}
