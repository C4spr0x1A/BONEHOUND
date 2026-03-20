// Package engine implements the async orchestration core with worker pools
package engine

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/schema"
	"golang.org/x/sync/errgroup"
)

// WorkerPool manages concurrent provider queries
type WorkerPool struct {
	workers    int
	queue      chan *workItem
	results    chan *providers.QueryResult
	wg         sync.WaitGroup
	ctx        context.Context
	cancel     context.CancelFunc
	providers  map[string]providers.Provider
	mu         sync.RWMutex
}

type workItem struct {
	providerID string
	request    *providers.QueryRequest
	priority   int
}

// Config holds engine configuration
type Config struct {
	WorkerCount     int           `json:"worker_count"`
	QueueSize       int           `json:"queue_size"`
	DefaultTimeout  time.Duration `json:"default_timeout"`
	MaxRetries      int           `json:"max_retries"`
	BackoffBase     time.Duration `json:"backoff_base"`
	BackoffMax      time.Duration `json:"backoff_max"`
	JitterPercent   float64       `json:"jitter_percent"`
}

// DefaultConfig returns sensible defaults
func DefaultConfig() *Config {
	return &Config{
		WorkerCount:    20,
		QueueSize:      100,
		DefaultTimeout: 30 * time.Second,
		MaxRetries:     3,
		BackoffBase:    100 * time.Millisecond,
		BackoffMax:     10 * time.Second,
		JitterPercent:  0.2,
	}
}

// NewWorkerPool creates a new concurrent query engine
func NewWorkerPool(ctx context.Context, cfg *Config) *WorkerPool {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	poolCtx, cancel := context.WithCancel(ctx)

	wp := &WorkerPool{
		workers:   cfg.WorkerCount,
		queue:     make(chan *workItem, cfg.QueueSize),
		results:   make(chan *providers.QueryResult, cfg.QueueSize),
		providers: make(map[string]providers.Provider),
		ctx:       poolCtx,
		cancel:    cancel,
	}

	wp.startWorkers()
	return wp
}

// RegisterProvider adds a provider to the pool
func (wp *WorkerPool) RegisterProvider(id string, p providers.Provider) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	wp.providers[id] = p
}

// UnregisterProvider removes a provider from the pool
func (wp *WorkerPool) UnregisterProvider(id string) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	delete(wp.providers, id)
}

// startWorkers launches the worker goroutines
func (wp *WorkerPool) startWorkers() {
	for i := 0; i < wp.workers; i++ {
		wp.wg.Add(1)
		go wp.worker(i)
	}
}

// worker processes items from the queue
func (wp *WorkerPool) worker(id int) {
	defer wp.wg.Done()

	for {
		select {
		case <-wp.ctx.Done():
			return
		case item := <-wp.queue:
			result := wp.processItem(item)
			select {
			case wp.results <- result:
			case <-wp.ctx.Done():
				return
			}
		}
	}
}

// processItem executes a single query against a provider
func (wp *WorkerPool) processItem(item *workItem) *providers.QueryResult {
	wp.mu.RLock()
	provider, exists := wp.providers[item.providerID]
	wp.mu.RUnlock()

	if !exists {
		return &providers.QueryResult{
			Provider: item.providerID,
			Request:  item.request,
			Error:    fmt.Errorf("provider %s not registered", item.providerID),
			Status:   providers.StatusUnavailable,
		}
	}

	ctx, cancel := context.WithTimeout(wp.ctx, item.request.Timeout)
	defer cancel()

	startTime := time.Now()
	result, err := provider.Query(ctx, item.request)

	if result == nil {
		result = &providers.QueryResult{
			Provider: item.providerID,
			Request:  item.request,
			Status:   provider.Status(),
		}
	}

	result.Duration = time.Since(startTime)
	if err != nil && result.Error == nil {
		result.Error = err
	}

	return result
}

// Submit queues a query for execution
func (wp *WorkerPool) Submit(providerID string, req *providers.QueryRequest) error {
	select {
	case wp.queue <- &workItem{
		providerID: providerID,
		request:    req,
		priority:   req.Priority,
	}:
		return nil
	case <-wp.ctx.Done():
		return wp.ctx.Err()
	default:
		return fmt.Errorf("queue full")
	}
}

// SubmitBatch queues multiple queries across providers
func (wp *WorkerPool) SubmitBatch(queries map[string]*providers.QueryRequest) error {
	g, ctx := errgroup.WithContext(wp.ctx)

	for providerID, req := range queries {
		// Create local copies to avoid loop variable capture
		pid := providerID
		r := req
		g.Go(func() error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case wp.queue <- &workItem{
				providerID: pid,
				request:    r,
				priority:   r.Priority,
			}:
				return nil
			}
		})
	}

	return g.Wait()
}

// Results returns the results channel for reading
func (wp *WorkerPool) Results() <-chan *providers.QueryResult {
	return wp.results
}

// QueryAll executes queries against all registered providers concurrently
func (wp *WorkerPool) QueryAll(req *providers.QueryRequest) map[string]*providers.QueryResult {
	wp.mu.RLock()
	providerIDs := make([]string, 0, len(wp.providers))
	for id := range wp.providers {
		providerIDs = append(providerIDs, id)
	}
	wp.mu.RUnlock()

	results := make(map[string]*providers.QueryResult)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, providerID := range providerIDs {
		wg.Add(1)
		go func(pid string) {
			defer wg.Done()
			
			ctx, cancel := context.WithTimeout(wp.ctx, req.Timeout)
			defer cancel()

			startTime := time.Now()
			provider, _ := wp.providers[pid]
			result, err := provider.Query(ctx, req)

			mu.Lock()
			defer mu.Unlock()

			if result == nil {
				result = &providers.QueryResult{
					Provider: pid,
					Request:  req,
					Error:    err,
					Status:   provider.Status(),
				}
			}
			result.Duration = time.Since(startTime)
			if err != nil && result.Error == nil {
				result.Error = err
			}

			results[pid] = result
		}(providerID)
	}

	wg.Wait()
	return results
}

// Shutdown gracefully stops the worker pool
func (wp *WorkerPool) Shutdown() {
	wp.cancel()
	wp.wg.Wait()
	close(wp.queue)
	close(wp.results)
}

// ProviderCount returns number of registered providers
func (wp *WorkerPool) ProviderCount() int {
	wp.mu.RLock()
	defer wp.mu.RUnlock()
	return len(wp.providers)
}

// QueueLength returns current queue depth
func (wp *WorkerPool) QueueLength() int {
	return len(wp.queue)
}

// AggregateResults combines multiple query results into unified threat object
func (wp *WorkerPool) AggregateResults(results map[string]*providers.QueryResult) *schema.UniversalThreatObject {
	aggregated := &schema.UniversalThreatObject{
		SchemaVersion:  schema.SchemaVersionCurrent,
		TelemetrySyntheses: make([]schema.TelemetrySynthesis, 0),
		Attributions:   make([]schema.SourceAttribution, 0),
		Indicators:     make([]schema.ThreatIndicator, 0),
		Metadata:       make(map[string]interface{}),
		GeneratedAt:    time.Now().UTC(),
	}

	totalScore := 0.0
	validResults := 0

	for _, result := range results {
		if result.Error != nil {
			continue
		}

		validResults++

		if result.Object != nil {
			aggregated.TelemetrySyntheses = append(aggregated.TelemetrySyntheses, result.Object.TelemetrySyntheses...)
			aggregated.Indicators = append(aggregated.Indicators, result.Object.Indicators...)
			totalScore += result.Object.AggregatedScore
		}

		attribution := schema.SourceAttribution{
			Provider:   result.Provider,
			Collection: time.Now().UTC(),
		}
		aggregated.Attributions = append(aggregated.Attributions, attribution)
	}

	if validResults > 0 {
		aggregated.AggregatedScore = totalScore / float64(validResults)
	}

	aggregated.Metadata["total_providers"] = len(results)
	aggregated.Metadata["successful_queries"] = validResults

	return aggregated
}
