package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisStore handles Redis operations with internal buffering
type RedisStore struct {
	client      *redis.Client
	ctx         context.Context
	attackQueue chan types.AttackEvent
	wg          sync.WaitGroup
}

// NewRedisStore creates a new Redis store
// addr can be a connection string (redis://...) or host:port
func NewRedisStore(connectionString string) (*RedisStore, error) {
	var opts *redis.Options
	var err error

	if len(connectionString) > 8 && connectionString[:8] == "redis://" {
		opts, err = redis.ParseURL(connectionString)
		if err != nil {
			return nil, fmt.Errorf("failed to parse Redis URL: %w", err)
		}
	} else {
		opts = &redis.Options{
			Addr: connectionString,
		}
	}

	client := redis.NewClient(opts)
	ctx := context.Background()

	// Test connection
	_, err = client.Ping(ctx).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	store := &RedisStore{
		client:      client,
		ctx:         ctx,
		attackQueue: make(chan types.AttackEvent, 5000), // Buffer for burst attacks
	}

	// Start background worker
	store.wg.Add(1)
	go store.processQueue()

	return store, nil
}

// SaveAttackEventAsync queues an attack event for saving
// Non-blocking, drops event if queue is full to preserve system stability
func (r *RedisStore) SaveAttackEventAsync(event types.AttackEvent) {
	select {
	case r.attackQueue <- event:
	default:
		// Drop event if queue full - metrics are more important than 100% log reliability during crash
	}
}

// SaveAttackEvent saves an attack event directly (blocking)
// Kept for backward compatibility or critical events
func (r *RedisStore) SaveAttackEvent(event types.AttackEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	key := "attacks:history"
	pipe := r.client.Pipeline()
	pipe.LPush(r.ctx, key, data)
	pipe.LTrim(r.ctx, key, 0, 999)
	pipe.Publish(r.ctx, "attacks:live", data)
	_, err = pipe.Exec(r.ctx)
	return err
}

func (r *RedisStore) processQueue() {
	defer r.wg.Done()

	const batchSize = 100
	batch := make([]interface{}, 0, batchSize)
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case event, ok := <-r.attackQueue:
			if !ok {
				// Channel closed, flush remaining
				if len(batch) > 0 {
					r.flushBatch(batch)
				}
				return
			}

			data, err := json.Marshal(event)
			if err == nil {
				batch = append(batch, data)
			}

			if len(batch) >= batchSize {
				r.flushBatch(batch)
				batch = batch[:0]
			}

		case <-ticker.C:
			if len(batch) > 0 {
				r.flushBatch(batch)
				batch = batch[:0]
			}
		}
	}
}

func (r *RedisStore) flushBatch(data []interface{}) {
	key := "attacks:history"

	pipe := r.client.Pipeline()

	// 1. Push all events to list
	pipe.LPush(r.ctx, key, data...)

	// 2. Trim list (once per batch)
	pipe.LTrim(r.ctx, key, 0, 999)

	// 3. Publish latest event (only the most recent one to avoid flooding sub)
	if len(data) > 0 {
		pipe.Publish(r.ctx, "attacks:live", data[len(data)-1])
	}

	_, err := pipe.Exec(r.ctx)
	if err != nil {
		log.Printf("[Redis] Failed to flush batch: %v", err)
	}
}

// GetRecentAttacks retrieves recent attacks
func (r *RedisStore) GetRecentAttacks(limit int64) ([]types.AttackEvent, error) {
	key := "attacks:history"

	val, err := r.client.LRange(r.ctx, key, 0, limit-1).Result()
	if err != nil {
		return nil, err
	}

	return decodeAttackEvents(val), nil
}

func decodeAttackEvents(val []string) []types.AttackEvent {
	attacks := make([]types.AttackEvent, 0, len(val))
	for _, v := range val {
		var event types.AttackEvent
		if err := json.Unmarshal([]byte(v), &event); err != nil {
			log.Printf("Error unmarshaling attack event: %v", err)
			continue
		}
		if event.IP == 0 {
			if ip := utils.ParseIP(event.SourceIP); ip != 0 {
				event.IP = ip
			} else if ip := utils.ParseIP(event.TargetIP); ip != 0 {
				event.IP = ip
			}
		}
		attacks = append(attacks, event)
	}
	return attacks
}

// Close closes the Redis connection
func (r *RedisStore) Close() error {
	close(r.attackQueue)
	r.wg.Wait() // Wait for worker to finish flushing
	return r.client.Close()
}
