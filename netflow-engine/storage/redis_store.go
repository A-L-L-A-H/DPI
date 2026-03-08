package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"netflow-engine/internal/types"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisStore handles Redis operations
type RedisStore struct {
	client *redis.Client
	ctx    context.Context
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

	return &RedisStore{
		client: client,
		ctx:    ctx,
	}, nil
}

// SaveAttackEvent saves an attack event to Redis
func (r *RedisStore) SaveAttackEvent(event types.AttackEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	// Use a list to store attacks, or a sorted set by timestamp
	key := "attacks:history"
	
	// Push to list
	if err := r.client.LPush(r.ctx, key, data).Err(); err != nil {
		return err
	}
	
	// Trim list to keep only last 1000 attacks
	r.client.LTrim(r.ctx, key, 0, 999)

	// Also publish to a channel for real-time subscribers
	r.client.Publish(r.ctx, "attacks:live", data)

	return nil
}

// GetRecentAttacks retrieves recent attacks
func (r *RedisStore) GetRecentAttacks(limit int64) ([]types.AttackEvent, error) {
	key := "attacks:history"
	
	val, err := r.client.LRange(r.ctx, key, 0, limit-1).Result()
	if err != nil {
		return nil, err
	}

	var attacks []types.AttackEvent
	for _, v := range val {
		var event types.AttackEvent
		if err := json.Unmarshal([]byte(v), &event); err != nil {
			log.Printf("Error unmarshaling attack event: %v", err)
			continue
		}
		attacks = append(attacks, event)
	}

	return attacks, nil
}

// Close closes the Redis connection
func (r *RedisStore) Close() error {
	return r.client.Close()
}
