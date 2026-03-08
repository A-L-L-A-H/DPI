package internal

import (
	"log"
	"runtime/debug"
	"sync"
)

// WorkerFunc is the function signature for a worker task
type WorkerFunc func()

// StartWorkerPool starts a pool of workers executing the given function
// with built-in panic recovery to prevent server crashes
func StartWorkerPool(numWorkers int, workerFunc WorkerFunc, wg *sync.WaitGroup) {
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			
			// Panic Recovery
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[WORKER PANIC] Recovered from panic in worker: %v\nStack: %s", r, string(debug.Stack()))
					// In a real robust system, we might restart the worker here
					// But for now, just logging prevents the whole app from crashing
				}
			}()

			workerFunc()
		}()
	}
}
