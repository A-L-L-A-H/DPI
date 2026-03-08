package internal

import (
	"sync"
)

// WorkerFunc is the function signature for a worker task
type WorkerFunc func()

// StartWorkerPool starts a pool of workers executing the given function
func StartWorkerPool(numWorkers int, workerFunc WorkerFunc, wg *sync.WaitGroup) {
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			workerFunc()
		}()
	}
}
