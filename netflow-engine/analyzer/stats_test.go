package analyzer

import (
	"netflow-engine/internal/types"
	"sync"
	"testing"
)

func TestProcessFlowConcurrentSameSrcIP(t *testing.T) {
	a := NewAnalyzer()
	var wg sync.WaitGroup
	const workers = 16
	const iters = 200

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				a.ProcessFlow(types.FlowRecord{
					SrcIP:     0x0a000001,
					DstIP:     uint32(0x0a000100 + id),
					SrcPort:   12345,
					DstPort:   53,
					Protocol:  17,
					Packets:   10,
					Bytes:     640,
					Timestamp: int64(1700000000 + i),
				})
				_, _ = a.GetSourceStat(0x0a000001)
				_ = a.GetTopDestinations(8)
			}
		}(w)
	}
	wg.Wait()

	st, ok := a.GetSourceStat(0x0a000001)
	if !ok {
		t.Fatal("expected source stat for 10.0.0.1")
	}
	if st.Flows != workers*iters {
		t.Fatalf("expected %d flows, got %d", workers*iters, st.Flows)
	}
}
