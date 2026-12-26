package stream

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

// TestHardeningM4ConcurrentPublishAndCloseStress exercises concurrent Publish with
// async ArtifactRecomputer and Broker.Close() under -race to verify zero WaitGroup
// Add/Wait reuse panics or data races.
func TestHardeningM4ConcurrentPublishAndCloseStress(t *testing.T) {
	ctx := context.Background()
	for iter := 0; iter < 40; iter++ {
		b := NewBroker(Config{
			SessionID: fmt.Sprintf("sess-%d", iter),
			RunID:     fmt.Sprintf("run-%d", iter),
			ArtifactRecomputer: func(_ context.Context, _ string, up *events.ArtifactsUpdate) (*events.ArtifactsUpdate, error) {
				time.Sleep(time.Millisecond)
				return up, nil
			},
		})

		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := 0; g < 6; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				for j := 0; j < 5; j++ {
					_, _ = b.Publish(ctx, events.EventStepUpdate, events.StepUpdatePayload{
						StepID: fmt.Sprintf("step-%d-%d", id, j),
						ArtifactsUpdate: &events.ArtifactsUpdate{
							Added: []events.ArtifactUpsertPayload{{ID: fmt.Sprintf("art-%d-%d", id, j), Title: "x"}},
						},
					})
				}
			}(g)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = b.Close()
		}()

		close(start)
		wg.Wait()
		_ = b.Close()
	}
}
