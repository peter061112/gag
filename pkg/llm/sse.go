package llm

import (
	"bufio"
	"context"
	"io"
	"strings"
	"time"
)

// sseEvent represents one Server-Sent Events frame delimited by a blank line.
type sseEvent struct {
	Event string
	Data  string
}

// sseReader reads arbitrary-length SSE frames using bufio.Reader (avoiding
// bufio.Scanner's 64 KiB token ceiling).
type sseReader struct {
	br *bufio.Reader
}

func newSSEReader(r io.Reader) *sseReader {
	return &sseReader{br: bufio.NewReaderSize(r, 32*1024)}
}

func (s *sseReader) Next() (sseEvent, error) {
	var ev sseEvent
	var dataLines []string
	hasEvent := false

	for {
		line, err := s.br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if hasEvent || len(dataLines) > 0 {
					ev.Data = strings.Join(dataLines, "\n")
					return ev, nil
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				// SSE comment / heartbeat frame.
				continue
			}
			field, value, found := strings.Cut(line, ":")
			if !found {
				field = line
				value = ""
			} else if strings.HasPrefix(value, " ") {
				value = value[1:]
			}
			switch field {
			case "event":
				ev.Event = strings.TrimSpace(value)
				hasEvent = true
			case "data":
				dataLines = append(dataLines, value)
			}
		}
		if err != nil {
			if err == io.EOF && (hasEvent || len(dataLines) > 0) {
				ev.Data = strings.Join(dataLines, "\n")
				return ev, nil
			}
			return sseEvent{}, err
		}
	}
}

// idleResetReader invokes onBytes after every non-empty Read to reset the idle watchdog timer.
type idleResetReader struct {
	r       io.Reader
	onBytes func()
}

func (ir *idleResetReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 && ir.onBytes != nil {
		ir.onBytes()
	}
	return n, err
}

// computeBackoff computes bounded exponential backoff with deterministic/jittered scaling,
// preferring upstream Retry-After when present.
func computeBackoff(attempt int, retryAfter, initial, maxBackoff time.Duration, randFloat func() float64) time.Duration {
	const maxRetryAfterCap = 60 * time.Second
	if retryAfter > 0 {
		if retryAfter > maxRetryAfterCap {
			return maxRetryAfterCap
		}
		return retryAfter
	}
	if initial <= 0 {
		initial = 200 * time.Millisecond
	}
	if maxBackoff <= 0 {
		maxBackoff = 10 * time.Second
	}
	d := initial
	for i := 0; i < attempt; i++ {
		if d >= maxBackoff/2 {
			d = maxBackoff
			break
		}
		d *= 2
	}
	if d > maxBackoff {
		d = maxBackoff
	}
	// Apply +-20% jitter so retries do not thundering-herd.
	if randFloat != nil {
		factor := 0.8 + 0.4*randFloat()
		d = time.Duration(float64(d) * factor)
	}
	return d
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// mergeBodyOverrides merges overlay keys into dst map (mutating dst).
func mergeBodyOverrides(dst map[string]any, overrides map[string]any) {
	for k, v := range overrides {
		if subOver, ok := v.(map[string]any); ok {
			if subDst, ok2 := dst[k].(map[string]any); ok2 {
				mergeBodyOverrides(subDst, subOver)
				continue
			}
		}
		dst[k] = cloneAnyValue(v)
	}
}
