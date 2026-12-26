package router

import (
	"bytes"
	"context"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/llm"
)

var (
	thinkOpenTag  = []byte("<think>")
	thinkCloseTag = []byte("</think>")
)

// ThinkSegment is one classified text fragment emitted by ThinkTagExtractor.
type ThinkSegment struct {
	IsThinking bool
	Text       string
}

// ThinkTagExtractor is a streaming byte-level state machine that separates inline
// <think>...</think> reasoning sections from assistant content across arbitrary
// chunk boundaries (including 1-byte splits and multi-byte UTF-8 runes).
type ThinkTagExtractor struct {
	inThink bool
	pending []byte
	utf8Buf []byte
}

// NewThinkTagExtractor constructs an empty ThinkTagExtractor in content mode.
func NewThinkTagExtractor() *ThinkTagExtractor {
	return &ThinkTagExtractor{
		pending: make([]byte, 0, len(thinkCloseTag)),
		utf8Buf: make([]byte, 0, utf8.UTFMax),
	}
}

// Feed consumes the next string chunk and returns ordered classified segments.
func (e *ThinkTagExtractor) Feed(chunk string) []ThinkSegment {
	return e.FeedBytes([]byte(chunk))
}

// FeedBytes consumes raw bytes and returns ordered classified segments with valid UTF-8 boundaries.
func (e *ThinkTagExtractor) FeedBytes(chunk []byte) []ThinkSegment {
	if len(chunk) == 0 {
		return nil
	}
	var segs []ThinkSegment
	var curBuf []byte
	curThink := e.inThink

	flushCur := func() {
		if len(curBuf) == 0 {
			return
		}
		text := e.drainValidUTF8(curBuf)
		curBuf = curBuf[:0]
		if text == "" {
			return
		}
		if len(segs) > 0 && segs[len(segs)-1].IsThinking == curThink {
			segs[len(segs)-1].Text += text
		} else {
			segs = append(segs, ThinkSegment{IsThinking: curThink, Text: text})
		}
	}

	for _, b := range chunk {
		target := thinkOpenTag
		if e.inThink {
			target = thinkCloseTag
		}
		e.pending = append(e.pending, b)

		if bytes.Equal(e.pending, target) {
			// Tag completely matched! Flush preceding content and flip state without emitting the tag.
			flushCur()
			if len(e.utf8Buf) > 0 {
				// Flush any incomplete trailing bytes before switching mode.
				text := string(e.utf8Buf)
				e.utf8Buf = e.utf8Buf[:0]
				segs = append(segs, ThinkSegment{IsThinking: curThink, Text: text})
			}
			e.pending = e.pending[:0]
			e.inThink = !e.inThink
			curThink = e.inThink
			continue
		}

		if bytes.HasPrefix(target, e.pending) {
			continue
		}

		// Mismatch: emit earliest byte(s) until remaining pending bytes form a valid prefix of target.
		for len(e.pending) > 0 && !bytes.HasPrefix(target, e.pending) {
			curBuf = append(curBuf, e.pending[0])
			copy(e.pending, e.pending[1:])
			e.pending = e.pending[:len(e.pending)-1]
		}
	}

	flushCur()
	return segs
}

// Flush drains any remaining partial tag prefix or buffered bytes at stream EOF.
func (e *ThinkTagExtractor) Flush() []ThinkSegment {
	if len(e.pending) == 0 && len(e.utf8Buf) == 0 {
		return nil
	}
	var all []byte
	if len(e.utf8Buf) > 0 {
		all = append(all, e.utf8Buf...)
		e.utf8Buf = e.utf8Buf[:0]
	}
	if len(e.pending) > 0 {
		all = append(all, e.pending...)
		e.pending = e.pending[:0]
	}
	if len(all) == 0 {
		return nil
	}
	return []ThinkSegment{{IsThinking: e.inThink, Text: string(all)}}
}

// drainValidUTF8 combines any carried incomplete UTF-8 prefix with raw, emitting all
// complete leading runes and retaining any incomplete trailing multi-byte sequence.
func (e *ThinkTagExtractor) drainValidUTF8(raw []byte) string {
	var buf []byte
	if len(e.utf8Buf) > 0 {
		buf = make([]byte, 0, len(e.utf8Buf)+len(raw))
		buf = append(buf, e.utf8Buf...)
		buf = append(buf, raw...)
		e.utf8Buf = e.utf8Buf[:0]
	} else {
		buf = raw
	}

	// Check trailing 1..3 bytes for an incomplete multi-byte UTF-8 start byte.
	cut := len(buf)
	maxBack := utf8.UTFMax - 1
	if cut < maxBack {
		maxBack = cut
	}
	for back := 1; back <= maxBack; back++ {
		idx := len(buf) - back
		if utf8.RuneStart(buf[idx]) {
			if !utf8.FullRune(buf[idx:]) {
				cut = idx
			}
			break
		}
	}
	if cut < len(buf) {
		e.utf8Buf = append(e.utf8Buf[:0], buf[cut:]...)
	}
	if cut == 0 {
		return ""
	}
	return string(buf[:cut])
}

// WrapStreamWithThinkExtractor wraps an llm.StreamEvent channel so inline
// <think>...</think> blocks inside EventContentDelta are split into EventThinkDelta
// and EventContentDelta cleanly.
func WrapStreamWithThinkExtractor(ctx context.Context, in <-chan llm.StreamEvent) <-chan llm.StreamEvent {
	if ctx == nil {
		ctx = context.Background()
	}
	out := make(chan llm.StreamEvent, 32)
	go func() {
		defer close(out)
		ext := NewThinkTagExtractor()
		send := func(ev llm.StreamEvent) bool {
			select {
			case out <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}
		var lastGW, lastUP string
		flushPending := func() bool {
			for _, seg := range ext.Flush() {
				kind := llm.EventContentDelta
				if seg.IsThinking {
					kind = llm.EventThinkDelta
				}
				if !send(llm.StreamEvent{
					Kind:              kind,
					Delta:             seg.Text,
					GatewayRequestID:  lastGW,
					UpstreamRequestID: lastUP,
				}) {
					return false
				}
			}
			return true
		}

		for ev := range in {
			if ev.GatewayRequestID != "" {
				lastGW = ev.GatewayRequestID
			}
			if ev.UpstreamRequestID != "" {
				lastUP = ev.UpstreamRequestID
			}
			if ev.Kind == llm.EventContentDelta {
				segs := ext.Feed(ev.Delta)
				for _, seg := range segs {
					kind := llm.EventContentDelta
					if seg.IsThinking {
						kind = llm.EventThinkDelta
					}
					nextEv := ev
					nextEv.Kind = kind
					nextEv.Delta = seg.Text
					if !send(nextEv) {
						return
					}
				}
				continue
			}
			if ev.Kind == llm.EventDone || ev.Kind == llm.EventError {
				if !flushPending() {
					return
				}
			}
			if !send(ev) {
				return
			}
		}
		_ = flushPending()
	}()
	return out
}
