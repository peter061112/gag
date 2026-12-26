package proc

import (
	"bytes"
	"sync"

	"github.com/peter061112/gag/pkg/security/redactor"
)

var (
	pemBeginTok   = []byte("-----BEGIN ")
	pemEndTok     = []byte("-----END ")
	pemPrivMarker = append([]byte("PRIVATE "), []byte("KEY-----")...)
)

const maxPEMBufferBytes = 64 * 1024

// liveRedactor performs low-latency line- and PEM-aware streaming credential
// redaction so interactive prompts emit promptly while secrets spanning read
// chunks (including multi-line PEM private keys) are never emitted unredacted.
type liveRedactor struct {
	mu       sync.Mutex
	redactor *redactor.Redactor
	buf      []byte
}

func newLiveRedactor(r *redactor.Redactor) *liveRedactor {
	if r == nil {
		r = redactor.New()
	}
	return &liveRedactor{redactor: r}
}

// Ingest appends chunk and immediately emits redacted complete lines when not
// inside an unclosed multi-line PEM private key block.
func (l *liveRedactor) Ingest(chunk []byte) []byte {
	if len(chunk) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	l.buf = append(l.buf, chunk...)
	return l.drainCompleteLocked()
}

// FlushPartial redacts and emits any pending partial line (such as a PTY prompt
// without trailing newline), unless currently holding an unclosed PEM key block.
func (l *liveRedactor) FlushPartial() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) == 0 {
		return nil
	}
	if idx, pending := pendingPEMStart(l.buf); pending {
		if idx > 0 {
			out, _ := l.redactor.RedactBytes(l.buf[:idx])
			rem := copy(l.buf, l.buf[idx:])
			l.buf = l.buf[:rem]
			return append([]byte(nil), out...)
		}
		if len(l.buf) < maxPEMBufferBytes {
			return nil
		}
	}
	out, _ := l.redactor.RedactBytes(l.buf)
	l.buf = l.buf[:0]
	return append([]byte(nil), out...)
}

// FlushAll unconditionally redacts and emits all remaining buffered bytes at EOF.
func (l *liveRedactor) FlushAll() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) == 0 {
		return nil
	}
	out, _ := l.redactor.RedactBytes(l.buf)
	l.buf = nil
	return append([]byte(nil), out...)
}

func (l *liveRedactor) drainCompleteLocked() []byte {
	var emitted []byte
	for len(l.buf) > 0 {
		if pemIdx, pending := pendingPEMStart(l.buf); pending {
			if pemIdx > 0 {
				out, _ := l.redactor.RedactBytes(l.buf[:pemIdx])
				emitted = append(emitted, out...)
				rem := copy(l.buf, l.buf[pemIdx:])
				l.buf = l.buf[:rem]
				continue
			}
			if len(l.buf) >= maxPEMBufferBytes {
				out, _ := l.redactor.RedactBytes(l.buf)
				emitted = append(emitted, out...)
				l.buf = l.buf[:0]
			}
			return emitted
		}
		nl := bytes.LastIndexByte(l.buf, '\n')
		if nl < 0 {
			// Guard against unbounded single line without newline.
			if len(l.buf) >= 32*1024 {
				out, _ := l.redactor.RedactBytes(l.buf)
				emitted = append(emitted, out...)
				l.buf = l.buf[:0]
			}
			return emitted
		}
		cut := nl + 1
		out, _ := l.redactor.RedactBytes(l.buf[:cut])
		emitted = append(emitted, out...)
		rem := copy(l.buf, l.buf[cut:])
		l.buf = l.buf[:rem]
	}
	return emitted
}

func pendingPEMStart(buf []byte) (int, bool) {
	offset := 0
	for offset < len(buf) {
		rel := bytes.Index(buf[offset:], pemBeginTok)
		if rel < 0 {
			return -1, false
		}
		start := offset + rel
		rest := buf[start:]
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			if len(rest) <= 80 {
				return start, true
			}
			offset = start + len(pemBeginTok)
			continue
		}
		header := rest[:nl]
		if !bytes.Contains(header, pemPrivMarker) {
			offset = start + nl + 1
			continue
		}
		body := rest[nl+1:]
		endRel := bytes.Index(body, pemEndTok)
		if endRel < 0 {
			return start, true
		}
		afterEnd := body[endRel:]
		privRel := bytes.Index(afterEnd, pemPrivMarker)
		if privRel < 0 || privRel > 64 {
			return start, true
		}
		offset = start + nl + 1 + endRel + privRel + len(pemPrivMarker)
	}
	return -1, false
}
