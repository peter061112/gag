package redactor

import (
	"bytes"
	"sync"
	"unicode/utf8"
)

const (
	defaultStreamWindow = 256
	minStreamWindow     = 32
	maxTokenHoldBytes   = 4096
	maxPEMHoldBytes     = 64 * 1024
	maxWriteStepBytes   = 16 * 1024
)

var (
	pemBeginMarker = []byte("-----BEGIN ")
	pemEndMarker   = []byte("-----END ")
	pemPrivKeyWord = append([]byte("PRIVATE "), []byte("KEY-----")...)
)

// StreamRedactor performs bounded O(1)-memory sliding-window credential redaction
// across arbitrarily chunked byte streams (including secrets split across 2, 3,
// or N chunks and multi-line PEM private key blocks).
type StreamRedactor struct {
	mu             sync.Mutex
	redactor       *Redactor
	windowBytes    int
	flushThreshold int
	maxTokenHold   int
	buf            []byte
	hits           int
}

// NewStreamRedactor creates a StreamRedactor backed by r with a bounded
// sliding tail window of at least windowBytes (default 256) and at least
// r.MaxLiteralLen().
func NewStreamRedactor(r *Redactor, windowBytes int) *StreamRedactor {
	if r == nil {
		r = New()
	}
	win := windowBytes
	if win <= 0 {
		win = defaultStreamWindow
	}
	if win < minStreamWindow {
		win = minStreamWindow
	}
	if maxLit := r.MaxLiteralLen(); maxLit > win {
		win = maxLit
	}
	flushThreshold := win * 2
	if flushThreshold < 512 {
		flushThreshold = 512
	}
	maxTokenHold := maxTokenHoldBytes
	if maxTokenHold < flushThreshold*2 {
		maxTokenHold = flushThreshold * 2
	}
	return &StreamRedactor{
		redactor:       r,
		windowBytes:    win,
		flushThreshold: flushThreshold,
		maxTokenHold:   maxTokenHold,
	}
}

// Write ingests chunk and emits any redacted prefix bytes that are guaranteed
// not to participate in a secret spanning future chunks.
func (s *StreamRedactor) Write(chunk []byte) []byte {
	if len(chunk) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Dynamically track any newly registered long literals.
	if maxLit := s.redactor.MaxLiteralLen(); maxLit > s.windowBytes {
		s.windowBytes = maxLit
		if s.flushThreshold < s.windowBytes*2 {
			s.flushThreshold = s.windowBytes * 2
		}
		if s.maxTokenHold < s.flushThreshold*2 {
			s.maxTokenHold = s.flushThreshold * 2
		}
	}

	// Process huge chunks in bounded steps so internal buffer capacity stays O(1).
	var emitted []byte
	for len(chunk) > 0 {
		step := len(chunk)
		if step > maxWriteStepBytes {
			step = maxWriteStepBytes
		}
		s.buf = append(s.buf, chunk[:step]...)
		chunk = chunk[step:]
		if out := s.drainLocked(); len(out) > 0 {
			emitted = append(emitted, out...)
		}
	}
	return emitted
}

// Flush redacts and emits all remaining buffered bytes and resets the stream state.
func (s *StreamRedactor) Flush() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.buf) == 0 {
		return nil
	}
	out, hits := s.redactor.RedactBytes(s.buf)
	s.hits += hits
	result := append([]byte(nil), out...)
	s.buf = nil
	return result
}

// Hits returns the cumulative number of secrets redacted by this stream.
func (s *StreamRedactor) Hits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

// BufferedLen returns the current number of bytes retained in the sliding tail buffer.
func (s *StreamRedactor) BufferedLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buf)
}

func (s *StreamRedactor) drainLocked() []byte {
	var emitted []byte

	for {
		// 1. Check for an in-flight PEM private key block.
		if pemIdx, pending := findPendingPEM(s.buf); pending {
			if pemIdx > 0 {
				emitted = s.emitPrefixLocked(emitted, pemIdx, false)
				continue
			}
			// Guard against pathological unbounded input with BEGIN and no END.
			if len(s.buf) >= maxPEMHoldBytes {
				cut := len(s.buf) - s.windowBytes
				cut = alignUTF8Back(s.buf, cut)
				if cut <= 0 {
					return emitted
				}
				emitted = s.emitPrefixLocked(emitted, cut, false)
				continue
			}
			return emitted
		}

		if len(s.buf) < s.flushThreshold {
			return emitted
		}

		targetCut := len(s.buf) - s.windowBytes
		if targetCut <= 0 {
			return emitted
		}

		cut, clean := s.chooseSafeCutLocked(targetCut)
		if cut <= 0 {
			return emitted
		}
		emitted = s.emitPrefixLocked(emitted, cut, clean)
	}
}

func (s *StreamRedactor) chooseSafeCutLocked(targetCut int) (int, bool) {
	var cut int

	// Prefer a newline boundary before targetCut so single-line secrets, headers,
	// and keyword=value assignments are never sliced in half.
	if nl := bytes.LastIndexByte(s.buf[:targetCut], '\n'); nl >= 0 {
		cut = nl + 1
	} else {
		// Single long line without newlines before targetCut.
		if len(s.buf) < s.maxTokenHold {
			// Wait up to maxTokenHold so long JWTs or headers can finish cleanly.
			return 0, false
		}
		cut = findSafeWhitespaceCut(s.buf, targetCut)
		if cut <= 0 {
			cut = alignUTF8Back(s.buf, targetCut)
		}
	}

	if cut <= 0 {
		return 0, false
	}

	// Never cut across a detected secret span (e.g., a multi-line PEM block or
	// registered literal that starts before cut and finishes after cut).
	if len(s.buf) <= maxPEMHoldBytes {
		spans := s.redactor.findMatches(string(s.buf))
		if len(spans) == 0 {
			return cut, true
		}
		for _, sp := range spans {
			if sp.start < cut && sp.end > cut {
				if sp.start > 0 {
					cut = sp.start
				} else if sp.end < len(s.buf) {
					cut = sp.end
				}
				break
			}
		}
	}

	return cut, false
}

func (s *StreamRedactor) emitPrefixLocked(emitted []byte, cut int, knownClean bool) []byte {
	if knownClean {
		emitted = append(emitted, s.buf[:cut]...)
	} else {
		out, hits := s.redactor.RedactBytes(s.buf[:cut])
		s.hits += hits
		emitted = append(emitted, out...)
	}

	rem := len(s.buf) - cut
	if rem == 0 {
		if cap(s.buf) > s.maxTokenHold*2 {
			s.buf = nil
		} else {
			s.buf = s.buf[:0]
		}
		return emitted
	}

	// Compact remaining tail in place, or reallocate down if capacity spiked
	// (e.g., after a large chunk or PEM block) to preserve strict O(1) memory.
	if cap(s.buf) > s.maxTokenHold*2 && rem <= s.flushThreshold {
		next := make([]byte, rem, s.flushThreshold)
		copy(next, s.buf[cut:])
		s.buf = next
	} else {
		copy(s.buf, s.buf[cut:])
		s.buf = s.buf[:rem]
	}
	return emitted
}

// findPendingPEM scans buf for an unclosed PEM private key header.
// If found, it returns (indexOfBegin, true). Completed PEM blocks and
// non-private-key PEM blocks (e.g. PUBLIC KEY or CERTIFICATE) return (-1, false).
func findPendingPEM(buf []byte) (int, bool) {
	offset := 0
	for offset < len(buf) {
		rel := bytes.Index(buf[offset:], pemBeginMarker)
		if rel < 0 {
			return -1, false
		}
		start := offset + rel
		rest := buf[start:]

		// Check whether the header line is complete.
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			// Header line still streaming; hold if it could still become a private key header.
			if len(rest) <= 80 {
				return start, true
			}
			offset = start + len(pemBeginMarker)
			continue
		}

		headerLine := rest[:nl]
		if !bytes.Contains(headerLine, pemPrivKeyWord) {
			// Not a private key block (e.g., CERTIFICATE).
			offset = start + nl + 1
			continue
		}

		// Search for matching END private key line after the header.
		body := rest[nl+1:]
		endRel := findPEMEndMarker(body)
		if endRel < 0 {
			return start, true
		}
		offset = start + nl + 1 + endRel
	}
	return -1, false
}

func findPEMEndMarker(body []byte) int {
	pos := 0
	for pos < len(body) {
		rel := bytes.Index(body[pos:], pemEndMarker)
		if rel < 0 {
			return -1
		}
		idx := pos + rel
		after := body[idx:]
		privRel := bytes.Index(after, pemPrivKeyWord)
		if privRel >= 0 && privRel < 64 {
			return idx + privRel + len(pemPrivKeyWord)
		}
		pos = idx + len(pemEndMarker)
	}
	return -1
}

func findSafeWhitespaceCut(buf []byte, targetCut int) int {
	minScan := targetCut - maxTokenHoldBytes/2
	if minScan < 0 {
		minScan = 0
	}
	for i := targetCut - 1; i >= minScan; i-- {
		if buf[i] != ' ' && buf[i] != '\t' {
			continue
		}
		// Avoid cutting right after a keyword separator or auth scheme word.
		if i > 0 && (buf[i-1] == '=' || buf[i-1] == ':') {
			continue
		}
		if endsWithAuthScheme(buf[:i]) {
			continue
		}
		return i + 1
	}
	return 0
}

func endsWithAuthScheme(prefix []byte) bool {
	// Trim trailing spaces, then inspect the final word.
	end := len(prefix)
	for end > 0 && (prefix[end-1] == ' ' || prefix[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && isWordChar(prefix[start-1]) {
		start--
	}
	word := bytes.ToLower(prefix[start:end])
	switch string(word) {
	case "bearer", "basic", "token", "apikey", "secret":
		return true
	default:
		return false
	}
}

func alignUTF8Back(buf []byte, pos int) int {
	if pos <= 0 || pos >= len(buf) {
		return pos
	}
	orig := pos
	for pos > 0 && orig-pos < utf8.UTFMax && !utf8.RuneStart(buf[pos]) {
		pos--
	}
	return pos
}
