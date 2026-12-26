package assist_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/assist"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

func synthAssistSecret() string {
	return "sk-proj-" + "SynthAssist" + "0123456789" + "AbCdEfGh"
}

// --- Mock LLM Provider capturing exact wire requests ---

type mockLLMProvider struct {
	mu       sync.Mutex
	requests []llm.Request
	handler  func(ctx context.Context, req llm.Request) (string, error)
}

func (p *mockLLMProvider) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	fn := p.handler
	p.mu.Unlock()

	if fn == nil {
		return nil, errors.New("mock llm handler not set")
	}
	text, err := fn(ctx, req)
	if err != nil {
		return nil, err
	}
	ch := make(chan llm.StreamEvent, 3)
	ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: text}
	ch <- llm.StreamEvent{
		Kind: llm.EventUsage,
		Usage: &llm.CanonicalUsage{
			InputTokens:     50,
			OutputTokens:    20,
			CacheReadTokens: 40,
			TotalTokens:     70,
			CacheKnown:      true,
		},
	}
	ch <- llm.StreamEvent{Kind: llm.EventDone, StopReason: llm.StopReasonEndTurn}
	close(ch)
	return ch, nil
}

func (p *mockLLMProvider) CountTokens(_ context.Context, _ llm.Request) (int64, error) {
	return 50, nil
}

func (p *mockLLMProvider) ListModels(_ context.Context) ([]llm.ModelInfo, error) {
	return nil, nil
}

func (p *mockLLMProvider) Embed(_ context.Context, _ llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return nil, errors.New("not implemented")
}

func (p *mockLLMProvider) Captured() []llm.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]llm.Request, len(p.requests))
	copy(out, p.requests)
	return out
}

// --- Synthetic Binary Audio Builders ---

func buildWAV(sampleRate uint32, channels, bitsPerSample uint16, durationSec float64, actualDataBytes int) []byte {
	byteRate := sampleRate * uint32(channels) * uint32(bitsPerSample/8)
	declaredData := uint32(float64(byteRate) * durationSec)
	if actualDataBytes <= 0 {
		actualDataBytes = 32
	}
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(36+actualDataBytes))
	buf.WriteString("WAVE")
	buf.WriteString("fmt ")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(16))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // PCM
	_ = binary.Write(&buf, binary.LittleEndian, channels)
	_ = binary.Write(&buf, binary.LittleEndian, sampleRate)
	_ = binary.Write(&buf, binary.LittleEndian, byteRate)
	_ = binary.Write(&buf, binary.LittleEndian, channels*(bitsPerSample/8))
	_ = binary.Write(&buf, binary.LittleEndian, bitsPerSample)
	buf.WriteString("data")
	_ = binary.Write(&buf, binary.LittleEndian, declaredData)
	buf.Write(make([]byte, actualDataBytes))
	return buf.Bytes()
}

func buildOggOpus(channels byte, preSkip uint16, durationSec float64) []byte {
	var opusHead bytes.Buffer
	opusHead.WriteString("OpusHead")
	opusHead.WriteByte(1) // version
	opusHead.WriteByte(channels)
	_ = binary.Write(&opusHead, binary.LittleEndian, preSkip)
	_ = binary.Write(&opusHead, binary.LittleEndian, uint32(48000))
	_ = binary.Write(&opusHead, binary.LittleEndian, uint16(0)) // gain
	opusHead.WriteByte(0)                                       // mapping family

	var buf bytes.Buffer
	writeOggPage := func(granule uint64, body []byte) {
		buf.WriteString("OggS")
		buf.WriteByte(0) // version
		buf.WriteByte(0) // header type
		_ = binary.Write(&buf, binary.LittleEndian, granule)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1)) // serial
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // page seq
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // crc
		buf.WriteByte(1)                                       // 1 segment
		buf.WriteByte(byte(len(body)))
		buf.Write(body)
	}

	writeOggPage(0, opusHead.Bytes())
	granule := uint64(preSkip) + uint64(durationSec*48000.0)
	writeOggPage(granule, []byte{0xf8, 0xff, 0xfe, 0x01})
	return buf.Bytes()
}

func buildFLAC(sampleRate uint32, durationSec float64) []byte {
	var buf bytes.Buffer
	buf.WriteString("fLaC")
	buf.WriteByte(0x80) // last metadata block, type 0 (STREAMINFO)
	buf.Write([]byte{0x00, 0x00, 34})
	si := make([]byte, 34)
	totalSamples := uint64(float64(sampleRate) * durationSec)
	// Pack 20-bit sampleRate, 3-bit channels-1 (0 -> 1ch), 5-bit bps-1 (15 -> 16bit), 36-bit totalSamples.
	si[10] = byte(sampleRate >> 12)
	si[11] = byte(sampleRate >> 4)
	si[12] = byte((sampleRate&0x0f)<<4) | byte(0<<1) | byte((15>>4)&0x01)
	si[13] = byte((15&0x0f)<<4) | byte((totalSamples>>32)&0x0f)
	si[14] = byte(totalSamples >> 24)
	si[15] = byte(totalSamples >> 16)
	si[16] = byte(totalSamples >> 8)
	si[17] = byte(totalSamples)
	buf.Write(si)
	return buf.Bytes()
}

func buildWebM() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x82, 0x84})
	buf.WriteString("webm")
	buf.Write([]byte{0x42, 0x87, 0x81, 0x04})
	return buf.Bytes()
}

func buildMP3WithID3() []byte {
	var buf bytes.Buffer
	buf.WriteString("ID3")
	buf.Write([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) // ID3v2.3, size 0
	// MPEG1 Layer3, 128kbps, 44.1kHz valid frame header
	buf.Write([]byte{0xff, 0xfb, 0x90, 0x64, 0x00, 0x00, 0x00, 0x00})
	return buf.Bytes()
}

// --- Mock ASR Provider ---

type mockASR struct {
	name string
	fn   func(ctx context.Context, audio assist.VerifiedAudio) (assist.TranscriptResult, error)
}

func (m *mockASR) Name() string { return m.name }
func (m *mockASR) Transcribe(ctx context.Context, audio assist.VerifiedAudio) (assist.TranscriptResult, error) {
	return m.fn(ctx, audio)
}

// TC-GAG-ASSIST-001 (G-01): FastCompleter role routing (fast + title with fallback to fast), EffortNone, byte-frozen System prefix, LRU/TTL cache, and zero main-session lease contention.
func TestFastCompleterRoleEffortPrefixStabilityAndLeaseIsolation(t *testing.T) {
	// 1. Saturate main session RunCoordinator 100% for user "tenant-a:alice".
	coord := spi.NewMemCoordinator()
	_, err := coord.AcquireLease(context.Background(), spi.LeaseRequest{
		OwnerID:   "tenant-a:alice",
		SessionID: "main-sess-1",
		RunID:     "run-1",
		NodeID:    "node-1",
		Limits:    spi.LeaseLimits{MaxUserConcurrent: 1},
	})
	if err != nil {
		t.Fatalf("saturate main lease: %v", err)
	}
	if _, err := coord.AcquireLease(context.Background(), spi.LeaseRequest{
		OwnerID:   "tenant-a:alice",
		SessionID: "main-sess-2",
		RunID:     "run-2",
		NodeID:    "node-1",
		Limits:    spi.LeaseLimits{MaxUserConcurrent: 1},
	}); !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected main lease pool saturated with ErrQuotaExceeded, got %v", err)
	}

	fastProv := &mockLLMProvider{
		handler: func(_ context.Context, req llm.Request) (string, error) {
			return "fast-ok:" + req.Model, nil
		},
	}
	titleProv := &mockLLMProvider{
		handler: func(_ context.Context, req llm.Request) (string, error) {
			return "title-ok:" + req.Model, nil
		},
	}

	// Pool WITH dedicated models.roles.title.
	poolWithTitle := router.NewRolePool(router.RolePoolConfig{
		ForceInherit: true, // FastCompleter + RolePool must NEVER be hijacked by force_inherit
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast:  {Model: "mini-fast-v1", Provider: fastProv, Effort: spi.EffortHigh}, // verify FastCompleter STILL forces EffortNone!
			router.RoleTitle: {Model: "micro-title-v1", Provider: titleProv, Effort: spi.EffortNone},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{
		RolePool: poolWithTitle,
	})

	ctx := spi.ContextWithPrincipal(context.Background(), spi.Principal{
		Subject:  "alice",
		TenantID: "tenant-a",
	})

	const frozenPrefix = "BYTE-FROZEN-SYSTEM-PREFIX-V1"
	wantSHA := sha256.Sum256([]byte(frozenPrefix))
	wantSHAHex := hex.EncodeToString(wantSHA[:])

	// Two calls with different dynamic User suffixes -> identical System prefix bytes & SHA-256, zero main lease contention!
	r1, err := fc.Complete(ctx, assist.FastRequest{
		Task:         "voice_correct",
		Role:         router.RoleFast,
		SystemPrefix: frozenPrefix,
		UserSuffix:   "dynamic suffix A",
	})
	if err != nil {
		t.Fatalf("Complete #1: %v", err)
	}
	r2, err := fc.Complete(ctx, assist.FastRequest{
		Task:         "voice_correct",
		Role:         router.RoleFast,
		SystemPrefix: frozenPrefix,
		UserSuffix:   "dynamic suffix B",
	})
	if err != nil {
		t.Fatalf("Complete #2: %v", err)
	}
	if r1.Model != "mini-fast-v1" || r1.Effort != spi.EffortNone || r1.PrefixSHA256 != wantSHAHex || r2.PrefixSHA256 != wantSHAHex {
		t.Fatalf("unexpected fast results: r1=%+v r2=%+v", r1, r2)
	}

	// Same key -> hits LRU/TTL cache without extra upstream call.
	r1Cached, err := fc.Complete(ctx, assist.FastRequest{
		Task:         "voice_correct",
		Role:         router.RoleFast,
		SystemPrefix: frozenPrefix,
		UserSuffix:   "dynamic suffix A",
	})
	if err != nil || !r1Cached.FromCache || r1Cached.Text != r1.Text {
		t.Fatalf("expected cache hit, got %+v err=%v", r1Cached, err)
	}

	capturedFast := fastProv.Captured()
	if len(capturedFast) != 2 {
		t.Fatalf("fastProv calls = %d, want 2", len(capturedFast))
	}
	if capturedFast[0].Effort != spi.EffortNone || capturedFast[1].Effort != spi.EffortNone {
		t.Fatalf("fastProv Effort not forced to EffortNone: %q / %q", capturedFast[0].Effort, capturedFast[1].Effort)
	}
	if capturedFast[0].SystemBlocks[0].Text != capturedFast[1].SystemBlocks[0].Text {
		t.Fatalf("System prefix drifted across calls")
	}

	// Title role routes to models.roles.title when configured.
	rt, err := fc.Complete(ctx, assist.FastRequest{
		Task:         "title_taxonomy",
		Role:         router.RoleTitle,
		SystemPrefix: "TITLE-PREFIX",
		UserSuffix:   "hello world",
	})
	if err != nil || rt.Model != "micro-title-v1" || rt.Effort != spi.EffortNone {
		t.Fatalf("title role = (%+v, %v), want micro-title-v1", rt, err)
	}

	// Pool WITHOUT models.roles.title -> RoleTitle falls back seamlessly to models.roles.fast!
	poolFallback := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "mini-fast-fallback", Provider: fastProv, Effort: spi.EffortNone},
		},
	})
	fcFallback := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: poolFallback})
	rtFB, err := fcFallback.Complete(ctx, assist.FastRequest{
		Task:         "title_taxonomy",
		Role:         router.RoleTitle,
		SystemPrefix: "TITLE-PREFIX",
		UserSuffix:   "hello fallback",
	})
	if err != nil || rtFB.Model != "mini-fast-fallback" || rtFB.Effort != spi.EffortNone {
		t.Fatalf("title fallback = (%+v, %v), want mini-fast-fallback", rtFB, err)
	}

	// Confirm main session RunCoordinator active count is unchanged (zero lease contention).
	if coord.ActiveCount("tenant-a:alice") != 1 {
		t.Fatalf("main coordinator active leases changed: %d", coord.ActiveCount("tenant-a:alice"))
	}
}

// TC-GAG-ASSIST-002 (G-02): /v1/assist/voice/{status,transcribe,correct} tri-state pipeline, WAV/Opus/FLAC/WebM/MP3 magic, partial/final, wizard_schema, 90s/128 cache.
func TestVoiceStatusTranscribeAndCorrectTriStatePipeline(t *testing.T) {
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// First check unconfigured ASR returns available: false gracefully.
	unconfVoice := assist.NewVoiceService(assist.VoiceServiceConfig{})
	unconfMux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Voice: unconfVoice}).RegisterRoutes(unconfMux)
	stRec := httptest.NewRecorder()
	unconfMux.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/v1/assist/voice/status", nil))
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"available":false`) {
		t.Fatalf("unconfigured status = %d %s", stRec.Code, stRec.Body.String())
	}

	// Configured VoiceService + FastCompleter.
	var llmCalls atomic.Int32
	fastProv := &mockLLMProvider{
		handler: func(_ context.Context, req llm.Request) (string, error) {
			llmCalls.Add(1)
			return `{"corrected_text":"Check Kubernetes pod CrashLoopBackOff","polished_prompt":"Diagnose the Kubernetes pod CrashLoopBackOff in namespace default","notes":["fixed k8s spelling"],"extracted_fields":{"resource":"pod","issue":"CrashLoopBackOff"}}`, nil
		},
	}
	pool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "fast-voice-v1", Provider: fastProv},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: pool, Clock: clock})
	voiceSvc := assist.NewVoiceService(assist.VoiceServiceConfig{
		ASR: &mockASR{
			name: "whisper-local",
			fn: func(_ context.Context, audio assist.VerifiedAudio) (assist.TranscriptResult, error) {
				return assist.TranscriptResult{
					Text:       fmt.Sprintf("check kube netes pod crash loop (%s)", audio.Format),
					Language:   "en",
					Confidence: 0.96,
				}, nil
			},
		},
		Completer: fc,
		Glossary:  []string{"Kubernetes", "CrashLoopBackOff", "BuildKit"},
		Clock:     clock,
	})

	mux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Voice: voiceSvc}).RegisterRoutes(mux)

	// 1. GET /v1/assist/voice/status + security headers check.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/assist/voice/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("voice status = %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	var st assist.VoiceStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.Available || st.MaxBytes != assist.MaxAudioBytes || st.MaxDurationSec != 120 || st.MaxConcurrency != 16 || st.AvailableSlots != 16 || !st.CorrectionEnabled {
		t.Fatalf("unexpected voice status: %+v", st)
	}

	// 2. POST /v1/assist/voice/transcribe with WAV (8k, 16k, 48kHz), Ogg Opus, FLAC, WebM, MP3 (ignoring lying Content-Type).
	audioCases := []struct {
		name   string
		data   []byte
		format assist.AudioFormat
	}{
		{"wav-8k", buildWAV(8000, 1, 16, 2.5, 64), assist.AudioFormatWAV},
		{"wav-16k", buildWAV(16000, 1, 16, 4.0, 64), assist.AudioFormatWAV},
		{"wav-48k", buildWAV(48000, 2, 16, 1.5, 64), assist.AudioFormatWAV},
		{"ogg-opus", buildOggOpus(1, 312, 3.2), assist.AudioFormatOggOpus},
		{"flac", buildFLAC(16000, 2.0), assist.AudioFormatFLAC},
		{"webm", buildWebM(), assist.AudioFormatWebM},
		{"mp3", buildMP3WithID3(), assist.AudioFormatMP3},
	}
	for _, tc := range audioCases {
		req := httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(tc.data))
		req.Header.Set("Content-Type", "text/plain") // intentionally untrusted MIME
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("transcribe %s status = %d body=%s", tc.name, r.Code, r.Body.String())
		}
		var tr assist.VoiceTranscribeResponse
		if err := json.Unmarshal(r.Body.Bytes(), &tr); err != nil || tr.Format != tc.format || !strings.Contains(tr.Text, string(tc.format)) {
			t.Fatalf("transcribe %s resp = (%+v, %v)", tc.name, tr, err)
		}
	}

	// Also verify multipart/form-data upload path.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	part, _ := mw.CreateFormFile("audio", "clip.bin")
	_, _ = part.Write(buildWAV(16000, 1, 16, 1.0, 32))
	_ = mw.Close()
	mpReq := httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", &mpBuf)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	mpRec := httptest.NewRecorder()
	mux.ServeHTTP(mpRec, mpReq)
	if mpRec.Code != http.StatusOK {
		t.Fatalf("multipart transcribe status = %d body=%s", mpRec.Code, mpRec.Body.String())
	}

	// 3. POST /v1/assist/voice/correct with partial + final + recent_turns + wizard_schema + 90s cache.
	correctReq := assist.VoiceCorrectRequest{
		Mode:         "final",
		OriginalText: "check kube netes pod crash loop",
		CurrentPath:  "/clusters/prod/pods",
		RecentTurns: []assist.VoiceCorrectTurn{
			{Role: "user", Content: "list failing pods"},
			{Role: "assistant", Content: "pod api-0 is restarting"},
			{Role: "user", Content: "inspect events"},
		},
		WizardSchema: json.RawMessage(`{"type":"object","properties":{"resource":{"type":"string"},"issue":{"type":"string"}}}`),
	}
	body, _ := json.Marshal(correctReq)

	cRec1 := httptest.NewRecorder()
	mux.ServeHTTP(cRec1, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", bytes.NewReader(body)))
	if cRec1.Code != http.StatusOK {
		t.Fatalf("correct #1 status = %d body=%s", cRec1.Code, cRec1.Body.String())
	}
	var cr1 assist.VoiceCorrectResponse
	_ = json.Unmarshal(cRec1.Body.Bytes(), &cr1)
	if cr1.Source != "llm" || !cr1.Corrected || cr1.Fallback || cr1.CorrectedText == "" || cr1.PolishedPrompt == "" || len(cr1.Notes) != 1 || cr1.ExtractedFields["resource"] != "pod" {
		t.Fatalf("unexpected correct #1: %+v", cr1)
	}

	// Repeat within 90s TTL -> cache hit!
	cRec2 := httptest.NewRecorder()
	mux.ServeHTTP(cRec2, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", bytes.NewReader(body)))
	var cr2 assist.VoiceCorrectResponse
	_ = json.Unmarshal(cRec2.Body.Bytes(), &cr2)
	if cr2.Source != "cache" || llmCalls.Load() != 1 {
		t.Fatalf("expected cache hit on 2nd call: cr2=%+v llmCalls=%d", cr2, llmCalls.Load())
	}

	// Mode="partial" call -> identical System prefix SHA-256!
	partialBody := []byte(`{"mode":"partial","original_text":"check kube"}`)
	cRec3 := httptest.NewRecorder()
	mux.ServeHTTP(cRec3, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", bytes.NewReader(partialBody)))
	var cr3 assist.VoiceCorrectResponse
	_ = json.Unmarshal(cRec3.Body.Bytes(), &cr3)
	if cRec3.Code != http.StatusOK || cr3.PrefixSHA256 != cr1.PrefixSHA256 {
		t.Fatalf("partial correct failed or prefix drifted: %+v", cr3)
	}
}

// TC-GAG-ASSIST-003 (G-03): Invalid magic/8-bit/96kHz (400), >8MiB & >120s (413), >16 concurrency (429 + Retry-After), SENSITIVE_TEXT block (400, zero plaintext).
func TestVoiceTranscribeMagicLimitsRateLimitAndSensitiveBlock(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{}, 20)
	var returnSecret atomic.Bool

	voiceSvc := assist.NewVoiceService(assist.VoiceServiceConfig{
		ASR: &mockASR{
			name: "mock-asr",
			fn: func(_ context.Context, _ assist.VerifiedAudio) (assist.TranscriptResult, error) {
				if returnSecret.Load() {
					return assist.TranscriptResult{Text: "my production api key is " + synthAssistSecret()}, nil
				}
				select {
				case started <- struct{}{}:
				default:
				}
				<-gate
				return assist.TranscriptResult{Text: "hello clean audio"}, nil
			},
		},
		Redactor: redactor.New(),
	})

	mux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Voice: voiceSvc}).RegisterRoutes(mux)

	// 1. Invalid magic / 8-bit WAV / 96kHz WAV / corrupt Ogg -> HTTP 400.
	badInputs := []struct {
		name string
		data []byte
	}{
		{"forged-text", []byte("RIFFfakeNOTaudio")},
		{"random-bytes", []byte("hello world not audio")},
		{"wav-8bit", buildWAV(16000, 1, 8, 1.0, 32)},
		{"wav-96khz", buildWAV(96000, 1, 16, 1.0, 32)},
		{"ogg-no-opus", []byte("OggS\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x04test")},
		{"flac-short", []byte("fLaC1234")},
		{"webm-bad-doctype", []byte{0x1a, 0x45, 0xdf, 0xa3, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}},
		{"mp3-id3-only", []byte("ID3\x03\x00\x00\x00\x00\x00\x00")},
	}
	for _, tc := range badInputs {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(tc.data)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad audio %s status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. Payload > 8 MiB (8.1 MiB) and valid WAV > 120s (121s) -> HTTP 413.
	over8MiB := make([]byte, int(assist.MaxAudioBytes)+100*1024)
	copy(over8MiB, buildWAV(16000, 1, 16, 1.0, 32))
	recSize := httptest.NewRecorder()
	mux.ServeHTTP(recSize, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(over8MiB)))
	if recSize.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("8.1 MiB status = %d, want 413", recSize.Code)
	}

	over120s := buildWAV(16000, 1, 16, 121.0, 64)
	recDur := httptest.NewRecorder()
	mux.ServeHTTP(recDur, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(over120s)))
	if recDur.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("121s WAV status = %d, want 413 (body=%s)", recDur.Code, recDur.Body.String())
	}

	// 3. Concurrency 20 > default semaphore 16 -> 16 pass, 4 get 429 + Retry-After!
	validClip := buildWAV(16000, 1, 16, 1.0, 32)
	var wg sync.WaitGroup
	var okCount, rateLimitedCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			mux.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(validClip)))
			if r.Code == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}
	// Wait until all 16 slots are occupied.
	for i := 0; i < 16; i++ {
		<-started
	}
	// Fire 4 overflow requests -> MUST all return 429 with Retry-After!
	for i := 0; i < 4; i++ {
		r := httptest.NewRecorder()
		mux.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(validClip)))
		if r.Code != http.StatusTooManyRequests {
			t.Fatalf("overflow req %d status = %d, want 429", i, r.Code)
		}
		if r.Header().Get("Retry-After") == "" {
			t.Fatalf("overflow req %d missing Retry-After header", i)
		}
		rateLimitedCount.Add(1)
	}
	close(gate)
	wg.Wait()
	if okCount.Load() != 16 || rateLimitedCount.Load() != 4 {
		t.Fatalf("concurrency counts ok=%d 429=%d, want 16/4", okCount.Load(), rateLimitedCount.Load())
	}
	if voiceSvc.ActiveJobs() != 0 {
		t.Fatalf("ActiveJobs = %d, want 0", voiceSvc.ActiveJobs())
	}

	// 4. SENSITIVE_TEXT redactor block on ASR output AND on /voice/correct input (zero plaintext leaked!).
	returnSecret.Store(true)
	secRec := httptest.NewRecorder()
	mux.ServeHTTP(secRec, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(validClip)))
	if secRec.Code != http.StatusBadRequest || !strings.Contains(secRec.Body.String(), assist.ErrCodeSensitiveText) {
		t.Fatalf("sensitive ASR output status = %d body=%s, want 400 SENSITIVE_TEXT", secRec.Code, secRec.Body.String())
	}
	if strings.Contains(secRec.Body.String(), synthAssistSecret()) {
		t.Fatal("plaintext secret leaked in SENSITIVE_TEXT error response!")
	}

	// /voice/correct input containing secret is ALSO blocked BEFORE reaching LLM!
	corrBody := fmt.Sprintf(`{"mode":"final","original_text":"use key %s to deploy"}`, synthAssistSecret())
	corrRec := httptest.NewRecorder()
	mux.ServeHTTP(corrRec, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", strings.NewReader(corrBody)))
	if corrRec.Code != http.StatusBadRequest || !strings.Contains(corrRec.Body.String(), assist.ErrCodeSensitiveText) {
		t.Fatalf("sensitive correct input status = %d body=%s, want 400 SENSITIVE_TEXT", corrRec.Code, corrRec.Body.String())
	}
}

// TC-GAG-ASSIST-004 (G-04): 14s zero-transcript-loss fallback on timeout & 500, and ZERO failure caching.
func TestVoiceCorrectTimeoutFallbackAndNoFailureCache(t *testing.T) {
	if assist.DefaultVoiceCorrectTimeout != 14*time.Second {
		t.Fatalf("DefaultVoiceCorrectTimeout = %v, want 14s", assist.DefaultVoiceCorrectTimeout)
	}

	var mode atomic.Int32 // 0=timeout, 1=500, 2=healthy
	var calls atomic.Int32
	fastProv := &mockLLMProvider{
		handler: func(ctx context.Context, _ llm.Request) (string, error) {
			calls.Add(1)
			switch mode.Load() {
			case 0:
				select {
				case <-time.After(200 * time.Millisecond):
					return `{"corrected_text":"too late"}`, nil
				case <-ctx.Done():
					return "", ctx.Err()
				}
			case 1:
				return "", &llm.UpstreamError{StatusCode: 500, Provider: "mock", Message: "internal error"}
			default:
				return `{"corrected_text":"Deploy service cleanly","polished_prompt":"Deploy the service cleanly with canary checks"}`, nil
			}
		},
	}

	pool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "fast-v1", Provider: fastProv},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: pool})
	voiceSvc := assist.NewVoiceService(assist.VoiceServiceConfig{
		Completer:      fc,
		CorrectTimeout: 35 * time.Millisecond, // scaled timeout for fast deterministic test (< 5s)
	})
	mux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Voice: voiceSvc}).RegisterRoutes(mux)

	origText := "deploy servise cleanly without dropping my words"
	reqJSON := fmt.Sprintf(`{"mode":"final","original_text":%q}`, origText)

	// 1. Timeout -> HTTP 200, source="fallback", corrected=false, fallback=true, zero transcript loss, NOT cached!
	mode.Store(0)
	r1 := httptest.NewRecorder()
	mux.ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", strings.NewReader(reqJSON)))
	var resp1 assist.VoiceCorrectResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &resp1)
	if r1.Code != http.StatusOK || resp1.Source != "fallback" || resp1.Corrected || !resp1.Fallback ||
		resp1.CorrectedText != origText || resp1.PolishedPrompt != origText {
		t.Fatalf("timeout fallback failed: code=%d resp=%+v", r1.Code, resp1)
	}
	if voiceSvc.CorrectCacheLen() != 0 {
		t.Fatalf("timeout fallback polluted cache: len=%d", voiceSvc.CorrectCacheLen())
	}

	// 2. Upstream 500 -> HTTP 200 fallback, zero transcript loss, NOT cached!
	mode.Store(1)
	r2 := httptest.NewRecorder()
	mux.ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", strings.NewReader(reqJSON)))
	var resp2 assist.VoiceCorrectResponse
	_ = json.Unmarshal(r2.Body.Bytes(), &resp2)
	if r2.Code != http.StatusOK || resp2.Source != "fallback" || resp2.CorrectedText != origText || voiceSvc.CorrectCacheLen() != 0 {
		t.Fatalf("500 fallback failed or cached: code=%d resp=%+v cache=%d", r2.Code, resp2, voiceSvc.CorrectCacheLen())
	}

	// 3. Upstream recovers -> identical request IMMEDIATELY calls LLM (no poisoned cache) and succeeds!
	mode.Store(2)
	r3 := httptest.NewRecorder()
	mux.ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", strings.NewReader(reqJSON)))
	var resp3 assist.VoiceCorrectResponse
	_ = json.Unmarshal(r3.Body.Bytes(), &resp3)
	if r3.Code != http.StatusOK || resp3.Source != "llm" || !resp3.Corrected || resp3.Fallback || resp3.CorrectedText != "Deploy service cleanly" {
		t.Fatalf("recovery failed: code=%d resp=%+v", r3.Code, resp3)
	}
	if calls.Load() != 3 || voiceSvc.CorrectCacheLen() != 1 {
		t.Fatalf("expected 3 upstream calls and 1 positive cache entry, got calls=%d cache=%d", calls.Load(), voiceSvc.CorrectCacheLen())
	}
}

// TC-GAG-ASSIST-005 (G-05): Suggest 4 messy output formats, URL/control stripping, UTF-8 <= 240B truncation, 60s cache, force_refresh, offline fallback.
func TestSuggestMultiFormatSanitizeUTF8TruncateCacheAndOfflineFallback(t *testing.T) {
	now := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	longCJK := strings.Repeat("排查并发竞态问题与缓存命中率下降根因分析", 15) // > 600 bytes UTF-8
	var nextOutput string
	var nextErr error
	var calls atomic.Int32

	fastProv := &mockLLMProvider{
		handler: func(_ context.Context, _ llm.Request) (string, error) {
			calls.Add(1)
			return nextOutput, nextErr
		},
	}
	pool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "fast-suggest-v1", Provider: fastProv},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: pool, Clock: clock})
	suggestSvc := assist.NewSuggestService(assist.SuggestServiceConfig{
		Completer:      fc,
		CatalogSummary: "workspace, tests, deploy, metrics",
		Clock:          clock,
	})
	mux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Suggest: suggestSvc}).RegisterRoutes(mux)

	formats := []struct {
		name string
		raw  string
	}{
		{
			name: "json-array",
			raw: fmt.Sprintf(`["\u001b[31mRun unit tests\u001b[0m https://example.test/docs", "run unit tests", %q, "Inspect logs\u0000 carefully", "Check metrics", "Deploy canary", "Extra sixth item"]`, longCJK),
		},
		{
			name: "wrapped-json-object",
			raw: fmt.Sprintf(`{"suggestions":["Check [release notes](https://example.test/r) now", "check release notes now", %q, "Verify rollback plan", "Audit RBAC permissions", "Summarize diff"]}`, longCJK),
		},
		{
			name: "markdown-fenced",
			raw: "Sure, here are suggestions:\n```json\n" +
				fmt.Sprintf(`["Trace slow query http://example.test/q", %q, "Inspect goroutines", "Check memory profile", "Review alert thresholds"]`, longCJK) +
				"\n```",
		},
		{
			name: "markdown-bullets",
			raw: "Here are next steps:\n" +
				"1. Diagnose timeout errors https://example.test/runbook\n" +
				"2. diagnose timeout errors\n" +
				"- " + longCJK + "\n" +
				"* Profile CPU flamegraph\x00\x1b[32m now\x1b[0m\n" +
				"- Verify retry backoff\n" +
				"- Add regression test\n",
		},
	}

	for i, tc := range formats {
		nextOutput = tc.raw
		nextErr = nil
		body := fmt.Sprintf(`{"query":"q-%d","skills":["golang"],"current_path":"pkg/assist","force_refresh":true}`, i)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("format %s status = %d", tc.name, rec.Code)
		}
		var resp assist.SuggestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode %s: %v", tc.name, err)
		}
		if resp.Source != "llm" || resp.Fallback || len(resp.Suggestions) < 4 || len(resp.Suggestions) > 5 {
			t.Fatalf("format %s unexpected resp: %+v", tc.name, resp)
		}
		seen := make(map[string]struct{})
		for _, item := range resp.Suggestions {
			if len(item) > assist.MaxSuggestionBytes {
				t.Fatalf("format %s item exceeded 240 bytes (%d): %q", tc.name, len(item), item)
			}
			if !utf8.ValidString(item) {
				t.Fatalf("format %s item produced invalid UTF-8: %q", tc.name, item)
			}
			if strings.Contains(strings.ToLower(item), "http://") || strings.Contains(strings.ToLower(item), "https://") {
				t.Fatalf("format %s item leaked bare URL: %q", tc.name, item)
			}
			if strings.ContainsAny(item, "\x00\x1b") {
				t.Fatalf("format %s item leaked control chars: %q", tc.name, item)
			}
			low := strings.ToLower(item)
			if _, dup := seen[low]; dup {
				t.Fatalf("format %s duplicate suggestion: %q", tc.name, item)
			}
			seen[low] = struct{}{}
		}
	}

	// Verify 60s TTL cache hit & force_refresh & TTL expiry.
	callsBefore := calls.Load()
	nextOutput = `["First cached prompt","Second cached prompt","Third cached prompt","Fourth cached prompt"]`
	baseBody := `{"query":"cache-test","skills":["golang"],"current_path":"pkg/assist"}`

	r1 := httptest.NewRecorder()
	mux.ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(baseBody)))
	var s1 assist.SuggestResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &s1)
	if s1.Source != "llm" || calls.Load() != callsBefore+1 {
		t.Fatalf("expected llm call: %+v", s1)
	}

	// Within 60s -> cache hit!
	now = now.Add(30 * time.Second)
	r2 := httptest.NewRecorder()
	mux.ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(baseBody)))
	var s2 assist.SuggestResponse
	_ = json.Unmarshal(r2.Body.Bytes(), &s2)
	if s2.Source != "cache" || calls.Load() != callsBefore+1 {
		t.Fatalf("expected cache hit within 60s: %+v", s2)
	}

	// force_refresh=true -> bypasses cache!
	refreshBody := `{"query":"cache-test","skills":["golang"],"current_path":"pkg/assist","force_refresh":true}`
	r3 := httptest.NewRecorder()
	mux.ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(refreshBody)))
	var s3 assist.SuggestResponse
	_ = json.Unmarshal(r3.Body.Bytes(), &s3)
	if s3.Source != "llm" || calls.Load() != callsBefore+2 {
		t.Fatalf("expected force_refresh to bypass cache: %+v", s3)
	}

	// Advance past 60s TTL and inject upstream error -> offline fallback, NEVER cached!
	now = now.Add(61 * time.Second)
	nextErr = errors.New("upstream 503")
	r4 := httptest.NewRecorder()
	mux.ServeHTTP(r4, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(baseBody)))
	var s4 assist.SuggestResponse
	_ = json.Unmarshal(r4.Body.Bytes(), &s4)
	if s4.Source != "offline" || !s4.Fallback || len(s4.Suggestions) < 4 || len(s4.Suggestions) > 5 {
		t.Fatalf("expected offline fallback with 4-5 suggestions: %+v", s4)
	}
	// Recover upstream immediately -> must NOT serve cached offline response!
	nextErr = nil
	r5 := httptest.NewRecorder()
	mux.ServeHTTP(r5, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader(baseBody)))
	var s5 assist.SuggestResponse
	_ = json.Unmarshal(r5.Body.Bytes(), &s5)
	if s5.Source != "llm" || s5.Fallback {
		t.Fatalf("offline failure was improperly cached: %+v", s5)
	}
}

// TC-GAG-ASSIST-006 (G-06): TitleAndTaxonomyHook (<= 48 runes, 4 buckets + configurable buckets, secret redaction, atomic manual=true race guard).
func TestAutoTitleTaxonomyAndManualOverrideProtection(t *testing.T) {
	gate := make(chan struct{})
	inFlight := make(chan struct{}, 1)

	var nextResp atomic.Value
	nextResp.Store(`{"title":"Diagnose Gateway Timeout","intent_bucket":"troubleshoot","question_type":"latency_debug"}`)

	titleProv := &mockLLMProvider{
		handler: func(ctx context.Context, req llm.Request) (string, error) {
			if strings.Contains(req.Messages[0].Content[0].Text, "RACE-DELAY") {
				select {
				case inFlight <- struct{}{}:
				default:
				}
				<-gate
			}
			return nextResp.Load().(string), nil
		},
	}

	pool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleTitle: {Model: "title-model-v1", Provider: titleProv},
			router.RoleFast:  {Model: "fast-model-v1", Provider: titleProv},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: pool})
	store := assist.NewMemSessionMetaStore(nil)

	var updates []events.SessionMetaUpdate
	var updMu sync.Mutex
	hook := assist.NewTitleAndTaxonomyHook(assist.TitleHookConfig{
		Completer: fc,
		Store:     store,
		Redactor:  redactor.New(),
		OnMetaUpdated: func(u events.SessionMetaUpdate) {
			updMu.Lock()
			updates = append(updates, u)
			updMu.Unlock()
		},
	})

	// 1. Cover all 4 canonical buckets (consult, troubleshoot, execute, other) + <= 48 runes + redaction.
	longTitle := strings.Repeat("超长中文会话标题测试裁剪长度上限验证", 5) // 90 runes
	cases := []struct {
		sid    string
		llmOut string
		bucket assist.IntentBucket
		qType  string
	}{
		{"s-consult", `{"title":"Explain KV Cache Architecture","intent_bucket":"consult","question_type":"architecture"}`, assist.BucketConsult, "architecture"},
		{"s-trouble", fmt.Sprintf(`{"title":%q,"intent_bucket":"troubleshoot","question_type":"crash_triage"}`, longTitle), assist.BucketTroubleshoot, "crash_triage"},
		{"s-execute", fmt.Sprintf(`{"title":"Rotate key %s safely","intent_bucket":"execute","question_type":"deployment"}`, synthAssistSecret()), assist.BucketExecute, "deployment"},
		{"s-other", `{"title":"General greeting","intent_bucket":"unknown_bucket","question_type":"misc"}`, assist.BucketOther, "misc"},
	}
	for _, tc := range cases {
		nextResp.Store(tc.llmOut)
		res, err := hook.RefineSync(context.Background(), tc.sid, "prompt for "+tc.sid, "reply")
		if err != nil {
			t.Fatalf("RefineSync %s: %v", tc.sid, err)
		}
		if !res.Applied || res.IntentBucket != tc.bucket || res.QuestionType != tc.qType || res.Model != "title-model-v1" {
			t.Fatalf("RefineSync %s = %+v, want bucket=%s qType=%s", tc.sid, res, tc.bucket, tc.qType)
		}
		if rc := utf8.RuneCountInString(res.Title); rc == 0 || rc > assist.MaxTitleRunes {
			t.Fatalf("title rune count = %d (>48): %q", rc, res.Title)
		}
		if strings.Contains(res.Title, synthAssistSecret()) {
			t.Fatalf("title leaked raw secret: %q", res.Title)
		}
	}

	// 2. Configurable 4-bucket taxonomy (debug, feature, ops, qa).
	customHook := assist.NewTitleAndTaxonomyHook(assist.TitleHookConfig{
		Completer:      fc,
		AllowedBuckets: []assist.IntentBucket{"debug", "feature", "ops", "qa"},
		FallbackBucket: "qa",
	})
	nextResp.Store(`{"title":"Add OAuth PKCE flow","intent_bucket":"feature","question_type":"auth_feature"}`)
	customRes, err := customHook.RefineSync(context.Background(), "s-custom", "add oauth", "")
	if err != nil || customRes.IntentBucket != "feature" {
		t.Fatalf("custom bucket hook = (%+v, %v)", customRes, err)
	}

	// 3. Atomic manual=true override race guard: delayed async auto-title MUST NOT overwrite user's manual rename!
	const raceSID = "s-manual-race"
	if _, err := hook.OnFirstTurnInstant(context.Background(), raceSID, "initial error report"); err != nil {
		t.Fatalf("OnFirstTurnInstant: %v", err)
	}
	nextResp.Store(`{"title":"Late Automated Title","intent_bucket":"troubleshoot","question_type":"late"}`)
	asyncCh := hook.RefineAsync(context.Background(), raceSID, "RACE-DELAY prompt", "reply")

	// Wait until async fast-path LLM call is definitely in-flight.
	<-inFlight

	// User manually renames title while async auto-naming is still running!
	manualMeta, err := hook.SetManualTitle(context.Background(), raceSID, "我的自定义标题", assist.BucketExecute, "user_owned")
	if err != nil || !manualMeta.Manual || manualMeta.Title != "我的自定义标题" {
		t.Fatalf("SetManualTitle = (%+v, %v)", manualMeta, err)
	}

	// Release delayed async LLM completion.
	close(gate)
	asyncRes := <-asyncCh
	hook.Wait()

	if asyncRes.Applied || !asyncRes.ManualLocked {
		t.Fatalf("late async auto-title was NOT blocked by manual=true CAS: %+v", asyncRes)
	}
	finalMeta, ok, _ := store.GetMeta(context.Background(), raceSID)
	if !ok || !finalMeta.Manual || finalMeta.Title != "我的自定义标题" || finalMeta.IntentBucket != assist.BucketExecute {
		t.Fatalf("manual title was overwritten! finalMeta=%+v", finalMeta)
	}
}

// TC-GAG-ASSIST-007 (G-07): -race stress test across voice, suggest, title hook, multi-tenant isolation, fault injection, and saturated main lease.
func TestAssistFastPathConcurrencyAndResilienceRegression(t *testing.T) {
	coord := spi.NewMemCoordinator()
	_, _ = coord.AcquireLease(context.Background(), spi.LeaseRequest{
		OwnerID:   "tenant-1:user-a",
		SessionID: "main-1",
		RunID:     "run-1",
		NodeID:    "node-1",
		Limits:    spi.LeaseLimits{MaxUserConcurrent: 1},
	})

	var reqCounter atomic.Int64
	prov := &mockLLMProvider{
		handler: func(ctx context.Context, req llm.Request) (string, error) {
			n := reqCounter.Add(1)
			// Periodically inject transient 500 errors to verify resilience & zero failure caching.
			if n%7 == 0 {
				return "", &llm.UpstreamError{StatusCode: 500, Provider: "mock", Message: "transient fault"}
			}
			userText := req.Messages[0].Content[0].Text
			switch {
			case strings.Contains(req.PromptCacheKey, "voice_correct"):
				return fmt.Sprintf(`{"corrected_text":"fixed:%s","polished_prompt":"polished:%s"}`, userText[:min(24, len(userText))], userText[:min(24, len(userText))]), nil
			case strings.Contains(req.PromptCacheKey, "suggest"):
				return `["Step one","Step two","Step three","Step four"]`, nil
			default:
				return `{"title":"Auto Stress Title","intent_bucket":"execute","question_type":"stress"}`, nil
			}
		},
	}

	pool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "fast-stress", Provider: prov},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: pool, MaxConcurrent: 32})
	voiceSvc := assist.NewVoiceService(assist.VoiceServiceConfig{
		ASR: &mockASR{
			name: "stress-asr",
			fn: func(_ context.Context, _ assist.VerifiedAudio) (assist.TranscriptResult, error) {
				return assist.TranscriptResult{Text: "clean dictated text"}, nil
			},
		},
		Completer:      fc,
		CorrectTimeout: 200 * time.Millisecond,
	})
	suggestSvc := assist.NewSuggestService(assist.SuggestServiceConfig{Completer: fc})
	store := assist.NewMemSessionMetaStore(nil)
	titleHook := assist.NewTitleAndTaxonomyHook(assist.TitleHookConfig{Completer: fc, Store: store})

	// Explicit multi-tenant & VisibilityRestricted cache isolation check first.
	ctxA := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "user-a", TenantID: "tenant-1", Visibility: spi.VisibilityRestricted})
	ctxB := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "user-b", TenantID: "tenant-2"})
	var tenantLLMCalls atomic.Int32
	isoProv := &mockLLMProvider{
		handler: func(_ context.Context, _ llm.Request) (string, error) {
			c := tenantLLMCalls.Add(1)
			return fmt.Sprintf(`["Prompt %d A","Prompt %d B","Prompt %d C","Prompt %d D"]`, c, c, c, c), nil
		},
	}
	isoPool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{router.RoleFast: {Model: "iso", Provider: isoProv}},
	})
	isoSuggest := assist.NewSuggestService(assist.SuggestServiceConfig{
		Completer: assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: isoPool}),
	})
	sA := isoSuggest.Suggest(ctxA, assist.SuggestRequest{Query: "shared query"})
	sB := isoSuggest.Suggest(ctxB, assist.SuggestRequest{Query: "shared query"})
	if sA.Source != "llm" || sB.Source != "llm" || tenantLLMCalls.Load() != 2 || sA.Suggestions[0] == sB.Suggestions[0] {
		t.Fatalf("multi-tenant cache isolation broken: sA=%+v sB=%+v calls=%d", sA, sB, tenantLLMCalls.Load())
	}

	// Parallel -race storm across all 4 assist subsystems.
	wavClip := buildWAV(16000, 1, 16, 1.0, 32)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{
				Subject:  fmt.Sprintf("user-%d", idx%4),
				TenantID: fmt.Sprintf("tenant-%d", idx%2),
			})

			// 1. Voice transcribe (may hit 429 cleanly under burst, must never race).
			_, trErr := voiceSvc.Transcribe(pCtx, wavClip)
			if trErr != nil && !errors.Is(trErr, assist.ErrVoiceRateLimited) {
				t.Errorf("unexpected transcribe error: %v", trErr)
			}

			// 2. Voice correct (always succeeds or falls back cleanly with zero loss).
			orig := fmt.Sprintf("dictation sample %d", idx)
			corr, err := voiceSvc.Correct(pCtx, assist.VoiceCorrectRequest{Mode: "final", OriginalText: orig})
			if err != nil || corr.OriginalText != orig || corr.CorrectedText == "" {
				t.Errorf("voice correct failed: corr=%+v err=%v", corr, err)
			}

			// 3. Suggest (always returns 4-5 valid suggestions via llm, cache, or offline).
			sug := suggestSvc.Suggest(pCtx, assist.SuggestRequest{Query: fmt.Sprintf("q-%d", idx%6), Skills: []string{"go"}})
			if len(sug.Suggestions) < 4 {
				t.Errorf("suggest returned < 4 items: %+v", sug)
			}

			// 4. Title hook + concurrent manual rename contention.
			sid := fmt.Sprintf("sess-%d", idx%6)
			ch := titleHook.RefineAsync(pCtx, sid, "implement feature", "ok")
			if idx%3 == 0 {
				_, _ = titleHook.SetManualTitle(pCtx, sid, "Manual-"+sid, assist.BucketExecute, "manual")
			}
			<-ch
		}(i)
	}
	wg.Wait()
	titleHook.Wait()

	// Verify every manually renamed session preserved its exact manual title!
	for _, sid := range []string{"sess-0", "sess-3"} {
		meta, ok, _ := store.GetMeta(context.Background(), sid)
		if !ok || !meta.Manual || meta.Title != "Manual-"+sid {
			t.Fatalf("session %s lost manual lock under concurrency: %+v", sid, meta)
		}
	}

	// Verify zero leaked concurrency slots or main-session lease usage.
	if voiceSvc.ActiveJobs() != 0 {
		t.Fatalf("voice ActiveJobs leaked: %d", voiceSvc.ActiveJobs())
	}
	if fc.InFlight() != 0 {
		t.Fatalf("FastCompleter InFlight leaked: %d", fc.InFlight())
	}
	if coord.ActiveCount("tenant-1:user-a") != 1 {
		t.Fatalf("main coordinator touched: %d", coord.ActiveCount("tenant-1:user-a"))
	}
}
