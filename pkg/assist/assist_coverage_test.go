package assist_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/assist"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/spi"
)

func TestAssistAudioCacheFastCompleterAndHTTPEdgeCases(t *testing.T) {
	// 1. Audio edge cases: VerifyAudio wrapper, empty, non-PCM WAV, 0-ch WAV, raw MP3 without ID3, bad FLAC rate, bad Ogg version.
	if _, err := assist.VerifyAudio(nil); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("empty audio err = %v", err)
	}
	if v, err := assist.VerifyAudio(buildWAV(16000, 1, 16, 1.0, 32)); err != nil || v.Format != assist.AudioFormatWAV {
		t.Fatalf("VerifyAudio valid WAV = (%+v, %v)", v, err)
	}
	// Non-PCM WAV (AudioFormat=3 IEEE float) -> invalid
	nonPCM := buildWAV(16000, 1, 16, 1.0, 32)
	binary.LittleEndian.PutUint16(nonPCM[20:22], 3)
	if _, err := assist.VerifyAudio(nonPCM); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("non-PCM WAV err = %v", err)
	}
	// 0-channel WAV -> invalid
	zeroCh := buildWAV(16000, 1, 16, 1.0, 32)
	binary.LittleEndian.PutUint16(zeroCh[22:24], 0)
	if _, err := assist.VerifyAudio(zeroCh); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("0-ch WAV err = %v", err)
	}
	// Raw MP3 without ID3 header -> valid!
	rawMP3 := []byte{0xff, 0xfb, 0x90, 0x64, 0x00, 0x00}
	if v, err := assist.VerifyAudio(rawMP3); err != nil || v.Format != assist.AudioFormatMP3 {
		t.Fatalf("raw MP3 = (%+v, %v)", v, err)
	}
	// Malformed ID3 syncsafe size -> invalid
	if _, err := assist.VerifyAudio([]byte{'I', 'D', '3', 3, 0, 0, 0x80, 0, 0, 0, 0xff, 0xfb, 0x90, 0x64}); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("bad ID3 syncsafe err = %v", err)
	}
	// FLAC with out-of-range sample rate 96kHz -> invalid
	if _, err := assist.VerifyAudio(buildFLAC(96000, 1.0)); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("96kHz FLAC err = %v", err)
	}
	// Ogg with unsupported version 1 -> invalid
	badOgg := buildOggOpus(1, 312, 1.0)
	badOgg[4] = 1
	if _, err := assist.VerifyAudio(badOgg); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("bad Ogg version err = %v", err)
	}
	// Truncated WebM -> invalid
	if _, err := assist.VerifyAudio([]byte{0x1a, 0x45, 0xdf, 0xa3, 0x01}); !errors.Is(err, assist.ErrAudioInvalidFormat) {
		t.Fatalf("truncated WebM err = %v", err)
	}

	// 2. TTLCache LRU eviction, overwrite, expiry, and TenantCacheScope branches.
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	c := assist.NewTTLCache[string](2, time.Minute, func() time.Time { return now })
	c.Set("k1", "v1", 0)
	c.Set("k2", "v2", 0)
	c.Set("k1", "v1-updated", time.Minute) // update existing + bump recency
	c.Set("k3", "v3", time.Minute)         // evicts k2 (LRU)
	if _, ok := c.Get("k2"); ok {
		t.Fatal("expected k2 evicted by LRU")
	}
	if v, ok := c.Get("k1"); !ok || v != "v1-updated" {
		t.Fatalf("k1 = (%q, %v)", v, ok)
	}
	now = now.Add(2 * time.Minute)
	if c.Len() != 0 {
		t.Fatalf("expired Len = %d, want 0", c.Len())
	}
	if s := assist.TenantCacheScope(context.Background()); s != "anon:default" {
		t.Fatalf("anon scope = %q", s)
	}
	if s := assist.TenantCacheScope(spi.ContextWithPrincipal(context.Background(), spi.Principal{TenantID: "t1"})); s != "tenant:t1" {
		t.Fatalf("tenant-only scope = %q", s)
	}
	if s := assist.TenantCacheScope(spi.ContextWithPrincipal(context.Background(), spi.Principal{TenantID: "t1", Visibility: spi.VisibilityRestricted})); !strings.HasPrefix(s, "restricted:") {
		t.Fatalf("restricted-no-subject scope = %q", s)
	}

	// 3. FastCompleter error branches, CacheLen, CacheKey, empty response, RolePool.Invoke path.
	nilFC := assist.NewFastCompleter(assist.FastCompleterConfig{})
	if _, err := nilFC.Complete(context.Background(), assist.FastRequest{SystemPrefix: "p", UserSuffix: "u"}); !errors.Is(err, assist.ErrFastPoolUnavailable) {
		t.Fatalf("nil pool err = %v", err)
	}
	if _, err := nilFC.Complete(context.Background(), assist.FastRequest{Role: router.RoleEmbed}); err == nil {
		t.Fatal("expected unsupported role error")
	}
	emptyProv := &mockLLMProvider{
		handler: func(_ context.Context, _ llm.Request) (string, error) { return "   ", nil },
	}
	emptyPool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{
			router.RoleFast: {Model: "m", Provider: emptyProv, Timeout: 5 * time.Second},
		},
	})
	fc := assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: emptyPool, DefaultTimeout: time.Second})
	if _, err := fc.Complete(context.Background(), assist.FastRequest{Task: "t", SystemPrefix: "p", UserSuffix: "u", CacheKey: "ck1"}); !errors.Is(err, assist.ErrFastEmptyResponse) {
		t.Fatalf("empty response err = %v", err)
	}
	if fc.CacheLen() != 0 {
		t.Fatalf("empty response must not be cached: len=%d", fc.CacheLen())
	}

	// 4. VoiceService, SuggestService, TitleAndTaxonomyHook accessors & edge cases.
	vSvc := assist.NewVoiceService(assist.VoiceServiceConfig{
		ASR: &mockASR{
			name: "",
			fn: func(_ context.Context, _ assist.VerifiedAudio) (assist.TranscriptResult, error) {
				return assist.TranscriptResult{}, errors.New("asr backend down")
			},
		},
	})
	if vSvc.SystemPrefix() == "" || vSvc.PrefixSHA256() == "" {
		t.Fatal("empty voice prefix/sha")
	}
	if st := vSvc.Status(); st.Provider != "configured" {
		t.Fatalf("nameless ASR status provider = %q, want configured", st.Provider)
	}
	// Nil completer -> fallback with zero transcript loss; invalid mode -> error; empty text -> error; sensitive turn -> SENSITIVE_TEXT.
	fb, err := vSvc.Correct(context.Background(), assist.VoiceCorrectRequest{Mode: "final", OriginalText: "keep this text"})
	if err != nil || fb.Source != "fallback" || fb.CorrectedText != "keep this text" {
		t.Fatalf("nil completer fallback = (%+v, %v)", fb, err)
	}
	if _, err := vSvc.Correct(context.Background(), assist.VoiceCorrectRequest{Mode: "weird", OriginalText: "hi"}); err == nil {
		t.Fatal("expected invalid mode error")
	}
	if _, err := vSvc.Correct(context.Background(), assist.VoiceCorrectRequest{Mode: "final", OriginalText: "   "}); err == nil {
		t.Fatal("expected empty original_text error")
	}
	if _, err := vSvc.Correct(context.Background(), assist.VoiceCorrectRequest{
		Mode:         "final",
		OriginalText: "clean",
		RecentTurns:  []assist.VoiceCorrectTurn{{Role: "user", Content: "leaked " + synthAssistSecret()}},
	}); !errors.Is(err, assist.ErrSensitiveText) {
		t.Fatalf("sensitive turn err = %v", err)
	}

	// VoiceService fenced JSON + >6 recent turns + secret in LLM output blocked.
	var voiceLLMOut string
	vLLMProv := &mockLLMProvider{handler: func(_ context.Context, _ llm.Request) (string, error) { return voiceLLMOut, nil }}
	vPool := router.NewRolePool(router.RolePoolConfig{
		Roles: map[router.AuxRole]router.RoleConfig{router.RoleFast: {Model: "m", Provider: vLLMProv}},
	})
	vSvc2 := assist.NewVoiceService(assist.VoiceServiceConfig{Completer: assist.NewFastCompleter(assist.FastCompleterConfig{RolePool: vPool})})
	voiceLLMOut = "```json\n{\"corrected_text\":\"fixed\",\"polished_prompt\":\"\"}\n```"
	turns8 := make([]assist.VoiceCorrectTurn, 8)
	for i := range turns8 {
		turns8[i] = assist.VoiceCorrectTurn{Role: "user", Content: "turn"}
	}
	resFence, err := vSvc2.Correct(context.Background(), assist.VoiceCorrectRequest{Mode: "partial", OriginalText: "raw", RecentTurns: turns8})
	if err != nil || resFence.CorrectedText != "fixed" || resFence.PolishedPrompt != "fixed" {
		t.Fatalf("fenced voice output = (%+v, %v)", resFence, err)
	}
	voiceLLMOut = `{"corrected_text":"bad ` + synthAssistSecret() + `","polished_prompt":"ok"}`
	if _, err := vSvc2.Correct(context.Background(), assist.VoiceCorrectRequest{Mode: "final", OriginalText: "raw2"}); !errors.Is(err, assist.ErrSensitiveText) {
		t.Fatalf("secret in LLM corrected_text err = %v", err)
	}

	// SuggestService offline paths, accessors, fenced bullet list, plain text, custom OfflinePool.
	sugSvc := assist.NewSuggestService(assist.SuggestServiceConfig{
		OfflinePool: map[string][]string{
			"k8s":    {"Inspect pod readiness probes"},
			"deploy": {"Compare rollout revisions"},
		},
	})
	if sugSvc.SystemPrefix() == "" || sugSvc.PrefixSHA256() == "" || sugSvc.CacheLen() != 0 {
		t.Fatal("unexpected suggest accessors")
	}
	for _, path := range []string{"pkg/foo_test.go", "k8s/deploy/app.yaml", "src/service/main.go"} {
		off := sugSvc.Suggest(context.Background(), assist.SuggestRequest{
			Skills:         []string{"k8s"},
			CurrentPath:    path,
			SessionSummary: "testing offline pool",
		})
		if off.Source != "offline" || len(off.Suggestions) < 4 {
			t.Fatalf("offline path %s = %+v", path, off)
		}
	}
	if items := assist.ParseSuggestions("```\n- one\n- two\n```"); len(items) != 2 {
		t.Fatalf("fenced bullets = %v", items)
	}
	if items := assist.ParseSuggestions("plain line 1\nplain line 2"); len(items) != 2 {
		t.Fatalf("plain lines = %v", items)
	}
	if assist.ParseSuggestions("   ") != nil {
		t.Fatal("blank parse should be nil")
	}
	if assist.TruncateUTF8Bytes("abc", 0) != "" || assist.TruncateRunes("abc", 0) != "" {
		t.Fatal("zero truncate should return empty")
	}

	// TitleAndTaxonomyHook accessors, rule branches, synonym normalization, errors.
	th := assist.NewTitleAndTaxonomyHook(assist.TitleHookConfig{})
	if th.SystemPrefix() == "" || th.PrefixSHA256() == "" {
		t.Fatal("empty title hook prefix/sha")
	}
	for _, tc := range []struct {
		msg    string
		bucket assist.IntentBucket
	}{
		{"Why does the cache miss?", assist.BucketConsult},
		{"Panic crash in worker", assist.BucketTroubleshoot},
		{"Implement new API endpoint", assist.BucketExecute},
		{"hello there", assist.BucketOther},
		{"   ", assist.BucketOther},
	} {
		r, err := th.OnFirstTurnInstant(context.Background(), "rule-"+string(tc.bucket)+tc.msg, tc.msg)
		if err != nil || r.IntentBucket != tc.bucket {
			t.Fatalf("rule classify %q = (%+v, %v), want %s", tc.msg, r, err, tc.bucket)
		}
	}
	// RefineSync with nil completer falls back to instant rule; manual-locked short-circuits immediately.
	if _, err := th.SetManualTitle(context.Background(), "s-lock", "Locked Title", "debug", "triage"); err != nil {
		t.Fatalf("SetManualTitle synonym: %v", err)
	}
	scRes, err := th.RefineSync(context.Background(), "s-lock", "new prompt", "")
	if err != nil || scRes.Applied || !scRes.ManualLocked || scRes.Title != "Locked Title" {
		t.Fatalf("manual short-circuit = (%+v, %v)", scRes, err)
	}
	if _, err := th.SetManualTitle(context.Background(), "s-lock", "   ", "", ""); err == nil {
		t.Fatal("expected empty manual title error")
	}
	st := assist.NewMemSessionMetaStore(nil)
	if _, err := st.SetManualMeta(context.Background(), "", "t", "", ""); err == nil {
		t.Fatal("expected empty session_id error")
	}
	if _, _, err := st.ApplyAutoMeta(context.Background(), "", "t", "", ""); err == nil {
		t.Fatal("expected empty session_id error")
	}

	// 5. HTTP Handler: RequireAuth (401 vs 200), wrong methods (405), nil services (503 / 200), bad JSON (400), ASR error (502), bad multipart (400).
	nilHandler := assist.NewHandler(assist.HandlerConfig{RequireAuth: true})
	nilMux := http.NewServeMux()
	nilHandler.RegisterRoutes(nilMux)

	// Without Principal -> 401 on all 4 endpoints.
	for _, ep := range []struct{ m, p string }{
		{http.MethodGet, "/v1/assist/voice/status"},
		{http.MethodPost, "/v1/assist/voice/transcribe"},
		{http.MethodPost, "/v1/assist/voice/correct"},
		{http.MethodPost, "/v1/assist/suggest"},
	} {
		rec := httptest.NewRecorder()
		nilMux.ServeHTTP(rec, httptest.NewRequest(ep.m, ep.p, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", ep.m, ep.p, rec.Code)
		}
	}

	// Wrong HTTP methods -> 405.
	for _, ep := range []struct{ m, p string }{
		{http.MethodPost, "/v1/assist/voice/status"},
		{http.MethodGet, "/v1/assist/voice/transcribe"},
		{http.MethodGet, "/v1/assist/voice/correct"},
		{http.MethodGet, "/v1/assist/suggest"},
	} {
		rec := httptest.NewRecorder()
		nilMux.ServeHTTP(rec, httptest.NewRequest(ep.m, ep.p, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method %s %s = %d, want 405", ep.m, ep.p, rec.Code)
		}
	}

	// Authenticated with nil services -> status 200 available:false, others 503.
	authCtx := spi.ContextWithPrincipal(context.Background(), spi.Principal{Subject: "u1", TenantID: "t1"})
	rSt := httptest.NewRecorder()
	nilMux.ServeHTTP(rSt, httptest.NewRequest(http.MethodGet, "/v1/assist/voice/status", nil).WithContext(authCtx))
	if rSt.Code != http.StatusOK {
		t.Fatalf("nil voice status = %d, want 200", rSt.Code)
	}
	for _, p := range []string{"/v1/assist/voice/transcribe", "/v1/assist/voice/correct", "/v1/assist/suggest"} {
		rec := httptest.NewRecorder()
		nilMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, p, nil).WithContext(authCtx))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil service %s = %d, want 503", p, rec.Code)
		}
	}

	// Configured handler with failing ASR -> 502; unconfigured ASR -> 503; malformed JSON -> 400; missing multipart field -> 400.
	errMux := http.NewServeMux()
	assist.NewHandler(assist.HandlerConfig{Voice: vSvc, Suggest: sugSvc}).RegisterRoutes(errMux)
	r502 := httptest.NewRecorder()
	errMux.ServeHTTP(r502, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", bytes.NewReader(buildWAV(16000, 1, 16, 1.0, 32))))
	if r502.Code != http.StatusBadGateway {
		t.Fatalf("ASR backend err = %d, want 502", r502.Code)
	}
	var badMP bytes.Buffer
	mw := multipart.NewWriter(&badMP)
	pOther, _ := mw.CreateFormField("other")
	_, _ = pOther.Write([]byte("nope"))
	_ = mw.Close()
	mpReq := httptest.NewRequest(http.MethodPost, "/v1/assist/voice/transcribe", &badMP)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	rMP := httptest.NewRecorder()
	errMux.ServeHTTP(rMP, mpReq)
	if rMP.Code != http.StatusBadRequest {
		t.Fatalf("missing multipart audio part = %d, want 400", rMP.Code)
	}
	rBadJSON := httptest.NewRecorder()
	errMux.ServeHTTP(rBadJSON, httptest.NewRequest(http.MethodPost, "/v1/assist/suggest", strings.NewReader("{bad")))
	if rBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("bad suggest JSON = %d, want 400", rBadJSON.Code)
	}
	rBadCorr := httptest.NewRecorder()
	errMux.ServeHTTP(rBadCorr, httptest.NewRequest(http.MethodPost, "/v1/assist/voice/correct", strings.NewReader("{bad")))
	if rBadCorr.Code != http.StatusBadRequest {
		t.Fatalf("bad voice correct JSON = %d, want 400", rBadCorr.Code)
	}
}
