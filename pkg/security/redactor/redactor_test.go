package redactor_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// All synthetic fixture tokens are assembled at runtime from short fragments
// so static secret scanners never false-positive on test sources.
func synthOpenAIKey() string {
	return "sk-proj-" + "SynthOpenAI" + "Key01234567" + "89AbCdEf"
}

func synthAnthropicKey() string {
	return "sk-ant-" + "api03-" + "SynthAnthro" + "Key98765432" + "10ZyXwVu"
}

func synthGitHubGHP() string {
	return "ghp_" + "SynthGH0123" + "456789AbCd" + "EfGhIjKlMn"
}

func synthGitHubPAT() string {
	return "github_pat_" + "SynthFineGr" + "ained012345" + "6789AbCdEf"
}

func synthGitHubGHO() string {
	return "gho_" + "SynthOAuth0" + "123456789Ab" + "CdEfGhIjKl"
}

func synthGitLabPAT() string {
	return "glpat-" + "SynthGL0123" + "456789AbCdEf"
}

func synthAWSKey() string {
	return "AKIA" + "SYNTH012" + "34567890"
}

func synthSlackToken() string {
	return "xoxb-" + "1234567890-" + "9876543210-" + "SynthSlackTok"
}

func synthJWT() string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-42","scope":"admin","exp":1900000000}`))
	sig := "SynthSig01" + "23456789Ab" + "CdEfGhIjKl" + "MnOpQrStUv"
	return hdr + "." + pay + "." + sig
}

func synthPEMKey() string {
	begin := "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
	end := "-----END " + "RSA PRIVATE" + " KEY-----"
	body := strings.Join([]string{
		"MIIEowIBAAK" + "CAQEAsynth0",
		"123456789AB" + "CDEFGHIJKLM",
		"NOPQRSTUVWX" + "YZabcdefghi",
		"jklmnopqrst" + "uvwxyz01234",
	}, "\n")
	return begin + "\n" + body + "\n" + end
}

func synthHighEntropyValue() string {
	return "Ab9xK2mP7q" + "R4vW8nZ3cL" + "5jT1yH6fD0"
}

func synthBasicAuthB64() string {
	return base64.StdEncoding.EncodeToString([]byte("deploy:" + "SynthPass9" + "!87654"))
}

func synthBearerOpaque() string {
	return "OpaqueTok" + "9xK2mP7qR4" + "vW8nZ3cL5j"
}

func synthCookieVal() string {
	return "SessVal9xK" + "2mP7qR4vW8" + "nZ3cL5jT1"
}

func expectedFP(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:4])
}

// TC-GAG-SEC-001: 7-path redaction coverage, fingerprint consistency, longest-first literals, and zero-FP allowlist.
func TestSevenPathRedactorCoverageFingerprintAndAllowlist(t *testing.T) {
	r := redactor.New()

	// Longest-first literal registration & short/empty ignore.
	litShort := "custom_" + "val123"
	litLong := litShort + "_extended_987"
	r.RegisterLiteral("custom_short", litShort)
	r.RegisterLiteral("custom_long", litLong)
	r.RegisterLiteral("ignored_empty", "")
	r.RegisterLiteral("ignored_tiny", "abc12")
	r.RegisterLiteral("", "fallback_" + "lit_9988")
	// Re-registering existing secret updates kind cleanly.
	r.RegisterLiteral("custom_long_v2", litLong)

	if r.MaxLiteralLen() != len(litLong) {
		t.Fatalf("MaxLiteralLen() = %d, want %d", r.MaxLiteralLen(), len(litLong))
	}

	openAI := synthOpenAIKey()
	anthropic := synthAnthropicKey()
	ghp := synthGitHubGHP()
	ghPat := synthGitHubPAT()
	gho := synthGitHubGHO()
	glpat := synthGitLabPAT()
	awsKey := synthAWSKey()
	slack := synthSlackToken()
	jwt := synthJWT()
	pemKey := synthPEMKey()
	hiEnt := synthHighEntropyValue()
	basicB64 := synthBasicAuthB64()
	bearer := synthBearerOpaque()
	cookieVal := synthCookieVal()
	urlCred := "dbuser:" + "DbPass9xK!" + "42"
	urlWithCred := "https://" + urlCred + "@db.example.com:5432/app"

	// Engineering allowlist values that must NEVER be redacted.
	gitSHA := "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
	sha256Digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	uuidVal := "550e8400-e29b-41d4-a716-446655440000"
	goPseudo := "v0.0.0-20260101000000-abcdef012345"
	iconDataURI := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	benignWord := "task-abcdef0123456789abcdef"
	benignIdent := "api_key=my_local_config_name"
	benignBasicProse := "Basic authentication documentation"

	sample := strings.Join([]string{
		"openai=" + openAI,
		"anthropic=" + anthropic,
		"ghp=" + ghp,
		"ghpat=" + ghPat,
		"gho=" + gho,
		"glpat=" + glpat,
		"aws=" + awsKey,
		"slack=" + slack,
		"jwt=" + jwt,
		"Authorization: Bearer " + bearer,
		"Authorization: Bearer " + jwt,
		"Authorization: Basic " + basicB64,
		"Cookie: sid=" + cookieVal + "; Path=/; HttpOnly",
		"url=" + urlWithCred,
		`{"api_key": "` + hiEnt + `"}`,
		"DB_PASSWORD=" + hiEnt,
		"lit=" + litLong + " and " + litShort + " and fallback_" + "lit_9988",
		pemKey,
		"git=" + gitSHA,
		"digest=" + sha256Digest,
		"uuid=" + uuidVal,
		"pseudo=" + goPseudo,
		"icon=" + iconDataURI,
		"benign=" + benignWord + " " + benignIdent + " " + benignBasicProse,
	}, "\n")

	// Simulate all 7 stack paths passing through the single authoritative redactor.
	paths := []string{
		"path1_llm_io",
		"path2_tool_io",
		"path3_stream_broker",
		"path4_jsonl_dag",
		"path5_memory_store",
		"path6_audit_otel",
		"path7_tape_archive",
	}

	var baseline string
	for _, p := range paths {
		var out string
		var hits int
		if p == "path3_stream_broker" {
			sr := redactor.NewStreamRedactor(r, 256)
			var buf bytes.Buffer
			raw := []byte(sample)
			for i := 0; i < len(raw); i += 19 {
				end := i + 19
				if end > len(raw) {
					end = len(raw)
				}
				buf.Write(sr.Write(raw[i:end]))
			}
			buf.Write(sr.Flush())
			out = buf.String()
			hits = sr.Hits()
		} else {
			out, hits = r.RedactString(sample)
		}

		if hits < 18 {
			t.Fatalf("%s: hits = %d, want >= 18", p, hits)
		}
		if baseline == "" {
			baseline = out
		} else if out != baseline {
			t.Fatalf("%s output diverged from baseline (fingerprint or formatting mismatch)", p)
		}

		// Zero plaintext secret leakage.
		for _, secret := range []string{
			openAI, anthropic, ghp, ghPat, gho, glpat, awsKey, slack,
			jwt, bearer, basicB64, cookieVal, urlCred, hiEnt, litLong, litShort, pemKey,
		} {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked plaintext secret prefix %q", p, secret[:6])
			}
		}

		// Deterministic placeholder + SHA-256 8-hex fingerprint assertions.
		wantPlaceholders := []string{
			"[REDACTED:openai_key:fp=" + expectedFP(openAI) + "]",
			"[REDACTED:anthropic_key:fp=" + expectedFP(anthropic) + "]",
			"[REDACTED:github_token:fp=" + expectedFP(ghp) + "]",
			"[REDACTED:github_token:fp=" + expectedFP(ghPat) + "]",
			"[REDACTED:github_token:fp=" + expectedFP(gho) + "]",
			"[REDACTED:gitlab_token:fp=" + expectedFP(glpat) + "]",
			"[REDACTED:aws_access_key:fp=" + expectedFP(awsKey) + "]",
			"[REDACTED:slack_token:fp=" + expectedFP(slack) + "]",
			"[REDACTED:jwt:fp=" + expectedFP(jwt) + "]",
			"[REDACTED:bearer_token:fp=" + expectedFP(bearer) + "]",
			"[REDACTED:basic_auth:fp=" + expectedFP(basicB64) + "]",
			"[REDACTED:cookie:fp=" + expectedFP(cookieVal) + "]",
			"[REDACTED:url_credential:fp=" + expectedFP(urlCred) + "]",
			"[REDACTED:high_entropy:fp=" + expectedFP(hiEnt) + "]",
			"[REDACTED:custom_long_v2:fp=" + expectedFP(litLong) + "]",
			"[REDACTED:custom_short:fp=" + expectedFP(litShort) + "]",
			"[REDACTED:literal:fp=" + expectedFP("fallback_"+"lit_9988") + "]",
			"[REDACTED:private_key:fp=" + expectedFP(pemKey) + "]",
		}
		for _, want := range wantPlaceholders {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing expected placeholder %s", p, want)
			}
		}

		// Whitelist exemptions: zero false positives.
		for _, keep := range []string{gitSHA, sha256Digest, uuidVal, goPseudo, iconDataURI, benignWord, benignIdent, benignBasicProse} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s false-positived whitelisted value %q", p, keep)
			}
		}

		// Idempotency: re-redacting already-redacted output must yield 0 hits and identical string.
		again, hits2 := r.RedactString(out)
		if hits2 != 0 || again != out {
			t.Errorf("%s not idempotent: second pass hits=%d", p, hits2)
		}
	}

	// Verify RedactBytes & empty input edge cases.
	if bOut, h := r.RedactBytes(nil); bOut != nil || h != 0 {
		t.Fatalf("RedactBytes(nil) = (%v, %d), want (nil, 0)", bOut, h)
	}
	if bOut, h := r.RedactBytes([]byte("clean text")); string(bOut) != "clean text" || h != 0 {
		t.Fatalf("RedactBytes(clean) = (%q, %d), want (clean text, 0)", string(bOut), h)
	}
}

func TestRedactorOptionsAndHelpers(t *testing.T) {
	rSalted := redactor.New(
		redactor.WithSalt([]byte("tenant-alpha")),
		redactor.WithMinLiteralLen(4),
		redactor.WithEntropyThreshold(3.4),
	)
	rUnsalted := redactor.New()

	tok := synthOpenAIKey()
	if rSalted.Fingerprint(tok) == rUnsalted.Fingerprint(tok) {
		t.Fatalf("expected salted fingerprint to differ from unsalted")
	}
	rSalted.RegisterLiteral("pin", "9876")
	out, hits := rSalted.RedactString("code=9876")
	if hits != 1 || !strings.Contains(out, "[REDACTED:pin:fp=") {
		t.Fatalf("WithMinLiteralLen(4) failed: out=%q hits=%d", out, hits)
	}

	if ent := redactor.ShannonEntropy(""); ent != 0 {
		t.Fatalf("ShannonEntropy(\"\") = %v, want 0", ent)
	}
	if ent := redactor.ShannonEntropy("aaaaaaaaaaaaaaaa"); ent != 0 {
		t.Fatalf("ShannonEntropy(repeated) = %v, want 0", ent)
	}
	if !redactor.IsWhitelisted("") {
		t.Fatalf("IsWhitelisted(\"\") should be true")
	}
	for _, wl := range []string{
		"[REDACTED:jwt:fp=12345678]",
		"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
		"550e8400-e29b-41d4-a716-446655440000",
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"v0.0.0-20260101000000-abcdef012345",
		"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
	} {
		if !redactor.IsWhitelisted(wl) {
			t.Errorf("IsWhitelisted(%q) = false, want true", wl)
		}
	}
	if redactor.IsWhitelisted("not-a-uuid-or-sha") {
		t.Fatalf("IsWhitelisted(arbitrary) should be false")
	}

	// Cover keyword+high-entropy edge branches: scheme prefix, all-upper identifier,
	// filesystem path, single-class digits/symbols, and secret/authorization/token keywords.
	hiEnt := synthHighEntropyValue()
	edgeInput := strings.Join([]string{
		"Authorization: Token " + hiEnt,
		"client_secret=" + hiEnt,
		"access_token=" + hiEnt,
		"api_key=MY_ALL_UPPER_CONFIG_NAME",
		"api_key=/usr/local/share/app/config",
		"api_key=12345678901234567890",
		"api_key=!!!@@@###$$$%%%^^^&&&",
		"api_key=shortval",
		"notsecret=" + hiEnt,
		"Set-Cookie: sid=" + synthCookieVal() + "; Secure; HttpOnly; Max-Age=3600",
		"Cookie: short=abc123; Path=/",
	}, "\n")
	edgeOut, edgeHits := rUnsalted.RedactString(edgeInput)
	if edgeHits != 4 {
		t.Fatalf("edgeHits = %d, want 4; out=%q", edgeHits, edgeOut)
	}
	for _, keep := range []string{"MY_ALL_UPPER_CONFIG_NAME", "/usr/local/share/app/config", "12345678901234567890", "short=abc123"} {
		if !strings.Contains(edgeOut, keep) {
			t.Errorf("expected %q to remain unredacted", keep)
		}
	}

	// Idempotent re-registration of same literal+kind hits no-op fast path.
	rSalted.RegisterLiteral("pin", "9876")
}

// TC-GAG-SEC-002: Cross-chunk 3-piece & 1-7 byte random splits + 12 MiB O(1) memory stream verification.
func TestStreamingSlidingWindowRedactorCrossChunkO1Mem(t *testing.T) {
	r := redactor.New()
	regLit := "reg_secret_" + "CrossChunk" + "Literal99"
	r.RegisterLiteral("registered", regLit)

	openAI := synthOpenAIKey()
	jwt := synthJWT()
	pemKey := synthPEMKey()
	hiEnt := synthHighEntropyValue()

	// 1. Deterministic 3-piece split right inside sk- key.
	{
		sr := redactor.NewStreamRedactor(r, 256)
		p1 := "start " + openAI[:10]
		p2 := openAI[10:22]
		p3 := openAI[22:] + " end"
		var out bytes.Buffer
		out.Write(sr.Write([]byte(p1)))
		out.Write(sr.Write([]byte(p2)))
		out.Write(sr.Write([]byte(p3)))
		out.Write(sr.Flush())

		want := "start [REDACTED:openai_key:fp=" + expectedFP(openAI) + "] end"
		if out.String() != want {
			t.Fatalf("3-piece split got %q, want %q", out.String(), want)
		}
		if sr.BufferedLen() != 0 {
			t.Fatalf("BufferedLen after Flush = %d, want 0", sr.BufferedLen())
		}
	}

	// 2. Random 1-7 byte chunks across PEM private key, long JWT, OpenAI key,
	// keyword high-entropy, registered literal, and multibyte CJK UTF-8 prose.
	{
		full := strings.Join([]string{
			"中文测试前缀：正常文本无损透传。",
			"token=" + hiEnt,
			"key=" + openAI,
			"jwt=" + jwt,
			"lit=" + regLit,
			"-----BEGIN CERTIFICATE-----\nMIIBpublicCertData\n-----END CERTIFICATE-----",
			pemKey,
			"中文后缀：全部保留。",
		}, "\n")

		want, wantHits := r.RedactString(full)

		rng := rand.New(rand.NewSource(42))
		sr := redactor.NewStreamRedactor(r, 128)
		var out bytes.Buffer
		raw := []byte(full)
		for pos := 0; pos < len(raw); {
			n := 1 + rng.Intn(7)
			if pos+n > len(raw) {
				n = len(raw) - pos
			}
			out.Write(sr.Write(raw[pos : pos+n]))
			pos += n
		}
		out.Write(sr.Flush())

		if out.String() != want {
			t.Fatalf("1-7 byte split mismatch:\ngot:  %q\nwant: %q", out.String(), want)
		}
		if sr.Hits() != wantHits {
			t.Fatalf("stream hits = %d, want %d", sr.Hits(), wantHits)
		}
	}

	// 3. 12 MiB continuous streaming O(1) memory verification with embedded split secrets
	// and a single-line non-newline burst to exercise every cut path.
	{
		sr := redactor.NewStreamRedactor(nil, 0) // default redactor + 256B window
		const totalTarget = 12 * 1024 * 1024     // 12 MiB
		line := []byte("2026-12-25 INFO worker processed request id=550e8400-e29b-41d4-a716-446655440000 commit=a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 status=ok\n")
		block := bytes.Repeat(line, 64) // ~9 KiB per write

		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)

		var totalOut int64
		var maxBuffered int
		written := 0
		secretInserted := false
		for written < totalTarget {
			if !secretInserted && written > totalTarget/2 {
				// Inject a split secret across 3 tiny chunks mid-stream.
				for _, part := range []string{"mid " + openAI[:9], openAI[9:20], openAI[20:] + "\n"} {
					emitted := sr.Write([]byte(part))
					if bytes.Contains(emitted, []byte(openAI)) {
						t.Fatalf("leaked secret in 12 MiB stream")
					}
					totalOut += int64(len(emitted))
					if b := sr.BufferedLen(); b > maxBuffered {
						maxBuffered = b
					}
				}
				secretInserted = true
			}
			emitted := sr.Write(block)
			totalOut += int64(len(emitted))
			if b := sr.BufferedLen(); b > maxBuffered {
				maxBuffered = b
			}
			written += len(block)
		}
		// Also stream a 10 KiB single line without newlines (forces maxTokenHold cut),
		// a continuous UTF-8 CJK stream with no spaces (exercises alignUTF8Back),
		// and a Bearer token near the cut boundary (exercises endsWithAuthScheme).
		longNoNL := bytes.Repeat([]byte("word "), 2200)
		totalOut += int64(len(sr.Write(longNoNL)))
		cjkNoSpace := bytes.Repeat([]byte("中文测试无空格流"), 600)
		totalOut += int64(len(sr.Write(cjkNoSpace)))
		bearerBoundary := append(bytes.Repeat([]byte("x "), 2030), []byte("Bearer "+synthBearerOpaque()+" tail")...)
		totalOut += int64(len(sr.Write(bearerBoundary)))
		totalOut += int64(len(sr.Flush()))

		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)

		if sr.Hits() != 2 {
			t.Fatalf("12 MiB stream hits = %d, want 2", sr.Hits())
		}
		if maxBuffered > 16*1024 {
			t.Fatalf("StreamRedactor buffer grew beyond O(1) bound: maxBuffered = %d bytes", maxBuffered)
		}
		if totalOut < int64(totalTarget) {
			t.Fatalf("totalOut = %d, expected >= %d", totalOut, totalTarget)
		}
		// HeapAlloc should stay tiny relative to the 12 MiB streamed payload.
		if after.HeapAlloc > before.HeapAlloc+8*1024*1024 {
			t.Fatalf("heap grew unexpectedly: before=%d after=%d", before.HeapAlloc, after.HeapAlloc)
		}
	}

	// 4. Unclosed pathological PEM header stays bounded O(1).
	{
		sr := redactor.NewStreamRedactor(r, 64)
		fakeBegin := "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n"
		sr.Write([]byte(fakeBegin))
		filler := bytes.Repeat([]byte("not-ending-line-0123456789\n"), 3000) // ~81 KiB > 64 KiB cap
		emitted := sr.Write(filler)
		if len(emitted) == 0 {
			t.Fatalf("expected pathological unclosed PEM to flush once cap exceeded")
		}
		if sr.BufferedLen() > 64*1024 {
			t.Fatalf("unclosed PEM buffer exceeded cap: %d", sr.BufferedLen())
		}
		sr.Flush()
	}

	// 5. Empty Write / Flush and dynamic long literal registration.
	{
		sr := redactor.NewStreamRedactor(r, 16)
		if out := sr.Write(nil); out != nil {
			t.Fatalf("Write(nil) = %v, want nil", out)
		}
		if out := sr.Flush(); out != nil {
			t.Fatalf("Flush() on empty stream = %v, want nil", out)
		}
		veryLongLit := strings.Repeat("longSecretPiece_", 20)
		r.RegisterLiteral("long_lit", veryLongLit)
		var out bytes.Buffer
		out.Write(sr.Write([]byte("head " + veryLongLit[:100])))
		out.Write(sr.Write([]byte(veryLongLit[100:] + " tail")))
		out.Write(sr.Flush())
		if strings.Contains(out.String(), veryLongLit) || !strings.Contains(out.String(), "[REDACTED:long_lit:fp=") {
			t.Fatalf("dynamic long literal not redacted: %q", out.String())
		}

		// Multi-line registered literal straddling cut boundary.
		mlLit := "multiline_secret_line1\nmultiline_secret_line2"
		r.RegisterLiteral("multiline_lit", mlLit)
		sr2 := redactor.NewStreamRedactor(r, 64)
		var out2 bytes.Buffer
		payload2 := strings.Repeat("safe line before\n", 40) + mlLit + "\n" + strings.Repeat("safe line after\n", 40)
		out2.Write(sr2.Write([]byte(payload2)))
		out2.Write(sr2.Flush())
		if strings.Contains(out2.String(), "multiline_secret_line1") || !strings.Contains(out2.String(), "[REDACTED:multiline_lit:fp=") {
			t.Fatalf("multiline literal across cut not redacted: %q", out2.String())
		}
	}
}

// TC-GAG-SEC-003 (URL leg): SanitizeURL and ValidateSafeWebURL.
func TestURLSanitizationAndValidation(t *testing.T) {
	sanitizeCases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"userinfo_and_query", "https://alice:s3cr3t@example.com/api/v1?token=abc&foo=bar#frag", "https://example.com/api/v1"},
		{"user_only", "https://alice@example.com/path", "https://example.com/path"},
		{"clean_url", "https://example.com/docs", "https://example.com/docs"},
		{"malformed_with_cred", "https://user:pass@bad host/path?secret=1", "https://bad host/path"},
	}
	for _, tc := range sanitizeCases {
		t.Run("sanitize/"+tc.name, func(t *testing.T) {
			got := redactor.SanitizeURL(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	validURLs := []string{
		"http://example.com",
		"https://example.com/path?x=1",
		"HTTPS://API.EXAMPLE.COM:8443/v1",
	}
	for _, u := range validURLs {
		if err := redactor.ValidateSafeWebURL(u); err != nil {
			t.Errorf("ValidateSafeWebURL(%q) unexpected error: %v", u, err)
		}
	}

	invalidURLs := []string{
		"",
		"javascript:alert(1)",
		"JAVASCRIPT:void(0)",
		"data:text/html,<script>alert(1)</script>",
		"file:///etc/passwd",
		"vbscript:msgbox(1)",
		"gopher://example.com/1",
		"ftp://example.com/file",
		"//example.com/protocol-relative",
		"https:///missing-host",
		"https://example.com/\r\ninjected",
		"https://example.com/\x00null",
		"https://example.com/\x7fdel",
		"://bad-url",
	}
	for _, u := range invalidURLs {
		err := redactor.ValidateSafeWebURL(u)
		if err == nil {
			t.Errorf("ValidateSafeWebURL(%q) = nil, want error", u)
			continue
		}
		if !errors.Is(err, redactor.ErrUnsafeWebURL) {
			t.Errorf("ValidateSafeWebURL(%q) err = %v, want errors.Is(_, ErrUnsafeWebURL)", u, err)
		}
		if !strings.Contains(err.Error(), redactor.ErrUnsafeWebURL.Error()) {
			t.Errorf("ValidateSafeWebURL(%q) error text %q missing sentinel", u, err.Error())
		}
	}
}

// TC-GAG-SEC-007 (Redactor concurrency leg): 32 goroutines under -race.
func TestRedactorConcurrencyRegression(t *testing.T) {
	r := redactor.New()
	openAI := synthOpenAIKey()
	jwt := synthJWT()

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			lit := fmt.Sprintf("worker_lit_%02d_secret", id)
			r.RegisterLiteral("worker_secret", lit)

			sr := redactor.NewStreamRedactor(r, 128)
			payload := fmt.Sprintf("g=%d key=%s jwt=%s lit=%s\n", id, openAI, jwt, lit)
			var out bytes.Buffer
			raw := []byte(payload)
			for i := 0; i < len(raw); i += 5 {
				end := i + 5
				if end > len(raw) {
					end = len(raw)
				}
				out.Write(sr.Write(raw[i:end]))
			}
			out.Write(sr.Flush())

			res := out.String()
			if strings.Contains(res, openAI) || strings.Contains(res, jwt) || strings.Contains(res, lit) {
				t.Errorf("goroutine %d leaked secret", id)
			}
		}(g)
	}
	wg.Wait()
}
