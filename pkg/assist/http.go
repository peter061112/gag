package assist

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

const maxAssistJSONBodyBytes = 1 << 20 // 1 MiB for JSON assist requests

// HandlerConfig configures the HTTP endpoints for /v1/assist/voice/* and /v1/assist/suggest.
type HandlerConfig struct {
	Voice       *VoiceService
	Suggest     *SuggestService
	RequireAuth bool // when true, requires spi.Principal on request context (401 otherwise)
}

// Handler serves the /v1/assist/* HTTP API with strict security headers and error contracts.
type Handler struct {
	cfg HandlerConfig
}

// NewHandler constructs an HTTP Handler for the assist subsystem.
func NewHandler(cfg HandlerConfig) *Handler {
	return &Handler{cfg: cfg}
}

// RegisterRoutes registers all /v1/assist/* endpoints onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/assist/voice/status", h.HandleVoiceStatus)
	mux.HandleFunc("/v1/assist/voice/transcribe", h.HandleVoiceTranscribe)
	mux.HandleFunc("/v1/assist/voice/correct", h.HandleVoiceCorrect)
	mux.HandleFunc("/v1/assist/suggest", h.HandleSuggest)
}

func writeAssistSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
}

func (h *Handler) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if !h.cfg.RequireAuth {
		return true
	}
	if _, ok := spi.PrincipalFromContext(r.Context()); !ok {
		writeAssistError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return false
	}
	return true
}

// HandleVoiceStatus serves GET /v1/assist/voice/status.
func (h *Handler) HandleVoiceStatus(w http.ResponseWriter, r *http.Request) {
	writeAssistSecurityHeaders(w)
	if r.Method != http.MethodGet {
		writeAssistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	if !h.checkAuth(w, r) {
		return
	}
	if h.cfg.Voice == nil {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(VoiceStatusResponse{
			Available:      false,
			Provider:       "unconfigured",
			MaxBytes:       MaxAudioBytes,
			MaxDurationSec: int(MaxAudioDuration.Seconds()),
			MaxConcurrency: DefaultMaxVoiceConcurrent,
		})
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(h.cfg.Voice.Status())
}

// HandleVoiceTranscribe serves POST /v1/assist/voice/transcribe.
// Accepts raw audio body or multipart/form-data ("audio" or "file" part), ignores untrusted MIME,
// enforces <= 8 MiB / <= 120s (HTTP 413), max 16 concurrency (HTTP 429 + Retry-After), and
// blocks secrets via pkg/security/redactor (HTTP 400 SENSITIVE_TEXT).
func (h *Handler) HandleVoiceTranscribe(w http.ResponseWriter, r *http.Request) {
	writeAssistSecurityHeaders(w)
	if r.Method != http.MethodPost {
		writeAssistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}
	if !h.checkAuth(w, r) {
		return
	}
	if h.cfg.Voice == nil {
		writeAssistError(w, http.StatusServiceUnavailable, "ASR_UNAVAILABLE", "voice service not configured")
		return
	}

	maxBytes := h.cfg.Voice.cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxAudioBytes
	}

	audioBytes, err := readAudioPayload(r, maxBytes)
	if err != nil {
		if errors.Is(err, ErrAudioTooLarge) {
			writeAssistError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "audio payload exceeds 8 MiB limit")
			return
		}
		writeAssistError(w, http.StatusBadRequest, "INVALID_AUDIO", "failed to read audio payload")
		return
	}

	res, err := h.cfg.Voice.Transcribe(r.Context(), audioBytes)
	if err != nil {
		switch {
		case errors.Is(err, ErrASRNotConfigured):
			writeAssistError(w, http.StatusServiceUnavailable, "ASR_UNAVAILABLE", "ASR provider not configured")
		case errors.Is(err, ErrAudioTooLarge):
			writeAssistError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "audio payload exceeds 8 MiB limit")
		case errors.Is(err, ErrAudioTooLong):
			writeAssistError(w, http.StatusRequestEntityTooLarge, "AUDIO_DURATION_EXCEEDED", "audio duration exceeds 120s limit")
		case errors.Is(err, ErrAudioInvalidFormat):
			writeAssistError(w, http.StatusBadRequest, "INVALID_AUDIO", err.Error())
		case errors.Is(err, ErrVoiceRateLimited):
			w.Header().Set("Retry-After", strconv.Itoa(h.cfg.Voice.RetryAfterSeconds()))
			writeAssistError(w, http.StatusTooManyRequests, "RATE_LIMITED", "voice transcription concurrency limit exceeded")
		case errors.Is(err, ErrSensitiveText):
			// Never echo or log the matched sensitive transcript.
			writeAssistError(w, http.StatusBadRequest, ErrCodeSensitiveText, "transcript blocked due to detected sensitive credential")
		default:
			writeAssistError(w, http.StatusBadGateway, "ASR_ERROR", "speech transcription failed")
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

func readAudioPayload(r *http.Request, maxBytes int64) ([]byte, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(nil, r.Body, maxBytes+64*1024)
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, err
		}
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					return nil, ErrAudioTooLarge
				}
				return nil, err
			}
			name := part.FormName()
			if name == "audio" || name == "file" {
				data, readErr := io.ReadAll(io.LimitReader(part, maxBytes+1))
				_ = part.Close()
				if readErr != nil {
					return nil, readErr
				}
				if int64(len(data)) > maxBytes {
					return nil, ErrAudioTooLarge
				}
				return data, nil
			}
			_ = part.Close()
		}
		return nil, ErrAudioInvalidFormat
	}

	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrAudioTooLarge
	}
	return data, nil
}

// HandleVoiceCorrect serves POST /v1/assist/voice/correct.
func (h *Handler) HandleVoiceCorrect(w http.ResponseWriter, r *http.Request) {
	writeAssistSecurityHeaders(w)
	if r.Method != http.MethodPost {
		writeAssistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}
	if !h.checkAuth(w, r) {
		return
	}
	if h.cfg.Voice == nil {
		writeAssistError(w, http.StatusServiceUnavailable, "VOICE_UNAVAILABLE", "voice service not configured")
		return
	}

	var req VoiceCorrectRequest
	if err := decodeBoundedJSON(r.Body, maxAssistJSONBodyBytes, &req); err != nil {
		writeAssistError(w, http.StatusBadRequest, "INVALID_REQUEST", "malformed JSON request")
		return
	}

	res, err := h.cfg.Voice.Correct(r.Context(), req)
	if err != nil {
		if errors.Is(err, ErrSensitiveText) {
			writeAssistError(w, http.StatusBadRequest, ErrCodeSensitiveText, "text blocked due to detected sensitive credential")
			return
		}
		writeAssistError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

// HandleSuggest serves POST /v1/assist/suggest.
func (h *Handler) HandleSuggest(w http.ResponseWriter, r *http.Request) {
	writeAssistSecurityHeaders(w)
	if r.Method != http.MethodPost {
		writeAssistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST required")
		return
	}
	if !h.checkAuth(w, r) {
		return
	}
	if h.cfg.Suggest == nil {
		writeAssistError(w, http.StatusServiceUnavailable, "SUGGEST_UNAVAILABLE", "suggest service not configured")
		return
	}

	var req SuggestRequest
	if err := decodeBoundedJSON(r.Body, maxAssistJSONBodyBytes, &req); err != nil {
		writeAssistError(w, http.StatusBadRequest, "INVALID_REQUEST", "malformed JSON request")
		return
	}

	res := h.cfg.Suggest.Suggest(r.Context(), req)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

func decodeBoundedJSON(body io.Reader, limit int64, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return errors.New("request body too large")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeAssistError(w http.ResponseWriter, status int, code, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    code,
		"error":   code,
		"message": message,
	})
}
