package router

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Dialect enumerates supported upstream, local, and cloud gateway provider dialects.
type Dialect string

const (
	DialectOpenAI            Dialect = "openai"
	DialectOpenAIResponses   Dialect = "openai_responses"
	DialectAnthropic         Dialect = "anthropic"
	DialectDeepSeekAnthropic Dialect = "deepseek_anthropic"
	DialectOllama            Dialect = "ollama"
	DialectLlamaCpp          Dialect = "llamacpp"
	DialectVLLM              Dialect = "vllm"
	DialectSGLang            Dialect = "sglang"
	DialectAzureOpenAI       Dialect = "azure_openai"
	DialectVertexCompat      Dialect = "vertex_compat"
	DialectBedrockCompat     Dialect = "bedrock_compat"
	DialectCustomHTTP        Dialect = "custom_http"
)

// AuthSigner allows enterprise and cloud callers to inject custom request signing
// (e.g., cloud SigV4 or short-lived OAuth2 token exchange) without baking proprietary
// signers into the open-source core.
type AuthSigner interface {
	SignRequest(ctx context.Context, req *http.Request) error
}

// AuthSignerFunc adapts a plain function to the AuthSigner interface.
type AuthSignerFunc func(ctx context.Context, req *http.Request) error

// SignRequest calls f(ctx, req).
func (f AuthSignerFunc) SignRequest(ctx context.Context, req *http.Request) error {
	return f(ctx, req)
}

// EndpointConfig declaratively configures a dialect-adapted LLM provider endpoint.
type EndpointConfig struct {
	Name               string
	ProviderName       string
	Dialect            Dialect
	BaseURL            string
	Model              string
	APIKey             string
	AuthMode           llm.AuthMode
	AnthropicVersion   string
	AzureDeployment    string
	AzureAPIVersion    string
	AzureUseResponses  bool
	ExtraHeaders       map[string]string
	BodyOverrides      map[string]any
	AuthSigner         AuthSigner
	ExtractInlineThink *bool // nil -> auto-enabled for local dialects (ollama/llamacpp/vllm/sglang)
	Capabilities       llm.ModelCapabilities
	PricingLookup      llm.PricingSnapshotFunc
	TransportConfig    *TransportConfig
	Transport          http.RoundTripper
	TransportWrapper   func(http.RoundTripper) http.RoundTripper
	Redactor           *redactor.Redactor
	Metrics            *telemetry.StandardMetrics
	DriverMetrics      *llm.DriverMetrics
	Tracer             telemetry.Tracer
	IdleTimeout        time.Duration
	MaxRetries         int
	InitialBackoff     time.Duration
	MaxBackoff         time.Duration
	Clock              func() time.Time
	Sleep              func(ctx context.Context, d time.Duration) error
}

// IsLocalDialect reports whether d is a local inference server dialect.
func (d Dialect) IsLocalDialect() bool {
	switch d {
	case DialectOllama, DialectLlamaCpp, DialectVLLM, DialectSGLang:
		return true
	default:
		return false
	}
}

// NewDialectProvider creates an llm.Provider tailored to cfg.Dialect, enforcing
// HTTPS for remote endpoints, loopback plaintext allowlist for local endpoints,
// dialect-specific field trimming, Azure deployment URLs, custom AuthSigner hooks,
// and streaming inline <think> extraction.
func NewDialectProvider(cfg EndpointConfig) (llm.Provider, error) {
	if err := ValidateEndpointURL(cfg.BaseURL); err != nil {
		return nil, err
	}

	dialect := cfg.Dialect
	if dialect == "" {
		dialect = DialectOpenAI
	}

	proto := llm.ProtocolOpenAIChat
	authMode := cfg.AuthMode
	providerName := cfg.ProviderName
	caps := cfg.Capabilities
	var urlBuilder func(baseURL, endpoint, model string) string
	extractThink := false

	switch dialect {
	case DialectOpenAI:
		proto = llm.ProtocolOpenAIChat
		if providerName == "" {
			providerName = "openai"
		}
		if authMode == "" {
			authMode = llm.AuthBearer
		}

	case DialectOpenAIResponses:
		proto = llm.ProtocolOpenAIResponses
		if providerName == "" {
			providerName = "openai"
		}
		if authMode == "" {
			authMode = llm.AuthBearer
		}

	case DialectAnthropic, DialectDeepSeekAnthropic:
		proto = llm.ProtocolAnthropic
		if providerName == "" {
			if dialect == DialectDeepSeekAnthropic {
				providerName = "deepseek"
			} else {
				providerName = "anthropic"
			}
		}
		if authMode == "" {
			authMode = llm.AuthXAPIKey
		}

	case DialectOllama, DialectLlamaCpp, DialectVLLM, DialectSGLang:
		proto = llm.ProtocolOpenAIChat
		if providerName == "" {
			providerName = string(dialect)
		}
		if authMode == "" {
			if cfg.APIKey == "" {
				authMode = llm.AuthNone
			} else {
				authMode = llm.AuthBearer
			}
		}
		// Trim optional OpenAI cloud-only fields rejected by local servers.
		caps.WireQuirks.OmitPromptCacheRetention = true
		if dialect == DialectOllama || dialect == DialectLlamaCpp {
			caps.WireQuirks.OmitStreamOptions = true
			caps.WireQuirks.OmitPromptCacheKey = true
		}
		extractThink = true

	case DialectAzureOpenAI:
		if cfg.AzureUseResponses {
			proto = llm.ProtocolOpenAIResponses
		} else {
			proto = llm.ProtocolOpenAIChat
		}
		if providerName == "" {
			providerName = "azure_openai"
		}
		deployment := strings.TrimSpace(cfg.AzureDeployment)
		apiVersion := strings.TrimSpace(cfg.AzureAPIVersion)
		if deployment == "" {
			return nil, fmt.Errorf("%w: azure_openai requires AzureDeployment", llm.ErrInvalidRequest)
		}
		if apiVersion == "" {
			return nil, fmt.Errorf("%w: azure_openai requires AzureAPIVersion", llm.ErrInvalidRequest)
		}
		if authMode == "" {
			if cfg.APIKey != "" {
				authMode = llm.AuthAPIKeyHeader
			} else {
				authMode = llm.AuthNone
			}
		}
		urlBuilder = func(baseURL, endpoint, _ string) string {
			base := strings.TrimRight(baseURL, "/")
			q := url.Values{"api-version": {apiVersion}}.Encode()
			switch endpoint {
			case "/v1/chat/completions":
				return fmt.Sprintf("%s/openai/deployments/%s/chat/completions?%s", base, url.PathEscape(deployment), q)
			case "/v1/responses":
				return fmt.Sprintf("%s/openai/deployments/%s/responses?%s", base, url.PathEscape(deployment), q)
			case "/v1/embeddings":
				return fmt.Sprintf("%s/openai/deployments/%s/embeddings?%s", base, url.PathEscape(deployment), q)
			case "/v1/models":
				return fmt.Sprintf("%s/openai/models?%s", base, q)
			default:
				return fmt.Sprintf("%s%s?%s", base, endpoint, q)
			}
		}

	case DialectVertexCompat, DialectBedrockCompat, DialectCustomHTTP:
		proto = llm.ProtocolOpenAIChat
		if providerName == "" {
			providerName = string(dialect)
		}
		if authMode == "" {
			if cfg.APIKey != "" {
				authMode = llm.AuthBearer
			} else {
				authMode = llm.AuthNone
			}
		}

	default:
		return nil, fmt.Errorf("%w: unknown dialect %q", llm.ErrInvalidRequest, dialect)
	}

	if cfg.ExtractInlineThink != nil {
		extractThink = *cfg.ExtractInlineThink
	} else if caps.WireQuirks.ExtractInlineThinkTags {
		extractThink = true
	}

	rt := cfg.Transport
	if rt == nil && cfg.TransportConfig != nil {
		built, err := BuildHTTPTransport(*cfg.TransportConfig)
		if err != nil {
			return nil, err
		}
		rt = built
	}

	var signerFn func(ctx context.Context, req *http.Request) error
	if cfg.AuthSigner != nil {
		signerFn = cfg.AuthSigner.SignRequest
	}

	client, err := llm.NewClient(llm.Config{
		ProviderName:     providerName,
		Protocol:         proto,
		BaseURL:          cfg.BaseURL,
		APIKey:           cfg.APIKey,
		AuthMode:         authMode,
		AnthropicVersion: cfg.AnthropicVersion,
		ExtraHeaders:     cfg.ExtraHeaders,
		BodyOverrides:    cfg.BodyOverrides,
		Capabilities:     caps,
		PricingLookup:    cfg.PricingLookup,
		Transport:        rt,
		TransportWrapper: cfg.TransportWrapper,
		RequestSigner:    signerFn,
		URLBuilder:       urlBuilder,
		Redactor:         cfg.Redactor,
		Metrics:          cfg.Metrics,
		DriverMetrics:    cfg.DriverMetrics,
		Tracer:           cfg.Tracer,
		IdleTimeout:      cfg.IdleTimeout,
		MaxRetries:       cfg.MaxRetries,
		InitialBackoff:   cfg.InitialBackoff,
		MaxBackoff:       cfg.MaxBackoff,
		Clock:            cfg.Clock,
		Sleep:            cfg.Sleep,
	})
	if err != nil {
		return nil, err
	}

	if extractThink {
		return &thinkExtractingProvider{inner: client}, nil
	}
	return client, nil
}

type thinkExtractingProvider struct {
	inner llm.Provider
}

func (p *thinkExtractingProvider) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	ch, err := p.inner.Stream(ctx, req)
	if err != nil {
		return nil, err
	}
	return WrapStreamWithThinkExtractor(ctx, ch), nil
}

func (p *thinkExtractingProvider) CountTokens(ctx context.Context, req llm.Request) (int64, error) {
	return p.inner.CountTokens(ctx, req)
}

func (p *thinkExtractingProvider) ListModels(ctx context.Context) ([]llm.ModelInfo, error) {
	return p.inner.ListModels(ctx)
}

func (p *thinkExtractingProvider) Embed(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return p.inner.Embed(ctx, req)
}
