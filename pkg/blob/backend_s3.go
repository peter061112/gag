package blob

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// S3Config configures the TLS-enforced S3-compatible object storage adapter.
// Presigned direct client links are intentionally unsupported; all downloads
// must flow through the application-layer authenticated sandbox handler.
type S3Config struct {
	Endpoint   string // MUST use https:// scheme
	Bucket     string
	Prefix     string
	Region     string
	AccessKey  string
	SecretKey  string
	HTTPClient *http.Client
	Clock      func() time.Time
}

// S3Backend implements Backend against any TLS-enforced S3-compatible HTTP endpoint.
type S3Backend struct {
	endpoint  *url.URL
	bucket    string
	prefix    string
	region    string
	accessKey string
	secretKey string
	client    *http.Client
	clock     func() time.Time
}

// NewS3Backend validates TLS enforcement (https:// required) and creates an S3Backend.
func NewS3Backend(cfg S3Config) (*S3Backend, error) {
	rawEP := strings.TrimSpace(cfg.Endpoint)
	if rawEP == "" {
		return nil, fmt.Errorf("%w: s3 endpoint is required", spi.ErrInvalidArgument)
	}
	u, err := url.Parse(rawEP)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: malformed s3 endpoint", spi.ErrInvalidArgument)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: scheme %q rejected", ErrInsecureS3Endpoint, u.Scheme)
	}

	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return nil, fmt.Errorf("%w: s3 bucket is required", spi.ErrInvalidArgument)
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}

	return &S3Backend{
		endpoint:  u,
		bucket:    bucket,
		prefix:    strings.Trim(strings.TrimSpace(cfg.Prefix), "/"),
		region:    region,
		accessKey: cfg.AccessKey,
		secretKey: cfg.SecretKey,
		client:    client,
		clock:     clk,
	}, nil
}

// Kind returns BackendS3 ("s3").
func (b *S3Backend) Kind() BackendKind { return BackendS3 }

func (b *S3Backend) objectURL(key string) (string, string, error) {
	if err := validateStorageKey(key); err != nil {
		return "", "", err
	}
	u := *b.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	var parts []string
	if basePath != "" {
		parts = append(parts, strings.TrimLeft(basePath, "/"))
	}
	parts = append(parts, b.bucket)
	if b.prefix != "" {
		parts = append(parts, b.prefix)
	}
	parts = append(parts, key)
	canonicalURI := "/" + strings.Join(parts, "/")
	u.Path = canonicalURI
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), canonicalURI, nil
}

// Put uploads bytes via HTTPS PUT to the S3-compatible bucket.
func (b *S3Backend) Put(ctx context.Context, key string, data []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	targetURL, canonicalURI, err := b.objectURL(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	b.signRequest(req, canonicalURI, data)

	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("blob: s3 put request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("blob: s3 put unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Get downloads bytes via HTTPS GET from the S3-compatible bucket.
func (b *S3Backend) Get(ctx context.Context, key string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targetURL, canonicalURI, err := b.objectURL(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	b.signRequest(req, canonicalURI, nil)

	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("blob: s3 get request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, spi.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("blob: s3 get unexpected status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// Delete removes the object via HTTPS DELETE (treating 404 as idempotent success).
func (b *S3Backend) Delete(ctx context.Context, key string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	targetURL, canonicalURI, err := b.objectURL(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return err
	}
	b.signRequest(req, canonicalURI, nil)

	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("blob: s3 delete request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return fmt.Errorf("blob: s3 delete unexpected status %d", resp.StatusCode)
}

// signRequest applies AWS Signature Version 4 headers when credentials are configured.
func (b *S3Backend) signRequest(req *http.Request, canonicalURI string, payload []byte) {
	payloadHash := sha256HexBytes(payload)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if b.accessKey == "" || b.secretKey == "" {
		return
	}

	now := b.clock().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)

	host := req.URL.Host
	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		"",
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, b.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexBytes([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+b.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(b.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		b.accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}
