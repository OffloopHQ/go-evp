package evp

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const TokenFieldName = "email_verification_token"

type Verifier struct {
	origins           []string
	httpClient        *http.Client
	resolver          TXTResolver
	clock             func() time.Time
	nonceBytes        int
	sessionTTL        time.Duration
	maxTokenAge       time.Duration
	clockSkew         time.Duration
	cacheTTL          time.Duration
	allowedAlgorithms map[string]struct{}
	allowHTTP         bool

	mu            sync.Mutex
	metadataCache map[string]cachedMetadata
	jwksCache     map[string]cachedKeySet
}

type cachedMetadata struct {
	metadata issuerMetadata
	expires  time.Time
}

type cachedKeySet struct {
	keys    keySet
	expires time.Time
}

func New(config Config) (*Verifier, error) {
	origins := compactStrings(config.Origins)
	if len(origins) == 0 {
		return nil, fmt.Errorf("evp: at least one origin is required")
	}
	nonceBytes := config.NonceBytes
	if nonceBytes == 0 {
		nonceBytes = 32
	}
	if nonceBytes < 16 {
		return nil, fmt.Errorf("evp: nonce must contain at least 128 bits of entropy")
	}
	sessionTTL := config.SessionTTL
	if sessionTTL == 0 {
		sessionTTL = 5 * time.Minute
	}
	maxTokenAge := config.MaxTokenAge
	if maxTokenAge == 0 {
		maxTokenAge = 5 * time.Minute
	}
	clockSkew := config.ClockSkew
	if clockSkew == 0 {
		clockSkew = time.Minute
	}
	cacheTTL := config.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = 5 * time.Minute
	}
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}
	client := config.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resolver := config.Resolver
	if resolver == nil {
		resolver = netTXTResolver{}
	}
	algorithms := config.AllowedAlgorithms
	if len(algorithms) == 0 {
		algorithms = []string{"EdDSA", "Ed25519", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}
	}
	allowed := make(map[string]struct{}, len(algorithms))
	for _, alg := range algorithms {
		alg = strings.TrimSpace(alg)
		if alg == "" || strings.EqualFold(alg, "none") {
			return nil, fmt.Errorf("evp: invalid allowed algorithm %q", alg)
		}
		allowed[alg] = struct{}{}
	}
	return &Verifier{
		origins:           origins,
		httpClient:        client,
		resolver:          resolver,
		clock:             clock,
		nonceBytes:        nonceBytes,
		sessionTTL:        sessionTTL,
		maxTokenAge:       maxTokenAge,
		clockSkew:         clockSkew,
		cacheTTL:          cacheTTL,
		allowedAlgorithms: allowed,
		allowHTTP:         config.AllowHTTP,
		metadataCache:     map[string]cachedMetadata{},
		jwksCache:         map[string]cachedKeySet{},
	}, nil
}

func (v *Verifier) Begin() (*BeginResult, error) {
	nonce, err := randomNonce(v.nonceBytes)
	if err != nil {
		return nil, err
	}
	now := v.clock().UTC()
	session := SessionData{
		Nonce:     nonce,
		Origins:   append([]string(nil), v.origins...),
		CreatedAt: now,
		ExpiresAt: now.Add(v.sessionTTL),
	}
	return &BeginResult{Session: session, Nonce: nonce, TokenFieldName: TokenFieldName}, nil
}

func randomNonce(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("evp: generate nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func compactStrings(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
