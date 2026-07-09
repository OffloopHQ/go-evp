package evp

import (
	"context"
	"net/http"
	"time"
)

type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type Config struct {
	Origins           []string
	HTTPClient        *http.Client
	Resolver          TXTResolver
	Clock             func() time.Time
	NonceBytes        int
	SessionTTL        time.Duration
	MaxTokenAge       time.Duration
	ClockSkew         time.Duration
	CacheTTL          time.Duration
	AllowedAlgorithms []string
	AllowHTTP         bool
}

type SessionData struct {
	Nonce     string    `json:"nonce"`
	Origins   []string  `json:"origins"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type BeginResult struct {
	Session        SessionData `json:"session"`
	Nonce          string      `json:"nonce"`
	TokenFieldName string      `json:"token_field_name"`
}

type FinishOptions struct {
	Email   string
	Token   string
	Session SessionData
	Origin  string
}

type Result struct {
	Email          string
	EmailVerified  bool
	Issuer         string
	Audience       string
	Nonce          string
	IsPrivateEmail bool
	IssuedAt       time.Time
	ExpiresAt      *time.Time
}
