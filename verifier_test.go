package evp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type fakeResolver map[string][]string

func (r fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r[name], nil
}

func TestFinishVerifiesEVPToken(t *testing.T) {
	testFinishVerifiesEVPToken(t, "issuer-key", "EdDSA")
}

func TestFinishVerifiesChrome156WithGmailKeySet(t *testing.T) {
	testFinishVerifiesEVPToken(t, "", "Ed25519")
}

func testFinishVerifiesEVPToken(t *testing.T, kid string, holderAlg string) {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	unrelatedPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate unrelated issuer key: %v", err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/email-verification":
			writeJSON(t, w, issuerMetadata{
				JWKSURI:                   server.URL + "/jwks",
				SigningAlgValuesSupported: []string{"EdDSA"},
			})
		case "/jwks":
			writeJSON(t, w, keySet{Keys: []jwk{ed25519JWK("", unrelatedPub), ed25519JWK(kid, issuerPub)}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	verifier, err := New(Config{
		Origins:   []string{"https://rp.example"},
		Resolver:  fakeResolver{"_email-verification.example.com.": {"iss=" + server.URL}},
		AllowHTTP: true,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	begin, err := verifier.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	token := signedEVPToken(t, signedEVPTokenInput{
		Issuer:       server.URL,
		Email:        "user@example.com",
		Audience:     "https://rp.example",
		Nonce:        begin.Nonce,
		IssuedAt:     now,
		IssuerKeyID:  kid,
		IssuerSigner: issuerPriv,
		HolderAlg:    holderAlg,
	})

	result, err := verifier.Finish(t.Context(), FinishOptions{
		Email:   "USER@example.com",
		Token:   token,
		Session: begin.Session,
	})
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if result.Email != "user@example.com" {
		t.Fatalf("email = %q, want user@example.com", result.Email)
	}
	if !result.EmailVerified {
		t.Fatal("email was not marked verified")
	}
	if result.Issuer != server.URL {
		t.Fatalf("issuer = %q, want %q", result.Issuer, server.URL)
	}
}

func TestFinishRejectsNonceMismatch(t *testing.T) {
	ctx := context.Background()
	verifier, begin, token := testVerifierAndToken(t, "expected-nonce")
	begin.Session.Nonce = "different-nonce"
	_, err := verifier.Finish(ctx, FinishOptions{
		Email:   "user@example.com",
		Token:   token,
		Session: begin.Session,
	})
	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("error = %v, want ErrNonceMismatch", err)
	}
}

func TestFinishRejectsEmailMismatch(t *testing.T) {
	ctx := context.Background()
	verifier, begin, token := testVerifierAndToken(t, beginNonceSentinel)
	_, err := verifier.Finish(ctx, FinishOptions{
		Email:   "other@example.com",
		Token:   token,
		Session: begin.Session,
	})
	if !errors.Is(err, ErrEmailMismatch) {
		t.Fatalf("error = %v, want ErrEmailMismatch", err)
	}
}

func TestFinishRejectsAudienceMismatch(t *testing.T) {
	ctx := context.Background()
	verifier, begin, token := testVerifierAndToken(t, beginNonceSentinel)
	_, err := verifier.Finish(ctx, FinishOptions{
		Email:   "user@example.com",
		Token:   token,
		Session: begin.Session,
		Origin:  "https://other.example",
	})
	if !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("error = %v, want ErrAudienceMismatch", err)
	}
}

const beginNonceSentinel = ""

func testVerifierAndToken(t *testing.T, nonceOverride string) (*Verifier, *BeginResult, string) {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/email-verification":
			writeJSON(t, w, issuerMetadata{
				JWKSURI:                   server.URL + "/jwks",
				SigningAlgValuesSupported: []string{"EdDSA"},
			})
		case "/jwks":
			writeJSON(t, w, keySet{Keys: []jwk{ed25519JWK("issuer-key", issuerPub)}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	verifier, err := New(Config{
		Origins:   []string{"https://rp.example"},
		Resolver:  fakeResolver{"_email-verification.example.com.": {"iss=" + server.URL}},
		AllowHTTP: true,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	begin, err := verifier.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	nonce := begin.Nonce
	if nonceOverride != beginNonceSentinel {
		nonce = nonceOverride
	}
	token := signedEVPToken(t, signedEVPTokenInput{
		Issuer:       server.URL,
		Email:        "user@example.com",
		Audience:     "https://rp.example",
		Nonce:        nonce,
		IssuedAt:     now,
		IssuerKeyID:  "issuer-key",
		IssuerSigner: issuerPriv,
	})
	return verifier, begin, token
}

type signedEVPTokenInput struct {
	Issuer       string
	Email        string
	Audience     string
	Nonce        string
	IssuedAt     time.Time
	IssuerKeyID  string
	IssuerSigner ed25519.PrivateKey
	HolderAlg    string
}

func signedEVPToken(t *testing.T, input signedEVPTokenInput) string {
	t.Helper()
	holderPub, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	holderJWK := ed25519JWK("", holderPub)
	if input.HolderAlg != "" {
		holderJWK.Alg = input.HolderAlg
	}
	evtClaims := jwt.MapClaims{
		"iss":            input.Issuer,
		"iat":            input.IssuedAt.Unix(),
		"exp":            input.IssuedAt.Add(time.Minute).Unix(),
		"email":          input.Email,
		"email_verified": true,
		"cnf": map[string]any{
			"jwk": holderJWK,
		},
	}
	evtToken := jwt.NewWithClaims(jwt.SigningMethodEdDSA, evtClaims)
	if input.IssuerKeyID != "" {
		evtToken.Header["kid"] = input.IssuerKeyID
	}
	evtToken.Header["typ"] = "evt+jwt"
	evtRaw, err := evtToken.SignedString(input.IssuerSigner)
	if err != nil {
		t.Fatalf("sign evt: %v", err)
	}
	evtWithTilde := evtRaw + "~"
	sum := sha256.Sum256([]byte(evtWithTilde))
	kbClaims := jwt.MapClaims{
		"aud":     input.Audience,
		"nonce":   input.Nonce,
		"iat":     input.IssuedAt.Unix(),
		"sd_hash": base64.RawURLEncoding.EncodeToString(sum[:]),
	}
	kbToken := jwt.NewWithClaims(jwt.SigningMethodEdDSA, kbClaims)
	if input.HolderAlg != "" {
		kbToken.Header["alg"] = input.HolderAlg
	}
	kbToken.Header["typ"] = "kb+jwt"
	kbRaw, err := kbToken.SignedString(holderPriv)
	if err != nil {
		t.Fatalf("sign kb jwt: %v", err)
	}
	return evtWithTilde + kbRaw
}

func ed25519JWK(kid string, key ed25519.PublicKey) jwk {
	return jwk{
		Kty: "OKP",
		Kid: kid,
		Alg: "EdDSA",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(key),
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
}
