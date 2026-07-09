package evp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type tokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type evtClaims struct {
	Issuer         string
	Email          string
	EmailVerified  bool
	IsPrivateEmail bool
	IssuedAt       time.Time
	ExpiresAt      *time.Time
	Confirmation   jwk
}

type kbClaims struct {
	Audience string
	Nonce    string
	IssuedAt time.Time
	SDHash   string
}

func (v *Verifier) Finish(ctx context.Context, opts FinishOptions) (*Result, error) {
	if strings.TrimSpace(opts.Token) == "" {
		return nil, ErrMissingToken
	}
	now := v.clock().UTC()
	if opts.Session.Nonce == "" || now.After(opts.Session.ExpiresAt.Add(v.clockSkew)) {
		return nil, ErrInvalidSession
	}
	origins := opts.Session.Origins
	if len(origins) == 0 {
		origins = v.origins
	}
	origin := strings.TrimSpace(opts.Origin)
	if origin == "" && len(origins) == 1 {
		origin = origins[0]
	}
	return v.verifyToken(ctx, verifyTokenOptions{
		email:   opts.Email,
		token:   opts.Token,
		nonce:   opts.Session.Nonce,
		origin:  origin,
		origins: origins,
		now:     now,
	})
}

type verifyTokenOptions struct {
	email   string
	token   string
	nonce   string
	origin  string
	origins []string
	now     time.Time
}

func (v *Verifier) verifyToken(ctx context.Context, opts verifyTokenOptions) (*Result, error) {
	evtRaw, evtForHash, kbRaw, err := splitEVPToken(opts.token)
	if err != nil {
		return nil, err
	}
	evtHeader, evtUnverified, err := decodeJWT(evtRaw)
	if err != nil {
		return nil, err
	}
	if evtHeader.Typ != "" && evtHeader.Typ != "evt+jwt" {
		return nil, fmt.Errorf("%w: invalid EVT typ", ErrInvalidToken)
	}
	if !v.algorithmAllowed(evtHeader.Alg) {
		return nil, fmt.Errorf("%w: disallowed EVT alg", ErrInvalidToken)
	}
	evt, err := evtClaimsFromMap(evtUnverified, opts.now, v.clockSkew, v.maxTokenAge)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(evt.Email, opts.email) {
		return nil, ErrEmailMismatch
	}
	discoveredIssuer, err := v.discoverIssuer(ctx, evt.Email)
	if err != nil {
		return nil, err
	}
	if !issuerMatches(evt.Issuer, discoveredIssuer) {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	metadata, err := v.issuerMetadata(ctx, discoveredIssuer)
	if err != nil {
		return nil, err
	}
	if !metadata.supportsAlgorithm(evtHeader.Alg) {
		return nil, fmt.Errorf("%w: issuer does not support EVT alg", ErrInvalidToken)
	}
	keys, err := v.jwks(ctx, metadata.JWKSURI)
	if err != nil {
		return nil, err
	}
	verifiedEVT, err := v.parseSignedJWT(evtRaw, keys, evtHeader.Kid)
	if err != nil {
		return nil, err
	}
	evt, err = evtClaimsFromMap(verifiedEVT, opts.now, v.clockSkew, v.maxTokenAge)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(evt.Email, opts.email) {
		return nil, ErrEmailMismatch
	}

	kbHeader, kbUnverified, err := decodeJWT(kbRaw)
	if err != nil {
		return nil, err
	}
	if kbHeader.Typ != "" && kbHeader.Typ != "kb+jwt" {
		return nil, fmt.Errorf("%w: invalid KB-JWT typ", ErrInvalidToken)
	}
	if !v.algorithmAllowed(kbHeader.Alg) {
		return nil, fmt.Errorf("%w: disallowed KB-JWT alg", ErrInvalidToken)
	}
	kb, err := kbClaimsFromMap(kbUnverified, opts.now, v.clockSkew, v.maxTokenAge)
	if err != nil {
		return nil, err
	}
	if opts.nonce != kb.Nonce {
		return nil, ErrNonceMismatch
	}
	if !audienceAllowed(kb.Audience, opts.origin, opts.origins) {
		return nil, ErrAudienceMismatch
	}
	if kb.SDHash != sdHash(evtForHash) {
		return nil, fmt.Errorf("%w: sd_hash mismatch", ErrInvalidToken)
	}
	cnfKey, err := evt.Confirmation.publicKey()
	if err != nil {
		return nil, err
	}
	if _, err := v.parseJWTWithKey(kbRaw, cnfKey); err != nil {
		return nil, err
	}
	return &Result{
		Email:          evt.Email,
		EmailVerified:  evt.EmailVerified,
		Issuer:         evt.Issuer,
		Audience:       kb.Audience,
		Nonce:          kb.Nonce,
		IsPrivateEmail: evt.IsPrivateEmail,
		IssuedAt:       evt.IssuedAt,
		ExpiresAt:      evt.ExpiresAt,
	}, nil
}

func splitEVPToken(value string) (string, string, string, error) {
	parts := strings.Split(value, "~")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", fmt.Errorf("%w: expected EVT+KB format", ErrInvalidToken)
	}
	return parts[0], parts[0] + "~", parts[1], nil
}

func decodeJWT(raw string) (tokenHeader, jwt.MapClaims, error) {
	segments := strings.Split(raw, ".")
	if len(segments) != 3 {
		return tokenHeader{}, nil, fmt.Errorf("%w: malformed JWT", ErrInvalidToken)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return tokenHeader{}, nil, fmt.Errorf("%w: decode JWT header: %v", ErrInvalidToken, err)
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return tokenHeader{}, nil, fmt.Errorf("%w: decode JWT claims: %v", ErrInvalidToken, err)
	}
	var header tokenHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return tokenHeader{}, nil, fmt.Errorf("%w: parse JWT header: %v", ErrInvalidToken, err)
	}
	var claims jwt.MapClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return tokenHeader{}, nil, fmt.Errorf("%w: parse JWT claims: %v", ErrInvalidToken, err)
	}
	if header.Alg == "" {
		return tokenHeader{}, nil, fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	return header, claims, nil
}

func (v *Verifier) parseSignedJWT(raw string, keys keySet, kid string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		alg, ok := token.Header["alg"].(string)
		if !ok || !v.algorithmAllowed(alg) {
			return nil, fmt.Errorf("%w: disallowed alg", ErrInvalidToken)
		}
		return keys.key(kid, alg)
	}, jwt.WithValidMethods(v.allowedAlgorithmList()))
	if err != nil {
		return nil, fmt.Errorf("%w: verify JWT: %v", ErrInvalidToken, err)
	}
	return claims, nil
}

func (v *Verifier) parseJWTWithKey(raw string, key any) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		alg, ok := token.Header["alg"].(string)
		if !ok || !v.algorithmAllowed(alg) {
			return nil, fmt.Errorf("%w: disallowed alg", ErrInvalidToken)
		}
		return key, nil
	}, jwt.WithValidMethods(v.allowedAlgorithmList()))
	if err != nil {
		return nil, fmt.Errorf("%w: verify JWT: %v", ErrInvalidToken, err)
	}
	return claims, nil
}

func (v *Verifier) algorithmAllowed(alg string) bool {
	_, ok := v.allowedAlgorithms[alg]
	return ok
}

func (v *Verifier) allowedAlgorithmList() []string {
	out := make([]string, 0, len(v.allowedAlgorithms))
	for alg := range v.allowedAlgorithms {
		out = append(out, alg)
	}
	return out
}

func evtClaimsFromMap(claims jwt.MapClaims, now time.Time, skew time.Duration, maxAge time.Duration) (evtClaims, error) {
	issuer, err := stringClaim(claims, "iss")
	if err != nil {
		return evtClaims{}, err
	}
	email, err := stringClaim(claims, "email")
	if err != nil {
		return evtClaims{}, err
	}
	emailVerified, err := boolClaim(claims, "email_verified")
	if err != nil {
		return evtClaims{}, err
	}
	if !emailVerified {
		return evtClaims{}, fmt.Errorf("%w: email is not verified", ErrInvalidToken)
	}
	issuedAt, err := timeClaim(claims, "iat")
	if err != nil {
		return evtClaims{}, err
	}
	if err := validateIssuedAt(issuedAt, now, skew, maxAge); err != nil {
		return evtClaims{}, err
	}
	var expiresAt *time.Time
	if value, ok := claims["exp"]; ok {
		exp, err := numericDate(value)
		if err != nil {
			return evtClaims{}, fmt.Errorf("%w: invalid exp", ErrInvalidToken)
		}
		if now.After(exp.Add(skew)) {
			return evtClaims{}, fmt.Errorf("%w: token expired", ErrInvalidToken)
		}
		expiresAt = &exp
	}
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok {
		return evtClaims{}, fmt.Errorf("%w: missing cnf", ErrInvalidToken)
	}
	rawJWK, ok := cnf["jwk"].(map[string]any)
	if !ok {
		return evtClaims{}, fmt.Errorf("%w: missing cnf.jwk", ErrInvalidToken)
	}
	jwkBytes, err := json.Marshal(rawJWK)
	if err != nil {
		return evtClaims{}, fmt.Errorf("%w: encode cnf.jwk: %v", ErrInvalidToken, err)
	}
	var confirmation jwk
	if err := json.Unmarshal(jwkBytes, &confirmation); err != nil {
		return evtClaims{}, fmt.Errorf("%w: decode cnf.jwk: %v", ErrInvalidToken, err)
	}
	privateEmail, _ := boolClaim(claims, "is_private_email")
	return evtClaims{
		Issuer:         issuer,
		Email:          email,
		EmailVerified:  emailVerified,
		IsPrivateEmail: privateEmail,
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
		Confirmation:   confirmation,
	}, nil
}

func kbClaimsFromMap(claims jwt.MapClaims, now time.Time, skew time.Duration, maxAge time.Duration) (kbClaims, error) {
	audience, err := stringClaim(claims, "aud")
	if err != nil {
		return kbClaims{}, err
	}
	nonce, err := stringClaim(claims, "nonce")
	if err != nil {
		return kbClaims{}, err
	}
	sdHash, err := stringClaim(claims, "sd_hash")
	if err != nil {
		return kbClaims{}, err
	}
	issuedAt, err := timeClaim(claims, "iat")
	if err != nil {
		return kbClaims{}, err
	}
	if err := validateIssuedAt(issuedAt, now, skew, maxAge); err != nil {
		return kbClaims{}, err
	}
	return kbClaims{Audience: audience, Nonce: nonce, IssuedAt: issuedAt, SDHash: sdHash}, nil
}

func validateIssuedAt(issuedAt time.Time, now time.Time, skew time.Duration, maxAge time.Duration) error {
	if issuedAt.After(now.Add(skew)) {
		return fmt.Errorf("%w: token issued in the future", ErrInvalidToken)
	}
	if now.After(issuedAt.Add(maxAge).Add(skew)) {
		return fmt.Errorf("%w: token too old", ErrInvalidToken)
	}
	return nil
}

func stringClaim(claims jwt.MapClaims, name string) (string, error) {
	value, ok := claims[name].(string)
	if !ok || value == "" {
		return "", fmt.Errorf("%w: missing %s", ErrInvalidToken, name)
	}
	return value, nil
}

func boolClaim(claims jwt.MapClaims, name string) (bool, error) {
	value, ok := claims[name]
	if !ok {
		return false, fmt.Errorf("%w: missing %s", ErrInvalidToken, name)
	}
	boolValue, ok := value.(bool)
	if !ok {
		return false, fmt.Errorf("%w: invalid %s", ErrInvalidToken, name)
	}
	return boolValue, nil
}

func timeClaim(claims jwt.MapClaims, name string) (time.Time, error) {
	value, ok := claims[name]
	if !ok {
		return time.Time{}, fmt.Errorf("%w: missing %s", ErrInvalidToken, name)
	}
	return numericDate(value)
}

func numericDate(value any) (time.Time, error) {
	switch typed := value.(type) {
	case float64:
		return time.Unix(int64(typed), 0).UTC(), nil
	case json.Number:
		n, err := typed.Int64()
		if err != nil {
			return time.Time{}, err
		}
		return time.Unix(n, 0).UTC(), nil
	case int64:
		return time.Unix(typed, 0).UTC(), nil
	case int:
		return time.Unix(int64(typed), 0).UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("%w: invalid numeric date", ErrInvalidToken)
	}
}

func audienceAllowed(audience string, origin string, origins []string) bool {
	if origin != "" {
		return audience == origin
	}
	for _, candidate := range origins {
		if audience == candidate {
			return true
		}
	}
	return false
}

func sdHash(evtWithTrailingTilde string) string {
	sum := sha256.Sum256([]byte(evtWithTrailingTilde))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func IsInvalidToken(err error) bool {
	return errors.Is(err, ErrInvalidToken)
}
