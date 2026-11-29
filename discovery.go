package evp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

type netTXTResolver struct{}

func (netTXTResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	resolver := net.DefaultResolver
	return resolver.LookupTXT(ctx, name)
}

type issuerMetadata struct {
	IssuanceEndpoint          string   `json:"issuance_endpoint"`
	JWKSURI                   string   `json:"jwks_uri"`
	SigningAlgValuesSupported []string `json:"signing_alg_values_supported"`
	WebAuthnSupported         bool     `json:"webauthn_supported"`
	PrivateEmailSupported     bool     `json:"private_email_supported"`
}

func (v *Verifier) discoverIssuer(ctx context.Context, email string) (string, error) {
	domain, err := emailDomain(email)
	if err != nil {
		return "", err
	}
	// Use an absolute DNS name so search suffixes cannot supply a delegation.
	records, err := v.resolver.LookupTXT(ctx, "_email-verification."+domain+".")
	if err != nil {
		return "", fmt.Errorf("%w: lookup TXT: %v", ErrIssuerDiscovery, err)
	}
	var issuer string
	for _, record := range records {
		for _, part := range strings.Fields(record) {
			if !strings.HasPrefix(part, "iss=") {
				continue
			}
			if issuer != "" {
				return "", fmt.Errorf("%w: multiple issuer records", ErrIssuerDiscovery)
			}
			issuer = strings.TrimPrefix(part, "iss=")
		}
	}
	if issuer == "" {
		return "", fmt.Errorf("%w: missing issuer record", ErrIssuerDiscovery)
	}
	return issuer, nil
}

func emailDomain(email string) (string, error) {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidToken)
	}
	domain := strings.TrimSuffix(strings.ToLower(email[at+1:]), ".")
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", fmt.Errorf("%w: invalid email domain: %v", ErrInvalidToken, err)
	}
	if ascii == "" || strings.Contains(ascii, "/") {
		return "", fmt.Errorf("%w: invalid email domain", ErrInvalidToken)
	}
	return ascii, nil
}

func (v *Verifier) issuerMetadata(ctx context.Context, issuer string) (issuerMetadata, error) {
	now := v.clock()
	v.mu.Lock()
	if cached, ok := v.metadataCache[issuer]; ok && now.Before(cached.expires) {
		v.mu.Unlock()
		return cached.metadata, nil
	}
	v.mu.Unlock()

	metadataURL, err := v.metadataURL(issuer)
	if err != nil {
		return issuerMetadata{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return issuerMetadata{}, fmt.Errorf("evp: build metadata request: %w", err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return issuerMetadata{}, fmt.Errorf("evp: fetch issuer metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return issuerMetadata{}, fmt.Errorf("evp: fetch issuer metadata: status %d", resp.StatusCode)
	}
	var metadata issuerMetadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&metadata); err != nil {
		return issuerMetadata{}, fmt.Errorf("evp: decode issuer metadata: %w", err)
	}
	if metadata.JWKSURI == "" {
		return issuerMetadata{}, fmt.Errorf("evp: issuer metadata missing jwks_uri")
	}
	if err := v.validateHTTPSURL(metadata.JWKSURI); err != nil {
		return issuerMetadata{}, fmt.Errorf("evp: invalid jwks_uri: %w", err)
	}
	v.mu.Lock()
	v.metadataCache[issuer] = cachedMetadata{metadata: metadata, expires: now.Add(v.cacheTTL)}
	v.mu.Unlock()
	return metadata, nil
}

func (v *Verifier) metadataURL(issuer string) (string, error) {
	if strings.Contains(issuer, "://") {
		u, err := url.Parse(issuer)
		if err != nil {
			return "", fmt.Errorf("evp: invalid issuer: %w", err)
		}
		if err := v.validateURLScheme(u); err != nil {
			return "", err
		}
		u.Path = strings.TrimRight(u.Path, "/") + "/.well-known/email-verification"
		u.RawQuery = ""
		u.Fragment = ""
		return u.String(), nil
	}
	host := strings.TrimSpace(issuer)
	if host == "" || strings.Contains(host, "/") {
		return "", fmt.Errorf("evp: invalid issuer")
	}
	return "https://" + host + "/.well-known/email-verification", nil
}

func (v *Verifier) validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	return v.validateURLScheme(u)
}

func (v *Verifier) validateURLScheme(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	if v.allowHTTP && u.Scheme == "http" {
		return nil
	}
	return fmt.Errorf("evp: URL must use https")
}

func (v *Verifier) jwks(ctx context.Context, jwksURI string) (keySet, error) {
	now := v.clock()
	v.mu.Lock()
	if cached, ok := v.jwksCache[jwksURI]; ok && now.Before(cached.expires) {
		v.mu.Unlock()
		return cached.keys, nil
	}
	v.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return keySet{}, fmt.Errorf("evp: build jwks request: %w", err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return keySet{}, fmt.Errorf("evp: fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return keySet{}, fmt.Errorf("evp: fetch jwks: status %d", resp.StatusCode)
	}
	var keys keySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&keys); err != nil {
		return keySet{}, fmt.Errorf("evp: decode jwks: %w", err)
	}
	v.mu.Lock()
	v.jwksCache[jwksURI] = cachedKeySet{keys: keys, expires: now.Add(v.cacheTTL)}
	v.mu.Unlock()
	return keys, nil
}

func issuerMatches(claimed string, discovered string) bool {
	claimed = strings.TrimRight(strings.TrimSpace(claimed), "/")
	discovered = strings.TrimRight(strings.TrimSpace(discovered), "/")
	if claimed == discovered {
		return true
	}
	return claimed == "https://"+discovered
}

func (metadata issuerMetadata) supportsAlgorithm(alg string) bool {
	if len(metadata.SigningAlgValuesSupported) == 0 {
		return ed25519Alias(alg) == "EdDSA"
	}
	for _, supported := range metadata.SigningAlgValuesSupported {
		if ed25519Alias(supported) == ed25519Alias(alg) {
			return true
		}
	}
	return false
}
