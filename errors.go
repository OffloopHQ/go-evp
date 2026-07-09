package evp

import "errors"

var (
	ErrMissingToken     = errors.New("evp: missing token")
	ErrInvalidToken     = errors.New("evp: invalid token")
	ErrInvalidSession   = errors.New("evp: invalid session")
	ErrEmailMismatch    = errors.New("evp: email mismatch")
	ErrNonceMismatch    = errors.New("evp: nonce mismatch")
	ErrAudienceMismatch = errors.New("evp: audience mismatch")
	ErrIssuerDiscovery  = errors.New("evp: issuer discovery failed")
)
