package identity

import (
	"crypto/ed25519"
	"errors"
)

// OIDCClaims represents the relevant claims from an OIDC ID Token.
type OIDCClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud,omitempty"`
	Email    string `json:"email,omitempty"`
}

// ErrIdentityKeyDerivationDisabled indicates that a legacy claim-derived
// signing identity must be replaced with an independently generated key.
var ErrIdentityKeyDerivationDisabled = errors.New(
	"identity-derived signing keys are disabled; generate and persist an independent key",
)

// OIDCToAgentDID returns ErrIdentityKeyDerivationDisabled.
//
// Deprecated: Use a persisted agent key with PubKeyToDIDKey and bind verified
// OIDC subjects in the relying application's authorization policy.
func OIDCToAgentDID(_ OIDCClaims) (string, error) {
	return "", ErrIdentityKeyDerivationDisabled
}

// OIDCToAgentKeyPair returns ErrIdentityKeyDerivationDisabled.
//
// Deprecated: Use LoadOrGenerateKey for the agent signing key.
func OIDCToAgentKeyPair(_ OIDCClaims) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return nil, nil, ErrIdentityKeyDerivationDisabled
}
