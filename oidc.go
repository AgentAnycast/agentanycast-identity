package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
)

// OIDCClaims represents the relevant claims from an OIDC ID Token.
type OIDCClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud,omitempty"`
	Email    string `json:"email,omitempty"`
}

// OIDCToAgentDID derives a deterministic did:key from OIDC ID Token claims.
// The derivation uses SHA-256 of "{issuer}|{subject}" as the seed for an
// Ed25519 key pair, then encodes the public key as did:key.
//
// This ensures the same OIDC identity always maps to the same Agent DID.
func OIDCToAgentDID(claims OIDCClaims) (string, error) {
	if claims.Issuer == "" || claims.Subject == "" {
		return "", fmt.Errorf("oidc: issuer and subject are required")
	}

	// Deterministic key derivation: SHA-256(iss|sub)
	input := fmt.Sprintf("%s|%s", claims.Issuer, claims.Subject)
	seed := sha256.Sum256([]byte(input))
	privKey := ed25519.NewKeyFromSeed(seed[:])
	pubKey := privKey.Public().(ed25519.PublicKey)

	return PubKeyToDIDKey(pubKey)
}

// OIDCToAgentKeyPair derives a full Ed25519 key pair from OIDC claims.
// Useful when the agent needs to sign messages with the derived identity.
func OIDCToAgentKeyPair(claims OIDCClaims) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if claims.Issuer == "" || claims.Subject == "" {
		return nil, nil, fmt.Errorf("oidc: issuer and subject are required")
	}

	input := fmt.Sprintf("%s|%s", claims.Issuer, claims.Subject)
	seed := sha256.Sum256([]byte(input))
	privKey := ed25519.NewKeyFromSeed(seed[:])
	pubKey := privKey.Public().(ed25519.PublicKey)

	return pubKey, privKey, nil
}
