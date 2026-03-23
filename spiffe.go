package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"strings"
)

// SPIFFEToAgentDID derives a deterministic did:key from a SPIFFE ID.
// The SPIFFE ID format is: spiffe://trust-domain/workload-path
//
// The derivation uses SHA-256 of the SPIFFE ID as the seed for an
// Ed25519 key pair, then encodes the public key as did:key.
func SPIFFEToAgentDID(spiffeID string) (string, error) {
	if !strings.HasPrefix(spiffeID, "spiffe://") {
		return "", fmt.Errorf("invalid SPIFFE ID: must start with spiffe://")
	}

	parts := strings.SplitN(strings.TrimPrefix(spiffeID, "spiffe://"), "/", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("invalid SPIFFE ID: must have trust domain and workload path")
	}

	// Deterministic key derivation from SPIFFE ID.
	seed := sha256.Sum256([]byte(spiffeID))
	privKey := ed25519.NewKeyFromSeed(seed[:])
	pubKey := privKey.Public().(ed25519.PublicKey)

	return PubKeyToDIDKey(pubKey)
}

// SPIFFETrustDomain extracts the trust domain from a SPIFFE ID.
func SPIFFETrustDomain(spiffeID string) (string, error) {
	if !strings.HasPrefix(spiffeID, "spiffe://") {
		return "", fmt.Errorf("invalid SPIFFE ID format")
	}
	parts := strings.SplitN(strings.TrimPrefix(spiffeID, "spiffe://"), "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		return "", fmt.Errorf("empty trust domain")
	}
	return parts[0], nil
}
