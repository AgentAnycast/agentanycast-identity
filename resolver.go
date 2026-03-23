package identity

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
)

// Resolve resolves a DID string to a DID Document.
// Supports did:key, did:web, and did:dns methods.
func Resolve(ctx context.Context, did string) (*DIDDocument, error) {
	switch {
	case strings.HasPrefix(did, "did:key:"):
		return resolveDidKey(did)
	case strings.HasPrefix(did, "did:web:"):
		return ResolveDIDWeb(ctx, did)
	case strings.HasPrefix(did, "did:dns:"):
		return resolveDidDns(ctx, did)
	default:
		return nil, fmt.Errorf("unsupported DID method: %s", did)
	}
}

// resolveDidKey creates a DIDDocument from the public key encoded in a did:key.
func resolveDidKey(did string) (*DIDDocument, error) {
	pub, err := DIDKeyToPubKey(did)
	if err != nil {
		return nil, fmt.Errorf("resolve did:key: %w", err)
	}

	return buildDIDKeyDocument(did, pub), nil
}

// buildDIDKeyDocument constructs a DID Document for a did:key identifier.
func buildDIDKeyDocument(did string, pub ed25519.PublicKey) *DIDDocument {
	keyID := did + "#" + did[len("did:key:"):]

	// Encode public key as multibase base58btc.
	mcBytes := make([]byte, 0, len(ed25519MulticodecPrefix)+len(pub))
	mcBytes = append(mcBytes, ed25519MulticodecPrefix...)
	mcBytes = append(mcBytes, pub...)
	multibaseKey := "z" + base58.Encode(mcBytes)

	return &DIDDocument{
		Context: []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/suites/ed2020/v1",
		},
		ID: did,
		VerificationMethod: []VerificationMethod{
			{
				ID:                 keyID,
				Type:               "Ed25519VerificationKey2020",
				Controller:         did,
				PublicKeyMultibase: multibaseKey,
			},
		},
		Authentication: []string{keyID},
	}
}

// resolveDidDns resolves a did:dns to a DIDDocument by looking up the first
// did:key entry and resolving that.
func resolveDidDns(ctx context.Context, did string) (*DIDDocument, error) {
	entries, err := ResolveDIDDNS(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("resolve did:dns: %w", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("resolve did:dns: no entries found for %s", did)
	}

	// Resolve the first did:key entry.
	return resolveDidKey(entries[0].DIDKey)
}
