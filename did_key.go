// Package identity provides DID (Decentralized Identifier) utilities for
// conversion between Ed25519 public keys and W3C did:key identifiers.
//
// The did:key method encodes a public key as:
//
//	did:key:z<multibase-base58btc(multicodec-prefix + raw-public-key)>
//
// For Ed25519 keys the multicodec prefix is 0xed01 (varint-encoded 0xed).
package identity

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
)

// ed25519MulticodecPrefix is the varint-encoded multicodec for Ed25519 public keys (0xed).
var ed25519MulticodecPrefix = []byte{0xed, 0x01}

// ErrUnsupportedKeyType is returned when the key type is not Ed25519.
var ErrUnsupportedKeyType = errors.New("only Ed25519 keys are supported for did:key conversion")

// ErrInvalidDIDKey is returned when the provided did:key string is malformed.
var ErrInvalidDIDKey = errors.New("invalid did:key format")

// PubKeyToDIDKey converts an Ed25519 public key to a W3C did:key string.
func PubKeyToDIDKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: invalid public key length %d", ErrUnsupportedKeyType, len(pub))
	}

	// Prepend the Ed25519 multicodec prefix.
	mcBytes := make([]byte, 0, len(ed25519MulticodecPrefix)+len(pub))
	mcBytes = append(mcBytes, ed25519MulticodecPrefix...)
	mcBytes = append(mcBytes, pub...)

	// Encode with multibase base58btc (prefix 'z').
	encoded := "z" + base58.Encode(mcBytes)

	return "did:key:" + encoded, nil
}

// DIDKeyToPubKey converts a W3C did:key string (Ed25519) back to an Ed25519 public key.
func DIDKeyToPubKey(didKey string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(didKey, "did:key:z") {
		return nil, ErrInvalidDIDKey
	}

	// Strip "did:key:z" prefix to get the base58btc-encoded payload.
	encoded := didKey[len("did:key:z"):]

	decoded, err := base58.Decode(encoded)
	if err != nil {
		return nil, fmt.Errorf("base58 decode did:key: %w", err)
	}

	// Verify and strip the Ed25519 multicodec prefix.
	if len(decoded) < len(ed25519MulticodecPrefix)+32 {
		return nil, fmt.Errorf("%w: payload too short", ErrInvalidDIDKey)
	}
	for i, b := range ed25519MulticodecPrefix {
		if decoded[i] != b {
			return nil, fmt.Errorf("%w: unexpected multicodec prefix (only Ed25519 supported)", ErrInvalidDIDKey)
		}
	}

	rawPub := decoded[len(ed25519MulticodecPrefix):]
	if len(rawPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: unexpected key length %d", ErrInvalidDIDKey, len(rawPub))
	}

	return ed25519.PublicKey(rawPub), nil
}
