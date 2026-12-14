// Package identity provides Ed25519 key management, W3C DID methods, and
// Verifiable Credentials for AI agents.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// LoadOrGenerateKey loads an Ed25519 private key from path.
// If the file does not exist, it generates a new key and saves it.
// The file stores the 64-byte Ed25519 private key (seed + public key).
func LoadOrGenerateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return generateKey()
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return generateAndSaveKey(path)
		}
		return nil, fmt.Errorf("read key file: %w", err)
	}

	return decodeKey(data)
}

func decodeKey(data []byte) (ed25519.PrivateKey, error) {
	if len(data) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid key file: expected %d bytes, got %d", ed25519.PrivateKeySize, len(data))
	}

	return ed25519.PrivateKey(data), nil
}

func generateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return priv, nil
}

func generateAndSaveKey(path string) (ed25519.PrivateKey, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}

	// A second daemon may have observed the same missing file. Publish
	// complete bytes without replacing the winner of that first-start race.
	tmp, err := os.CreateTemp(dir, ".agent-key-*")
	if err != nil {
		return nil, fmt.Errorf("create temporary key: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(priv); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return nil, fmt.Errorf("write key file: %w", err)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("publish key: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read existing key: %w", err)
		}
		return decodeKey(data)
	}

	return priv, nil
}
