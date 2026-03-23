package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/mr-tron/base58"
)

func generateTestPubKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub
}

func TestPubKeyToDIDKey(t *testing.T) {
	pub := generateTestPubKey(t)

	did, err := PubKeyToDIDKey(pub)
	if err != nil {
		t.Fatalf("PubKeyToDIDKey: %v", err)
	}

	if did == "" {
		t.Fatal("expected non-empty did:key")
	}
	if did[:8] != "did:key:" {
		t.Errorf("expected did:key: prefix, got %q", did[:8])
	}
	if did[8] != 'z' {
		t.Errorf("expected multibase base58btc prefix 'z', got %c", did[8])
	}
}

func TestDIDKeyToPubKey(t *testing.T) {
	pub := generateTestPubKey(t)

	did, err := PubKeyToDIDKey(pub)
	if err != nil {
		t.Fatalf("PubKeyToDIDKey: %v", err)
	}

	recovered, err := DIDKeyToPubKey(did)
	if err != nil {
		t.Fatalf("DIDKeyToPubKey: %v", err)
	}

	if !pub.Equal(recovered) {
		t.Errorf("round-trip failed: keys do not match")
	}
}

func TestRoundTripMultipleKeys(t *testing.T) {
	for i := 0; i < 20; i++ {
		pub := generateTestPubKey(t)

		did, err := PubKeyToDIDKey(pub)
		if err != nil {
			t.Fatalf("iteration %d: PubKeyToDIDKey: %v", i, err)
		}

		recovered, err := DIDKeyToPubKey(did)
		if err != nil {
			t.Fatalf("iteration %d: DIDKeyToPubKey: %v", i, err)
		}

		if !pub.Equal(recovered) {
			t.Errorf("iteration %d: round-trip mismatch", i)
		}
	}
}

func TestDIDKeyToPubKey_InvalidPrefix(t *testing.T) {
	_, err := DIDKeyToPubKey("not-a-did")
	if err == nil {
		t.Fatal("expected error for invalid prefix")
	}
}

func TestDIDKeyToPubKey_TooShort(t *testing.T) {
	_, err := DIDKeyToPubKey("did:key:z1234")
	if err == nil {
		t.Fatal("expected error for too-short payload")
	}
}

func TestDIDKeyToPubKey_WrongMulticodec(t *testing.T) {
	// Encode with a wrong multicodec prefix (0x00 0x01 instead of 0xed 0x01).
	fakePayload := make([]byte, 34)
	fakePayload[0] = 0x00
	fakePayload[1] = 0x01
	encoded := "did:key:z" + base58.Encode(fakePayload)

	_, err := DIDKeyToPubKey(encoded)
	if err == nil {
		t.Fatal("expected error for wrong multicodec prefix")
	}
}
