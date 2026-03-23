package identity

import (
	"testing"
)

func TestOIDCToAgentDID_Valid(t *testing.T) {
	claims := OIDCClaims{
		Issuer:  "https://accounts.google.com",
		Subject: "user-12345",
	}

	did, err := OIDCToAgentDID(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentDID: %v", err)
	}

	if did == "" {
		t.Fatal("expected non-empty did:key")
	}
	if did[:8] != "did:key:" {
		t.Errorf("expected did:key: prefix, got %q", did[:min(8, len(did))])
	}
}

func TestOIDCToAgentDID_Deterministic(t *testing.T) {
	claims := OIDCClaims{
		Issuer:  "https://accounts.google.com",
		Subject: "user-12345",
	}

	did1, err := OIDCToAgentDID(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentDID (1): %v", err)
	}

	did2, err := OIDCToAgentDID(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentDID (2): %v", err)
	}

	if did1 != did2 {
		t.Errorf("deterministic derivation failed: %q != %q", did1, did2)
	}
}

func TestOIDCToAgentDID_DifferentInputsDifferentDIDs(t *testing.T) {
	did1, err := OIDCToAgentDID(OIDCClaims{
		Issuer:  "https://accounts.google.com",
		Subject: "user-111",
	})
	if err != nil {
		t.Fatalf("OIDCToAgentDID (1): %v", err)
	}

	did2, err := OIDCToAgentDID(OIDCClaims{
		Issuer:  "https://accounts.google.com",
		Subject: "user-222",
	})
	if err != nil {
		t.Fatalf("OIDCToAgentDID (2): %v", err)
	}

	if did1 == did2 {
		t.Error("different subjects should produce different DIDs")
	}
}

func TestOIDCToAgentDID_MissingIssuer(t *testing.T) {
	_, err := OIDCToAgentDID(OIDCClaims{
		Subject: "user-12345",
	})
	if err == nil {
		t.Fatal("expected error for missing issuer")
	}
}

func TestOIDCToAgentDID_MissingSubject(t *testing.T) {
	_, err := OIDCToAgentDID(OIDCClaims{
		Issuer: "https://accounts.google.com",
	})
	if err == nil {
		t.Fatal("expected error for missing subject")
	}
}

func TestOIDCToAgentKeyPair_Valid(t *testing.T) {
	claims := OIDCClaims{
		Issuer:  "https://accounts.google.com",
		Subject: "user-12345",
	}

	pub, priv, err := OIDCToAgentKeyPair(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentKeyPair: %v", err)
	}

	if len(pub) != 32 {
		t.Errorf("expected 32-byte public key, got %d", len(pub))
	}
	if len(priv) != 64 {
		t.Errorf("expected 64-byte private key, got %d", len(priv))
	}

	// Verify the key pair is consistent.
	did1, err := PubKeyToDIDKey(pub)
	if err != nil {
		t.Fatalf("PubKeyToDIDKey: %v", err)
	}

	did2, err := OIDCToAgentDID(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentDID: %v", err)
	}

	if did1 != did2 {
		t.Errorf("key pair DID does not match OIDCToAgentDID: %q != %q", did1, did2)
	}
}

func TestOIDCToAgentKeyPair_MissingFields(t *testing.T) {
	_, _, err := OIDCToAgentKeyPair(OIDCClaims{})
	if err == nil {
		t.Fatal("expected error for empty claims")
	}
}

func TestOIDCToAgentDID_RoundTrip(t *testing.T) {
	claims := OIDCClaims{
		Issuer:  "https://login.microsoftonline.com/tenant-id/v2.0",
		Subject: "oid-abc-123",
		Email:   "user@example.com",
	}

	did, err := OIDCToAgentDID(claims)
	if err != nil {
		t.Fatalf("OIDCToAgentDID: %v", err)
	}

	// Verify the DID can be resolved back to a public key.
	pub, err := DIDKeyToPubKey(did)
	if err != nil {
		t.Fatalf("DIDKeyToPubKey: %v", err)
	}

	if len(pub) != 32 {
		t.Errorf("expected 32-byte public key, got %d", len(pub))
	}
}
