package identity

import (
	"testing"
)

func TestSPIFFEToAgentDID_Valid(t *testing.T) {
	did, err := SPIFFEToAgentDID("spiffe://example.com/workload/agent-1")
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID: %v", err)
	}

	if did == "" {
		t.Fatal("expected non-empty did:key")
	}
	if did[:8] != "did:key:" {
		t.Errorf("expected did:key: prefix, got %q", did[:min(8, len(did))])
	}
}

func TestSPIFFEToAgentDID_Deterministic(t *testing.T) {
	spiffeID := "spiffe://example.com/workload/agent-1"

	did1, err := SPIFFEToAgentDID(spiffeID)
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID (1): %v", err)
	}

	did2, err := SPIFFEToAgentDID(spiffeID)
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID (2): %v", err)
	}

	if did1 != did2 {
		t.Errorf("deterministic derivation failed: %q != %q", did1, did2)
	}
}

func TestSPIFFEToAgentDID_DifferentInputsDifferentDIDs(t *testing.T) {
	did1, err := SPIFFEToAgentDID("spiffe://example.com/workload/agent-1")
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID (1): %v", err)
	}

	did2, err := SPIFFEToAgentDID("spiffe://example.com/workload/agent-2")
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID (2): %v", err)
	}

	if did1 == did2 {
		t.Error("different SPIFFE IDs should produce different DIDs")
	}
}

func TestSPIFFEToAgentDID_InvalidFormat(t *testing.T) {
	tests := []struct {
		name     string
		spiffeID string
	}{
		{"missing prefix", "not-a-spiffe-id"},
		{"missing workload path", "spiffe://example.com"},
		{"empty trust domain", "spiffe:///workload"},
		{"empty workload path", "spiffe://example.com/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SPIFFEToAgentDID(tt.spiffeID)
			if err == nil {
				t.Errorf("expected error for %q", tt.spiffeID)
			}
		})
	}
}

func TestSPIFFETrustDomain_Valid(t *testing.T) {
	domain, err := SPIFFETrustDomain("spiffe://example.com/workload/agent")
	if err != nil {
		t.Fatalf("SPIFFETrustDomain: %v", err)
	}
	if domain != "example.com" {
		t.Errorf("got %q, want %q", domain, "example.com")
	}
}

func TestSPIFFETrustDomain_Invalid(t *testing.T) {
	_, err := SPIFFETrustDomain("not-spiffe")
	if err == nil {
		t.Fatal("expected error for invalid SPIFFE ID")
	}
}

func TestSPIFFEToAgentDID_RoundTrip(t *testing.T) {
	spiffeID := "spiffe://cluster.local/ns/default/sa/my-agent"

	did, err := SPIFFEToAgentDID(spiffeID)
	if err != nil {
		t.Fatalf("SPIFFEToAgentDID: %v", err)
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
