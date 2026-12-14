package identity

import (
	"errors"
	"testing"
)

func TestSPIFFEClaimDerivedSigningIdentityIsDisabled(t *testing.T) {
	did, err := SPIFFEToAgentDID("spiffe://example.com/workload/agent")
	if did != "" || !errors.Is(err, ErrIdentityKeyDerivationDisabled) {
		t.Fatal("SPIFFE mapping must fail closed without returning a signing DID")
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
