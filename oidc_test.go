package identity

import (
	"errors"
	"testing"
)

func TestOIDCClaimDerivedSigningIdentityIsDisabled(t *testing.T) {
	claims := OIDCClaims{Issuer: "https://issuer.example", Subject: "subject"}
	did, err := OIDCToAgentDID(claims)
	if did != "" || !errors.Is(err, ErrIdentityKeyDerivationDisabled) {
		t.Fatal("OIDC mapping must fail closed without returning a signing DID")
	}

	public, private, err := OIDCToAgentKeyPair(claims)
	if public != nil || private != nil || !errors.Is(err, ErrIdentityKeyDerivationDisabled) {
		t.Fatal("OIDC mapping must fail closed without returning key material")
	}
}
