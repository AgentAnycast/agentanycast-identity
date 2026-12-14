package identity

import (
	"fmt"
	"strings"
)

// SPIFFEToAgentDID returns ErrIdentityKeyDerivationDisabled.
//
// Deprecated: Verify the workload's SVID and bind it to the separately
// provisioned agent identity in the relying application's policy.
func SPIFFEToAgentDID(_ string) (string, error) {
	return "", ErrIdentityKeyDerivationDisabled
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
