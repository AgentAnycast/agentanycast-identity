package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
)

// mockDNSResolver is a test double for DNS lookups.
type mockDNSResolver struct {
	records map[string][]string
	err     error
}

func (m *mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.records[name], nil
}

func testDIDKeyFromPubKey(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	didKey, err := PubKeyToDIDKey(pub)
	if err != nil {
		t.Fatalf("PubKeyToDIDKey: %v", err)
	}
	return didKey, pub
}

func TestParseDIDDNSDomain(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"did:dns:example.com", "example.com", false},
		{"did:dns:sub.example.com", "sub.example.com", false},
		{"did:dns:", "", true},
		{"did:web:example.com", "", true},
		{"did:dns:bad domain", "", true},
	}

	for _, tt := range tests {
		got, err := parseDIDDNSDomain(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseDIDDNSDomain(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("parseDIDDNSDomain(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestExtractDIDKeyFromTXT(t *testing.T) {
	didKey := "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP"

	tests := []struct {
		record string
		want   string
	}{
		{"did=" + didKey, didKey},
		{didKey, didKey},
		{"  did=" + didKey + "  ", didKey},
		{"something-else", ""},
		{"did=not-a-did-key", ""},
		{"", ""},
	}

	for _, tt := range tests {
		got := extractDIDKeyFromTXT(tt.record)
		if got != tt.want {
			t.Errorf("extractDIDKeyFromTXT(%q) = %q, want %q", tt.record, got, tt.want)
		}
	}
}

func TestResolveDIDDNS_SingleEntry(t *testing.T) {
	didKey, pub := testDIDKeyFromPubKey(t)

	resolver := &mockDNSResolver{
		records: map[string][]string{
			"_did.example.com": {"did=" + didKey},
		},
	}

	entries, err := resolveDIDDNSWithResolver(context.Background(), "did:dns:example.com", resolver)
	if err != nil {
		t.Fatalf("resolveDIDDNSWithResolver: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].DIDKey != didKey {
		t.Errorf("DIDKey = %q, want %q", entries[0].DIDKey, didKey)
	}
	if !entries[0].PublicKey.Equal(pub) {
		t.Errorf("PublicKey mismatch")
	}
}

func TestResolveDIDDNS_MultipleEntries(t *testing.T) {
	didKey1, _ := testDIDKeyFromPubKey(t)
	didKey2, _ := testDIDKeyFromPubKey(t)

	resolver := &mockDNSResolver{
		records: map[string][]string{
			"_did.example.com": {
				"did=" + didKey1,
				didKey2, // bare format
			},
		},
	}

	entries, err := resolveDIDDNSWithResolver(context.Background(), "did:dns:example.com", resolver)
	if err != nil {
		t.Fatalf("resolveDIDDNSWithResolver: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
}

func TestResolveDIDDNS_NoRecords(t *testing.T) {
	resolver := &mockDNSResolver{
		records: map[string][]string{
			"_did.example.com": {},
		},
	}

	entries, err := resolveDIDDNSWithResolver(context.Background(), "did:dns:example.com", resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(entries))
	}
}

func TestResolveDIDDNS_SkipsInvalidRecords(t *testing.T) {
	didKey, _ := testDIDKeyFromPubKey(t)

	resolver := &mockDNSResolver{
		records: map[string][]string{
			"_did.example.com": {
				"not-a-did-record",
				"did=" + didKey,
				"v=spf1 include:example.com",
			},
		},
	}

	entries, err := resolveDIDDNSWithResolver(context.Background(), "did:dns:example.com", resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry (skipping invalid), got %d", len(entries))
	}
}

func TestResolveDIDDNS_InvalidDID(t *testing.T) {
	resolver := &mockDNSResolver{}

	_, err := resolveDIDDNSWithResolver(context.Background(), "did:web:example.com", resolver)
	if err == nil {
		t.Fatal("expected error for non-did:dns input")
	}
}

func TestResolveDIDDNS_LookupError(t *testing.T) {
	resolver := &mockDNSResolver{
		err: &net.DNSError{Err: "no such host", Name: "_did.example.com"},
	}

	_, err := resolveDIDDNSWithResolver(context.Background(), "did:dns:example.com", resolver)
	if err == nil {
		t.Fatal("expected error for DNS lookup failure")
	}
}
