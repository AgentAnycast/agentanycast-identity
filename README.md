# AgentAnycast Identity

Standalone identity library for AI agents. Provides W3C DID methods, Verifiable Credentials, signing key management, and SPIFFE trust-domain extraction.

Part of the [AgentAnycast](https://github.com/AgentAnycast) ecosystem.

## Features

- **Ed25519 key management** — generate, load, and persist key pairs
- **DID methods** — `did:key`, `did:web`, `did:dns`
- **Unified DID resolver** — dispatch to the correct method automatically
- **W3C Verifiable Credentials 2.0** — issue and verify `AgentCapabilityCredential`
- **SPIFFE** — trust-domain extraction for callers that verify workload credentials
- **Minimal dependencies** — only `crypto/ed25519` + one base58 library

## Installation

```bash
go get github.com/AgentAnycast/agentanycast-identity
```

Requires Go 1.22 or later.

## Quick Start

### Key Management

```go
import "github.com/AgentAnycast/agentanycast-identity"

// Generate or load a persistent key.
privKey, err := identity.LoadOrGenerateKey("/path/to/agent.key")

// Derive the DID.
pubKey := privKey.Public().(ed25519.PublicKey)
did, err := identity.PubKeyToDIDKey(pubKey)
// did = "did:key:z6Mkf5rG..."
```

### Verifiable Credentials

```go
// Issue a self-signed capability credential.
vc, err := identity.IssueSkillCredential(privKey, did, did, []string{
    "text-summarization",
    "translation",
})

// Verify a credential.
err = identity.VerifyCredential(vc)
```

### Enterprise subjects and agent keys

After verifying an OIDC token or SPIFFE SVID, associate its authenticated subject with the agent's independently generated, persisted key or the permissions it needs. Use the OIDC issuer and subject together as the account identifier. Agent signing and proof of key possession use the separately provisioned key.

The deprecated `OIDCToAgentDID`, `OIDCToAgentKeyPair` and `SPIFFEToAgentDID` functions return `ErrIdentityKeyDerivationDisabled`. If a deployment used those identities for signing or peer authentication, provision fresh agent keys, verify their owners, and replace the previous grants and credentials.

### Unified DID Resolution

```go
doc, err := identity.Resolve(ctx, "did:key:z6Mkf5rG...")
doc, err := identity.Resolve(ctx, "did:web:example.com:agents:alice")
doc, err := identity.Resolve(ctx, "did:dns:example.com")
```

## Supported DID Methods

| Method    | Create | Resolve | Description                                |
| --------- | ------ | ------- | ------------------------------------------ |
| `did:key` | Yes    | Yes     | Self-contained Ed25519 key in the DID      |
| `did:web` | Yes    | Yes     | HTTPS-hosted DID Document                  |
| `did:dns` | —      | Yes     | DNS TXT record lookup at `_did.<domain>`   |

## License

Apache-2.0 — see [LICENSE](LICENSE).
