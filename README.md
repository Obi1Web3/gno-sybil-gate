Overview

gno-sybil-gate provides a modular, privacy-preserving Sybil-resistance primitive for gno.land dApps, DAOs, governance realms, and community faucets. It enforces strict one-human, one-action guarantees via cryptographic attestations and salted nullifiers—without ever writing personally identifiable information (PII) to GnoVM state.

System Architecture

Show Code
Download diagram SVG

Repository Structure


Path	Description
p/sybilgate/
	Importable Gno library (gno.land/p/obi1web3/sybilgate) with Gate, signer rotation, domain-separated digest builder, and avl.Tree nullifier store.
r/sybilgate_demo/
	Reference Gno realm (gno.land/r/obi1web3/sybilgate_demo) implementing a live Sybil-gated governance poll with native gnoweb Render() views.
cmd/signer/
	Stateless Go HTTP attestation bridge handling OAuth 2.0 PKCE token exchange, nullifier derivation, and ECDSA attestation signing.
.github/workflows/
	Automated CI running gno test and Go unit/build checks on every push and pull request.


Quick Integration in Any Gno Realm

go
package my_dao

import (
	"std"
	"gno.land/p/obi1web3/sybilgate"
)

var gate *sybilgate.Gate

func init() {
	admin := std.CurrentRealm().Address()
	gate = sybilgate.NewGate(admin, "gno.land/r/yourname/my_dao")
	gate.AddSigner(admin, "pkce-signer-1", "02a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01")
}

func ProtectedAction(cur realm, signerID, nullifier string, expiresAt int64, sig string) {
	caller := std.PreviousRealm().Address()
	gate.VerifyAndConsume(caller, signerID, nullifier, expiresAt, sig)
	// Execute one-human, one-action logic here
}
Use code with caution.

Running Tests & Local Signer

bash
# 1. Run Gno package unit tests
gno test -v ./p/sybilgate/...

# 2. Run the off-chain PKCE attestation signer (Go)
go run ./cmd/signer
Use code with caution.

Grant Milestones (PR #21)

• [x] Pre-Grant Prototype: Core p/sybilgate AVL nullifier registry, unit tests, r/sybilgate_demo realm, CI workflow, and Go attestation signer scaffold.
• [ ] Milestone 1: Full cryptographic signature verification inside p/sybilgate & >90% gno test coverage.
• [ ] Milestone 2: End-to-end OAuth 2.0 PKCE flow & gnodev integration test suite.
• [ ] Milestone 3: gno.land testnet deployment, TypeScript/Adena client helper, and developer integration guide.

Author

• Obiwan Obibo (@obi1web3) — Portfolio · GitHub · obiwan.john.kennedy@gmail.com