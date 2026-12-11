gno-sybil-gate

Reusable Proof-of-Personhood (PoP) Package & Reference Realm for gno.land
gno-sybil-gate provides a modular, privacy-preserving Sybil-resistance primitive for gno.land dApps, DAOs, governance realms, and community faucets—enforcing strict one-human, one-action guarantees without storing personally identifiable information (PII) on-chain.
Grant Proposal: gnolang/grants#21

Architecture Overview

Show Code
Download diagram SVG

Repository Layout

• p/sybilgate/ — Importable Gno library (gno.land/p/obi1web3/sybilgate) providing Gate, signer management, domain-separated digest construction, expiration checks, and avl.Tree-backed nullifier tracking.
• r/sybilgate_demo/ — Reference Gno realm (gno.land/r/obi1web3/sybilgate_demo) demonstrating a live Sybil-gated governance poll with native gnoweb Render() output.

Quick Usage in Any Gno Realm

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
	gate.AddSigner(admin, "pkce-signer-1", "<authorized_pubkey_hex>")
}

func ProtectedAction(cur realm, signerID, nullifier string, expiresAt int64, sig string) {
	caller := std.PreviousRealm().Address()
	gate.VerifyAndConsume(caller, signerID, nullifier, expiresAt, sig)
	// Execute one-human, one-action logic here
}
Use code with caution.

Running Unit Tests Locally

With the gno CLI installed:
bash
gno test ./p/sybilgate/...
Use code with caution.

Roadmap (Grant Milestones)

• Milestone 1: Core p/sybilgate package, cryptographic signature verification, and >90% gno test coverage.
• Milestone 2: Stateless Go OAuth 2.0 PKCE / PoP attestation signer + r/sybilgate_demo integration tests on gnodev.
• Milestone 3: Public gno.land testnet deployment, TypeScript/Adena client helper, and developer integration guide.

Author & Contact

• Builder: Obiwan Obibo (@obi1web3)
• Portfolio: https://obi1web3.github.io
• Email: obiwan.john.kennedy@gmail.com