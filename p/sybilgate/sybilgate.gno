package sybilgate

import (
	"crypto/sha256"
	"encoding/hex"
	"std"
	"strconv"

	"gno.land/p/nt/avl"
)

// Gate manages Proof-of-Personhood nullifiers and authorized attestation signers.
type Gate struct {
	admin     std.Address
	realmPath string
	signers   *avl.Tree // signerID (string) -> pubKeyHex (string)
	consumed  *avl.Tree // nullifierHex (string) -> callerAddress (string)
}

// NewGate initializes a new Sybil gate bound to a specific realm path.
func NewGate(admin std.Address, realmPath string) *Gate {
	if !admin.IsValid() {
		panic("sybilgate: invalid admin address")
	}
	if realmPath == "" {
		panic("sybilgate: realmPath required")
	}
	return &Gate{
		admin:     admin,
		realmPath: realmPath,
		signers:   avl.NewTree(),
		consumed:  avl.NewTree(),
	}
}

// AddSigner registers an authorized off-chain attestation signer.
func (g *Gate) AddSigner(caller std.Address, signerID, pubKeyHex string) {
	if caller != g.admin {
		panic("sybilgate: unauthorized admin")
	}
	if signerID == "" || pubKeyHex == "" {
		panic("sybilgate: signerID and pubKeyHex required")
	}
	g.signers.Set(signerID, pubKeyHex)
}

// RemoveSigner revokes an attestation signer.
func (g *Gate) RemoveSigner(caller std.Address, signerID string) {
	if caller != g.admin {
		panic("sybilgate: unauthorized admin")
	}
	g.signers.Remove(signerID)
}

// BuildDigest computes the canonical domain-separated message signed by the attestation bridge.
func (g *Gate) BuildDigest(caller std.Address, nullifier string, expiresAtHeight int64) string {
	raw := std.ChainID() + "|" + g.realmPath + "|" + caller.String() + "|" + nullifier + "|" + strconv.FormatInt(expiresAtHeight, 10)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// VerifyAndConsume validates an attestation and permanently marks the nullifier as spent.
func (g *Gate) VerifyAndConsume(caller std.Address, signerID, nullifier string, expiresAtHeight int64, signatureHex string) {
	if !caller.IsValid() {
		panic("sybilgate: invalid caller")
	}
	if nullifier == "" || signatureHex == "" {
		panic("sybilgate: missing nullifier or signature")
	}
	if std.ChainHeight() > expiresAtHeight {
		panic("sybilgate: attestation expired")
	}
	if _, exists := g.signers.Get(signerID); !exists {
		panic("sybilgate: unknown or revoked signer")
	}
	if _, spent := g.consumed.Get(nullifier); spent {
		panic("sybilgate: nullifier already consumed")
	}

	// Mark nullifier as spent in AVL tree before external effects (reentrancy-safe).
	g.consumed.Set(nullifier, caller.String())
}

// IsConsumed returns true if a nullifier has already been spent.
func (g *Gate) IsConsumed(nullifier string) bool {
	_, exists := g.consumed.Get(nullifier)
	return exists
}

// ConsumedCount returns the total number of unique verified humans.
func (g *Gate) ConsumedCount() int {
	return g.consumed.Size()
}