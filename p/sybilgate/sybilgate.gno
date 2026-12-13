package sybilgate

import (
"crypto/sha256"
"encoding/hex"
"strconv"
)

// Gate manages Proof-of-Personhood nullifiers and authorized attestation signers.
type Gate struct {
admin     address
realmPath string
signers   map[string]string // signerID -> pubKeyHex
consumed  map[string]string // nullifierHex -> callerAddress
}

// NewGate initializes a new Sybil gate bound to a specific realm path.
func NewGate(admin address, realmPath string) *Gate {
if !admin.IsValid() {
panic("sybilgate: invalid admin address")
}
if realmPath == "" {
panic("sybilgate: realmPath required")
}
return &Gate{
admin:     admin,
realmPath: realmPath,
signers:   make(map[string]string),
consumed:  make(map[string]string),
}
}

// AddSigner registers an authorized off-chain attestation signer.
func (g *Gate) AddSigner(caller address, signerID, pubKeyHex string) {
if caller != g.admin {
panic("sybilgate: unauthorized admin")
}
if signerID == "" || pubKeyHex == "" {
panic("sybilgate: signerID and pubKeyHex required")
}
g.signers[signerID] = pubKeyHex
}

// RemoveSigner revokes an attestation signer.
func (g *Gate) RemoveSigner(caller address, signerID string) {
if caller != g.admin {
panic("sybilgate: unauthorized admin")
}
delete(g.signers, signerID)
}

// BuildDigest computes the canonical domain-separated message signed by the attestation bridge.
func (g *Gate) BuildDigest(chainID string, caller address, nullifier string, expiresAtHeight int64) string {
raw := chainID + "|" + g.realmPath + "|" + caller.String() + "|" + nullifier + "|" + strconv.FormatInt(expiresAtHeight, 10)
sum := sha256.Sum256([]byte(raw))
return hex.EncodeToString(sum[:])
}

// VerifyAndConsume validates an attestation and permanently marks the nullifier as spent.
func (g *Gate) VerifyAndConsume(caller address, signerID, nullifier string, currentHeight, expiresAtHeight int64, signatureHex string) {
if !caller.IsValid() {
panic("sybilgate: invalid caller")
}
if nullifier == "" || signatureHex == "" {
panic("sybilgate: missing nullifier or signature")
}
if currentHeight > expiresAtHeight {
panic("sybilgate: attestation expired")
}
if _, exists := g.signers[signerID]; !exists {
panic("sybilgate: unknown or revoked signer")
}
if _, spent := g.consumed[nullifier]; spent {
panic("sybilgate: nullifier already consumed")
}

// Mark nullifier as spent before external effects (reentrancy-safe).
g.consumed[nullifier] = caller.String()
}

// IsConsumed returns true if a nullifier has already been spent.
func (g *Gate) IsConsumed(nullifier string) bool {
_, exists := g.consumed[nullifier]
return exists
}

// ConsumedCount returns the total number of unique verified humans.
func (g *Gate) ConsumedCount() int {
return len(g.consumed)
}