package sybilgate

import (
"testing"
)

func TestVerifyAndConsumePreventsReplay(t *testing.T) {
admin := address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
user1 := address("g1us8428u2a5satrlxzagqqa5m6vmuze025anjlj")
user2 := address("g125em6arxsnj49vx35f0n0z34putv5ty3376fg5")

gate := NewGate(admin, "gno.land/r/obi1web3/sybilgate_demo")
gate.AddSigner(admin, "pkce-bridge-1", "02a1b2c3d4")

// First claim succeeds
gate.VerifyAndConsume(user1, "pkce-bridge-1", "nullifier_human_001", 100, 500, "sig_valid_stub")
if !gate.IsConsumed("nullifier_human_001") {
t.Fatalf("expected nullifier_human_001 to be marked consumed")
}
if gate.ConsumedCount() != 1 {
t.Fatalf("expected count 1, got %d", gate.ConsumedCount())
}

// Replay with a second Sybil wallet must panic
defer func() {
if r := recover(); r == nil {
t.Fatalf("expected panic on duplicate nullifier replay")
}
}()
gate.VerifyAndConsume(user2, "pkce-bridge-1", "nullifier_human_001", 105, 500, "sig_valid_stub")
}

func TestVerifyAndConsumeRejectsExpiredAttestation(t *testing.T) {
admin := address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
user1 := address("g1us8428u2a5satrlxzagqqa5m6vmuze025anjlj")

gate := NewGate(admin, "gno.land/r/obi1web3/sybilgate_demo")
gate.AddSigner(admin, "pkce-bridge-1", "02a1b2c3d4")

defer func() {
if r := recover(); r == nil {
t.Fatalf("expected panic on expired attestation")
}
}()
gate.VerifyAndConsume(user1, "pkce-bridge-1", "nullifier_human_002", 501, 500, "sig_valid_stub")
}