package sybilgate

import (
	"std"
	"testing"
)

func TestVerifyAndConsumePreventsReplay(t *testing.T) {
	admin := std.Address("g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5")
	user1 := std.Address("g1us8428u2a5satrlxzagqqa5m6vmuze025anjlj")
	user2 := std.Address("g125em6arxsnj49vx35f0n0z34putv5ty3376fg5")

	gate := NewGate(admin, "gno.land/r/obi1web3/sybilgate_demo")
	gate.AddSigner(admin, "pkce-bridge-1", "02a1b2c3d4")

	// First claim succeeds
	gate.VerifyAndConsume(user1, "pkce-bridge-1", "nullifier_human_001", 99999999, "sig_valid_stub")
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
	gate.VerifyAndConsume(user2, "pkce-bridge-1", "nullifier_human_001", 99999999, "sig_valid_stub")
}