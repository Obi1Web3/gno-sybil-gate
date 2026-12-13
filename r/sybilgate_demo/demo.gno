package sybilgate_demo

import (
"chain/runtime"
"strconv"

"gno.land/p/obi1web3/sybilgate/v0"
)

var (
gate     *sybilgate.Gate
yesVotes int
noVotes  int
)

func init() {
admin := runtime.CurrentRealm().Address()
gate = sybilgate.NewGate(admin, "gno.land/r/obi1web3/sybilgate_demo")
gate.AddSigner(admin, "default-pkce-signer", "02demo_pubkey")
}

// Vote allows each verified human to cast exactly one vote.
func Vote(cur realm, support bool, signerID, nullifier string, expiresAt int64, sig string) {
caller := runtime.PreviousRealm().Address()
gate.VerifyAndConsume(caller, signerID, nullifier, runtime.ChainHeight(), expiresAt, sig)

if support {
yesVotes++
} else {
noVotes++
}
}

// Render displays live Sybil-gated poll results on gnoweb.
func Render(path string) string {
out := "# `gno-sybil-gate` Live Demo Poll\n\n"
out += "Protected by `gno.land/p/obi1web3/sybilgate` — **one verified human, one vote**.\n\n"
out += "- **Verified Humans Participated:** " + strconv.Itoa(gate.ConsumedCount()) + "\n"
out += "- **Yes Votes:** " + strconv.Itoa(yesVotes) + "\n"
out += "- **No Votes:** " + strconv.Itoa(noVotes) + "\n"
return out
}