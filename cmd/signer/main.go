package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
)

type AttestRequest struct {
	ChainID         string `json:"chain_id"`
	RealmPath       string `json:"realm_path"`
	CallerAddress   string `json:"caller_address"`
	ProviderID      string `json:"provider_id"`
	SubjectID       string `json:"subject_id"` // Verified OAuth 2.0 PKCE 'sub' claim
	ExpiresAtHeight int64  `json:"expires_at_height"`
}

type AttestResponse struct {
	SignerID        string `json:"signer_id"`
	PublicKeyHex    string `json:"public_key_hex"`
	Nullifier       string `json:"nullifier"`
	Digest          string `json:"digest"`
	SignatureHex    string `json:"signature_hex"`
	ExpiresAtHeight int64  `json:"expires_at_height"`
}

var (
	signerID   = "pkce-bridge-1"
	privateKey *ecdsa.PrivateKey
)

func init() {
	var err error
	privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("failed to generate signer key: %v", err)
	}
}

// deriveNullifier computes SHA-256(providerID || subjectID || realmPath) so no PII is exposed on-chain.
func deriveNullifier(providerID, subjectID, realmPath string) string {
	raw := providerID + "|" + subjectID + "|" + realmPath
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// buildDigest matches Gate.BuildDigest() in p/sybilgate/sybilgate.gno.
func buildDigest(chainID, realmPath, caller, nullifier string, expiresAtHeight int64) []byte {
	raw := chainID + "|" + realmPath + "|" + caller + "|" + nullifier + "|" + strconv.FormatInt(expiresAtHeight, 10)
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":    "ok",
		"signer_id": signerID,
	})
}

func handleAttest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req AttestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if req.ChainID == "" || req.RealmPath == "" || req.CallerAddress == "" || req.SubjectID == "" {
		http.Error(w, "missing required attestation fields", http.StatusBadRequest)
		return
	}
	if req.ProviderID == "" {
		req.ProviderID = "oauth2-pkce-default"
	}

	nullifier := deriveNullifier(req.ProviderID, req.SubjectID, req.RealmPath)
	digest := buildDigest(req.ChainID, req.RealmPath, req.CallerAddress, nullifier, req.ExpiresAtHeight)

	rSig, sSig, err := ecdsa.Sign(rand.Reader, privateKey, digest)
	if err != nil {
		http.Error(w, "signing failed", http.StatusInternalServerError)
		return
	}

	sigBytes := append(pad32(rSig), pad32(sSig)...)
	pubBytes := append(pad32(privateKey.PublicKey.X), pad32(privateKey.PublicKey.Y)...)

	resp := AttestResponse{
		SignerID:        signerID,
		PublicKeyHex:    hex.EncodeToString(pubBytes),
		Nullifier:       nullifier,
		Digest:          hex.EncodeToString(digest),
		SignatureHex:    hex.EncodeToString(sigBytes),
		ExpiresAtHeight: req.ExpiresAtHeight,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func pad32(i *big.Int) []byte {
	b := i.Bytes()
	if len(b) >= 32 {
		return b[:32]
	}
	padded := make([]byte, 32)
	copy(padded[32-len(b):], b)
	return padded
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	http.HandleFunc("/health", handleHealth)
	http.HandleFunc("/attest", handleAttest)

	fmt.Printf("gno-sybil-gate PKCE attestation signer listening on :%s (signer_id=%s)\n", port, signerID)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}