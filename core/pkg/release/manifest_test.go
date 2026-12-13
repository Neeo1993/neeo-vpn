package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func testSignedManifest(t *testing.T, version string, size int64, sha string) ([]byte, []byte, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{Schema: Schema, Version: version}
	for _, target := range Targets() {
		f := target
		f.Size = size
		f.SHA256 = sha
		m.Files = append(m.Files, f)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	sig := ed25519.Sign(priv, raw)
	return raw, sig, pub, priv
}

func TestVerifyEdgeCases(t *testing.T) {
	sum := sha256.Sum256([]byte("payload"))
	lower := hex.EncodeToString(sum[:])
	raw, sig, pub, priv := testSignedManifest(t, "0.8.0", 2<<20, lower)

	if _, err := Verify(raw, sig, "0.8.0", []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if _, err := Verify(raw, nil, "0.8.0", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("empty signature accepted")
	}
	if _, err := Verify(raw, sig[:10], "0.8.0", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("truncated signature accepted")
	}
	tooMany := bytes.Repeat(sig, 5)
	if _, err := Verify(raw, tooMany, "0.8.0", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("signature exceeding MaxSignature accepted")
	}
	if _, err := Verify(raw, sig, "0.8.1", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("version mismatch accepted")
	}

	// Non-canonical JSON (extra whitespace)
	nonCanon := append(bytes.Clone(raw), '\n')
	if _, err := Verify(nonCanon, ed25519.Sign(priv, nonCanon), "0.8.0", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("non-canonical manifest accepted")
	}

	// Uppercase SHA-256 must be rejected
	upperRaw, upperSig, upperPub, _ := testSignedManifest(t, "0.8.0", 2<<20, strings.ToUpper(lower))
	if _, err := Verify(upperRaw, upperSig, "0.8.0", []ed25519.PublicKey{upperPub}); err == nil {
		t.Fatal("uppercase sha256 accepted")
	}

	// Package smaller than 1 MiB must be rejected
	smallRaw, smallSig, smallPub, _ := testSignedManifest(t, "0.8.0", 1024, lower)
	if _, err := Verify(smallRaw, smallSig, "0.8.0", []ed25519.PublicKey{smallPub}); err == nil {
		t.Fatal("undersized package accepted")
	}
}

func TestFileInspectMagicAndDigest(t *testing.T) {
	payload := append([]byte("MZ"), bytes.Repeat([]byte("a"), 1<<20)...)
	sum := sha256.Sum256(payload)
	f := File{Name: WindowsName, Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
	if _, err := f.Inspect(bytes.NewReader(payload), io.Discard); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	badMagic := append([]byte("PK"), bytes.Repeat([]byte("a"), 1<<20)...)
	if _, err := f.Inspect(bytes.NewReader(badMagic), io.Discard); err == nil {
		t.Fatal("wrong magic accepted")
	}
}
