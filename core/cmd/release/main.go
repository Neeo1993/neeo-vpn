// Command release signs or verifies a directory of final release artifacts.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/release"
)

func readKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("private key must be a regular file with mode 0600")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, rest := pem.Decode(data)
	if b == nil || b.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("expected a single PKCS#8 key")
	}
	v, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid PKCS#8 key")
	}
	k, ok := v.(ed25519.PrivateKey)
	if ok {
		for _, pub := range release.TrustedKeys() {
			if pub.Equal(k.Public()) {
				return k, nil
			}
		}
	}
	return nil, fmt.Errorf("signing key is not trusted by this build")
}

func run(args []string) error {
	if len(args) < 3 || !release.ValidVersion(args[1]) || !(args[0] == "sign" && len(args) >= 4 || args[0] == "verify" && len(args) == 3) {
		return fmt.Errorf("usage: release sign VERSION DIR KEY [SECOND_KEY] | release verify VERSION DIR")
	}
	op, version, dir := args[0], args[1], args[2]
	if err := process(op, version, dir, args[3:], release.Schema, release.Targets(), release.ManifestName, release.SignatureName, release.Verify); err != nil {
		return err
	}
	return process(op, version, dir, args[3:], release.MobileSchema, release.MobileTargets(), release.MobileManifest, release.MobileSignature, release.VerifyMobile)
}
func process(op, version, dir string, keys []string, schema string, targets []release.File, manifestName, signatureName string, verify func([]byte, []byte, string, []ed25519.PublicKey) (release.Manifest, error)) error {
	m := release.Manifest{Schema: schema, Version: version}
	for _, target := range targets {
		f, err := os.Open(filepath.Join(dir, target.Name))
		if err != nil {
			return err
		}
		file, err := target.Inspect(f, io.Discard)
		f.Close()
		if err != nil {
			return err
		}
		m.Files = append(m.Files, file)
	}
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	path, sigPath := filepath.Join(dir, manifestName), filepath.Join(dir, signatureName)
	if op == "sign" {
		var sigs []byte
		seen := make(map[string]struct{}, len(keys))
		for _, keyPath := range keys {
			key, err := readKey(keyPath)
			if err != nil {
				return err
			}
			pubKey := string(key.Public().(ed25519.PublicKey))
			if _, dup := seen[pubKey]; dup {
				return fmt.Errorf("duplicate signing key: %s", keyPath)
			}
			seen[pubKey] = struct{}{}
			sigs = append(sigs, ed25519.Sign(key, encoded)...)
		}
		if _, err = verify(encoded, sigs, version, release.TrustedKeys()); err != nil {
			return err
		}
		if err = os.WriteFile(path, encoded, 0644); err != nil {
			return err
		}
		if err = os.WriteFile(sigPath, sigs, 0644); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	if _, err = verify(raw, sig, version, release.TrustedKeys()); err != nil {
		return err
	}
	if !bytes.Equal(raw, encoded) {
		return fmt.Errorf("release files do not match signed manifest")
	}
	fmt.Println("Verified Ed25519 + SHA-256:", version)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
