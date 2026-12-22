// Package release defines the signed update format shared by the client and publisher.
package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	ManifestName    = "update-manifest.json"
	SignatureName   = "update-manifest.sig"
	WindowsName     = "neeo-vpn-setup.exe"
	AndroidName     = "neeo-vpn-android-arm64.apk"
	TVName          = "neeo-vpn-android-tv.apk"
	MobileManifest  = "android-manifest.json"
	MobileSignature = "android-manifest.sig"
	MobileSchema    = "neeo-vpn/android/v1"
	UniversalARM    = "armeabi-v7a+arm64-v8a"
	Schema          = "neeo-vpn/update/v1"
	MaxManifest     = 16 << 10
	MaxSignature    = 4 * ed25519.SignatureSize
	MaxPackage      = 250 << 20
)

//go:embed keys.txt
var keys string

func TrustedKeys() []ed25519.PublicKey {
	var trusted []ed25519.PublicKey
	for _, line := range strings.Fields(keys) {
		key, err := hex.DecodeString(line)
		if err != nil || len(key) != ed25519.PublicKeySize {
			panic("invalid update public key")
		}
		trusted = append(trusted, key)
	}
	return trusted
}

type Manifest struct {
	Schema  string `json:"schema"`
	Version string `json:"version"`
	Files   []File `json:"files"`
}
type File struct {
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

func Targets() []File {
	return []File{{Platform: "windows", Arch: "amd64", Name: WindowsName}, {Platform: "android", Arch: "arm64", Name: AndroidName}}
}

// Older clients require exactly two entries in the original manifest.
// Keep that manifest byte-compatible and sign both Android variants separately.
func MobileTargets() []File {
	return []File{{Platform: "android", Arch: UniversalARM, Name: AndroidName}, {Platform: "android-tv", Arch: UniversalARM, Name: TVName}}
}

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$`)

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

// Verify authenticates the exact bytes before parsing. Multiple detached
// signatures allow overlapping releases during a planned key rotation.
func Verify(raw, sigs []byte, version string, trusted []ed25519.PublicKey) (Manifest, error) {
	return verify(raw, sigs, version, trusted, Schema, Targets())
}

func VerifyMobile(raw, sigs []byte, version string, trusted []ed25519.PublicKey) (Manifest, error) {
	return verify(raw, sigs, version, trusted, MobileSchema, MobileTargets())
}

func verify(raw, sigs []byte, version string, trusted []ed25519.PublicKey, schema string, targets []File) (Manifest, error) {
	var empty Manifest
	if len(raw) > MaxManifest || len(sigs) > MaxSignature || len(sigs)%ed25519.SignatureSize != 0 {
		return empty, errors.New("неверный размер манифеста или подписи")
	}
	valid := false
	for len(sigs) > 0 && !valid {
		for _, pub := range trusted {
			if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, raw, sigs[:ed25519.SignatureSize]) {
				valid = true
				break
			}
		}
		sigs = sigs[ed25519.SignatureSize:]
	}
	if !valid {
		return empty, errors.New("подлинность обновления не подтверждена")
	}
	var m Manifest
	if json.Unmarshal(raw, &m) != nil || m.Schema != schema || !ValidVersion(version) || m.Version != version || len(m.Files) != len(targets) {
		return empty, errors.New("неверный манифест или версия обновления")
	}
	// The publisher emits a single canonical encoding (no duplicate/unknown fields).
	canonical, _ := json.MarshalIndent(m, "", "  ")
	if !bytes.Equal(raw, append(canonical, '\n')) {
		return empty, errors.New("неверный формат манифеста")
	}
	for i, t := range targets {
		f := m.Files[i]
		hash, err := hex.DecodeString(f.SHA256)
		if t.Platform != f.Platform || t.Arch != f.Arch || t.Name != f.Name || f.Size < 1<<20 || f.Size > MaxPackage || err != nil || len(hash) != sha256.Size || f.SHA256 != hex.EncodeToString(hash) {
			return empty, errors.New("неверное описание пакета обновления")
		}
	}
	return m, nil
}

// Inspect hashes a bounded stream and optionally writes the same bytes to dst.
func (f File) Inspect(src io.Reader, dst io.Writer) (File, error) {
	limit := f.Size
	if limit == 0 {
		limit = MaxPackage
	}
	var magic [2]byte
	if _, err := io.ReadFull(src, magic[:]); err != nil || (f.Name == WindowsName && string(magic[:]) != "MZ") || ((f.Name == AndroidName || f.Name == TVName) && string(magic[:]) != "PK") {
		return f, errors.New("неверный формат пакета обновления")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(io.MultiReader(bytes.NewReader(magic[:]), src), limit+1))
	if err != nil {
		return f, err
	}
	if n < 1<<20 || n > limit || (f.Size != 0 && f.Size != n) {
		return f, errors.New("неверный размер пакета обновления")
	}
	digest := fmt.Sprintf("%x", h.Sum(nil))
	if f.SHA256 != "" && digest != f.SHA256 {
		return f, errors.New("контрольная сумма обновления не совпадает")
	}
	f.Size, f.SHA256 = n, digest
	return f, nil
}
