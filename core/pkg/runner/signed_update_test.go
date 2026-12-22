package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/release"
)

func TestSignedUpdate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	other, rotated, _ := ed25519.GenerateKey(rand.Reader)
	const version = "1.2.3"
	base := ReleasesPageURL + "/download/v" + version + "/"
	files := map[string][]byte{}
	manifest := release.Manifest{Schema: release.Schema, Version: version}
	var assets []map[string]string
	for _, name := range []string{release.ManifestName, release.SignatureName, release.WindowsName, release.AndroidName} {
		assets = append(assets, map[string]string{"name": name, "browser_download_url": base + name})
	}
	for i, f := range release.Targets() {
		data := make([]byte, 1<<20)
		copy(data, []string{"MZ", "PK"}[i])
		files[base+f.Name] = data
		file, err := f.Inspect(bytes.NewReader(data), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Files = append(manifest.Files, file)
	}
	api := func(list []map[string]string) {
		files[ReleasesLatestAPIURL], _ = json.Marshal(map[string]any{"tag_name": "v" + version, "assets": list})
	}
	api(assets)
	sign := func() {
		raw, _ := json.MarshalIndent(manifest, "", "  ")
		raw = append(raw, '\n')
		files[base+release.ManifestName] = raw
		files[base+release.SignatureName] = ed25519.Sign(key, raw)
	}
	sign()
	code := 200
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		data, ok := files[r.URL.String()]
		if !ok {
			t.Fatalf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: make(http.Header)}, nil
	})}
	ctx := context.Background()
	check := func(platform, arch, current string, trust ed25519.PublicKey) UpdateInfo {
		return checkRelease(ctx, client, ReleasesLatestAPIURL, current, platform, arch, []ed25519.PublicKey{trust})
	}
	bad := func() {
		if v := check("windows", "amd64", "1.2.2", pub); v.Available || v.Error == "" {
			t.Fatalf("unexpected success: %+v", v)
		}
	}
	for _, f := range manifest.Files {
		info := check(f.Platform, f.Arch, "1.2.2", pub)
		if !info.Available || info.DownloadURL != base+f.Name || info.file != f {
			t.Fatalf("%+v", info)
		}
		path := filepath.Join(t.TempDir(), f.Name)
		if err := downloadVerified(ctx, client, info.DownloadURL, path, info.file); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		data := files[info.DownloadURL]
		corrupt := bytes.Clone(data)
		corrupt[99]++
		for _, invalid := range [][]byte{corrupt, data[1:], append(bytes.Clone(data), 0)} {
			files[info.DownloadURL] = invalid
			if downloadVerified(ctx, client, info.DownloadURL, path, f) == nil {
				t.Fatal("accepted bad file")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("partial file kept")
			}
		}
		files[info.DownloadURL] = data
		code = 206
		if downloadVerified(ctx, client, info.DownloadURL, path, f) == nil {
			t.Fatal("accepted partial response")
		}
		code = 200
	}
	t.Run("mobile variants", func(t *testing.T) {
		entries := append([]map[string]string{}, assets...)
		for _, name := range []string{release.MobileManifest, release.MobileSignature, release.TVName} {
			entries = append(entries, map[string]string{"name": name, "browser_download_url": base + name})
		}
		api(entries)
		defer api(assets)
		mobile := release.Manifest{Schema: release.MobileSchema, Version: version, Files: release.MobileTargets()}
		for i := range mobile.Files {
			mobile.Files[i].SHA256 = manifest.Files[1].SHA256
			mobile.Files[i].Size = manifest.Files[1].Size
		}
		raw, _ := json.MarshalIndent(mobile, "", "  ")
		raw = append(raw, '\n')
		files[base+release.MobileManifest] = raw
		files[base+release.MobileSignature] = ed25519.Sign(key, raw)
		for _, target := range mobile.Files {
			got := check(target.Platform, target.Arch, "1.0.0", pub)
			if !got.Available || got.file != target || got.DownloadURL != base+target.Name {
				t.Fatal(got)
			}
		}
		files[base+release.MobileSignature][0]++
		if check("android-tv", release.UniversalARM, "1.0.0", pub).Available ||
			check("android", release.UniversalARM, "1.0.0", pub).Available ||
			!check("android", "arm64", "1.0.0", pub).Available {
			t.Fatal("mixed legacy and mobile manifests")
		}
	})
	if check("windows", "amd64", version, pub).Available || check("windows", "amd64", "2.0.0", pub).Available ||
		check("windows", "arm64", "1.0.0", pub).Available || check("windows", "amd64", "1.0.0", other).Available {
		t.Fatal("version, target or trust check failed")
	}
	files[base+release.SignatureName] = append(files[base+release.SignatureName], ed25519.Sign(rotated, files[base+release.ManifestName])...)
	if !check("windows", "amd64", "1.0.0", other).Available {
		t.Fatal("rotation failed")
	}
	files[base+release.ManifestName][0]++
	bad()
	sign()
	files[base+release.SignatureName][0]++
	bad()
	sign()
	manifest.Version = "1.2.4"
	sign()
	bad()
	manifest.Version = version
	manifest.Files[0].Size = release.MaxPackage + 1
	sign()
	bad()
	manifest.Files[0].Size = 1 << 20
	sign()
	api(assets[1:])
	bad()
	api(append(assets, assets[2]))
	bad()
	assets[2]["name"] = "other-setup.exe"
	api(assets)
	bad()
}

func TestUpdateExclusion(t *testing.T) {
	for _, state := range []UpdateInfo{{Checking: true}, {Applying: true}} {
		m := &Manager{}
		m.updateInfo = state
		if m.ApplyUpdate(t.Context()) == nil || m.CheckForUpdates(t.Context()) != state {
			t.Fatal("concurrent update allowed")
		}
	}
}

// Exercise the final handoff boundary with a real manager and a simulated OS installer.
func TestBadUpdatePreservesTunnel(t *testing.T) {
	m, b := setupSelection(t)
	var installs int
	m.SetAndroidHooks(&AndroidHooks{InstallAPK: func(string) error { installs++; return nil }})
	initial, err := m.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1<<20)
	copy(data, "PK")
	file, err := release.Targets()[1].Inspect(bytes.NewReader(data), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	m.finishUpdate(UpdateInfo{Available: true, LatestVersion: "99.0.0", DownloadURL: ReleasesPageURL + "/download/v99.0.0/" + file.Name, file: file})
	data[4]++
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: -1}, nil
	})}
	if m.applyUpdate(t.Context(), client) == nil {
		t.Fatal("corrupt update accepted")
	}
	current, _, _ := m.Status()
	if installs != 0 || b.stops != 0 || initial.State != current.State || m.GetUpdateInfo().Applying {
		t.Fatal("changed live connection")
	}
	dirs, err := filepath.Glob(filepath.Join(m.dataDir, "update-*"))
	if err != nil || len(dirs) > 0 {
		t.Fatal("temporary APK left on disk")
	}
}

// Optional integration test. Serve the finished four-file bundle through an
// in-memory GitHub transport; no network, executing files or changing trust.
func TestLocalUpdateBundle(t *testing.T) {
	dir := os.Getenv("NEEO_TEST_BUNDLE")
	if dir == "" {
		t.Skip("set NEEO_TEST_BUNDLE to an absolute release directory")
	}
	raw, err := os.ReadFile(filepath.Join(dir, release.ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest release.Manifest
	if json.Unmarshal(raw, &manifest) != nil || !release.ValidVersion(manifest.Version) {
		t.Fatal("invalid fixture")
	}
	tag := "v" + manifest.Version
	base := ReleasesPageURL + "/download/" + tag + "/"
	var assets []map[string]string
	urls := map[string]string{}
	for _, name := range []string{release.ManifestName, release.SignatureName, release.WindowsName, release.AndroidName, release.TVName, release.MobileManifest, release.MobileSignature} {
		urls[base+name] = filepath.Join(dir, name)
		assets = append(assets, map[string]string{"name": name, "browser_download_url": base + name})
	}
	meta, _ := json.Marshal(map[string]any{"tag_name": tag, "assets": assets})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body io.ReadCloser
		if r.URL.String() == ReleasesLatestAPIURL {
			body = io.NopCloser(bytes.NewReader(meta))
		} else {
			f, err := os.Open(urls[r.URL.String()])
			if err != nil {
				return nil, err
			}
			body = f
		}
		return &http.Response{StatusCode: 200, Body: body, ContentLength: -1}, nil
	})}
	for _, target := range append(release.Targets(), release.MobileTargets()...) {
		info := checkRelease(t.Context(), client, ReleasesLatestAPIURL, "0.7.4", target.Platform, target.Arch, release.TrustedKeys())
		if !info.Available || info.file.Name != target.Name {
			t.Fatalf("missing update: %s", info.Error)
		}
		if err := downloadVerified(t.Context(), client, info.DownloadURL, filepath.Join(t.TempDir(), target.Name), info.file); err != nil {
			t.Fatal(err)
		}
	}
}
