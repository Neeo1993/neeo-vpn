package runner

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		cand string
		cur  string
		want bool
	}{
		{"v0.5", "0.5.0", false},
		{"0.5.0", "0.5", false},
		{"v0.5.1", "0.5.0", true},
		{"v0.6", "0.5.0", true},
		{"v0.10.0", "0.5.0", true},
		{"v1.0", "0.5.0", true},
		{"v0.4.9", "0.5.0", false},
		{"v0.5.0", "0.5.0-beta1", true},
		{"v0.5.0-beta1", "0.5.0", false},
		{"", "0.5.0", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.cand, tc.cur); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.cand, tc.cur, got, tc.want)
		}
	}
}

func TestFetchLatestRelease(t *testing.T) {
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"tag_name": "v0.6",
					"html_url": "https://github.com/Neeo1993/neeo-vpn/releases/tag/v0.6",
					"assets": [
						{"name": "neeo-vpn-setup.exe", "browser_download_url": "https://github.com/Neeo1993/neeo-vpn/releases/download/v0.6/neeo-vpn-setup.exe"}
					]
				}`)),
			}, nil
		}),
	}

	info := fetchLatestRelease(context.Background(), mockClient, ReleasesLatestAPIURL, "0.5.0")
	if info.Error != "" {
		t.Fatalf("unexpected error: %s", info.Error)
	}
	if !info.Available {
		t.Fatalf("expected update to be available for v0.6 over 0.5.0")
	}
	if info.LatestVersion != "0.6" {
		t.Fatalf("latest=%q, want 0.6", info.LatestVersion)
	}
	if info.DownloadURL != "https://github.com/Neeo1993/neeo-vpn/releases/download/v0.6/neeo-vpn-setup.exe" {
		t.Fatalf("unexpected download URL: %q", info.DownloadURL)
	}
}
