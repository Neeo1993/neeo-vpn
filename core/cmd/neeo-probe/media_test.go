package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"strings"
	"syscall"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
)

func playerPage(link string) []byte {
	data, _ := json.Marshal(stream{URL: link, MIME: "video/mp4"})
	return []byte(`<script>var ytInitialPlayerResponse = {"streamingData":{"formats":[` + string(data) + `]},"videoDetails":{"videoId":"` + sampleVideo + `"}};</script>`)
}

func TestVideoRestrictedSource(t *testing.T) {
	for _, link := range []string{
		"http://cdn.googlevideo.com/videoplayback",
		"https://127.0.0.1/videoplayback",
		"https://googlevideo.com.evil.example/videoplayback",
		"https://badgooglevideo.com/videoplayback",
		"https://user@cdn.googlevideo.com/videoplayback",
		"https://cdn.googlevideo.com:8443/videoplayback",
		"https://cdn.googlevideo.com/videoplayback/../test",
		"https://cdn.googlevideo.com/other",
	} {
		if publicStream(playerPage(link)) != nil {
			t.Errorf("accepted %q", link)
		}
	}
	page := playerPage("https://cdn.googlevideo.com/videoplayback?example=1")
	if publicStream(bytes.ReplaceAll(page, []byte(sampleVideo), []byte("different"))) != nil {
		t.Fatal("wrong video")
	}
}

func TestVideoProbe(t *testing.T) {
	link := "https://cdn.googlevideo.com/videoplayback?example=1"
	good := make([]byte, segmentSize)
	copy(good[4:], "ftyp")
	webm := make([]byte, segmentSize)
	copy(webm, []byte{0x1a, 0x45, 0xdf, 0xa3})
	for _, tt := range []struct {
		name   string
		page   []byte
		code   int
		mime   string
		body   []byte
		reason string
	}{
		{"mp4", playerPage(link), 206, "video/mp4 ; codecs=\"avc1\"", good, ""},
		{"webm", playerPage(link), 200, "video/webm", webm, ""},
		{"wrong type", playerPage(link), 200, "text/html", good, "video_content"},
		{"invalid container", playerPage(link), 200, "video/mp4", webm, "video_content"},
		{"truncated", playerPage(link), 206, "video/mp4", good[:1200], "video_content"},
		{"redirect", playerPage(link), 302, "video/mp4", good, "http"},
		{"forbidden", playerPage(link), 403, "video/mp4", good, "http"},
		{"no link", []byte("consent"), 0, "", nil, "no_stream"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			p := videoProbe(t.Context(), func(r *http.Request) (*http.Response, string) {
				calls++
				if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
					t.Fatal("unexpected request")
				}
				if calls == 1 {
					if r.URL.Host != "www.youtube.com" || r.URL.Query().Get("v") != sampleVideo {
						t.Fatal("wrong target")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(tt.page))}, ""
				}
				if calls != 2 || r.URL.String() != link || r.Header.Get("Range") != "bytes=0-65535" {
					t.Fatal("unexpected media request")
				}
				header := make(http.Header)
				header.Set("Content-Type", tt.mime)
				header.Set("Content-Range", "bytes 0-65535/999999")
				return &http.Response{StatusCode: tt.code, Header: header, Body: io.NopCloser(bytes.NewReader(tt.body))}, ""
			})
			if p.OK != (tt.reason == "") || p.Failure != tt.reason || (calls == 1) != (tt.reason == "no_stream") {
				t.Fatal(p, calls)
			}
			b, _ := json.Marshal(p)
			if strings.Contains(string(b), "example") || strings.Contains(string(b), "googlevideo") {
				t.Fatal("private link exported")
			}
		})
	}
}
func TestVideoProbeMidStreamReset(t *testing.T) {
	link := "https://cdn.googlevideo.com/videoplayback?example=1"
	calls := 0
	p := videoProbe(t.Context(), func(r *http.Request) (*http.Response, string) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(playerPage(link)))}, ""
		}
		header := make(http.Header)
		header.Set("Content-Type", "video/mp4")
		header.Set("Content-Range", "bytes 0-65535/999999")
		return &http.Response{StatusCode: 206, Header: header, Body: io.NopCloser(errReader{syscall.ECONNRESET})}, ""
	})
	if p.OK || p.Failure != "reset" {
		t.Fatalf("got %+v, want reset failure", p)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestThumbnailValidation(t *testing.T) {
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 120, 90)), nil); err != nil {
		t.Fatal(err)
	}
	if !antidpi.ValidThumbnail(bytes.NewReader(buf.Bytes())) || antidpi.ValidThumbnail(bytes.NewReader(buf.Bytes()[:64])) || antidpi.ValidThumbnail(strings.NewReader("error")) {
		t.Fatal("thumbnail validation")
	}
}
