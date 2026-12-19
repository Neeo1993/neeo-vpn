package main

import (
	"bytes"
	"context"
	"encoding/json"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
)

// Blender Foundation's public Big Buck Bunny. No account or browser data.
const sampleVideo = "YE7VzlLtp-4"
const segmentSize = 64 << 10

func validThumbnail(body io.Reader) bool {
	data, err := io.ReadAll(io.LimitReader(body, segmentSize+1))
	if err != nil || len(data) > segmentSize {
		return false
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width > 512 || cfg.Height > 512 {
		return false
	}
	_, err = jpeg.Decode(bytes.NewReader(data))
	return err == nil
}

type stream struct {
	URL  string `json:"url"`
	MIME string `json:"mimeType"`
}

// Only use a ready-to-play HTTPS link for the fixed public clip. Do not
// evaluate scripts, derive signatures, accept redirects or persist a URL.
func publicStream(page []byte) *url.URL {
	var player struct {
		VideoDetails struct {
			VideoID string `json:"videoId"`
		} `json:"videoDetails"`
		StreamingData struct {
			Formats  []stream `json:"formats"`
			Adaptive []stream `json:"adaptiveFormats"`
		} `json:"streamingData"`
	}
	_, raw, found := bytes.Cut(page, []byte("ytInitialPlayerResponse = "))
	if !found || json.NewDecoder(bytes.NewReader(raw)).Decode(&player) != nil || player.VideoDetails.VideoID != sampleVideo {
		return nil
	}
	for _, v := range append(player.StreamingData.Formats, player.StreamingData.Adaptive...) {
		if len(v.URL) > 16384 || !strings.HasPrefix(v.MIME, "video/") {
			continue
		}
		u, err := url.Parse(v.URL)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() || u.Fragment != "" || u.EscapedPath() != "/videoplayback" {
			continue
		}
		h, err := antidpi.Domain(u.Hostname())
		if err == nil && h == u.Hostname() && strings.HasSuffix(h, ".googlevideo.com") {
			return u
		}
	}
	return nil
}

// Each request has a dedicated transport pinned to the validated public
// address. The URL hostname is retained for SNI and certificate validation.
func mediaRequest(req *http.Request) (*http.Response, string) {
	ctx := req.Context()
	address, failure := resolve(ctx, req.URL.Hostname())
	if failure != "" {
		return nil, failure
	}
	var handshake atomic.Bool
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { handshake.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { handshake.Store(false) },
	}
	tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}}
	res, err := tr.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		if handshake.Load() {
			return nil, antidpi.ProbeFailure("tls", err)
		}
		return nil, antidpi.FailureCategory(err)
	}
	return res, ""
}

func videoProbe(ctx context.Context, send func(*http.Request) (*http.Response, string)) antidpi.Probe {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/watch?v="+sampleVideo, nil)
	res, failure := send(req)
	if failure != "" {
		return antidpi.Probe{Stage: "player", Failure: failure}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return antidpi.Probe{Stage: "player", HTTP: res.StatusCode, Failure: "http"}
	}
	page, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return antidpi.Probe{Stage: "player", HTTP: res.StatusCode, Failure: antidpi.FailureCategory(err)}
	}
	src := publicStream(page)
	if src == nil {
		return antidpi.Probe{Stage: "player", HTTP: res.StatusCode, Failure: "no_stream"}
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, src.String(), nil)
	if err != nil {
		return antidpi.Probe{Stage: "player", Failure: "no_stream"}
	}
	req.Header.Set("Range", "bytes=0-65535")
	req.Header.Set("Accept-Encoding", "identity")
	media, failure := send(req)
	if failure != "" {
		return antidpi.Probe{Stage: "media", Failure: failure}
	}
	defer media.Body.Close()
	p := antidpi.Probe{Stage: "media", HTTP: media.StatusCode, Failure: "http"}
	if media.StatusCode != http.StatusOK && (media.StatusCode != http.StatusPartialContent || !strings.HasPrefix(media.Header.Get("Content-Range"), "bytes 0-")) {
		return p
	}
	p.Failure = "video_content"
	buf := make([]byte, segmentSize)
	if _, err := io.ReadFull(media.Body, buf); err != nil {
		if ctx.Err() != nil {
			p.Failure = antidpi.FailureCategory(ctx.Err())
		}
		return p
	}
	mime, _, _ := strings.Cut(strings.ToLower(media.Header.Get("Content-Type")), ";")
	if (mime == "video/mp4" && string(buf[4:8]) == "ftyp") || (mime == "video/webm" && bytes.HasPrefix(buf, []byte{0x1a, 0x45, 0xdf, 0xa3})) {
		p.OK = true
		p.Failure = ""
	}
	return p
}

func runVideo() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	start := time.Now()
	p := videoProbe(ctx, mediaRequest)
	p.MS = max(1, time.Since(start).Milliseconds())
	_ = json.NewEncoder(os.Stdout).Encode(p)
}
