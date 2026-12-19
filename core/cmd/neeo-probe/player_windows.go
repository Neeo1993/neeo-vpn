package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	webview2 "github.com/jchv/go-webview2"
)

// The service must not launch GUI processes. Only the interactive script
// invokes this child, using a fresh WebView2 profile for this one clip.
func runPlayer() string {
	dir := os.Getenv("WEBVIEW2_USER_DATA_FOLDER")
	if dir == "" || !strings.HasPrefix(filepath.Base(dir), "neeo-playback-") {
		return "unavailable"
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "unavailable"
	}
	defer ln.Close()
	path := "/" + rand.Text()
	host := ln.Addr().String()
	result := make(chan string, 1)
	srv := &http.Server{Handler: playerHandler(host, path, rand.Text(), result), ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	defer srv.Close()
	go srv.Serve(ln)
	w := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: dir, WindowOptions: webview2.WindowOptions{
		Title: "Neeo VPN · YouTube", Width: 640, Height: 400, Center: true,
	}})
	if w == nil {
		return "unavailable"
	}
	defer w.Destroy()
	closed := make(chan struct{})
	defer close(closed)
	outcome := "closed"
	go func() {
		select {
		case <-closed:
			return
		case v := <-result:
			w.Dispatch(func() { outcome = v; w.Terminate() })
		}
	}()
	w.Navigate("http://" + host + path)
	w.Run()
	return outcome
}

// Read only mode and session start. Neither is included in the playback
// result. Abort a browser check if the Windows service changes modes.
func localSession(ctx context.Context) time.Time {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://neeo-service/api/tray", nil)
	res, err := serviceTransport().RoundTrip(req)
	if err != nil {
		return time.Time{}
	}
	defer res.Body.Close()
	var s struct {
		Status struct {
			Mode  string    `json:"routing_mode"`
			State string    `json:"state"`
			Since time.Time `json:"connected_since"`
		} `json:"status"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&s) != nil || s.Status.Mode != "antidpi" || s.Status.State != "connected" {
		return time.Time{}
	}
	return s.Status.Since
}

func playbackCheck(exe string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	since := localSession(ctx)
	if since.IsZero() {
		return "interrupted"
	}
	dir, err := os.MkdirTemp("", "neeo-playback-")
	if err != nil {
		return "unavailable"
	}
	defer func() {
		// WebView2 can briefly hold profile files after the host exits.
		for i := 0; i < 10; i++ {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		fmt.Println("Could not completely remove the temporary player profile.")
	}()
	fmt.Println("YouTube direct sample unavailable. Checking muted playback in a temporary window.")
	cmd := exec.CommandContext(ctx, exe, "--youtube-player")
	cmd.Env = append(os.Environ(), "WEBVIEW2_USER_DATA_FOLDER="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.WaitDelay = time.Second
	output := make(chan string, 1)
	go func() {
		data, err := cmd.Output()
		if err == nil {
			switch v := strings.TrimSpace(string(data)); v {
			case "playing", "restricted", "blocked", "player_error", "closed":
				output <- v
				return
			}
		}
		output <- "unavailable"
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			<-output
			return "timeout"
		case result := <-output:
			if ctx.Err() != nil {
				return "timeout"
			}
			if !localSession(ctx).Equal(since) {
				return "interrupted"
			}
			return result
		case <-ticker.C:
			if !localSession(ctx).Equal(since) {
				cancel()
				<-output
				return "interrupted"
			}
		}
	}
}
