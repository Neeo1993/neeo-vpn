package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPlayerPage(t *testing.T) {
	const host = "127.0.0.1:38001"
	const path = "/random"
	ch := make(chan string, 1)
	h := playerHandler(host, path, "testnonce", ch)
	test := func(method, address, origin, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+address, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d expected %d", w.Code, want)
		}
		if method == "GET" && w.Code == 200 && (!strings.Contains(w.Header().Get("Content-Security-Policy"), "'nonce-testnonce'") || w.Header().Get("Referrer-Policy") != "strict-origin" || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatal(w.Header())
		}
		return w.Body.String()
	}
	page := test("GET", host+path, "", "", 200)
	if !strings.Contains(page, sampleVideo) || !strings.Contains(page, `nonce="testnonce"`) || strings.Contains(page, "VIDEO_ID") || strings.Contains(page, "/api/") {
		t.Fatal("wrong template")
	}
	test("GET", "other.example"+path, "", "", 404)
	test("GET", host+path+"?token=x", "", "", 404)
	test("POST", host+path, "https://www.youtube.com", "playing", 403)
	test("POST", host+path, "http://"+host, "private", 400)
	test("POST", host+path, "http://"+host, strings.Repeat("x", 21), 400)
	if len(ch) != 0 {
		t.Fatal("untrusted response")
	}
	test("POST", host+path, "http://"+host, "playing", http.StatusNoContent)
	if len(ch) != 1 || <-ch != "playing" {
		t.Fatal("missing response")
	}
}
