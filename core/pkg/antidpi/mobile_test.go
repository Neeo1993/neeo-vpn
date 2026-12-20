package antidpi

import (
	"context"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMobileAutoAndNetwork(t *testing.T) {
	dir := t.TempDir()
	p := &mobilePlatform{wake: make(chan struct{}, 1), check: func(_ context.Context, host, mode string, quic bool) Probe {
		if quic {
			return Probe{OK: mode == "flow-quic-alt", MS: 17}
		}
		return Probe{OK: mode == "combined", MS: 20}
	}}
	c := open(t.Context(), dir, p)
	defer c.Stop(true)
	c.MobileNetwork("link-one")
	d := c.Snapshot()
	if !d.Mobile || !d.Config.Voice || !d.Config.Managed || !d.Config.Auto || !d.Config.Assist || len(d.Flow) != 5 || len(d.Strategies) != 47 || len(d.QUICStrategies) != 8 || len(d.Bye) != 45 || !slices.Contains(d.QUICStrategies, "bye-udp-1") {
		t.Fatal(d.State)
	}
	d.Config.Local = true
	if err := c.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	d = waitTest(t, c)
	if len(d.Results) != 6 || d.Next <= time.Now().UnixMilli() {
		t.Fatal(d.Results)
	}
	for _, s := range d.Config.Services {
		if r := d.Results[s.ID]; r.Choice != "combined" || len(r.Scores) != quickLimit(s.ID) {
			t.Fatalf("%s: %+v", s.ID, r)
		}
	}
	if c.LocalQUIC("www.youtube.com") != "flow-quic-alt" || c.LocalQUIC("evilgooglevideo.com") != "direct" {
		t.Fatal("UDP selection")
	}
	for host, want := range map[string]string{"www.YouTube.com.": "combined", "rr.googlevideo.com": "combined", "googlevideo.com.evil.org": "direct", "badgooglevideo.com": "direct", "foo.web.telegram.org": "direct", "": "direct"} {
		if mode := c.LocalStrategy(host); mode != want {
			t.Errorf("%q => %s, want %s", host, mode, want)
		}
	}
	if err := c.Choose(d.Revision, "youtube", "direct"); err == nil {
		t.Fatal("managed edit")
	}
	c.MobileNetwork("link-two")
	if c.LocalStrategy("www.youtube.com") != "record" || len(c.Snapshot().Results) != 0 {
		t.Fatal("inherited previous network")
	}
	// Exercise the scheduled handover without waiting for wall-clock debounce.
	c.mu.Lock()
	c.next = time.Now().Add(-time.Second)
	c.rescheduleMobile()
	c.mu.Unlock()
	deadline := time.Now().Add(4 * time.Second)
	for c.State().Published < d.Published+3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(waitTest(t, c).Results) != 6 {
		t.Fatal("handover did not retest")
	}
	c.Stop(true)
	if c.LocalStrategy("www.youtube.com") != "direct" {
		t.Fatal("running after stop")
	}
	b, err := os.ReadFile(c.path)
	if err != nil || strings.Contains(string(b), "link-one") {
		t.Fatal("raw network stored", err)
	}
	restored := NewMobile(t.Context(), dir)
	defer restored.Stop(true)
	restored.MobileNetwork("link-one")
	if restored.Snapshot().Results["youtube"].Choice != "combined" {
		t.Fatal("results not restored")
	}
}

func TestMobileManualIsolation(t *testing.T) {
	c := NewMobile(t.Context(), t.TempDir())
	defer c.Stop(true)
	c.MobileNetwork("wifi")
	d := c.Snapshot()
	cfg := Defaults()
	cfg.Voice = false
	cfg.Managed, cfg.Auto, cfg.Local = false, false, true
	cfg.Services[0].Strategy = "flow-youtube-general"
	if err := c.Save(d.Revision, cfg); err == nil {
		t.Fatal("Windows strategy accepted")
	}
	cfg.Services[0].Strategy = "packet"
	cfg.Services[1].Enabled = false
	if err := c.Save(d.Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if err := c.Choose(c.State().Revision, "telegram", "combined"); err != nil {
		t.Fatal(err)
	}
	if c.LocalStrategy("discord.com") != "direct" || c.LocalStrategy("web.telegram.org") != "combined" {
		t.Fatal("manual selection")
	}
	c.MobileNetwork("cell")
	if c.LocalStrategy("www.youtube.com") != "packet" || c.LocalStrategy("web.telegram.org") != "record" {
		t.Fatal("pin scope")
	}
	if err := c.Choose(c.State().Revision, "quic:telegram", "flow-quic-alt"); err != nil {
		t.Fatal(err)
	}
	if c.LocalQUIC("web.telegram.org") != "flow-quic-alt" || c.LocalStrategy("web.telegram.org") != "record" {
		t.Fatal("QUIC affected TCP")
	}
	if c.VoiceEnabled("telegram") {
		t.Fatal("disabled voice")
	}
	if err := c.Choose(c.State().Revision, "quic:youtube", "record"); err == nil {
		t.Fatal("accepted TCP mode for UDP")
	}
}

func TestMobileRejectUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	for _, mode := range mobileStrategies {
		result := mobileRequest(t.Context(), "example.com", srv.Listener.Addr().String(), mode)
		if result.OK || result.Failure != "certificate" {
			t.Fatalf("%s: %+v", mode, result)
		}
	}
}
