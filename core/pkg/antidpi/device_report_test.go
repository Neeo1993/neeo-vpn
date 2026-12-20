package antidpi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMobileDeviceCatalog(t *testing.T) {
	for _, tc := range []struct {
		f     DeviceFeatures
		extra int
	}{
		{DeviceFeatures{}, 0}, {DeviceFeatures{TCPFake: true}, 3}, {DeviceFeatures{DropSACK: true}, 1}, {DeviceFeatures{true, true}, 6},
	} {
		p := &mobilePlatform{features: tc.f, wake: make(chan struct{}, 1), check: func(_ context.Context, _, mode string, _ bool) Probe { return Probe{OK: mode == "bye-fake-sack-2"} }}
		c := open(t.Context(), t.TempDir(), p)
		defer c.Stop(true)
		c.MobileNetwork("link")
		d := c.Snapshot()
		if d.Device == nil || *d.Device != tc.f || len(d.Strategies) != 47+tc.extra || len(d.Bye) != 45+tc.extra {
			t.Fatal(tc, d.Device)
		}
		d.Config.Local, d.Config.Managed, d.Config.Auto = true, false, false
		if e := c.Save(d.Revision, d.Config); e != nil {
			t.Fatal(e)
		}
		for _, v := range optionalBye {
			supported := (v.Method != "fake" || tc.f.TCPFake) && (!v.DropSACK || tc.f.DropSACK)
			k := slices.Index(d.Strategies, v.ID)
			if (k >= 0) != supported || !IsMobileSplit(v.ID) {
				t.Fatal(tc, v)
			}
			if e := c.Choose(c.State().Revision, "telegram", v.ID); (e == nil) != supported {
				t.Fatal(tc, v, e)
			}
			if supported && p.probe(t.Context(), k, "example.org", false).OK != (v.ID == "bye-fake-sack-2") {
				t.Fatal("probe mapping")
			}
		}
	}
}

func TestMobileDeviceFallbackOnUpgrade(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto = true, false, false
	cfg.Services[0].Strategy = "bye-fake-sack-2"
	cfg.Services[2].Resources = []Resource{{Host: "web.telegram.org", Test: true}}
	data, _ := json.Marshal(stored{cfg, map[string]map[string]Result{}})
	if err := os.WriteFile(filepath.Join(dir, "antidpi.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	c := open(t.Context(), dir, &mobilePlatform{wake: make(chan struct{}, 1)})
	defer c.Stop(true)
	c.MobileNetwork("link")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	d := c.Snapshot()
	if d.Config.Services[0].Strategy != "bye-fake-sack-2" || c.LocalStrategy("www.youtube.com") != "record" || len(d.Config.Services[2].Resources) != 17 {
		t.Fatal("migration or unsupported pin")
	}
	d.Config.Services[2].Resources = d.Config.Services[2].Resources[:1]
	if err := c.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	c.Stop(true)
	restored := open(t.Context(), dir, &mobilePlatform{wake: make(chan struct{}, 1)})
	defer restored.Stop(true)
	if len(restored.Snapshot().Config.Services[2].Resources) != 1 {
		t.Fatal("restored deleted networks")
	}
}

func TestAntiDPITelegramScope(t *testing.T) {
	cfg := Defaults()
	if len(telegramByName) != 16 || cfg.Validate() != nil {
		t.Fatal("networks")
	}
	cfg.Managed, cfg.Auto, cfg.Local = false, false, true
	c := NewMobile(t.Context(), t.TempDir())
	defer c.Stop(true)
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for _, p := range telegramNetworks {
		if !c.TelegramDestination(p.Addr()) {
			t.Fatal(p)
		}
	}
	for _, s := range []string{"91.105.193.255", "149.154.167.28", "::ffff:149.154.175.255", "2a0a:f280:ffff::1234", "2001:b28:f23d::1234"} {
		if !c.TelegramDestination(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"91.105.194.0", "149.154.176.1", "2a0a:f281::1", "2001:b28:f23e::1", "127.0.0.1"} {
		if c.TelegramDestination(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	args := arguments(cfg, nil)
	if !slices.Contains(args, "--lua-desync=multisplit:pos=1:payload=all") || !slices.Contains(args, "--filter-applist=tgdata") || !slices.Contains(args, "--filter-tcp=80,443,5222") {
		t.Fatal("Windows scope")
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--hostlist-domains=") && strings.Contains(arg, "/") {
			t.Fatal("CIDR in domain list")
		}
		if strings.HasPrefix(arg, "--ipset-ip=") && len(strings.Split(arg, ",")) != 16 {
			t.Fatal("missing IP selectors")
		}
	}
	dst := new(mobileWrites)
	wrapped := TelegramTCP(t.Context(), dst, c.TelegramObserver(telegramNetworks[0].Addr()))
	raw := []byte{0x91, 2, 3, 4, 0, 9}
	for range 2 {
		if _, err := wrapped.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	if len(dst.parts) != 3 || len(dst.parts[0]) != 1 || !bytes.Equal(bytes.Join(dst.parts, nil), bytes.Repeat(raw, 2)) {
		t.Fatal("native data changed")
	}
	for _, disable := range []bool{false, true} {
		cfg = Defaults()
		cfg.Managed, cfg.Auto, cfg.Local = false, false, true
		if disable {
			cfg.Services[2].Enabled = false
		} else {
			cfg.Services[2].Strategy = "direct"
		}
		if err := c.Save(c.State().Revision, cfg); err != nil {
			t.Fatal(err)
		}
		if c.TelegramDestination(telegramNetworks[0].Addr()) || slices.Contains(arguments(cfg, nil), "--filter-applist=tgdata") {
			t.Fatal("did not respect opt out")
		}
	}
	for _, bad := range []Resource{{Host: "0.0.0.0/0"}, {Host: "91.105.192.0/23", Test: true}, {Host: "91.105.192.0/23", Suffix: true}} {
		cfg = Defaults()
		cfg.Services[2].Resources[1] = bad
		if cfg.Validate() == nil {
			t.Fatal(bad)
		}
	}
}

func TestAntiDPILogPrivacy(t *testing.T) {
	c := NewMobile(t.Context(), t.TempDir())
	defer c.Stop(true)
	c.MobileNetwork("secret-link")
	c.mu.Lock()
	c.data.Config.Services[0].Name = "secret-name"
	c.data.Config.Services[0].Resources[0].Host = "secret.example"
	c.data.Networks[c.net] = map[string]Result{"youtube": {Choice: "secret-choice", Scores: []Score{
		{Strategy: "secret-mode"}, {Strategy: "bye-record-mid", Hosts: []HostScore{{Total: 2, Sample: Probe{Stage: "secret-stage", Failure: "secret-token"}}}},
	}}}
	for range maxEvents + 2 {
		c.event("manual_choice", "secret-service", "secret-mode", 0, 0)
	}
	c.mu.Unlock()
	out := c.LogReport("1", 7)
	b, _ := json.Marshal(out)
	if bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte("91.108.")) || len(out.Matrix) != 1 || out.Matrix[0].Failure != "other" || len(out.Events) != maxEvents || out.TCP[out.Matrix[0].Variant] != "bye-record-mid" {
		t.Fatal("unsafe or incomplete report")
	}
	c.PruneLog(time.Now().Add(time.Hour))
	if len(c.LogReport("1", 0).Events) > 0 {
		t.Fatal("retention")
	}
	c.MobileNetwork("another-link")
	c.ClearLog()
	if len(c.LogReport("1", 0).Events) > 0 {
		t.Fatal("clear")
	}
}
