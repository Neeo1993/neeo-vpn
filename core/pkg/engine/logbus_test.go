package engine

import (
	"testing"
	"time"
)

func TestLogBus_SeparatesProxyAndDNS(t *testing.T) {
	bus := NewLogBus(100)

	bus.Ingest("INFO", "sing-box", "+0300 2026-12-07 19:54:25 INFO [1827280106 34ms] dns: exchanged A www.youtube.com. 300 IN A 142.251.154.4")
	bus.Ingest("INFO", "sing-box", "INFO[0002] [1268070513 9ms] dns: cached CNAME www.msftconnecttest.com. 8 IN CNAME a39.d.akamai.net.")
	bus.Ingest("DEBUG", "sing-box", "DEBUG[0002] [1268070513 0ms] dns: exchange www.google.com. IN A")
	bus.Ingest("DEBUG", "sing-box", "DEBUG[0002] [1268070513 0ms] dns: match[0] domain=www.google.com => dns-bootstrap")
	bus.Ingest("ERROR", "sing-box", "ERROR[0005] [1268070514 42ms] dns: exchange failed for bad.example. IN A: i/o timeout")
	bus.Ingest("INFO", "sing-box", "INFO[0002] [298875015 116ms] outbound/vless[proxy]: outbound connection to 142.251.154.4:443")
	bus.Ingest("INFO", "sing-box", "[298875016 2ms] outbound/direct[direct]: outbound connection to 77.88.8.8:443")
	bus.Ingest("ERROR", "sing-box", "ERROR[0003] [212 64ms] connection: open connection to 2.20.245.148:80 using outbound/hysteria2[proxy]: timeout")

	snap := bus.Snapshot()
	if len(snap.DNS) != 3 {
		t.Fatalf("expected 3 DNS logs (filtering debug noise), got %d: %+v", len(snap.DNS), snap.DNS)
	}
	if snap.DNS[0].Status != "ERROR" || snap.DNS[0].Domain != "bad.example" || snap.DNS[0].Latency != "42ms" {
		t.Errorf("unexpected error DNS entry: %+v", snap.DNS[0])
	}
	if snap.DNS[1].Status != "CACHED" || snap.DNS[1].Latency != "9ms" {
		t.Errorf("expected CACHED DNS entry with 9ms latency, got %+v", snap.DNS[1])
	}
	if snap.DNS[2].Domain != "www.youtube.com" || snap.DNS[2].Status != "RESOLVED" || snap.DNS[2].Answer != "142.251.154.4" {
		t.Errorf("unexpected DNS entry: %+v", snap.DNS[2])
	}

	if len(snap.Proxy) != 3 {
		t.Fatalf("expected 3 Proxy logs, got %d: %+v", len(snap.Proxy), snap.Proxy)
	}
	// Newest first: [0] ERROR proxy, [1] DIRECT, [2] PROXY
	if snap.Proxy[0].Level != "ERROR" || snap.Proxy[0].Route != "PROXY" || snap.Proxy[0].Latency != "64ms" {
		t.Errorf("unexpected error proxy entry: %+v", snap.Proxy[0])
	}
	if snap.Proxy[1].Route != "DIRECT" || snap.Proxy[1].Target != "77.88.8.8:443" {
		t.Errorf("unexpected direct entry: %+v", snap.Proxy[1])
	}
	if snap.Proxy[2].Route != "PROXY" || snap.Proxy[2].Outbound != "vless" || snap.Proxy[2].Latency != "116ms" {
		t.Errorf("unexpected vless proxy entry: %+v", snap.Proxy[2])
	}
}

func TestLogBus_PruneOlderThan(t *testing.T) {
	bus := NewLogBus(100)
	now := time.Now()
	oldTime := now.AddDate(0, 0, -10)
	recentTime := now.Add(-1 * time.Hour)

	bus.mu.Lock()
	bus.proxy.items = []ProxyLogEntry{
		{Seq: 1, Target: "old.example:443", at: oldTime},
		{Seq: 2, Target: "new.example:443", at: recentTime},
	}
	bus.dns.items = []DNSLogEntry{
		{Seq: 3, Domain: "old.example", at: oldTime},
	}
	bus.system.items = []SystemLogEntry{
		{Seq: 4, Message: "old sys", at: oldTime},
		{Seq: 5, Message: "new sys", at: recentTime},
	}
	bus.mu.Unlock()

	removed := bus.PruneOlderThan(now.AddDate(0, 0, -7))
	if removed != 3 {
		t.Fatalf("removed = %d, want 3", removed)
	}
	snap := bus.Snapshot()
	if len(snap.Proxy) != 1 || snap.Proxy[0].Target != "new.example:443" {
		t.Fatalf("unexpected remaining proxy logs: %+v", snap.Proxy)
	}
	if len(snap.DNS) != 0 {
		t.Fatalf("expected 0 remaining dns logs, got %d", len(snap.DNS))
	}
	if len(snap.System) != 1 || snap.System[0].Message != "new sys" {
		t.Fatalf("unexpected remaining system logs: %+v", snap.System)
	}
}
