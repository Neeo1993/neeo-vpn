package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReportRedactsNestedCredentials(t *testing.T) {
	const raw = `{"outbounds":[{"server":"node.example","Password":"first\"last","accounts":[{"user":"account-marker","pass":"hidden\\suffix"}],"headers":{"Authorization":["header-marker"]}}]}`
	report := NewLogBus(10).FormatDebugReport(StatusSnapshot{}, raw, raw)
	for _, marker := range []string{"first", "last", "account-marker", "hidden", "suffix", "header-marker"} {
		if strings.Contains(report, marker) {
			t.Error("credential fragment in report")
		}
	}
	if strings.Count(report, "node.example") != 2 || !json.Valid([]byte(redactConfig(raw))) {
		t.Fatal("expected readable JSON for both cores")
	}
	if strings.Contains(redactConfig(raw[:len(raw)-1]), "first") {
		t.Fatal("invalid configuration must not be printed")
	}
	if strings.Contains(RedactSecrets("message "+raw), "last") {
		t.Fatal("escaped credential leaked in text log")
	}
}

func TestReportRedactsXrayECHEncryptionAndDNSAnswers(t *testing.T) {
	const xrayRaw = `{
		"outbounds": [{
			"protocol": "vless",
			"settings": {"vnext": [{"address": "node.example", "users": [{"id": "user-id", "encryption": "mlkem768x25519plus.secretkey"}]}]},
			"streamSettings": {"tlsSettings": {"echConfigList": "ECH_BASE64_SECRET"}, "realitySettings": {"shortId": "REALITY_SHORT_ID"}}
		}, {
			"protocol": "vless",
			"settings": {"vnext": [{"users": [{"encryption": "none"}]}]},
			"extra_headers": {"Proxy-Authorization": "Basic c2VjcmV0OnBhc3M=", "Cookie": "session=cookie-secret"}
		}]
	}`
	bus := NewLogBus(10)
	bus.Ingest("ERROR", "sing-box", "ERROR[0001] [1 5ms] dns: exchange failed for bad.example. IN A: https://doh.example/q?token=dns-secret-tok")
	bus.Ingest("WARN", "xray", "socks5://bridgeuser:bridgepass@127.0.0.1:1080 Authorization: Basic dXNlcjpzZWNyZXQ=")
	report := bus.FormatDebugReport(StatusSnapshot{}, "", xrayRaw)
	for _, secret := range []string{"ECH_BASE64_SECRET", "mlkem768x25519plus.secretkey", "REALITY_SHORT_ID", "c2VjcmV0OnBhc3M=", "cookie-secret", "dns-secret-tok", "bridgeuser:bridgepass", "dXNlcjpzZWNyZXQ="} {
		if strings.Contains(report, secret) {
			t.Errorf("secret leaked in report: %s", secret)
		}
	}
	if !strings.Contains(report, `"encryption": "none"`) {
		t.Error("expected harmless VLESS encryption=none to remain readable")
	}
	if !strings.Contains(RedactConfig(xrayRaw), `"node.example"`) {
		t.Error("RedactConfig dropped non-secret server field")
	}
}

func TestSignalFailureTriggersForWindowsQUICNaiveAndXray(t *testing.T) {
	bus := NewLogBus(20)
	failures := make(chan struct{}, 16)
	bus.mu.Lock()
	bus.failures = failures
	bus.mu.Unlock()

	samples := []struct {
		level, src, line string
	}{
		{"ERROR", "sing-box", "[1 5ms] connection: open connection to a.test:443 using outbound/vless[proxy]: read tcp: wsarecv: Удаленный хост разорвал соединение"},
		{"ERROR", "sing-box", "[2 5ms] connection: open connection to b.test:443 using outbound/hysteria2[proxy]: timeout: no recent network activity"},
		{"ERROR", "sing-box", "[3 5ms] connection: open connection to c.test:443 using outbound/naive[proxy]: ERR_CONNECTION_TIMED_OUT"},
		{"WARN", "xray", "dns: failed to dial proxy: connectex: Сделана попытка выполнить операцию на сокете"},
	}
	for _, s := range samples {
		bus.Ingest(s.level, s.src, s.line)
	}
	if got := len(failures); got != len(samples) {
		t.Fatalf("failure signals = %d, want %d", got, len(samples))
	}
	// Xray warning containing "dns:" must still be recorded in the xray ring.
	if report := bus.FormatDebugReport(StatusSnapshot{}, "", ""); !strings.Contains(report, "XRAY-CORE LOGS (1)") {
		t.Fatalf("expected xray warning in XRAY-CORE LOGS section:\n%s", report)
	}
}
