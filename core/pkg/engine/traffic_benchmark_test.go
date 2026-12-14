package engine

import "testing"

func BenchmarkTrafficLogs(b *testing.B) {
	bus := NewLogBus(800)
	lines := []string{
		"INFO[0002] [123 4ms] outbound/vless[proxy]: outbound connection to 192.0.2.1:443",
		"INFO[0002] [124 9ms] dns: exchanged A test.example. 300 IN A 192.0.2.2",
		"INFO[0002] [125 7ms] inbound/tun[tun-in]: inbound connection from 192.0.2.3",
		"INFO[0002] [126 2ms] outbound/direct[direct]: outbound connection to 192.0.2.2:443",
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		bus.Ingest("INFO", "sing-box", lines[i%len(lines)])
	}
}
