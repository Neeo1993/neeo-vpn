package runner

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// Opt-in local handler measurements. Excludes HTTP transport, rendering and live traffic.
func TestMeasurePolling(t *testing.T) {
	if os.Getenv("NEEO_MEASURE") == "" {
		t.Skip("set NEEO_MEASURE=1")
	}
	for _, n := range []int{10, 100, 1000, 5000} {
		m, _ := selectionManager(t, t.TempDir())
		m.mu.Lock()
		for i := range n {
			m.nodes = append(m.nodes, &subparser.Node{ID: fmt.Sprint(i), Name: "Test server", Server: "node.example", Port: 443, Protocol: "vless", Group: "Test"})
		}
		nr := min(20000, 5*n)
		m.cfg.Configs = []ConfigProfile{{ID: "test", RawCache: "[Rule]\n" + strings.Repeat("DOMAIN-SUFFIX,example.org,PROXY\n", nr) + "FINAL,DIRECT\n"}}
		m.mu.Unlock()
		for range 800 {
			l := m.orch.Logs()
			l.Ingest("INFO", "core", "outbound/vless[proxy]: outbound connection to example.org:443")
			l.Ingest("INFO", "core", "dns: lookup example.org 192.0.2.1")
			l.Ingest("INFO", "core", "test system event")
		}
		logs := m.Logs()
		if len(logs.Proxy)+len(logs.System)+len(logs.DNS) != 2400 {
			t.Fatalf("logs %d %d %d", len(logs.Proxy), len(logs.DNS), len(logs.System))
		}
		h := uiHandler(m, ServeOptions{})
		measure := func(path string) (int, int64, uint64) {
			req := httptest.NewRequest("GET", path, nil)
			do := func() int {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 {
					t.Fatal(w.Code)
				}
				return w.Body.Len()
			}
			size := do()
			d := make([]int64, 60)
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			for i := range d {
				start := time.Now()
				do()
				d[i] = time.Since(start).Nanoseconds()
			}
			runtime.ReadMemStats(&b)
			slices.Sort(d)
			return size, d[56], (b.TotalAlloc - a.TotalAlloc) / 60
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/state?compact=1", nil))
		var rev struct {
			Config string `json:"config_rev"`
			Nodes  string `json:"nodes_rev"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &rev); err != nil || rev.Config == "" || rev.Nodes == "" {
			t.Fatal("missing revisions", err)
		}
		state, ns, mem := measure("/api/state?compact=1&config=" + rev.Config + "&nodes=" + rev.Nodes)
		tray, _, _ := measure("/api/tray")
		live, _, _ := measure("/api/live")
		t.Logf("nodes=%d rules=%d B/min=%d state=%d p95_ns=%d alloc_B=%d tray=%d live=%d", n, nr, 15*state+40*tray+50*live, state, ns, mem, tray, live)
	}
}
