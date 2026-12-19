package runner

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

// No request parameters, URLs or custom headers. The service never sends
// this report anywhere beyond its authenticated local client.
func (m *Manager) serveDiagnostics(w http.ResponseWriter, r *http.Request) {
	if m.dpi == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		http.Error(w, "invalid", 400)
		return
	}
	if !m.diagnosticMu.TryLock() {
		http.Error(w, "busy", 409)
		return
	}
	defer m.diagnosticMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	stop := context.AfterFunc(m.lifeCtx, cancel)
	defer stop()
	m.opMu.Lock()
	st := m.applied()
	snapshot := m.dpi.Snapshot()
	session := m.assistSession
	report := m.dpi.Report()
	report.Version = AppVersion
	report.Mode = "vpn"
	report.Connected = st.State == engine.StateConnected
	if snapshot.Local {
		report.Mode = "antidpi"
		report.Connected = snapshot.Running
	}
	if n := m.liveNode(st); n != nil {
		switch n.Protocol {
		case "vless", "vmess", "trojan", "hysteria2", "tuic", "wireguard", "naive", "shadowsocks":
			report.Protocol = string(n.Protocol)
		default:
			report.Protocol = "other"
		}
		if n.RequiresXray {
			report.Protocol = "xray"
		}
	}
	var id, applied string
	for _, item := range m.assistItems() {
		if item.VPN {
			if snapshot.Local {
				continue
			}
			id = item.ID
			applied = item.Applied
			report.Eligible = item.Supported
			report.Pinned = !snapshot.Config.Managed && snapshot.Config.VPN[id] != ""
		} else {
			report.Sources++
			if len(report.SourceChecks) < 32 {
				report.SourceChecks = append(report.SourceChecks, snapshot.SourceCheck(item.ID, item.Supported))
			}
			if snapshot.Results["verified:"+item.ID].Choice != "" {
				report.VerifiedSources++
			}
		}
	}
	pending := m.pending != nil
	m.opMu.Unlock()
	switch {
	case pending:
		report.Outcome = "switching"
	case !report.Connected:
	case snapshot.Local:
		m.dpi.CheckLocal(ctx, &report)
	case st.RoutingMode == "direct":
		report.Outcome = "routing_direct"
	case !m.orch.HasProxyDialer():
		report.Outcome = "unsupported"
	default:
		// Force this control request through the selected VPN outbound. There is
		// no default transport, system proxy, fallback route, or redirect here.
		report.Outcome = "failed"
		for i, url := range []string{"https://www.gstatic.com/generate_204", "https://www.microsoft.com/"} {
			if !m.sameSession(st) {
				report.Outcome = "interrupted"
				break
			}
			result := checkProxy(ctx, m.orch, i+1, url)
			report.Checks = append(report.Checks, result)
			if result.OK {
				report.Outcome = "completed"
				break
			}
		}
		if !m.sameSession(st) {
			report.Outcome = "interrupted"
		}
	}
	if session != nil && report.Mode == "vpn" && report.Connected {
		state := session.Status()
		report.Transport = &state
	} else if report.Connected && report.Eligible && !snapshot.Local {
		report.Transport = &antidpi.TransportStatus{Mode: applied}
	}
	if id != "" {
		report.LastVerified = m.dpi.Snapshot().Results["verified:"+id].Choice
	}
	writeJSON(w, 200, report)
}

func (m *Manager) sameSession(st engine.StatusSnapshot) bool {
	live := m.applied()
	return live.State == engine.StateConnected && live.ConnectedSince == st.ConnectedSince && live.ActiveNodeID == st.ActiveNodeID && live.ActiveNodeSourceID == st.ActiveNodeSourceID
}
func checkProxy(ctx context.Context, o *engine.Orchestrator, target int, url string) antidpi.Check {
	ctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		// The default HTTP transport may detach its dial context from a timed
		// out request. Tie this one-shot dial to the lifetime of the check.
		return o.DialProxy(ctx, network, addr)
	}, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return antidpi.Check{Target: target, Failure: "request"}
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	v := antidpi.Check{Transport: "vpn", Target: target, MS: time.Since(start).Milliseconds()}
	if err != nil {
		v.Failure = antidpi.FailureCategory(err)
		return v
	}
	resp.Body.Close()
	v.HTTP = resp.StatusCode
	v.OK = v.HTTP >= 200 && v.HTTP < 400
	if target == 1 {
		v.OK = v.HTTP == 204
	}
	if !v.OK {
		v.Failure = "http"
	}
	return v
}
