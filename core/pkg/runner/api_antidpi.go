package runner

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// The tunnel orchestrator must never treat the standalone service as a VPN.
func (m *Manager) displayStatus() engine.StatusSnapshot {
	st, _ := m.displaySnapshot()
	return st
}

// Use one controller snapshot for both the power button and strategy controls.
func (m *Manager) displaySnapshot() (engine.StatusSnapshot, antidpi.State) {
	st := m.applied()
	s := m.dpi.State()
	return projectStatus(st, s), s
}

func projectStatus(st engine.StatusSnapshot, s antidpi.State) engine.StatusSnapshot {
	if !s.Local {
		return st
	}
	st = engine.StatusSnapshot{State: engine.StateDisconnected, RoutingMode: "antidpi"}
	if s.Running {
		st.State = engine.StateConnected
		st.ConnectedSince = s.Since
		st.ActiveNodeName = "AntiDPI"
	} else if s.Error == "driver" || s.Error == "rollback" {
		st.State = engine.StateError
	}
	return st
}

func assistID(n *subparser.Node) string { return n.SourceID + "_" + n.ID }

type assistItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VPN       bool   `json:"vpn"`
	Supported bool   `json:"supported"`
	Applied   string `json:"applied,omitempty"`
	endpoint  antidpi.Endpoint
}

// Called under opMu. Resolve requests by opaque ID, never by a URL supplied
// by the WebView. A running connection may have outlived its subscription.
func (m *Manager) assistItems() []assistItem {
	cfg := m.GetConfig()
	var items []assistItem
	n := m.liveNode(m.applied())
	applied := ""
	if n != nil {
		applied = m.appliedInput.ProxyTLSMode
		if applied == "auto" {
			applied = "direct"
			if m.assistSession != nil {
				applied = m.assistSession.Status().Mode
				if applied == "" {
					applied = "direct"
				}
			}
		}
	} else if !cfg.NodeSelectionRequired {
		n = selectNode(m.Nodes(), cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID)
	}
	if n != nil {
		id := assistID(n)
		sni := n.TLS.ServerName
		if sni == "" {
			sni = n.Server
		}
		host, err := antidpi.Domain(sni)
		ep := antidpi.Endpoint{ID: "tls:" + id, Addr: net.JoinHostPort(n.Server, strconv.Itoa(int(n.Port))), SNI: host}
		items = append(items, assistItem{id, n.Name, true, compiler.SupportsTLSAssist(n) && err == nil, applied, ep})
	}
	for i, raw := range cfg.SubscriptionURLs {
		id := subscriptionSourceID(raw)
		ep, ok := antidpi.Source(id, raw)
		name := cfg.SubscriptionNames[id]
		if name == "" {
			name = deriveSubscriptionGroupName("", raw, i+1)
		}
		items = append(items, assistItem{id, name, false, ok, "", ep})
	}
	names := map[string]int{}
	for _, it := range items {
		if !it.VPN {
			names[it.Name]++
		}
	}
	counts := map[string]int{}
	for i, item := range items {
		if !item.VPN && names[item.Name] > 1 {
			counts[item.Name]++
			items[i].Name += " #" + strconv.Itoa(counts[item.Name])
		}
	}
	return items
}

func (m *Manager) serveAntiDPI(w http.ResponseWriter, r *http.Request) {
	if m.dpi == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Action   string          `json:"action"`
		ID       string          `json:"id"`
		Revision uint64          `json:"revision"`
		Strategy string          `json:"strategy"`
		Config   *antidpi.Config `json:"config"`
	}
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		err := dec.Decode(&req)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
			return
		}
		if dec.Decode(&struct{}{}) != io.EOF || req.Action == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
			return
		}
	} else if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	var err error
	switch req.Action {
	case "":
	case "save":
		if req.Config == nil {
			err = errors.New("invalid")
			break
		}
		st := m.applied()
		if req.Config.Local != m.dpi.State().Local && (m.pending != nil || m.dpi.State().Running || st.State != engine.StateDisconnected && st.State != engine.StateError) {
			err = errors.New("busy")
			break
		}
		err = m.dpi.Save(req.Revision, *req.Config)
		if err == nil {
			m.notifyStatus()
		}
	case "choose":
		err = m.dpi.Choose(req.Revision, req.ID, req.Strategy)
	case "start-test":
		st := m.applied()
		d := m.dpi.State()
		if m.pending != nil || st.State != engine.StateDisconnected && st.State != engine.StateError || !d.Local || d.Revision != req.Revision || d.Running {
			err = errors.New("stale")
		} else {
			err = m.startLocalLocked(r.Context(), true, req.ID)
			m.notifyStatus()
		}
	case "test":
		if strings.HasPrefix(req.ID, "tls:") {
			err = errors.New("unsupported")
			for _, item := range m.assistItems() {
				if item.Supported && item.endpoint.ID == req.ID {
					err = m.dpi.TestTLS(item.endpoint, true)
					break
				}
			}
		} else {
			err = m.dpi.Test(req.ID, false)
		}
	case "stop":
		err = m.dpi.Test("", true)
	default:
		err = errors.New("invalid")
	}
	if err != nil {
		status := http.StatusConflict
		if err.Error() == "invalid" {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, struct {
		antidpi.Snapshot
		Items []assistItem `json:"items"`
	}{m.dpi.Snapshot(), m.assistItems()})
}

// While a VPN is up only test its outer transport and the subscription
// origins. No credentials, service-site requests or reconnects.
func (m *Manager) watchAssist() {
	// The mobile process can stay alive for hours without a VPN.
	// Wait for a status change instead of waking it every five seconds.
	var tick <-chan time.Time
	if m.assistWake == nil {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		tick = ticker.C
	}
	var next time.Time
	var generation uint64
	var active string
	var queue []assistItem
	for {
		select {
		case <-m.lifeCtx.Done():
			return
		case <-m.assistWake:
		case <-tick:
		}
		m.opMu.Lock()
		st := m.applied()
		d := m.dpi.Snapshot()
		if st.State != engine.StateConnected || !d.Config.Auto || !d.Config.Assist || m.pending != nil {
			if m.assistWake != nil {
				tick = nil
			}
			queue = nil
			active = ""
			m.opMu.Unlock()
			continue
		}
		if d.Testing != "" {
			if m.assistWake != nil {
				tick = time.After(5 * time.Second)
			}
			m.opMu.Unlock()
			continue
		}
		key := st.ActiveNodeSourceID + "_" + st.ActiveNodeID
		if time.Now().After(next) || key != active || generation != d.Generation {
			queue = m.assistItems()
			if time.Now().After(next) || active == "" {
				next = time.Now().Add(time.Hour)
			}
			generation = d.Generation
			active = key
		}
		started := false
		for len(queue) > 0 {
			item := queue[0]
			queue = queue[1:]
			if item.Supported {
				// Drop removed or replaced sources before starting a delayed probe.
				for _, current := range m.assistItems() {
					if current.endpoint == item.endpoint {
						_ = m.dpi.TestTLS(item.endpoint, false)
						started = true
						break
					}
				}
				break
			}
		}
		if m.assistWake != nil {
			if started || len(queue) > 0 {
				tick = time.After(5 * time.Second)
			} else {
				tick = time.After(max(5*time.Second, time.Until(next)))
			}
		}
		m.opMu.Unlock()
	}
}
