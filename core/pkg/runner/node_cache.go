package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// The configuration is authoritative even if the last cache write was
// interrupted. Manual nodes come from the saved URIs, never from stale JSON.
type nodeSources struct {
	subscriptions map[string]bool
	manual        []*subparser.Node
	manualIDs     map[string]bool
	warnings      []string
}

func configuredSources(cfg UserConfig) nodeSources {
	s := nodeSources{subscriptions: make(map[string]bool), manualIDs: make(map[string]bool)}
	for _, u := range cfg.SubscriptionURLs {
		if u = strings.TrimSpace(u); u != "" {
			s.subscriptions[subscriptionSourceID(u)] = true
		}
	}
	for _, raw := range cfg.ManualNodeURIs {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		n, err := subparser.ParseNodeURI(raw)
		if err != nil {
			s.warnings = append(s.warnings, fmt.Sprintf("manual node skipped: %v", err))
			continue
		}
		if !s.manualIDs[n.ID] {
			s.manualIDs[n.ID] = true
			n.Group, n.SourceID = LocalConnectionsGroup, manualSourceID
			s.manual = append(s.manual, n)
		}
	}
	return s
}

func (s nodeSources) removed(id, source string) bool {
	switch source {
	case "":
		return false // Legacy selections can be rebound on the first refresh.
	case manualSourceID:
		return !s.manualIDs[id]
	default:
		return !s.subscriptions[source]
	}
}

func (s nodeSources) retained(nodes []*subparser.Node) []*subparser.Node {
	out := make([]*subparser.Node, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" && s.subscriptions[n.SourceID] && !seen[n.ID] {
			seen[n.ID] = true
			out = append(out, n)
		}
	}
	for _, n := range s.manual {
		if !seen[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

func (cfg *UserConfig) clearNode() {
	cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = "", "", ""
	// Keep auto-connect enabled, but require an explicit choice after deletion.
	cfg.NodeSelectionRequired = true
}

func (cfg *UserConfig) chooseNode(n *subparser.Node) {
	cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = n.ID, n.Name, n.SourceID
	cfg.NodeSelectionRequired = false
}

// Called before starting any background work.
func (m *Manager) loadNodesCache() {
	if m.configCorrupt {
		return
	}
	sources := configuredSources(m.cfg)
	var cached []*subparser.Node
	data, err := os.ReadFile(m.nodesCacheFilePath())
	if err == nil && json.Unmarshal(data, &cached) != nil {
		cached = nil
	}
	rewrite := len(cached) == 0
	for _, n := range cached {
		if n == nil {
			rewrite = true
			continue
		}
		if n.SourceID == "" || sources.removed(n.ID, n.SourceID) {
			rewrite = true
		}
		if m.cfg.ActiveNodeSourceID == "" && n.ID == m.cfg.ActiveNodeID && n.ID != "" {
			m.cfg.ActiveNodeSourceID = n.SourceID
		}
		g := strings.TrimSpace(n.Group)
		if n.Protocol == subparser.ProtocolNaive || g == "Naive" || g == "Ручные серверы" {
			n.Group = LocalConnectionsGroup
		} else if g == "" {
			n.Group = "Подписка"
		}
	}
	m.nodes = sources.retained(cached)
	if m.cfg.ActiveNodeSourceID == "" && m.cfg.ActiveNodeID != "" {
		if n := selectNode(m.nodes, m.cfg.ActiveNodeID, "", ""); n != nil {
			m.cfg.chooseNode(n)
		}
	}
	if sources.removed(m.cfg.ActiveNodeID, m.cfg.ActiveNodeSourceID) {
		m.cfg.clearNode()
		if err := m.saveConfigLocked(); err != nil {
			m.lastWarnings = append(m.lastWarnings, err.Error())
		}
	}
	if err == nil && (rewrite || len(m.nodes) != len(cached)) {
		if err := m.saveNodesCacheLocked(); err != nil {
			m.lastWarnings = append(m.lastWarnings, err.Error())
		}
	}
}

// Skip an identical refresh only after a successful local write. A missing,
// replaced or edited cache and a failed write must always trigger a retry.
func (m *subscriptionCatalog) cacheUnchangedLocked() bool {
	prev := m.cacheFile
	if prev == nil {
		return false
	}
	current, err := os.Lstat(m.nodesCacheFilePath())
	return err == nil && current.Mode().IsRegular() && current.Mode() == prev.Mode() &&
		current.Size() == prev.Size() && current.ModTime().Equal(prev.ModTime()) && os.SameFile(prev, current)
}

func (m *subscriptionCatalog) saveNodesCacheLocked() error {
	m.cacheFile = nil
	path := m.nodesCacheFilePath()
	if len(m.nodes) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(m.nodes, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomicSync(path, data, 0o600); err != nil {
		return err
	}
	m.cacheFile, _ = os.Lstat(path)
	return nil
}
