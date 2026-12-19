package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/pinger"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// subscriptionCatalog owns the immutable published nodes and per-source fetch order.
type subscriptionCatalog struct {
	dpi                                  *antidpi.Controller
	cacheFile                            os.FileInfo
	nodes                                []*subparser.Node
	sourcesVersion, nodesRev, refreshSeq uint64
	nodeRefreshes                        coalescer[nodeResult]
	publishedRefresh                     map[string]uint64
	httpClient                           *http.Client
	cachePath                            string
}

func (m *subscriptionCatalog) nodesCacheFilePath() string { return m.cachePath }

// needsSubscriptionGroupRefresh returns true when cached subscription nodes come from an older
// cache without per-subscription group names, so startup automatically splits them by subscription.
func (m *Manager) needsSubscriptionGroupRefresh() bool {
	cfg := m.GetConfig()
	subCount := 0
	for _, u := range cfg.SubscriptionURLs {
		if strings.TrimSpace(u) != "" {
			subCount++
		}
	}
	if subCount == 0 {
		return false
	}
	nodes := m.Nodes()
	if len(nodes) == 0 {
		return true
	}
	subGroups := map[string]bool{}
	hasGenericSub := false
	for _, n := range nodes {
		if n == nil || n.SourceID == manualSourceID {
			continue
		}
		g := strings.TrimSpace(n.Group)
		if g == "" || g == "Подписка" {
			hasGenericSub = true
		}
		subGroups[n.SourceID] = true
	}
	if hasGenericSub {
		return true
	}
	return len(subGroups) < subCount
}

func deriveSubscriptionGroupName(title, subURL string, idx int) string {
	title = strings.TrimSpace(title)
	if title != "" {
		return title
	}
	if u, err := url.Parse(strings.TrimSpace(subURL)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return fmt.Sprintf("Подписка %d", idx)
}

// Nodes returns a new slice of read-only nodes. Published nodes are never mutated.
func (m *Manager) Nodes() []*subparser.Node {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*subparser.Node, len(m.nodes))
	copy(out, m.nodes)
	return out
}

// PingNodes measures latency to all currently loaded nodes using TCP, ICMP, or CONNECT.
// PingNodes tests all loaded nodes concurrently.
func (m *Manager) PingNodes(ctx context.Context, mode pinger.Mode) []pinger.Result {
	return m.PingNodesByIDs(ctx, mode, nil)
}

// PingNodesByIDs tests either all loaded nodes (when nodeIDs is empty) or only the specified node IDs.
func (m *Manager) PingNodesByIDs(ctx context.Context, mode pinger.Mode, nodeIDs []string) []pinger.Result {
	return pinger.PingAll(ctx, m.pingTargets(nodeIDs), mode, 6)
}

func (m *Manager) pingTargets(nodeIDs []string) []*subparser.Node {
	nodes := m.Nodes()
	if len(nodeIDs) > 0 {
		wanted := make(map[string]bool, len(nodeIDs))
		for _, id := range nodeIDs {
			id = strings.TrimSpace(id)
			if id != "" {
				wanted[id] = true
			}
		}
		var filtered []*subparser.Node
		for _, n := range nodes {
			if n != nil && wanted[n.ID] {
				filtered = append(filtered, n)
			}
		}
		nodes = filtered
	}
	return nodes
}

// selectNode resolves the active node while respecting SourceID boundaries (H10) so a transient
// subscription outage never silently redirects traffic to a different operator.
func selectNode(nodes []*subparser.Node, id, name, sourceID string) *subparser.Node {
	if id != "" {
		for _, n := range nodes {
			if n.ID == id && (sourceID == "" || n.SourceID == "" || n.SourceID == sourceID) {
				return n
			}
		}
	}
	if name != "" {
		var exactMatches []*subparser.Node
		for _, n := range nodes {
			if sourceID != "" && n.SourceID != "" && n.SourceID != sourceID {
				continue
			}
			if strings.EqualFold(n.Name, name) {
				exactMatches = append(exactMatches, n)
			}
		}
		if len(exactMatches) == 1 {
			return exactMatches[0]
		}
		// Legacy fallback only when no sourceID was bound yet and name substring uniquely matches.
		if sourceID == "" {
			var subMatches []*subparser.Node
			for _, n := range nodes {
				if strings.Contains(strings.ToLower(n.Name), strings.ToLower(name)) {
					subMatches = append(subMatches, n)
				}
			}
			if len(subMatches) == 1 {
				return subMatches[0]
			}
		}
		return nil
	}
	if id == "" && len(nodes) > 0 {
		return nodes[0]
	}
	return nil
}

func subscriptionSourceID(subURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(subURL)))
	return "sub-" + hex.EncodeToString(sum[:6])
}
