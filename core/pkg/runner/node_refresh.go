package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

type nodeResult struct {
	nodes    []*subparser.Node
	warnings []string
}

// RefreshNodes shares a fetch among simultaneous callers for the same sources.
// No manager lock is held during network I/O. A save invalidates older fetches.
func (m *Manager) RefreshNodes(ctx context.Context) ([]*subparser.Node, []string, error) {
	return m.RefreshSubscription(ctx, "")
}

// RefreshSubscription refreshes either all subscriptions (when targetSourceID == "")
// or only the single subscription matching targetSourceID, preserving cached nodes of others.
func (m *Manager) RefreshSubscription(ctx context.Context, targetSourceID string) ([]*subparser.Node, []string, error) {
	return m.refreshSubscription(ctx, targetSourceID, false)
}
func (m *Manager) refreshSubscription(ctx context.Context, targetSourceID string, background bool) ([]*subparser.Node, []string, error) {
	targetSourceID = strings.TrimSpace(targetSourceID)
	m.mu.Lock()
	cfg := UserConfig{
		SubscriptionURLs: m.cfg.SubscriptionURLs,
		ManualNodeURIs:   m.cfg.ManualNodeURIs,
		HTTPApproved:     maps.Clone(m.cfg.HTTPApproved),
	}
	version := m.sourcesVersion
	m.refreshSeq++
	seq := m.refreshSeq
	m.mu.Unlock()

	key := geoKey(accessFor(ctx, cfg), "nodes", strconv.FormatUint(version, 10), targetSourceID)
	result, err := m.nodeRefreshes.do(ctx, key, func(runCtx context.Context) (nodeResult, error) {
		nodes, warnings, err := m.refreshNodes(runCtx, cfg, version, seq, targetSourceID, background)
		return nodeResult{nodes, warnings}, err
	})
	return slices.Clone(result.nodes), slices.Clone(result.warnings), err
}

type subscriptionGroup struct {
	base  string
	nodes []*subparser.Node
}

func (m *Manager) refreshNodes(ctx context.Context, cfg UserConfig, version, seq uint64, targetSourceID string, background bool) ([]*subparser.Node, []string, error) {
	access := accessFor(ctx, cfg)
	batch, err := m.fetchSubscriptions(ctx, cfg.SubscriptionURLs, targetSourceID, access)
	if err != nil {
		return nil, nil, err
	}
	fresh, warnings, denied := batch.fresh, batch.warnings, batch.denied
	sources := configuredSources(cfg)
	warnings = append(warnings, sources.warnings...)
	if err := m.lockPublication(ctx, background); err != nil {
		return nil, nil, err
	}
	defer m.opMu.Unlock()
	m.mu.Lock()
	if m.sourcesVersion != version {
		m.mu.Unlock()
		return nil, nil, errors.New("список источников изменился, результат обновления отменён")
	}
	if !maps.Equal(access.approved, cfg.HTTPApproved) {
		old := m.cfg.HTTPApproved
		m.cfg.HTTPApproved = maps.Clone(old)
		if m.cfg.HTTPApproved == nil {
			m.cfg.HTTPApproved = map[string]string{}
		}
		maps.Copy(m.cfg.HTTPApproved, access.approved)
		if err := m.saveConfigLocked(); err != nil {
			m.cfg.HTTPApproved = old
			m.mu.Unlock()
			return nil, nil, err
		}
	}
	if denied != nil {
		m.lastWarnings = warnings
		m.mu.Unlock()
		return nil, warnings, denied
	}
	allNodes := m.mergeLocked(seq, cfg.SubscriptionURLs, fresh, sources.manual)
	if len(allNodes) == 0 && (len(sources.subscriptions) > 0 || len(warnings) > 0) {
		m.lastWarnings = warnings
		m.mu.Unlock()
		return nil, warnings, errors.New("нет доступных серверов (обновите подписку или проверьте ручные узлы)")
	}
	if targetSourceID != "" {
		if _, ok := fresh[targetSourceID]; !ok && len(batch.warnings) > 0 {
			hasCached := false
			for _, n := range allNodes {
				if n != nil && n.SourceID == targetSourceID {
					hasCached = true
					break
				}
			}
			if !hasCached {
				m.lastWarnings = warnings
				m.mu.Unlock()
				return nil, warnings, errors.New(batch.warnings[0])
			}
		}
	}
	// A 0.8.0 cache can identify the exact transport even when several new
	// JSON profiles share the same name. Try this before the name fallback.
	selectedID := m.cfg.ActiveNodeID
	if old := selectNode(m.nodes, selectedID, "", m.cfg.ActiveNodeSourceID); selectedID != "" && old != nil && old.RawURI == "" {
		if _, updated := fresh[old.SourceID]; updated {
			if id, err := old.XrayJSONID(); err == nil {
				selectedID = id
			}
		}
	}
	changed := !reflect.DeepEqual(m.nodes, allNodes)
	if changed {
		m.nodes = allNodes
		m.nodesRev++
	}
	m.lastWarnings = warnings
	// Keep the user's last selected node pinned within the SAME source (H10).
	if m.cfg.ActiveNodeID != "" || m.cfg.ActiveNodeName != "" {
		if matched := selectNode(allNodes, selectedID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID); matched != nil {
			if matched.ID != m.cfg.ActiveNodeID || matched.Name != m.cfg.ActiveNodeName || matched.SourceID != m.cfg.ActiveNodeSourceID {
				prev := m.cfg
				m.cfg.chooseNode(matched)
				if err = m.saveConfigLocked(); err != nil {
					m.cfg = prev
				}
			}
		}
	}
	if changed || !m.cacheUnchangedLocked() {
		err = errors.Join(err, m.saveNodesCacheLocked())
	}
	m.mu.Unlock()
	if err == nil {
		for id, g := range fresh {
			if fn := batch.confirmations[id]; fn != nil && len(g.nodes) > 0 {
				fn()
			}
		}
	}
	m.notifyStatus()
	return allNodes, warnings, err
}

// Rebuild display labels in configuration order. Cached nodes can still be in
// use by ping, the UI or a running tunnel, so only modify private copies.
func mergeSubscriptions(urls []string, current []*subparser.Node, fresh map[string]subscriptionGroup, manual []*subparser.Node) []*subparser.Node {
	groups := make(map[string]subscriptionGroup)
	for _, n := range current {
		if n == nil || n.SourceID == "" || n.SourceID == manualSourceID {
			continue
		}
		g := groups[n.SourceID]
		g.nodes = append(g.nodes, n)
		if n.GroupBase != "" {
			g.base = n.GroupBase
		} else if g.base == "" && n.Group != LocalConnectionsGroup {
			g.base = n.Group
		}
		groups[n.SourceID] = g
	}
	// Old caches stored only numbered labels. Infer a suffix only when a
	// matching sibling exists, preserving literal titles such as "Plan #1".
	legacy := make(map[string]bool)
	for _, g := range groups {
		if g.nodes[0].GroupBase == "" {
			legacy[g.base] = true
		}
	}
	for id, g := range groups {
		i := strings.LastIndex(g.base, " #")
		if g.nodes[0].GroupBase != "" || i <= 0 {
			continue
		}
		base := g.base[:i]
		ordinal, err := strconv.Atoi(g.base[i+2:])
		if err == nil && ordinal > 0 && legacy[base+" #1"] && legacy[base+" #2"] {
			g.base = base
			groups[id] = g
		}
	}
	maps.Copy(groups, fresh)
	baseTotals := map[string]int{}
	for _, g := range groups {
		baseTotals[g.base]++
	}
	allNodes := make([]*subparser.Node, 0, len(current))
	seenID := make(map[string]bool, len(current))
	baseOrdinals := map[string]int{}
	for _, raw := range urls {
		id := subscriptionSourceID(raw)
		g, ok := groups[id]
		if !ok {
			continue
		}
		label := g.base
		if baseTotals[g.base] > 1 {
			baseOrdinals[g.base]++
			label = fmt.Sprintf("%s #%d", g.base, baseOrdinals[g.base])
		}
		for _, node := range g.nodes {
			if seenID[node.ID] {
				continue
			}
			seenID[node.ID] = true
			n := node
			display := label
			if node.Protocol == subparser.ProtocolNaive {
				display = LocalConnectionsGroup
			}
			if node.SourceID == "" {
				n.SourceID, n.GroupBase, n.Group = id, g.base, display
			} else if node.GroupBase != g.base || node.Group != display {
				updated := *node
				updated.GroupBase, updated.Group = g.base, display
				n = &updated
			}
			allNodes = append(allNodes, n)
		}
	}
	for _, node := range manual {
		if !seenID[node.ID] {
			allNodes = append(allNodes, node)
		}
	}
	return allNodes
}

type subscriptionBatch struct {
	confirmations map[string]func()
	fresh         map[string]subscriptionGroup
	warnings      []string
	denied        *sourceConsent
}

func (m *subscriptionCatalog) fetchSubscriptions(ctx context.Context, urls []string, targetSourceID string, access *downloadAccess) (subscriptionBatch, error) {
	var warnings []string
	fresh := make(map[string]subscriptionGroup)
	confirmations := make(map[string]func())
	if targetSourceID != "" {
		found := false
		for _, subURL := range urls {
			subURL = strings.TrimSpace(subURL)
			if subURL != "" && subscriptionSourceID(subURL) == targetSourceID {
				found = true
				if err := access.check("", subURL); err != nil {
					return subscriptionBatch{}, err
				}
				break
			}
		}
		if !found {
			return subscriptionBatch{}, errors.New("подписка не найдена")
		}
	} else if err := access.check("", urls...); err != nil {
		return subscriptionBatch{}, err
	}
	client := access.client(m.httpClient)
	var denied *sourceConsent
	subIndex := 0
	for _, subURL := range urls {
		if err := ctx.Err(); err != nil {
			return subscriptionBatch{}, err
		}
		subURL = strings.TrimSpace(subURL)
		if subURL == "" {
			continue
		}
		subIndex++
		srcID := subscriptionSourceID(subURL)
		if targetSourceID != "" && srcID != targetSourceID {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Подписка %d. Некорректный адрес", subIndex))
			continue
		}
		req.Header.Set("User-Agent", "NeeoVPN/0.2 (Windows)")
		download := client
		if m.httpClient == nil && m.dpi != nil {
			if assisted, confirm := m.dpi.Download(srcID, subURL); assisted != nil {
				confirmations[srcID] = confirm
				download = access.client(assisted)
			}
		}
		resp, err := download.Do(req)
		if err != nil {
			err = safeDownloadError(err)
			var consent *sourceConsent
			if errors.As(err, &consent) {
				denied = consent
			}
			warnings = append(warnings, fmt.Sprintf("Подписка %d. %v", subIndex, err))
			continue
		}
		const maxSubBytes = 8 << 20
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
		resp.Body.Close()
		if readErr != nil {
			warnings = append(warnings, fmt.Sprintf("Подписка %d. Ошибка чтения ответа", subIndex))
			continue
		}
		if len(body) > maxSubBytes {
			warnings = append(warnings, fmt.Sprintf("Подписка %d. Ответ превышает допустимый размер", subIndex))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			warnings = append(warnings, fmt.Sprintf("Подписка %d. HTTP %d", subIndex, resp.StatusCode))
			continue
		}
		sub, err := subparser.ParseSubscription(resp.Header, body)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Подписка %d. %v", subIndex, err))
			continue
		}
		warnings = append(warnings, sub.Warnings...)
		baseName := deriveSubscriptionGroupName(sub.Title, subURL, subIndex)
		if strings.EqualFold(baseName, LocalConnectionsGroup) {
			baseName = fmt.Sprintf("Подписка %d", subIndex)
		}
		fresh[srcID] = subscriptionGroup{base: baseName, nodes: sub.Nodes}
	}

	return subscriptionBatch{confirmations: confirmations, fresh: fresh, warnings: warnings, denied: denied}, nil
}

func (m *subscriptionCatalog) mergeLocked(seq uint64, urls []string, fresh map[string]subscriptionGroup, manual []*subparser.Node) []*subparser.Node {
	// Only successful downloads supersede earlier requests. Failed, skipped
	// and stale sources use the latest published nodes, never a pre-fetch copy.
	if m.publishedRefresh == nil {
		m.publishedRefresh = make(map[string]uint64)
	}
	for id := range fresh {
		if m.publishedRefresh[id] > seq {
			delete(fresh, id)
		} else {
			m.publishedRefresh[id] = seq
		}
	}
	return mergeSubscriptions(urls, m.nodes, fresh, manual)
}
