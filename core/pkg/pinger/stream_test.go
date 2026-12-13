package pinger

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestReadyHostProbedBeforeSlowDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	slow := make(chan struct{})
	var fastCalls atomic.Int32
	resolve := func(ctx context.Context, h string) string {
		if h == "slow" {
			select {
			case <-slow:
			case <-ctx.Done():
				return ""
			}
		} else {
			fastCalls.Add(1)
		}
		return "192.0.2.1"
	}
	nodes := []*subparser.Node{{ID: "a", Server: "slow"}, {ID: "b", Server: "fast"}, {ID: "c", Server: "fast"}}
	var order []string
	got := runProbes(ctx, nodes, ModeConnect, 1, func(r Result) {
		order = append(order, r.NodeID)
		if len(order) == 1 {
			close(slow)
		}
	}, resolve, func(ctx context.Context, n *subparser.Node, m Mode, ip string) Result {
		if ip != "192.0.2.1" || m != ModeConnect {
			t.Error("wrong resolved target")
		}
		return Result{NodeID: n.ID, DelayMs: 7}
	})
	if ctx.Err() != nil || len(order) != 3 || order[0] == "a" || fastCalls.Load() != 1 || got[0].NodeID != "a" || got[1].NodeID != "b" {
		t.Fatal(order, got)
	}
}

func TestPingCancelStopsQueuedProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	nodes := make([]*subparser.Node, 1000)
	for i := range nodes {
		nodes[i] = &subparser.Node{Server: "test"}
	}
	var emitted int
	runProbes(ctx, nodes, ModeTCP, 2, func(Result) { emitted++; cancel() }, func(context.Context, string) string { return "192.0.2.1" },
		func(context.Context, *subparser.Node, Mode, string) Result { return Result{DelayMs: 1} })
	if emitted != 1 {
		t.Fatal(emitted)
	}
}
