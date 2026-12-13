package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/killswitch"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

type mockSwitch struct {
	policy  killswitch.Policy
	enabled bool
}

func (ks *mockSwitch) Enable(p killswitch.Policy) error {
	ks.policy, ks.enabled = p, true
	return nil
}
func (ks *mockSwitch) Disable() error  { ks.enabled = false; return nil }
func (ks *mockSwitch) IsEnabled() bool { return ks.enabled }

type mockBackend struct {
	events []string
}

func (m *mockBackend) SetLogBus(_ *LogBus) {}

func (m *mockBackend) StartXray(ctx context.Context, _ []byte) error {
	m.events = append(m.events, "start-xray")
	return nil
}
func (m *mockBackend) StopXray() error {
	m.events = append(m.events, "stop-xray")
	return nil
}
func (m *mockBackend) StartSingBox(ctx context.Context, _ []byte) error {
	m.events = append(m.events, "start-singbox")
	return nil
}
func (m *mockBackend) StopSingBox() error {
	m.events = append(m.events, "stop-singbox")
	return nil
}

func TestOrchestrator_XHTTPStartStopOrder(t *testing.T) {
	mb := &mockBackend{}
	orch := NewOrchestrator(mb, &mockSwitch{})

	node, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@nl.example.space:443?mode=packet-up&path=%2Ftest&security=tls&sni=nl.example.space&type=xhttp#XHTTP`,
	)
	if err != nil {
		t.Fatalf("parse node: %v", err)
	}
	base, _ := confparser.Parse("[Rule]\nFINAL,PROXY\n", "base")

	st, err := orch.Start(context.Background(), compiler.CompileInput{
		ActiveNode: node,
		ServerIPs:  []string{"192.0.2.1"},
		Merged:     confparser.Merge(base, nil),
	}, true)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if st.State != StateConnected || !st.XrayBridgeActive || !st.KillSwitchActive {
		t.Fatalf("unexpected connected status: %+v", st)
	}

	st, err = orch.Stop()
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if st.State != StateDisconnected || st.KillSwitchActive {
		t.Fatalf("unexpected disconnected status: %+v", st)
	}

	want := []string{"start-xray", "start-singbox", "stop-singbox", "stop-xray"}
	if !reflect.DeepEqual(mb.events, want) {
		t.Errorf("unexpected lifecycle order: got %v, want %v", mb.events, want)
	}
}

func TestRollbackRestoresXrayBridgeAndPolicy(t *testing.T) {
	mb, ks := &mockBackend{}, &mockSwitch{}
	orch := NewOrchestrator(mb, ks)
	old, err := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=tls&type=xhttp#First")
	if err != nil {
		t.Fatal(err)
	}
	next, err := subparser.ParseNodeURI("vless://00000000-0000-4000-8000-000000000002@192.0.2.2:443?security=tls&type=tcp#Next")
	if err != nil {
		t.Fatal(err)
	}
	first, err := orch.Start(t.Context(), compiler.CompileInput{ActiveNode: old, RoutingMode: compiler.RoutingModeProxy}, true)
	if err != nil {
		t.Fatal(err)
	}
	sb, xr := orch.lastSingBox, orch.lastXrayJSON
	rejected := errors.New("save failed")
	st, err := orch.StartWithCommit(t.Context(), compiler.CompileInput{ActiveNode: next, RoutingMode: compiler.RoutingModeDirect}, false, func() error { return rejected })
	if !errors.Is(err, rejected) || !reflect.DeepEqual(st, first) || !st.XrayBridgeActive ||
		!ks.enabled || ks.policy.VPNServerHost != old.Server || xr == "" || orch.lastXrayJSON != xr || orch.lastSingBox != sb {
		t.Fatalf("previous plan not restored: %+v %v", st, err)
	}
	if got := mb.events[len(mb.events)-2:]; !reflect.DeepEqual(got, []string{"start-xray", "start-singbox"}) {
		t.Fatalf("rollback order: %v", mb.events)
	}
}
