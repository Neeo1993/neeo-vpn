package engine

import (
	"context"
	"reflect"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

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
	orch := NewOrchestrator(mb, nil)

	node, err := subparser.ParseNodeURI(
		`vless://00000000-0000-4000-8000-000000000001@nl.example.space:443?mode=packet-up&path=%2Ftest&security=tls&sni=nl.example.space&type=xhttp#XHTTP`,
	)
	if err != nil {
		t.Fatalf("parse node: %v", err)
	}
	base, _ := confparser.Parse("[Rule]\nFINAL,PROXY\n", "base")

	st, err := orch.Start(context.Background(), compiler.CompileInput{
		ActiveNode: node,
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
