//go:build with_core_runtime

package engine

import "testing"

func TestTrafficManagerAvailableWithoutTUN(t *testing.T) {
	t.Chdir(t.TempDir())
	b := NewDefaultBackend().(*coreRuntimeBackend)
	o := NewOrchestrator(b, nil)
	if err := b.StartSingBox(t.Context(), []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]}`)); err != nil {
		t.Fatal(err)
	}
	defer b.StopSingBox()
	if b.traffic == nil {
		t.Fatal("no traffic manager in sing-box context")
	}
	if u, d, c := o.Traffic(); u != 0 || d != 0 || c != 0 {
		t.Fatal(u, d, c)
	}
}
