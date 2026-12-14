package engine

import (
	"slices"
	"testing"
	"time"
)

func TestDeltaCursorWrapAndReset(t *testing.T) {
	b := NewLogBus(3)
	b.Ingest("INFO", "core", "first")
	d := b.Since("", 0)
	if !d.Reset || len(d.System) != 1 {
		t.Fatal(d)
	}
	empty := b.Since(d.Cursor, d.Seq)
	if empty.Reset || len(empty.System) != 0 {
		t.Fatal(empty)
	}
	for _, msg := range []string{"second", "third", "fourth", "fifth"} {
		b.Ingest("INFO", "core", msg)
	}
	more := b.Since(d.Cursor, d.Seq)
	if more.Reset || more.Counts.System != 3 || len(more.System) != 3 || more.System[0].Message != "fifth" || more.System[2].Message != "third" {
		t.Fatal(more)
	}
	b.Clear()
	b.Ingest("INFO", "core", "new")
	reset := b.Since(more.Cursor, more.Seq)
	if !reset.Reset || len(reset.System) != 1 {
		t.Fatal(reset)
	}
	b.PruneOlderThan(time.Now().Add(time.Hour))
	if after := b.Since(reset.Cursor, reset.Seq); !after.Reset || after.Counts.System != 0 {
		t.Fatal(after)
	}
	restarted := NewLogBus(3)
	if !restarted.Since(reset.Cursor, 0).Reset {
		t.Fatal("old cursor survived restart")
	}
}

func TestRingWrapPruneAndChronology(t *testing.T) {
	var r logRing[int]
	for i := 1; i <= 27; i++ {
		r.push(i, 5)
	}
	if !slices.Equal(r.chronological(), []int{23, 24, 25, 26, 27}) {
		t.Fatal("wrong report order")
	}
	if !slices.Equal(r.newestAfter(24, func(i int) uint64 { return uint64(i) }), []int{27, 26, 25}) {
		t.Fatal("wrong incremental order")
	}
	if n := r.removeIf(func(i int) bool { return i%2 == 0 }); n != 2 {
		t.Fatal(n)
	}
	for i := 28; i <= 30; i++ {
		r.push(i, 5)
	}
	if !slices.Equal(r.chronological(), []int{25, 27, 28, 29, 30}) {
		t.Fatal("wrong order after pruning")
	}
}

func TestLogPrefixAndANSICleanup(t *testing.T) {
	b := NewLogBus(3)
	b.Ingest("INFO", "sing-box", "\x1b[32mINFO[0001]\x1b[0m [100 9ms] outbound/vless[proxy]: outbound connection to example.test:443")
	snap := b.Snapshot()
	if len(snap.Proxy) != 1 || snap.Proxy[0].Latency != "9ms" || snap.Proxy[0].Target != "example.test:443" {
		t.Fatal(snap)
	}
}
