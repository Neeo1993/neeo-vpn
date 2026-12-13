package engine

import (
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
