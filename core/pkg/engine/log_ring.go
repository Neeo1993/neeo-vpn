package engine

import (
	"slices"
	"sort"
)

// A full ring overwrites the oldest slot, releasing its strings immediately.
// All access is under LogBus.mu. Only reports need chronological copies.
type logRing[T any] struct {
	items []T
	head  int
}

func (r *logRing[T]) push(e T, limit int) {
	if len(r.items) < limit {
		r.items = append(r.items, e)
		return
	}
	r.items[r.head] = e
	r.head = (r.head + 1) % len(r.items)
}

func (r logRing[T]) chronological() []T {
	return slices.Concat(r.items[r.head:], r.items[:r.head])
}

func (r logRing[T]) newestAfter(since uint64, seq func(T) uint64) []T {
	n := len(r.items)
	at := func(i int) T { return r.items[(i+r.head)%n] }
	pos := sort.Search(n, func(i int) bool { return seq(at(i)) > since })
	result := make([]T, n-pos)
	for i := range result {
		result[i] = at(n - 1 - i)
	}
	return result
}

func (r *logRing[T]) removeIf(drop func(T) bool) int {
	if !slices.ContainsFunc(r.items, drop) {
		return 0
	}
	n := len(r.items)
	if r.head != 0 {
		r.items = r.chronological()
		r.head = 0
	}
	r.items = slices.DeleteFunc(r.items, drop)
	return n - len(r.items)
}
