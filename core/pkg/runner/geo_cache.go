package runner

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"sync"
)

// Increment when the extraction semantics / JSON rule-set format changes.
const networkFormat = 1

// Only concurrent callers share an operation. There is no success TTL and
// no failed result survives the request. The leader owns its staging dir.
type coalescer[T any] struct {
	mu   sync.Mutex
	jobs map[string]*pendingGeo[T]
}
type pendingGeo[T any] struct {
	done  chan struct{}
	value T
	err   error
}

func (g *coalescer[T]) do(ctx context.Context, key string, fn func() (T, error)) (T, error) {
	g.mu.Lock()
	if job := g.jobs[key]; job != nil {
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		case <-job.done:
			return job.value, job.err
		}
	}
	if g.jobs == nil {
		g.jobs = make(map[string]*pendingGeo[T])
	}
	job := &pendingGeo[T]{done: make(chan struct{})}
	g.jobs[key] = job
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.jobs, key); close(job.done); g.mu.Unlock() }()
	job.value, job.err = fn()
	return job.value, job.err
}

// HTTP permissions (including redirect grants) must match. Never allow a
// background refresh to inherit an unrelated interactive approval.
func geoKey(a *downloadAccess, keys ...string) string {
	grants := a.options.grants
	if len(grants) == 1 && grants[0] == "" {
		grants = nil
	}
	data, _ := json.Marshal([]any{keys, a.approved, grants, a.options.final})
	return sourceKey("geo", string(data))
}

type geoDownload struct {
	ref      string
	approved map[string]string
}

func (b *routeBuild) downloadDatabase(raw, name string) (geoDownload, error) {
	return b.m.geoFiles.do(b.access.ctx, geoKey(b.access, raw, name), func() (geoDownload, error) {
		path := filepath.Join(b.dir, name)
		if _, err := b.cache.RefreshMMDB(raw, path, false); err != nil {
			return geoDownload{}, err
		}
		ref, err := b.m.retain(path)
		return geoDownload{ref, maps.Clone(b.access.approved)}, err
	})
}

func sameRoutingFiles(a, b map[string]string) bool {
	if maps.Equal(a, b) {
		return true
	}
	withoutDB := func(refs map[string]string) map[string]string {
		refs = maps.Clone(refs)
		delete(refs, "Country.mmdb")
		delete(refs, "Country-asn.mmdb")
		return refs
	}
	return maps.Equal(withoutDB(a), withoutDB(b))
}
