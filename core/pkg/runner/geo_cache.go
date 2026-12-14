package runner

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"sync"
)

// Increment when the extraction semantics / JSON rule-set format changes.
const networkFormat = 1

// Only concurrent callers share an operation. There is no success TTL and
// no failed result survives the request. A cancelled job cannot gain new waiters.
type coalescer[T any] struct {
	mu   sync.Mutex
	jobs map[string]*pendingJob[T]
}
type pendingJob[T any] struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	value   T
	err     error
}

func (g *coalescer[T]) do(ctx context.Context, key string, fn func(context.Context) (T, error)) (T, error) {
	g.mu.Lock()
	if job := g.jobs[key]; job != nil && job.waiters > 0 {
		job.waiters++
		g.mu.Unlock()
		return g.wait(ctx, job)
	}
	if g.jobs == nil {
		g.jobs = make(map[string]*pendingJob[T])
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	job := &pendingJob[T]{done: make(chan struct{}), cancel: cancel, waiters: 1}
	g.jobs[key] = job
	g.mu.Unlock()

	go func() {
		defer func() {
			if recover() != nil {
				job.err = errors.New("внутренняя ошибка загрузки ресурсов")
			}
			cancel()
			g.mu.Lock()
			if g.jobs[key] == job {
				delete(g.jobs, key)
			}
			close(job.done)
			g.mu.Unlock()
		}()
		job.value, job.err = fn(runCtx)
	}()
	return g.wait(ctx, job)
}

func (g *coalescer[T]) wait(ctx context.Context, job *pendingJob[T]) (T, error) {
	select {
	case <-ctx.Done():
		g.mu.Lock()
		job.waiters--
		if job.waiters <= 0 && job.cancel != nil {
			job.cancel()
		}
		g.mu.Unlock()
		var zero T
		return zero, ctx.Err()
	case <-job.done:
		return job.value, job.err
	}
}

// HTTP permissions (including redirect grants) must match. Never allow a
// background refresh to inherit an unrelated interactive approval.
func geoKey(a *downloadAccess, keys ...string) string {
	grants := a.options.grants
	if len(grants) == 1 && grants[0] == "" {
		grants = nil
	}
	data, _ := json.Marshal([]any{keys, a.snapshotApproved(), grants, a.options.final})
	return sourceKey("geo", string(data))
}

type geoDownload struct {
	ref      string
	approved map[string]string
}

func (b *routeBuild) downloadDatabase(raw, name string) (geoDownload, error) {
	return b.m.geoFiles.do(b.access.ctx, geoKey(b.access, raw, name), func(runCtx context.Context) (geoDownload, error) {
		stageDir, err := b.m.openStore()
		if err != nil {
			return geoDownload{}, err
		}
		defer b.m.closeStore(stageDir)
		path := filepath.Join(stageDir, name)
		cacheCopy := *b.cache
		cacheCopy.Context = runCtx
		if _, err := cacheCopy.RefreshMMDB(raw, path, false); err != nil {
			return geoDownload{}, err
		}
		ref, err := b.m.retain(path)
		return geoDownload{ref, b.access.snapshotApproved()}, err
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
