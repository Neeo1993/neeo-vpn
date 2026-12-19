package antidpi

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSCategories(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{tls.RecordHeaderError{Msg: "private message"}, "tls_header"},
		{io.ErrUnexpectedEOF, "tls_truncated"}, {io.EOF, "tls_eof"},
		{errors.New("remote error: tls: bad record MAC"), "tls_bad_record"},
		{errors.New("remote error: tls: handshake failure"), "tls_handshake"},
		{errors.New("tls: server selected unsupported protocol version"), "tls_version"},
		{errors.New("tls: failed to negotiate an ALPN protocol"), "tls_alpn"},
		{errors.New("remote error: tls: unrecognized name"), "tls_name"},
		{errors.New("local error: tls: unexpected message"), "tls_message"},
		{errors.New("remote error: tls: internal error"), "tls_peer_alert"},
		{errors.New("local error: tls: internal error"), "tls_local_alert"},
		{errors.New("private.invalid.example token"), "rejected"},
		{errors.New("private.example token"), "tls_unknown"},
		{context.DeadlineExceeded, "timeout"}, {errors.New("x509: certificate signed by unknown authority"), "certificate"},
	} {
		got := ProbeFailure("tls", tc.err)
		if got != tc.want || category(got) != got {
			t.Errorf("%v: %s expected %s", tc.err, got, tc.want)
		}
	}
	if ProbeFailure("tcp", io.EOF) != "reset" || category("private data") != "other" {
		t.Fatal("unexpected diagnostic category")
	}
}

type retestPlatform struct {
	fakePlatform
	quicOK atomic.Bool
	tcpOK  atomic.Bool
}

func (p *retestPlatform) probe(ctx context.Context, i int, h string, q bool) Probe {
	if q {
		if p.quicOK.Load() {
			return Probe{OK: true, MS: 100}
		}
		return Probe{Stage: "quic", Failure: "timeout"}
	}
	if p.tcpOK.Load() && i == 1 {
		return Probe{OK: true, MS: 100}
	}
	return Probe{Stage: "tls", Failure: "tls_bad_record"}
}

func TestAutomaticRetest(t *testing.T) {
	dir := t.TempDir()
	p := &retestPlatform{}
	p.tcpOK.Store(true)
	c := open(t.Context(), dir, p)
	defer c.Stop(true)
	cfg := Defaults()
	cfg.Local = true
	cfg.Managed = false
	cfg.Services = cfg.Services[2:]
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Managed = true
	if c.Save(2, cfg) != nil || c.Start() != nil {
		t.Fatal(c.State())
	}
	waitTest(t, c)
	// A second full run establishes repeat failures for every candidate.
	if err := c.Test("", false); err != nil {
		t.Fatal(err)
	}
	d := waitTest(t, c)
	if d.Done != 144 || d.Total != 144 {
		t.Fatal(d.State)
	}
	c.Stop(true)
	reloaded := open(t.Context(), dir, p)
	defer reloaded.Stop(true)
	restart := func() Snapshot {
		t.Helper()
		reloaded.Stop(false)
		if err := reloaded.Start(); err != nil {
			t.Fatal(err)
		}
		s := waitTest(t, reloaded)
		if s.Total != s.Done {
			t.Fatal("incorrect progress", s.State)
		}
		return s
	}
	d = restart()
	if d.Total != 6 || len(d.Results["telegram"].Scores) != 58 || len(d.Results["quic:telegram"].Scores) != 14 {
		t.Fatal(d.State)
	}
	r := reloaded.Report()
	reloaded.CheckLocal(t.Context(), &r)
	if len(r.Retest) != 2 || r.Retest[0].Deferred != 56 || r.Retest[1].Deferred != 13 || !r.Retest[1].ShortQUIC {
		t.Fatal(r.Retest)
	}
	p.quicOK.Store(true)
	if d = restart(); d.Total <= 6 {
		t.Fatal("HTTP/3 recovery did not expand the check", d.State)
	}
	p.tcpOK.Store(false)
	if d = restart(); d.Done < 116 {
		t.Fatal("broken HTTPS did not reopen the catalog", d.State)
	}
	if err := reloaded.Test("", false); err != nil {
		t.Fatal(err)
	}
	if d = waitTest(t, reloaded); d.Done != 144 || d.Total != 144 {
		t.Fatal("manual sweep was throttled", d.State)
	}
}

func TestRetestExpiryAndIsolation(t *testing.T) {
	now := time.Now()
	s := Defaults().Services[2]
	scores := []Score{{Strategy: Strategies()[1], Total: 2, OK: 2, Measured: now.UnixMilli()},
		{Strategy: Strategies()[2], Total: 2, Misses: 2, Measured: now.Add(-time.Hour).UnixMilli()},
		{Strategy: Strategies()[3], Total: 2, Misses: 3, Measured: now.Add(-7 * time.Hour).UnixMilli()}}
	prior := map[string]Result{s.ID: {Choice: scores[0].Strategy, Scores: scores}}
	order := []int{0, 1, 2, 3, 4}
	if got := autoCandidates(s, order, prior, now); !slices.Equal(got, []int{0, 1, 4}) {
		t.Fatal(got)
	}
	scores[1].Measured = now.Add(-6 * time.Hour).UnixMilli()
	scores[2].Measured = now.Add(-24 * time.Hour).UnixMilli()
	if got := autoCandidates(s, order, prior, now); !slices.Equal(got, order) {
		t.Fatal(got)
	}
	if got := autoCandidates(s, order, nil, now); !slices.Equal(got, order) {
		t.Fatal("other network throttled")
	}
	q := transportService(s, true)
	var qs []Score
	for _, k := range catalog(true) {
		qs = append(qs, Score{Strategy: k, HandshakeMisses: 2, Measured: now.UnixMilli()})
	}
	prior[q.ID] = Result{Choice: "direct", Scores: qs}
	if !quietQUIC(q.ID, prior, now) {
		t.Fatal("no backoff")
	}
	qs[3].Measured = now.Add(-12 * time.Hour).UnixMilli()
	if quietQUIC(q.ID, prior, now) {
		t.Fatal("expired backoff")
	}
	qs[3].Measured = now.UnixMilli()
	qs[3].HandshakeMisses = 1
	if quietQUIC(q.ID, prior, now) {
		t.Fatal("single failure")
	}
	qs[3].HandshakeMisses = 2
	scores[0].OK = 0
	if quietQUIC(q.ID, prior, now) {
		t.Fatal("HTTPS unavailable")
	}
}

func TestRetestMixedFailures(t *testing.T) {
	timeout := Probe{Stage: "quic", Failure: "timeout"}
	for _, first := range []Probe{{OK: true}, {Failure: "dns"}, {Failure: "helper"}, {Failure: "non_public"}} {
		var f primaryFailures
		f.observe(first)
		f.observe(timeout)
		var v Score
		f.record(&v, nil)
		if v.Misses != 0 || v.HandshakeMisses != 0 {
			t.Fatal(first, v)
		}
	}
	var f primaryFailures
	f.observe(Probe{Stage: "http", Failure: "timeout"})
	f.observe(timeout)
	var v Score
	f.record(&v, nil)
	if v.HandshakeMisses != 0 || v.Misses != 1 {
		t.Fatal(v)
	}
}

func TestMediaOptOutAndSummary(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	cfg := Defaults()
	cfg.Managed, cfg.Auto, cfg.Local = false, false, true
	cfg.Services = cfg.Services[:1]
	cfg.Services[0].Resources[1].Test = false
	cfg.Services[0].Resources[2].Suffix = false
	if c.Save(1, cfg) != nil || c.Start() != nil {
		t.Fatal(c.State())
	}
	r := c.Report()
	c.CheckLocal(t.Context(), &r)
	for _, v := range r.Checks {
		if v.Video || v.Thumbnail {
			t.Fatal("ignored resource scope")
		}
	}
	for _, tc := range []struct {
		reason      string
		status      int
		outcome     string
		unconfirmed bool
	}{
		{"no_stream", 200, "completed", true},
		{"http", 403, "completed", true},
		{"video_content", 200, "partial", false},
		{"timeout", 0, "partial", false},
	} {
		report := Report{Checks: []Check{{Target: 1, Transport: "tcp", OK: true, Selected: true}, {Target: 1, Transport: "tcp", Video: true, Selected: true, HTTP: tc.status, Failure: tc.reason}}}
		report.summarize(false)
		if report.Outcome != tc.outcome || report.Checks[1].Unconfirmed != tc.unconfirmed {
			t.Fatal(report)
		}
	}
}
