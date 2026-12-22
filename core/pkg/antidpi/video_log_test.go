package antidpi

import (
	"context"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestVideoLog(t *testing.T) {
	p := &mobilePlatform{wake: make(chan struct{}, 1)}
	p.configure(DeviceFeatures{})
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	session := c.BeginVideoSession("tcp")
	session.DialObserver()(nil)
	session.DialObserver()(io.EOF)
	_, read, _ := session.OpenFlow(false, "direct")
	read(1)
	read(256<<10 - 1)
	read(500000)
	_, packet, _ := session.OpenFlow(true, "direct")
	packet(800)
	session.OpenFlow(false, "direct")
	v := c.LogReport("test", 1).Video
	if v == nil || !v.TCPOnly || v.Connected != 1 || v.DialFailed != 1 || v.TCP != (VideoFlows{Started: 2, Replies: 1, Large: 1}) || v.QUIC != (VideoFlows{Started: 1, Replies: 1}) {
		t.Fatalf("stats: %+v", v)
	}
	_, stale, _ := session.OpenFlow(false, "direct")
	c.ClearLog()
	stale(300000)
	if got := c.LogReport("test", 0).Video; !reflect.DeepEqual(*got, VideoLog{Mode: "tcp", TCPOnly: true}) {
		t.Fatalf("clear: %+v", got)
	}
	c.BeginVideoSession("free")
	_, old, _ := session.OpenFlow(false, "direct")
	old(300000)
	if got := c.LogReport("test", 0).Video; !reflect.DeepEqual(*got, VideoLog{Mode: "free"}) {
		t.Fatalf("new session: %+v", got)
	}
}

func videoFixture(t *testing.T, dir string, clock *time.Time) (*Controller, *VideoSession) {
	t.Helper()
	p := &mobilePlatform{wake: make(chan struct{}, 1), check: func(_ context.Context, _ string, mode string, _ bool) Probe {
		return Probe{OK: mode == "combined" || mode == "bye-udp-5", MS: 20}
	}}
	c := open(t.Context(), dir, p)
	t.Cleanup(func() { c.Stop(true) })
	c.MobileNetwork("link-one")
	s := c.Snapshot()
	s.Config.Local = true
	if err := c.Save(s.Revision, s.Config); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	waitTest(t, c)
	v := c.BeginVideoSession("auto")
	v.now = func() time.Time { return *clock }
	return c, v
}

func TestVideoSelectionPerNetwork(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	c, v := videoFixture(t, dir, &now)
	q, buffer, _ := v.OpenFlow(true, "bye-udp-5")
	if q != "direct" {
		t.Fatal(q)
	}
	buffer(5 << 20)
	now = now.Add(10 * time.Second)
	if c.LogReport("test", 0).Video.QUICSelection.Sustained {
		t.Fatal("one burst counted as sustained")
	}
	next, stream, _ := v.OpenFlow(true, "bye-udp-5")
	if next != "flow-quic-general" {
		t.Fatal("no rotation after initial buffer", next)
	}
	tls, _, _ := v.OpenFlow(false, "combined")
	if tls != "mobile-tls-alt4" {
		t.Fatal(tls)
	}
	for i := 0; i < 4; i++ {
		buffer(videoBlock)
		stream(videoBlock)
		if i != 3 {
			now = now.Add(4 * time.Second)
		}
	}
	log := c.LogReport("test", 0).Video
	if !log.QUICSelection.Sustained || log.QUICSelection.SpanSeconds != 12 || log.QUICSelection.Switches != 1 || log.TCPSelection.Sustained {
		t.Fatal(log)
	}
	if recent := log.QUICSelection.Recent; len(recent) != 2 || recent[0].Sustained || recent[0].Blocks != 20 || !recent[1].Sustained || recent[1].Blocks != 4 {
		t.Fatal(recent)
	}
	if c.LocalQUIC("www.youtube.com") != "bye-udp-5" || len(c.Snapshot().Results) != 6 {
		t.Fatal("video changed web result")
	}
	c.Stop(true)
	other, restarted := videoFixture(t, dir, &now)
	if id, _, _ := restarted.OpenFlow(true, "direct"); id != next || other.LogReport("test", 0).Video.QUICSelection.Sustained {
		t.Fatal("old result must only seed ordering", id)
	}
	other.MobileNetwork("link-two")
	if id, _, _ := restarted.OpenFlow(true, "bye-udp-5"); id != "direct" {
		t.Fatal("network leak", id)
	}
}

func TestVideoAutomaticTrial(t *testing.T) {
	now := time.Now()
	c, v := videoFixture(t, t.TempDir(), &now)
	for i := 0; i < 6; i++ {
		if i%2 == 0 {
			now = now.Add(time.Second)
		}
		_, _, reject := v.OpenFlow(true, "bye-udp-5")
		if reject {
			t.Fatal("premature TCP trial")
		}
	}
	now = now.Add(5 * time.Second)
	if _, _, reject := v.OpenFlow(true, "bye-udp-5"); !reject {
		t.Fatal("missing TCP trial")
	}
	v.OpenFlow(false, "combined")
	v.OpenFlow(false, "combined")
	now = now.Add(5 * time.Second)
	if _, _, reject := v.OpenFlow(true, "bye-udp-5"); reject {
		t.Fatal("TCP also stalled")
	}
	if c.LogReport("test", 0).Video.Fallbacks != 1 {
		t.Fatal("trial count")
	}
	for _, mode := range []string{"free", "tcp"} {
		fixed := c.BeginVideoSession(mode)
		for range 4 {
			if got, _, reject := fixed.OpenFlow(false, "record"); got != "record" || reject {
				t.Fatal("changed fixed mode")
			}
		}
	}
}

func TestVideoCatalogAndLateData(t *testing.T) {
	now := time.Now()
	c, v := videoFixture(t, t.TempDir(), &now)
	var order []string
	var late func(int64)
	for range c.catalog(false) {
		id, read, _ := v.OpenFlow(false, "record")
		if slices.Contains(order, id) || !slices.Contains(c.catalog(false), id) {
			t.Fatal(id)
		}
		order = append(order, id)
		if late == nil {
			late = read
		}
		now = now.Add(4 * time.Second)
	}
	for range 4 {
		late(videoBlock)
		now = now.Add(4 * time.Second)
	}
	if snapshot := c.LogReport("test", 0).Video.TCPSelection; snapshot.Sustained || len(snapshot.Recent) != 12 {
		t.Fatal("late transfer credited to replacement")
	}
	cfg := c.Snapshot()
	cfg.Config.Auto, cfg.Config.Managed = false, false
	cfg.Config.Services[0].Strategy = "packet"
	if err := c.Save(cfg.Revision, cfg.Config); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := v.OpenFlow(false, "packet"); id != "packet" {
		t.Fatal("manual strategy changed")
	}
}

func TestVideoTiming(t *testing.T) {
	now := time.Now()
	var trial videoTrial
	for _, s := range []int{0, 4, 14, 18, 22} {
		if trial.progress(now.Add(time.Duration(s)*time.Second), 10) {
			t.Fatal("stall counted as sustained")
		}
	}
	if !trial.progress(now.Add(26*time.Second), 1) {
		t.Fatal("missing sustained transfer")
	}
}

func TestVideoDisabledServiceAndClock(t *testing.T) {
	past := time.Now().AddDate(0, 0, -10)
	p := &mobilePlatform{wake: make(chan struct{}, 1)}
	p.configure(DeviceFeatures{})
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	if !c.VideoEnabled() {
		t.Fatal("youtube video should be enabled by default")
	}
	v := c.BeginVideoSession("tcp")
	v.now = func() time.Time { return past }
	v.DialObserver()(nil)
	if got := c.LogReport("test", 1).Video; got == nil || got.Connected != 0 || !got.TCPOnly {
		t.Fatalf("DialObserver should use session clock so old events prune: %+v", got)
	}
	s := c.Snapshot()
	s.Config.Managed = false
	for i := range s.Config.Services {
		if s.Config.Services[i].ID == "youtube" {
			s.Config.Services[i].Enabled = false
		}
	}
	if err := c.Save(s.Revision, s.Config); err != nil {
		t.Fatal(err)
	}
	if c.VideoEnabled() {
		t.Fatal("disabled youtube should disable video TCP override")
	}
	c.BeginVideoSession("tcp")
	if got := c.LogReport("test", 0).Video; got == nil || got.TCPOnly {
		t.Fatalf("TCPOnly must be false when youtube is disabled: %+v", got)
	}
}
