package antidpi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"testing"
)

func TestByeCatalogAndFraming(t *testing.T) {
	hello := testClientHello(t)
	tail := []byte{20, 3, 3, 0, 1, 1}
	src := append(bytes.Clone(hello), tail...)
	seen := map[string]bool{}
	for _, p := range byePresets {
		if seen[p.ID] || slices.Contains(mobileStrategies, p.ID) != (p.Count == 0) || slices.Contains(mobileQUIC, p.ID) != (p.Count > 0) || IsMobileSplit(p.ID) != (p.Count == 0) {
			t.Fatal(p.ID)
		}
		seen[p.ID] = true
		if p.Count != 0 {
			continue
		}
		t.Run(p.ID, func(t *testing.T) {
			b := bytes.Clone(src)
			h, ok := p.prepare(b)
			if !ok || !bytes.Equal(b, src) {
				t.Fatal("not applied or modified input")
			}
			var payload []byte
			data := h.wire
			for i := 0; i <= len(h.headers); i++ {
				n := int(binary.BigEndian.Uint16(data[3:5]))
				if data[0] != 22 || data[1] != 3 || n == 0 || p.Minor != 0 && int(data[2]) != p.Minor {
					t.Fatal("record header")
				}
				payload = append(payload, data[5:5+n]...)
				data = data[5+n:]
			}
			if !bytes.Equal(data, tail) || !bytes.Equal(payload, hello[5:]) || h.originalCount(len(h.wire)) != len(b) {
				t.Fatal("changed handshake or next record")
			}
			for _, at := range h.headers {
				if h.originalCount(at) != h.originalCount(at+5) {
					t.Fatal("counts inserted header")
				}
			}
			if p.ID == "bye-multi-split" && !slices.Equal(h.splits, []int{1, bytes.Index(src, []byte("www.example.com")) + 1}) {
				t.Fatal(h.splits)
			}
			if p.ID == "bye-record-sni1" && !slices.Equal(h.headers, []int{bytes.Index(src, []byte("www.example.com")) + 1}) {
				t.Fatal(h.headers)
			}
			if p.Method == "split" || p.Method == "tlsrec" || p.Method == "tlsminor" {
				dst := new(mobileWrites)
				c := MobileSplit(t.Context(), dst, p.ID)
				if n, err := c.Write(b); err != nil || n != len(b) || len(dst.parts) != len(h.splits)+1 || !bytes.Equal(bytes.Join(dst.parts, nil), h.wire) {
					t.Fatal("write", n, err)
				}
				if _, err := c.Write(b); err != nil || !bytes.Equal(dst.parts[len(dst.parts)-1], b) {
					t.Fatal("changed later write")
				}
			}
		})
	}
}

func TestByeFallbackAndProbe(t *testing.T) {
	b := testClientHello(t)
	for _, tc := range []struct {
		id   string
		data []byte
	}{
		{"bye-multi-split", b[:8]}, {"bye-record-sni1", b[:len(b)-1]}, {"bye-oob-1", b},
	} {
		dst := new(mobileWrites)
		if _, err := mobileSplit(t.Context(), dst, tc.id, true).Write(tc.data); !errors.Is(err, errors.ErrUnsupported) || len(dst.parts) != 0 {
			t.Fatal(tc.id, err)
		}
		if _, err := MobileSplit(t.Context(), dst, tc.id).Write(tc.data); err != nil || len(dst.parts) != 1 || !bytes.Equal(dst.parts[0], tc.data) {
			t.Fatal(tc.id, err)
		}
	}
	target := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	pc := new(capturedPackets)
	if _, err := mobilePacketSocket(pc, target, "bye-udp-3", nil, true).WriteTo(quicGeneral, &target); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := MobilePackets(pc, target, "bye-udp-3", nil).WriteTo(quicGeneral, &target); err != nil || len(pc.packets) != 1 || !bytes.Equal(pc.packets[0], quicGeneral) {
		t.Fatal(err)
	}
}

func TestByeSelectionAndFullSweep(t *testing.T) {
	p := &mobilePlatform{wake: make(chan struct{}, 1), check: func(_ context.Context, host, mode string, quic bool) Probe {
		return Probe{OK: mode == "bye-record-sni1" || mode == "bye-udp-1", MS: 20}
	}}
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	c.MobileNetwork("link")
	d := c.Snapshot()
	d.Config.Local = true
	if err := c.Save(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	d = waitTest(t, c)
	if c.LocalStrategy("www.youtube.com") != "bye-record-sni1" || c.LocalQUIC("www.youtube.com") != "bye-udp-1" || len(d.Results["youtube"].Scores) != 6 || len(d.Results["quic:youtube"].Scores) != 3 {
		t.Fatal("quick selection")
	}
	// The third QUIC slot must rotate even if direct and the last
	// successful profile already occupy the first two slots.
	c.mu.Lock()
	order := c.candidates(Service{ID: "quic:youtube"})
	c.mu.Unlock()
	if mobileQUIC[order[1]] != "bye-udp-1" || mobileQUIC[order[2]] == "flow-quic-general" {
		t.Fatal("stalled QUIC rotation", order)
	}
	c.ClearLog()
	if err := c.Test("youtube", false); err != nil {
		t.Fatal(err)
	}
	d = waitTest(t, c)
	if len(d.Results["youtube"].Scores) != len(mobileStrategies) || len(d.Results["quic:youtube"].Scores) != 3 || d.Done != d.Total {
		t.Fatal("full selection", d.Done, d.Total)
	}
	seen := map[string]bool{}
	for _, e := range c.LogReport("1", 0).Events {
		if e.Event != "measured" {
			continue
		}
		if seen[e.Strategy] {
			t.Fatalf("duplicate measurement for %s", e.Strategy)
		}
		seen[e.Strategy] = true
	}
	if len(seen) != len(mobileStrategies) {
		t.Fatal("missing measurements", len(seen))
	}
}
