package antidpi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
)

// Socket-level adaptations of the options documented by hufrea/byedpi.
// Only these built-in combinations can be selected. No command line parser.
type byePreset struct {
	DropSACK bool   `json:"drop_sack,omitempty"`
	ID       string `json:"id"`
	Method   string `json:"method"`
	Position string `json:"position,omitempty"`
	Record   string `json:"record,omitempty"`
	Minor    int    `json:"minor,omitempty"`
	Count    int    `json:"count,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

var byePresets = []byePreset{
	{ID: "bye-disorder-1", Method: "disorder", Position: "1"},
	{ID: "bye-record-sni1", Method: "tlsrec", Record: "1+s"},
	{ID: "bye-split-sni1", Method: "split", Position: "1+s"},
	{ID: "bye-record-1", Method: "tlsrec", Record: "1"},
	{ID: "bye-disorder-sni", Method: "disorder", Position: "0+s"},
	{ID: "bye-split-mid", Method: "split", Position: "0+sm"},
	{ID: "bye-record-mid", Method: "tlsrec", Record: "0+sm"},
	{ID: "bye-disorder-record", Method: "disorder", Position: "1", Record: "1+s"},
	{ID: "bye-oob-1", Method: "oob", Position: "1"},
	{ID: "bye-disoob-1", Method: "disoob", Position: "1"},
	{ID: "bye-split-3", Method: "split", Position: "3"},
	{ID: "bye-split-5", Method: "split", Position: "5"},
	{ID: "bye-split-sni", Method: "split", Position: "0+s"},
	{ID: "bye-split-sni3", Method: "split", Position: "3+s"},
	{ID: "bye-split-end", Method: "split", Position: "-1+se"},
	{ID: "bye-split-last", Method: "split", Position: "-1"},
	{ID: "bye-disorder-2", Method: "disorder", Position: "2"},
	{ID: "bye-disorder-sni1", Method: "disorder", Position: "1+s"},
	{ID: "bye-disorder-mid", Method: "disorder", Position: "0+sm"},
	{ID: "bye-disorder-end", Method: "disorder", Position: "-1+se"},
	{ID: "bye-oob-sni", Method: "oob", Position: "0+s"},
	{ID: "bye-oob-mid", Method: "oob", Position: "0+sm"},
	{ID: "bye-disoob-sni", Method: "disoob", Position: "0+s"},
	{ID: "bye-disoob-mid", Method: "disoob", Position: "0+sm"},
	{ID: "bye-record-sni", Method: "tlsrec", Record: "0+s"},
	{ID: "bye-record-sni3", Method: "tlsrec", Record: "3+s"},
	{ID: "bye-record-end", Method: "tlsrec", Record: "-1+se"},
	{ID: "bye-split-record", Method: "split", Position: "1", Record: "1+s"},
	{ID: "bye-oob-record", Method: "oob", Position: "1", Record: "1+s"},
	{ID: "bye-disoob-record", Method: "disoob", Position: "1", Record: "1+s"},
	{ID: "bye-minor", Method: "tlsminor", Minor: 3},
	{ID: "bye-minor-record", Method: "tlsrec", Record: "1+s", Minor: 3},
	{ID: "bye-minor-split", Method: "split", Position: "1+s", Minor: 3},
	{ID: "bye-record-double", Method: "tlsrec", Record: "1,1+s"},
	{ID: "bye-record-host", Method: "tlsrec", Record: "0+s,-1+se"},
	{ID: "bye-record-triple", Method: "tlsrec", Record: "1,0+s,0+sm"},
	{ID: "bye-multi-split", Method: "split", Position: "1,1+s"},
	{ID: "bye-multi-host", Method: "split", Position: "0+s,0+sm,-1+se"},
	{ID: "bye-multi-header", Method: "split", Position: "1,6,11"},
	{ID: "bye-multi-disorder", Method: "disorder", Position: "1", Record: "1,1+s"},
	{ID: "bye-udp-1", Method: "udp-fake", Count: 1, TTL: 8},
	{ID: "bye-udp-3", Method: "udp-fake", Count: 3, TTL: 8},
	{ID: "bye-udp-5", Method: "udp-fake", Count: 5, TTL: 8},
	{ID: "bye-udp-short-1", Method: "udp-fake", Count: 1, TTL: 2},
	{ID: "bye-udp-short-3", Method: "udp-fake", Count: 3, TTL: 2},
}

func byeMode(id string) (byePreset, bool) {
	for _, p := range byePresets {
		if p.ID == id {
			return p, true
		}
	}
	return optionalMode(id)
}

// Positions in a TLS record are relative to its payload. TCP positions
// include the five-byte header. SNI offsets refer to the hostname itself.
func byePosition(pos string, name *tf.MyServerName, base, end int) int {
	switch pos {
	case "-1":
		return end - 1
	case "0+s", "1+s", "3+s", "0+sm", "-1+se":
		if name == nil {
			return -1
		}
		switch pos {
		case "0+sm":
			return name.Index + len(name.ServerName)/2
		case "-1+se":
			return name.Index + len(name.ServerName) - 1
		default:
			n := int(pos[0] - '0')
			if n >= len(name.ServerName) {
				return -1
			}
			return name.Index + n
		}
	}
	n, err := strconv.Atoi(pos)
	if err != nil {
		return -1
	}
	return base + n
}

type byeHello struct {
	wire    []byte
	splits  []int
	headers []int
}

// Exclude inserted record headers even if a write stops inside a header.
func (h byeHello) originalCount(n int) int {
	count := n
	for _, at := range h.headers {
		count -= min(5, max(0, n-at))
	}
	return count
}

// Reframe the first complete ClientHello only. Keep the handshake bytes,
// any coalesced records and the caller's write buffer intact.
func (p byePreset) prepare(b []byte) (byeHello, bool) {
	if len(b) < 9 || b[0] != 22 || b[1] != 3 || b[5] != 1 {
		return byeHello{}, false
	}
	end := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if end > len(b) || end < 9 || end > 5+16384 {
		return byeHello{}, false
	}
	name := tf.IndexTLSServerName(b[:end])
	if name == nil {
		return byeHello{}, false
	}
	h := byeHello{wire: b}
	last := 0
	if p.Position != "" {
		for pos := range strings.SplitSeq(p.Position, ",") {
			at := byePosition(pos, name, 0, end)
			if at <= last || at >= end {
				return byeHello{}, false
			}
			h.splits = append(h.splits, at)
			last = at
		}
	}
	if p.Record != "" {
		h.wire = make([]byte, 0, len(b)+5*(1+strings.Count(p.Record, ",")))
		from := 5
		record := func(to int) {
			h.wire = append(h.wire, b[:3]...)
			if p.Minor != 0 {
				h.wire[len(h.wire)-1] = byte(p.Minor)
			}
			h.wire = binary.BigEndian.AppendUint16(h.wire, uint16(to-from))
			h.wire = append(h.wire, b[from:to]...)
			from = to
		}
		for pos := range strings.SplitSeq(p.Record, ",") {
			at := byePosition(pos, name, 5, end)
			if at <= from || at >= end || at <= last {
				return byeHello{}, false
			}
			record(at)
			h.headers = append(h.headers, len(h.wire))
		}
		record(end)
		h.wire = append(h.wire, b[end:]...)
	} else if p.Minor != 0 {
		h.wire = bytes.Clone(b)
		h.wire[2] = byte(p.Minor)
	}
	return h, true
}

func (c *splitConn) byePart(data []byte, method string) (int, error) {
	var n int
	send := func() error {
		var err error
		if method == "oob" || method == "disoob" {
			n, err = writeUrgent(c.Conn, data)
		} else {
			n, err = c.Conn.Write(data)
		}
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}
	var err error
	if method == "disorder" || method == "disoob" {
		addr, ok := c.Conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return 0, errors.ErrUnsupported
		}
		err = withHopLimit(c.Conn, addr.IP, 1, send)
	} else {
		err = send()
	}
	return n, err
}

func (c *splitConn) writeBye(b []byte, p byePreset) (int, error) {
	h, ok := p.prepare(b)
	if !ok {
		if c.probe {
			return 0, errors.ErrUnsupported
		}
		return c.Conn.Write(b)
	}
	var detachNow func()
	if p.DropSACK {
		detach, err := attachSACK(c.Conn)
		if err != nil {
			if !c.probe {
				return c.Conn.Write(b)
			}
			return 0, err
		}
		var detachOnce sync.Once
		// No filter after the first retransmission window.
		timer := time.AfterFunc(700*time.Millisecond, func() { detachOnce.Do(func() { detach() }) })
		detachNow = func() {
			timer.Stop()
			detachOnce.Do(func() { detach() })
		}
	}
	sent := 0
	for _, at := range h.splits {
		var n int
		var err error
		if p.Method == "fake" {
			n, err = sendTCPFake(c.Conn, h.wire[sent:at], p.TTL)
		} else {
			n, err = c.byePart(h.wire[sent:at], p.Method)
		}
		sent += n
		if err != nil && !c.probe && sent == 0 && errors.Is(err, errors.ErrUnsupported) {
			if detachNow != nil {
				detachNow()
			}
			// A wrapped socket may not expose platform controls. No data was sent.
			return c.Conn.Write(b)
		}
		if err != nil {
			if detachNow != nil {
				detachNow()
			}
			return h.originalCount(sent), err
		}
		select {
		case <-c.ctx.Done():
			if detachNow != nil {
				detachNow()
			}
			return h.originalCount(sent), c.ctx.Err()
		case <-time.After(8 * time.Millisecond):
		}
	}
	n, err := c.Conn.Write(h.wire[sent:])
	sent += n
	if err != nil && detachNow != nil {
		detachNow()
	}
	if sent != len(h.wire) && err == nil {
		err = io.ErrShortWrite
	}
	return h.originalCount(sent), err
}
