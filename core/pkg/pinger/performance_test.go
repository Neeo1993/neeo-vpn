package pinger

import (
	"context"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func TestMeasureLocalPing(t *testing.T) {
	if os.Getenv("NEEO_MEASURE") == "" {
		t.Skip("set NEEO_MEASURE=1")
	}
	for i := range 3 {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		measureLocalPing(t)
	}
}

func measureLocalPing(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			// Wait for the loopback probe to close before closing the accepted socket.
			// An immediate server close can race connect() and yield a TCP reset.
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			_, _ = c.Read(one[:])
			c.Close()
		}
	}()
	nodes := make([]*subparser.Node, 1000)
	for i := range nodes {
		nodes[i] = &subparser.Node{Server: "127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	}

	base := runtime.NumGoroutine()
	done := make(chan struct{})
	peak := make(chan int)
	go func() {
		high := 0
		for {
			select {
			case <-done:
				peak <- high
				return
			default:
				high = max(high, runtime.NumGoroutine()-base)
				time.Sleep(100 * time.Microsecond)
			}
		}
	}()
	start := time.Now()
	var first time.Duration
	emitted := 0
	results := PingStream(context.Background(), nodes, ModeTCP, 6, func(Result) {
		emitted++
		if first == 0 {
			first = time.Since(start)
		}
	})
	elapsed := time.Since(start)
	close(done)
	high := <-peak
	failed := 0
	for _, r := range results {
		if r.Error != "" {
			if failed == 0 {
				t.Logf("loopback error: %s", r.Error)
			}
			failed++
		}
	}
	t.Logf("first=%s total=%s peak=%d received=%d errors=%d", first, elapsed, high, emitted, failed)
	if emitted != len(nodes) || failed > 0 {
		t.Errorf("incomplete loopback run: emitted %d failures %d", emitted, failed)
	}
}
