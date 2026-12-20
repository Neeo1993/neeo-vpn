//go:build linux || darwin

package antidpi

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestByeHopLimitAndPrefix(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			addr := net.UDPAddr{IP: net.ParseIP(ip)}
			dst, err := net.ListenUDP("udp", &addr)
			if err != nil && ip == "::1" {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			src, err := net.ListenUDP("udp", &addr)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			level, option := unix.IPPROTO_IP, unix.IP_TTL
			if ip == "::1" {
				level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
			}
			read := func() int {
				raw, err := src.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				var v int
				if e := raw.Control(func(fd uintptr) { v, err = unix.GetsockoptInt(int(fd), level, option) }); e != nil {
					t.Fatal(e)
				}
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			orig := read()
			fail := errors.New("write failed")
			if err := withHopLimit(src, addr.IP, 2, func() error {
				if read() != 2 {
					t.Fatal("temporary hop limit")
				}
				return fail
			}); !errors.Is(err, fail) || read() != orig {
				t.Fatal("restore after failure", err)
			}
			target := dst.LocalAddr().(*net.UDPAddr)
			pc := MobilePackets(src, *target, "bye-udp-short-3", nil)
			for i := 0; i < 2; i++ {
				if _, err := pc.WriteTo(quicGeneral, target); err != nil || read() != orig {
					t.Fatal("restore after send", err)
				}
			}
			dst.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 2048)
			for i := 0; i < 5; i++ {
				want := quicGeneral
				if i < 3 {
					want = make([]byte, 64)
				}
				n, _, err := dst.ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], want) {
					t.Fatalf("packet %d: %d bytes, %v", i, n, err)
				}
			}
		})
	}
}
