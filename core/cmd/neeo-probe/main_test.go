package main

import (
	"net/netip"
	"testing"
)

func TestHostOnly(t *testing.T) {
	for _, code := range []int{200, 302, 404, 405, 426} {
		if !reachable(code) {
			t.Error(code)
		}
	}
	for _, code := range []int{403, 407, 429, 451, 500} {
		if reachable(code) {
			t.Error(code)
		}
	}
}

func TestProbeAddress(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "::1", "10.0.0.1", "::ffff:192.168.1.1", "169.254.169.254", "fe80::1", "100.64.0.1", "fd00::1", "2001:db8::1"} {
		if public(netip.MustParseAddr(v)) {
			t.Error(v)
		}
	}
	if !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("blocked public address")
	}
}
