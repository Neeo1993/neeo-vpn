//go:build linux && cgo

package antidpi

/*
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

// One private, anonymous mapping per write. Do not gift pages to the
// kernel, use the Go heap as backing for splice or reuse a queued page.
// This only operates on the first 11 bytes of a TLS ClientHello.
static int stage_prefix(int sock, int rd, int wr, unsigned char *page,
                        const unsigned char *original) {
    struct iovec vec = {page, 11};
    if (syscall(__NR_vmsplice, wr, &vec, 1, SPLICE_F_NONBLOCK) != 11) return -1;
    long sent = syscall(__NR_splice, rd, NULL, sock, NULL, 11, SPLICE_F_NONBLOCK);
    // Restore while the private page is still referenced by TCP.
    for (int i=0; i<11; i++) ((volatile unsigned char*)page)[i] = original[i];
    return (int)sent;
}

// A vendor seccomp policy may signal SIGSYS instead of returning errno.
// Only a disposable child attempts the first call. The parent verifies
// the bytes received on a local corked TCP connection before enabling it.
static int trial_prefix(int sock, int rd, int wr, unsigned char *page,
                        const unsigned char *original) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        signal(SIGSYS, SIG_DFL);
        _exit(stage_prefix(sock, rd, wr, page, original) == 11 ? 0 : 1);
    }
    int status;
    pid_t done;
    do {done = waitpid(pid, &status, 0);} while (done == -1 && errno == EINTR);
    return done == pid && WIFEXITED(status) && WEXITSTATUS(status)==0 ? 11 : -1;
}
*/
import "C"

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Restrict the filter to pure ACKs with aligned SACK blocks, with or
// without timestamps. Pass short headers, resets and all other packets.
func attachSACK(c net.Conn) (func() bool, error) {
	raw, err := byeSocket(c)
	if err != nil {
		return nil, err
	}
	const (
		load = unix.BPF_LD | unix.BPF_B | unix.BPF_ABS
		eq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ge   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
	)
	filter := []unix.SockFilter{
		// Require skb length == TCP header length, including options.
		{Code: load, K: 12},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf0},
		{Code: unix.BPF_ALU | unix.BPF_RSH | unix.BPF_K, K: 2},
		{Code: unix.BPF_MISC | unix.BPF_TAX},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_LEN},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_X, Jf: 12},
		{Code: load, K: 13},
		{Code: eq, K: 0x10, Jf: 10},
		{Code: load, K: 12},
		{Code: ge, K: 8 << 4, Jf: 8},
		{Code: load, K: 22},
		{Code: eq, K: 5, Jt: 5},
		{Code: eq, K: 8, Jf: 5},
		{Code: load, K: 12},
		{Code: ge, K: 11 << 4, Jf: 3},
		{Code: load, K: 34},
		{Code: eq, K: 5, Jf: 1},
		{Code: ret, K: 0},
		{Code: ret, K: 0xffffffff},
	}
	var op error
	err = raw.Control(func(fd uintptr) {
		op = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
	})
	if err != nil || op != nil {
		return nil, errors.Join(err, op)
	}
	return func() bool {
		var failed bool
		controlErr := raw.Control(func(fd uintptr) {
			failed = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0) != nil
		})
		if failed {
			_ = c.Close()
		}
		return !failed && controlErr == nil
	}, nil
}

func stagedWrite(c net.Conn, original []byte, trial bool) (int, error) {
	if len(original) != 11 {
		return 0, errors.ErrUnsupported
	}
	raw, err := byeSocket(c)
	if err != nil {
		return 0, err
	}
	var pipe [2]int
	if err = unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return 0, err
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(page)
	copy(page, []byte{22, 3, 1, 0, 100, 1, 0, 0, 96, 3, 3})
	if bytes.Equal(page[:11], original) {
		page[4]++
	}
	n := 0
	err = raw.Control(func(fd uintptr) {
		if trial {
			n = int(C.trial_prefix(C.int(fd), C.int(pipe[0]), C.int(pipe[1]), (*C.uchar)(&page[0]), (*C.uchar)(&original[0])))
		} else {
			n = int(C.stage_prefix(C.int(fd), C.int(pipe[0]), C.int(pipe[1]), (*C.uchar)(&page[0]), (*C.uchar)(&original[0])))
		}
	})
	if err != nil {
		return 0, err
	}
	if n <= 0 {
		return 0, errors.ErrUnsupported
	}
	if n != len(original) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

func sendTCPFake(c net.Conn, b []byte, ttl int) (int, error) {
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return 0, errors.ErrUnsupported
	}
	var n int
	err := withHopLimit(c, addr.IP, ttl, func() error {
		var e error
		n, e = stagedWrite(c, b, false)
		return e
	})
	return n, err
}

func checkDevice() DeviceFeatures {
	if runtime.GOOS != "android" {
		return DeviceFeatures{}
	}
	return localTrial()
}

func localTrial() (f DeviceFeatures) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer ln.Close()
	deadline := time.Now().Add(750 * time.Millisecond)
	ln.SetDeadline(deadline)
	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Until(deadline))
	if err != nil {
		return
	}
	defer conn.Close()
	peer, err := ln.AcceptTCP()
	if err != nil {
		return
	}
	defer peer.Close()
	if peer.RemoteAddr().String() != conn.LocalAddr().String() {
		return
	}
	peer.SetDeadline(deadline)
	if detach, e := attachSACK(conn); e == nil {
		f.DropSACK = detach()
	}
	raw, err := byeSocket(conn)
	if err != nil {
		return
	}
	cork := func(n int) bool {
		var op error
		return raw.Control(func(fd uintptr) { op = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_CORK, n) }) == nil && op == nil
	}
	if !cork(1) {
		return
	}
	original := []byte("neeo-test01")
	if _, err = stagedWrite(conn, original, true); err != nil || !cork(0) {
		return
	}
	got := make([]byte, len(original))
	_, err = io.ReadFull(peer, got)
	f.TCPFake = err == nil && bytes.Equal(got, original)
	return
}
