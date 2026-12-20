//go:build linux && cgo

package antidpi

/*
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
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
    if (syscall(__NR_vmsplice, wr, &vec, 1, SPLICE_F_NONBLOCK) != 11) {
        int err = errno ? errno : EIO;
        return -err;
    }
    long sent = syscall(__NR_splice, rd, NULL, sock, NULL, 11, SPLICE_F_NONBLOCK);
    if (sent < 0) {
        int err = errno ? errno : EIO;
        unsigned char drain[11];
        (void)read(rd, drain, sizeof(drain));
        return -err;
    }
    // Restore while the private page is still referenced by TCP.
    for (int i = 0; i < 11; i++) ((volatile unsigned char*)page)[i] = original[i];
    return (int)sent;
}

// A vendor seccomp policy may signal SIGSYS instead of returning errno.
// Use raw clone(SIGCHLD) to avoid libc/ART pthread_atfork deadlocks in a
// multithreaded Android process, and allocate the MAP_PRIVATE page inside
// the child so COW does not split the spliced page on restore.
static int trial_prefix(int sock, int rd, int wr, size_t pagesz,
                        const unsigned char *fake, const unsigned char *original) {
    pid_t pid = (pid_t)syscall(__NR_clone, SIGCHLD, 0, NULL, NULL, 0);
    if (pid < 0) return -(errno ? errno : EIO);
    if (pid == 0) {
        signal(SIGSYS, SIG_DFL);
        void *page = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) _exit(1);
        for (int i = 0; i < 11; i++) ((unsigned char*)page)[i] = fake[i];
        int sent = stage_prefix(sock, rd, wr, (unsigned char*)page, original);
        _exit(sent == 11 ? 0 : 1);
    }
    int status;
    pid_t done;
    do { done = waitpid(pid, &status, 0); } while (done == -1 && errno == EINTR);
    return done == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 11 : -EOPNOTSUPP;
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
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_X, Jf: 22},
		{Code: load, K: 13},
		{Code: eq, K: 0x10, Jf: 20},
		{Code: load, K: 12},
		{Code: ge, K: 8 << 4, Jf: 18},
		// Require NOP,NOP padding before inspecting option kind at offset 22.
		{Code: load, K: 20},
		{Code: eq, K: 1, Jf: 16},
		{Code: load, K: 21},
		{Code: eq, K: 1, Jf: 14},
		{Code: load, K: 22},
		{Code: eq, K: 5, Jt: 11},
		{Code: eq, K: 8, Jf: 11},
		{Code: load, K: 23},
		{Code: eq, K: 10, Jf: 9},
		{Code: load, K: 12},
		{Code: ge, K: 11 << 4, Jf: 7},
		{Code: load, K: 32},
		{Code: eq, K: 1, Jf: 5},
		{Code: load, K: 33},
		{Code: eq, K: 1, Jf: 3},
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
	fake := [11]byte{22, 3, 1, 0, 100, 1, 0, 0, 96, 3, 3}
	if bytes.Equal(fake[:], original) {
		fake[4]++
	}
	n := 0
	if trial {
		err = raw.Control(func(fd uintptr) {
			n = int(C.trial_prefix(C.int(fd), C.int(pipe[0]), C.int(pipe[1]), C.size_t(unix.Getpagesize()), (*C.uchar)(&fake[0]), (*C.uchar)(&original[0])))
		})
	} else {
		page, mapErr := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if mapErr != nil {
			return 0, mapErr
		}
		defer unix.Munmap(page)
		copy(page, fake[:])
		err = raw.Write(func(fd uintptr) bool {
			n = int(C.stage_prefix(C.int(fd), C.int(pipe[0]), C.int(pipe[1]), (*C.uchar)(&page[0]), (*C.uchar)(&original[0])))
			return n != -int(unix.EAGAIN) && n != -int(unix.EWOULDBLOCK) && n != -int(unix.EINTR)
		})
	}
	if err != nil {
		return 0, err
	}
	if n < 0 {
		errno := unix.Errno(-n)
		switch errno {
		case unix.ENOSYS, unix.EPERM, unix.EOPNOTSUPP, unix.EINVAL:
			return 0, errors.Join(errors.ErrUnsupported, errno)
		default:
			return 0, errno
		}
	}
	if n == 0 {
		return 0, io.ErrShortWrite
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
