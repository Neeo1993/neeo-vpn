//go:build linux || darwin

package antidpi

import (
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/sagernet/sing/common"
	"golang.org/x/sys/unix"
)

func byeSocket(c any) (syscall.RawConn, error) {
	socket, ok := common.Cast[syscall.Conn](c)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	return socket.SyscallConn()
}

// Called under splitConn.mu or mobilePackets.once. Do not retain the fd
// outside Control and never continue with the reduced TTL on restore failure.
func withHopLimit(c io.Closer, ip net.IP, hops int, send func() error) (err error) {
	raw, err := byeSocket(c)
	if err != nil {
		return err
	}
	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if ip.To4() == nil {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	var old int
	var opErr error
	if err = raw.Control(func(fd uintptr) {
		old, opErr = unix.GetsockoptInt(int(fd), level, option)
		if opErr == nil {
			opErr = unix.SetsockoptInt(int(fd), level, option, hops)
		}
	}); err != nil {
		return err
	}
	if opErr != nil {
		return errors.Join(errors.ErrUnsupported, opErr)
	}
	defer func() {
		restore := raw.Control(func(fd uintptr) { opErr = unix.SetsockoptInt(int(fd), level, option, old) })
		if restore != nil || opErr != nil {
			_ = c.Close()
			err = errors.Join(err, restore, opErr)
		}
	}()
	return send()
}

// MSG_OOB marks only the final byte urgent. Never retry a partially
// accepted write as doing so could introduce a second urgent mark.
func writeUrgent(c net.Conn, b []byte) (int, error) {
	raw, err := byeSocket(c)
	if err != nil {
		return 0, err
	}
	data := make([]byte, len(b)+1)
	copy(data, b)
	data[len(b)] = 'a'
	var n int
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		for {
			n, sendErr = unix.SendmsgN(int(fd), data, nil, nil, unix.MSG_OOB)
			if sendErr != unix.EINTR {
				return sendErr != unix.EAGAIN
			}
		}
	})
	if err != nil {
		return 0, err
	}
	if sendErr != nil {
		if sendErr == unix.EOPNOTSUPP || sendErr == unix.EPERM {
			return 0, errors.Join(errors.ErrUnsupported, sendErr)
		}
		return 0, sendErr
	}
	if n != len(data) {
		return max(0, n-1), io.ErrShortWrite
	}
	return len(b), nil
}
