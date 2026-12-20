//go:build !linux && !darwin

package antidpi

import (
	"errors"
	"io"
	"net"
)

func withHopLimit(io.Closer, net.IP, int, func() error) error { return errors.ErrUnsupported }
func writeUrgent(net.Conn, []byte) (int, error)               { return 0, errors.ErrUnsupported }
