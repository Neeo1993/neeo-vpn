//go:build !linux || !cgo

package antidpi

import (
	"errors"
	"net"
)

func checkDevice() DeviceFeatures                    { return DeviceFeatures{} }
func attachSACK(net.Conn) (func() bool, error)       { return nil, errors.ErrUnsupported }
func sendTCPFake(net.Conn, []byte, int) (int, error) { return 0, errors.ErrUnsupported }
