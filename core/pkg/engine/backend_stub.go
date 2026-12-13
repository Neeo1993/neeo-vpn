//go:build !with_core_runtime

package engine

import (
	"context"
	"errors"
)

func ValidateOptions(map[string]any) error { return nil }

type stubBackend struct{}

func NewDefaultBackend() RuntimeBackend {
	return &stubBackend{}
}

func (s *stubBackend) SetLogBus(bus *LogBus) {}

func (s *stubBackend) StartXray(ctx context.Context, xrayConfigJSON []byte) error {
	return errors.New("core runtime not linked: rebuild with -tags with_core_runtime")
}

func (s *stubBackend) StopXray() error { return nil }

func (s *stubBackend) StartSingBox(ctx context.Context, singBoxConfigJSON []byte) error {
	return errors.New("core runtime not linked: rebuild with -tags with_core_runtime")
}

func (s *stubBackend) StopSingBox() error { return nil }
