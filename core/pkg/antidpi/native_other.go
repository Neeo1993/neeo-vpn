//go:build !windows

package antidpi

import (
	"context"
	"runtime"
)

func New(ctx context.Context, dir string) *Controller {
	if runtime.GOOS == "android" {
		return NewMobile(ctx, dir)
	}
	return nil
}
