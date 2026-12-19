//go:build !windows

package antidpi

import "context"

func New(context.Context, string) *Controller { return nil }
