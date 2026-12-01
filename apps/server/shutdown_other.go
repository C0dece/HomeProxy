//go:build !windows

package main

import "context"

func watchShutdownEvent(_ context.Context, _ context.CancelFunc) {}
