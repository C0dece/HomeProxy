//go:build !windows

package main

import "context"

func isWindowsService() bool { return false }

func runPlatform(ctx context.Context) error { return run(ctx) }
