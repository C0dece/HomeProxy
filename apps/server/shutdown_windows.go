package main

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func watchShutdownEvent(ctx context.Context, cancel context.CancelFunc) {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`Local\HomeProxyServerShutdown-%d`, os.Getpid()))
	if err != nil {
		return
	}
	event, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		return
	}
	go func() {
		defer windows.CloseHandle(event)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			wait, err := windows.WaitForSingleObject(event, 100)
			if err == nil && wait == windows.WAIT_OBJECT_0 {
				cancel()
				return
			}
		}
	}()
}
