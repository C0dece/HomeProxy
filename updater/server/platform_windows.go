package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "HomeProxyServer"

type managedService struct{ service *mgr.Service }

type portableProcess struct {
	image      string
	config     string
	currentPID int
}

func openPortableInstallation(image, configPath string, initialPID int) (installation, func(), error) {
	if strings.TrimSpace(image) == "" {
		return installation{}, nil, errors.New("portable update requires -server-exe")
	}
	absImage, err := filepath.Abs(image)
	if err != nil {
		return installation{}, nil, err
	}
	absImage = filepath.Clean(absImage)
	if !strings.EqualFold(filepath.Base(absImage), "homeproxy-server.exe") {
		return installation{}, nil, errors.New("portable server executable must be homeproxy-server.exe")
	}
	if strings.TrimSpace(configPath) == "" {
		configPath = filepath.Join(filepath.Dir(absImage), "server.json")
	}
	absConfig, err := filepath.Abs(configPath)
	if err != nil {
		return installation{}, nil, err
	}
	absConfig = filepath.Clean(absConfig)

	probe, discover, err := localProbeAndDiscover(absConfig)
	if err != nil {
		return installation{}, nil, err
	}
	if initialPID <= 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if discoveredPID, discoverErr := discover(ctx); discoverErr == nil && processMatchesExecutable(discoveredPID, absImage) {
			initialPID = discoveredPID
		}
		cancel()
	}

	proc := &portableProcess{
		image:      absImage,
		config:     absConfig,
		currentPID: initialPID,
	}
	return installation{
		service:      proc,
		image:        absImage,
		config:       absConfig,
		probe:        probe,
		stateDir:     filepath.Join(filepath.Dir(absImage), ".homeproxy-updates"),
		startTimeout: 30 * time.Second,
	}, func() {}, nil
}

func processMatchesExecutable(pid int, expectedImage string) bool {
	if pid <= 0 {
		return false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return false
	}
	actual := filepath.Clean(windows.UTF16ToString(buf[:size]))
	return strings.EqualFold(actual, filepath.Clean(expectedImage))
}

func (p *portableProcess) pid() (int, error) {
	if p.currentPID <= 0 {
		return 0, nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.currentPID))
	if err != nil {
		p.currentPID = 0
		return 0, nil
	}
	defer windows.CloseHandle(handle)
	var code uint32
	if err := windows.GetExitCodeProcess(handle, &code); err != nil || code != 259 {
		p.currentPID = 0
		return 0, nil
	}
	return p.currentPID, nil
}

func (p *portableProcess) start(_ health) error {
	cmd := exec.Command(p.image, "-config", p.config)
	cmd.Dir = filepath.Dir(p.config)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	p.currentPID = cmd.Process.Pid
	_ = cmd.Process.Release()
	return nil
}

func (p *portableProcess) stop(ctx context.Context) error {
	if p.currentPID <= 0 {
		return nil
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.currentPID))
	if err != nil {
		p.currentPID = 0
		return nil
	}
	defer windows.CloseHandle(handle)

	var code uint32
	if err := windows.GetExitCodeProcess(handle, &code); err == nil && code != 259 {
		p.currentPID = 0
		return nil
	}

	if eventName, err := windows.UTF16PtrFromString(fmt.Sprintf(`Local\HomeProxyServerShutdown-%d`, p.currentPID)); err == nil {
		if event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, eventName); err == nil {
			_ = windows.SetEvent(event)
			_ = windows.CloseHandle(event)
		}
	}

	gracefulDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(gracefulDeadline) {
		wait, err := windows.WaitForSingleObject(handle, 100)
		if err == nil && wait == windows.WAIT_OBJECT_0 {
			p.currentPID = 0
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}

	if err := windows.TerminateProcess(handle, 1); err != nil {
		return err
	}
	_, _ = windows.WaitForSingleObject(handle, 5000)
	p.currentPID = 0
	return nil
}

func openInstallation() (installation, func(), error) {
	manager, err := mgr.Connect()
	if err != nil {
		return installation{}, nil, err
	}
	service, err := manager.OpenService(serviceName)
	if err != nil {
		manager.Disconnect()
		return installation{}, nil, err
	}
	closeService := func() {
		service.Close()
		manager.Disconnect()
	}
	config, err := service.Config()
	if err != nil {
		closeService()
		return installation{}, nil, err
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || len(args) != 3 ||
		!filepath.IsAbs(args[0]) || !strings.EqualFold(filepath.Base(args[0]), "homeproxy-server.exe") ||
		args[1] != "-config" || !filepath.IsAbs(args[2]) {
		closeService()
		return installation{}, nil, errors.New("service must use homeproxy-server.exe -config with absolute paths")
	}
	image, configPath := filepath.Clean(args[0]), filepath.Clean(args[2])
	probe, err := localProbe(configPath)
	if err != nil {
		closeService()
		return installation{}, nil, err
	}
	return installation{
		service: managedService{service}, image: image, config: configPath,
		probe: probe, stateDir: filepath.Join(filepath.Dir(image), ".homeproxy-updates"), startTimeout: 30 * time.Second,
	}, closeService, nil
}

func (s managedService) pid() (int, error) {
	status, err := s.service.Query()
	if err != nil || status.State != svc.Running {
		return 0, err
	}
	return int(status.ProcessId), nil
}

func (s managedService) start(expected health) error {
	return s.service.Start("homeproxy-update", expected.Version, strconv.Itoa(expected.API), strconv.Itoa(expected.DBSchema))
}

func (s managedService) stop(ctx context.Context) error {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	sent := false
	for {
		status, err := s.service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.Running, svc.Paused:
			if !sent {
				if _, err := s.service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
					return err
				}
				sent = true
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func lockUpdate(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &windows.Overlapped{})
}

func replaceFile(from, to string) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dest, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return retryReplace(func() error {
		return windows.MoveFileEx(source, dest, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	})
}

var replaceFileW = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

func replaceImage(from, to string) error {
	if _, err := os.Stat(to); errors.Is(err, os.ErrNotExist) {
		return replaceFile(from, to)
	} else if err != nil {
		return err
	}
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dest, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	// Preserve the installed executable's DACL, including service account access.
	return retryReplace(func() error {
		result, _, err := replaceFileW.Call(uintptr(unsafe.Pointer(dest)), uintptr(unsafe.Pointer(source)), 0, 0, 0, 0)
		if result != 0 {
			return nil
		}
		return err
	})
}

func retryReplace(replace func() error) error {
	for attempt := 0; ; attempt++ {
		err := replace()
		if attempt >= 12 || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return err
		}
		// A terminated process or a file scanner can briefly hold the image.
		time.Sleep(125 * time.Millisecond)
	}
}

func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}
