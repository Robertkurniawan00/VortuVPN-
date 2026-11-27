//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "VortuVPNCore"

type coreService struct {
	runFn func(stopCh <-chan struct{})
}

func (m *coreService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		m.runFn(stopCh)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				close(stopCh)
				<-doneCh
				return false, 0
			}
		case <-doneCh:
			return false, 0
		}
	}
}

func handleServiceCommand(cmd string) error {
	switch cmd {
	case "install":
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		m, err := mgr.Connect()
		if err != nil {
			return fmt.Errorf("SCM connect failed (Administrator required): %w", err)
		}
		defer m.Disconnect()

		if existing, err := m.OpenService(serviceName); err == nil {
			if cfg, cErr := existing.Config(); cErr == nil && !strings.EqualFold(strings.Trim(cfg.BinaryPathName, `"`), exePath) {
				cfg.BinaryPathName = exePath
				_ = existing.UpdateConfig(cfg)
			}
			existing.Close()
			return startServiceInternal(m)
		}

		s, err := m.CreateService(serviceName, exePath, mgr.Config{
			DisplayName:  "VortuVPN Tunnel Service",
			Description:  "Privileged Wintun Layer-3 WireGuard & Kernel WFP Kill-Switch daemon for VortuVPN.",
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		})
		if err != nil {
			return fmt.Errorf("CreateService failed: %w", err)
		}
		defer s.Close()

		if err := s.Start(); err != nil {
			return fmt.Errorf("service created but Start failed: %w", err)
		}
		fmt.Println("Installed and started Windows Service:", serviceName)
		return nil

	case "uninstall":
		m, err := mgr.Connect()
		if err != nil {
			return fmt.Errorf("SCM connect failed (Administrator required): %w", err)
		}
		defer m.Disconnect()

		s, err := m.OpenService(serviceName)
		if err != nil {
			return fmt.Errorf("service %s not installed: %w", serviceName, err)
		}
		defer s.Close()

		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err := s.Delete(); err != nil {
			return fmt.Errorf("Delete service failed: %w", err)
		}
		fmt.Println("Uninstalled Windows Service:", serviceName)
		return nil

	case "start":
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		return startServiceInternal(m)

	case "stop":
		m, err := mgr.Connect()
		if err != nil {
			return err
		}
		defer m.Disconnect()
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		_, err = s.Control(svc.Stop)
		if err == nil {
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				st, qErr := s.Query()
				if qErr != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			fmt.Println("Stopped Windows Service:", serviceName)
		}
		return err

	case "status":
		return queryServiceStatusReadOnly()

	default:
		return fmt.Errorf("unknown service subcommand %q (expected install|uninstall|start|stop|status)", cmd)
	}
}

func queryServiceStatusReadOnly() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return err
	}
	svcHandle, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		fmt.Println("NotInstalled")
		return nil
	}
	defer windows.CloseServiceHandle(svcHandle)

	var ssp windows.SERVICE_STATUS_PROCESS
	var bytesNeeded uint32
	err = windows.QueryServiceStatusEx(
		svcHandle,
		windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&ssp)),
		uint32(unsafe.Sizeof(ssp)),
		&bytesNeeded,
	)
	if err != nil {
		return err
	}
	switch ssp.CurrentState {
	case windows.SERVICE_RUNNING:
		fmt.Println("Running")
	case windows.SERVICE_STOPPED:
		fmt.Println("Stopped")
	default:
		fmt.Printf("State(%d)\n", ssp.CurrentState)
	}
	return nil
}

func startServiceInternal(m *mgr.Mgr) error {
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	st, err := s.Query()
	if err == nil && st.State == svc.Running {
		fmt.Println("Service already running:", serviceName)
		return nil
	}
	if err := s.Start(); err != nil {
		return err
	}
	fmt.Println("Started Windows Service:", serviceName)
	return nil
}
