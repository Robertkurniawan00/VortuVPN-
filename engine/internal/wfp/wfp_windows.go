//go:build windows

package wfp

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	loadOnce     sync.Once
	dll          *windows.LazyDLL
	procEn       *windows.LazyProc
	procDis      *windows.LazyProc
	procAct      *windows.LazyProc
	procAgApply  *windows.LazyProc
	procAgClear  *windows.LazyProc
	procAgCount  *windows.LazyProc
	loadErr      error
)

func initDLL() {
	loadOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			loadErr = err
			return
		}
		dllPath := filepath.Join(filepath.Dir(exe), "VortuVPN.Wfp.dll")
		if _, err := os.Stat(dllPath); err != nil {
			loadErr = fmt.Errorf("WFP DLL not found at %s: %w", dllPath, err)
			return
		}
		dll = windows.NewLazyDLL(dllPath)
		if err := dll.Load(); err != nil {
			loadErr = fmt.Errorf("failed to load VortuVPN.Wfp.dll: %w", err)
			return
		}
		procEn = dll.NewProc("vv_wfp_enable_killswitch")
		procDis = dll.NewProc("vv_wfp_disable_killswitch")
		procAct = dll.NewProc("vv_wfp_is_active")
		procAgApply = dll.NewProc("vv_wfp_apply_app_guard")
		procAgClear = dll.NewProc("vv_wfp_clear_app_guard")
		procAgCount = dll.NewProc("vv_wfp_get_app_guard_count")
	})
}

// EnableKillSwitch arms the native C Windows Filtering Platform kernel kill-switch.
func EnableKillSwitch(endpointIPv4 string, endpointPort uint16, tunLUID uint64, allowLan bool) error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}

	ip := net.ParseIP(endpointIPv4).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 endpoint %q for WFP kill-switch", endpointIPv4)
	}
	ipHostOrder := binary.BigEndian.Uint32(ip)

	allowLanInt := uintptr(0)
	if allowLan {
		allowLanInt = 1
	}

	r1, _, callErr := procEn.Call(
		uintptr(ipHostOrder),
		uintptr(endpointPort),
		uintptr(tunLUID),
		allowLanInt,
	)
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_enable_killswitch failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// ApplyAppGuard enforces real per-application WFP blocking and VPN-only locks.
func ApplyAppGuard(blockedExes []string, vpnOnlyExes []string, tunLUID uint64, vpnConnected bool) error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	blockedJoined := strings.Join(blockedExes, ";")
	vpnOnlyJoined := strings.Join(vpnOnlyExes, ";")

	var bPtr, vPtr *uint16
	var err error
	if blockedJoined != "" {
		bPtr, err = windows.UTF16PtrFromString(blockedJoined)
		if err != nil {
			return err
		}
	}
	if vpnOnlyJoined != "" {
		vPtr, err = windows.UTF16PtrFromString(vpnOnlyJoined)
		if err != nil {
			return err
		}
	}

	connFlag := uintptr(0)
	if vpnConnected {
		connFlag = 1
	}

	r1, _, callErr := procAgApply.Call(
		uintptr(unsafe.Pointer(bPtr)),
		uintptr(unsafe.Pointer(vPtr)),
		uintptr(tunLUID),
		connFlag,
	)
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_apply_app_guard failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// ClearAppGuard removes all VortuVPN per-application WFP rules atomically.
func ClearAppGuard() error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	r1, _, callErr := procAgClear.Call()
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_clear_app_guard failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// AppGuardFilterCount queries BFE for the real count of active VortuVPN App Guard filters.
func AppGuardFilterCount() int {
	initDLL()
	if loadErr != nil || procAgCount == nil {
		return 0
	}
	r1, _, _ := procAgCount.Call()
	return int(r1)
}

// DisableKillSwitch removes all VortuVPN WFP filters and sublayer atomically.
func DisableKillSwitch() error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	r1, _, callErr := procDis.Call()
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_disable_killswitch failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// IsActive reports whether the VortuVPN WFP kill-switch sublayer is currently installed.
func IsActive() bool {
	initDLL()
	if loadErr != nil {
		return false
	}
	r1, _, _ := procAct.Call()
	return r1 == 1
}
