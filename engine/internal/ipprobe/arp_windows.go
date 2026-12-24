//go:build windows

package ipprobe

import (
	"context"
	"encoding/binary"
	"net"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapiDLL = syscall.NewLazyDLL("iphlpapi.dll")
	sendARPProc = iphlpapiDLL.NewProc("SendARP")
)

func readLocalARPHints() map[string]bool {
	return nil
}

// probePlatformARPOrPing uses Windows iphlpapi.dll SendARP (zero admin privileges required)
// to perform native Layer-2 ARP resolution. This detects devices even if ICMP is blocked.
func probePlatformARPOrPing(ctx context.Context, hostIP, targetIP string, _ map[string]bool) (bool, string) {
	if ctx.Err() != nil {
		return false, ""
	}
	dst := net.ParseIP(targetIP).To4()
	if dst == nil {
		return false, ""
	}
	dstU32 := binary.LittleEndian.Uint32(dst)

	var srcU32 uint32
	if src := net.ParseIP(hostIP).To4(); src != nil {
		srcU32 = binary.LittleEndian.Uint32(src)
	}

	var mac [8]byte
	macLen := uint32(6)
	ret, _, _ := sendARPProc.Call(
		uintptr(dstU32),
		uintptr(srcU32),
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if ret == 0 && macLen > 0 {
		return true, "ARP"
	}
	return false, ""
}

func probePlatformPingOnly(ctx context.Context, targetIP string) (bool, string) {
	pctx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(pctx, "ping", "-n", "1", "-w", "300", targetIP)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err == nil {
		return true, "ICMP"
	}
	return false, ""
}
