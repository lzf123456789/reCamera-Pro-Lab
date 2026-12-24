//go:build windows

package netif

import (
	"net"
	"syscall"
	"unsafe"
)

var (
	iphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	getIpForwardTab  = iphlpapi.NewProc("GetIpForwardTable")
)

type mibIpForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// detectGateways queries Windows IPv4 routing table via iphlpapi.dll (no admin rights required)
// and returns interface index / name -> default gateway map.
func detectGateways() map[string]string {
	out := make(map[string]string)
	byIdx := make(map[int]string)

	var size uint32
	ret, _, _ := getIpForwardTab.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if ret != 122 || size < 4 { // ERROR_INSUFFICIENT_BUFFER = 122
		return out
	}
	buf := make([]byte, size)
	ret, _, _ = getIpForwardTab.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if ret != 0 {
		return out
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibIpForwardRow{})
	for i := uint32(0); i < numEntries; i++ {
		off := 4 + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibIpForwardRow)(unsafe.Pointer(&buf[off]))
		if row.ForwardDest == 0 && row.ForwardMask == 0 && row.ForwardNextHop != 0 {
			hop := row.ForwardNextHop
			ip := net.IPv4(byte(hop), byte(hop>>8), byte(hop>>16), byte(hop>>24)).String()
			idx := int(row.ForwardIfIndex)
			if _, exists := byIdx[idx]; !exists {
				byIdx[idx] = ip
			}
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if gw, ok := byIdx[ifc.Index]; ok {
			out[ifc.Name] = gw
		}
	}
	return out
}
