//go:build linux

package netif

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

// detectGateways reads /proc/net/route and returns a map of interface name -> IPv4 default gateway.
func detectGateways() map[string]string {
	out := make(map[string]string)
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return out
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		// Default route has Destination == 00000000 and RTF_GATEWAY (0x2)
		if fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&0x2) == 0 {
			continue
		}
		gwHex, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gwHex == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gwHex))
		ip := net.IPv4(b[0], b[1], b[2], b[3]).String()
		if _, exists := out[fields[0]]; !exists {
			out[fields[0]] = ip
		}
	}
	return out
}
