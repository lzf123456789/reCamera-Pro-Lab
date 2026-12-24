package netif

import (
	"fmt"
	"net"
	"strings"
)

// InterfaceInfo describes a selectable local IPv4 network interface on the host.
type InterfaceInfo struct {
	Name       string `json:"name"`
	Index      int    `json:"index"`
	IP         string `json:"ip"`
	Netmask    string `json:"netmask"`
	Gateway    string `json:"gateway"`
	CIDR       string `json:"cidr"`
	MAC        string `json:"mac"`
	IsWireless bool   `json:"isWireless"`
}

// ListIPv4Interfaces returns all UP, non-loopback interfaces that have an IPv4 address.
func ListIPv4Interfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}

	gateways := detectGateways()

	var result []InterfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() {
				continue
			}
			mask := ipNet.Mask
			if len(mask) == 16 {
				mask = mask[12:16]
			}
			maskIP := net.IPv4(mask[0], mask[1], mask[2], mask[3])
			ones, _ := ipNet.Mask.Size()
			gw := gateways[iface.Name]
			if gw == "" {
				gw = guessDefaultGateway(ip4, mask)
			}
			result = append(result, InterfaceInfo{
				Name:       iface.Name,
				Index:      iface.Index,
				IP:         ip4.String(),
				Netmask:    maskIP.String(),
				Gateway:    gw,
				CIDR:       fmt.Sprintf("%s/%d", ip4.String(), ones),
				MAC:        strings.ToLower(iface.HardwareAddr.String()),
				IsWireless: guessWireless(iface.Name),
			})
		}
	}
	return result, nil
}

// FindByIPOrName locates a host interface by exact IP or exact interface name.
func FindByIPOrName(key string) (*InterfaceInfo, error) {
	list, err := ListIPv4Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].IP == key || list[i].Name == key {
			return &list[i], nil
		}
	}
	// Also allow loopback explicitly for local automated testing
	if key == "127.0.0.1" || key == "lo" {
		if iface, err := net.InterfaceByName("lo"); err == nil {
			return &InterfaceInfo{
				Name:    iface.Name,
				Index:   iface.Index,
				IP:      "127.0.0.1",
				Netmask: "255.0.0.0",
				CIDR:    "127.0.0.1/8",
			}, nil
		}
	}
	return nil, fmt.Errorf("interface %q not found", key)
}

// SameSubnet checks whether devIP falls in the same IPv4 subnet as hostIP/hostMask.
func SameSubnet(hostIP, hostMask, devIP string) bool {
	hIP := net.ParseIP(hostIP).To4()
	hMask := net.ParseIP(hostMask).To4()
	dIP := net.ParseIP(devIP).To4()
	if hIP == nil || hMask == nil || dIP == nil {
		return false
	}
	for i := 0; i < 4; i++ {
		if (hIP[i] & hMask[i]) != (dIP[i] & hMask[i]) {
			return false
		}
	}
	return true
}

func guessWireless(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"wi-fi", "wifi", "wlan", "wireless", "wl"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func guessDefaultGateway(ip4 net.IP, mask net.IPMask) string {
	if len(ip4) < 4 || len(mask) < 4 {
		return ""
	}
	net0 := ip4[0] & mask[0]
	net1 := ip4[1] & mask[1]
	net2 := ip4[2] & mask[2]
	net3 := (ip4[3] & mask[3]) | 1
	return net.IPv4(net0, net1, net2, net3).String()
}
