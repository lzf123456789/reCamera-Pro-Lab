package discovery

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"recamera-ota-engine/internal/netif"
)

const (
	DefaultMulticastAddr = "239.255.255.250"
	DefaultMulticastPort = 37029
	DefaultRcvBufBytes   = 4 * 1024 * 1024
	MaxRangeHosts        = 4096
)

type probePacket struct {
	Type         string `json:"type"`
	ProtoVersion int    `json:"protoVersion"`
	UUID         string `json:"uuid"`
}

// DeviceInfo represents a reCamera Pro discovered via UDP multicast, unicast IP range, or manual add.
type DeviceInfo struct {
	Product         string `json:"product"`
	DeviceName      string `json:"deviceName"`
	Board           string `json:"board"`
	MAC             string `json:"mac"`
	SN              string `json:"sn"`
	Iface           string `json:"iface"`
	IP              string `json:"ip"`
	Netmask         string `json:"netmask"`
	Gateway         string `json:"gateway"`
	HTTPPort        int    `json:"httpPort"`
	HTTPSPort       int    `json:"httpsPort"`
	HTTPSEnabled    bool   `json:"httpsEnabled"`
	FirmwareVersion string `json:"firmwareVersion"`
	UserdataFreeMB  uint64 `json:"userdataFreeMB"`
	BFirst          bool   `json:"bFirst"`
	OTAScheme       string `json:"otaScheme"`
	SameSubnet      bool   `json:"sameSubnet"`
	Reachable       bool   `json:"reachable"`
	DiscoveryMode   string `json:"discoveryMode"` // "multicast" | "unicast" | "manual"
	SourceIP        string `json:"sourceIp"`
	LastSeenUnix    int64  `json:"lastSeenUnix"`
}

type probeMatchPacket struct {
	Type            string `json:"type"`
	ProtoVersion    int    `json:"protoVersion"`
	UUID            string `json:"uuid"`
	Product         string `json:"product"`
	DeviceName      string `json:"deviceName"`
	Board           string `json:"board"`
	MAC             string `json:"mac"`
	SN              string `json:"sn"`
	Iface           string `json:"iface"`
	IP              string `json:"ip"`
	Netmask         string `json:"netmask"`
	Gateway         string `json:"gateway"`
	HTTPPort        int    `json:"httpPort"`
	HTTPSPort       int    `json:"httpsPort"`
	HTTPSEnabled    bool   `json:"httpsEnabled"`
	FirmwareVersion string `json:"firmwareVersion"`
	UserdataFreeMB  uint64 `json:"userdataFreeMB"`
	BFirst          bool   `json:"bFirst"`
	OTAScheme       string `json:"otaScheme"`
}

// Options controls a multicast scan round.
type Options struct {
	HostIface     netif.InterfaceInfo
	MulticastAddr string
	Port          int
	Probes        int           // default 3
	ProbeInterval time.Duration // default 450ms
	ListenWindow  time.Duration // default 1800ms
}

// RangeOptions controls a L3 unicast IP-range scan round (cross-router / cross-VLAN).
type RangeOptions struct {
	HostIface    netif.InterfaceInfo
	StartIP      string
	EndIP        string
	Port         int
	Rounds       int           // default 2
	TailWait     time.Duration // wait after last packet sent, default 1200ms
	MaxHosts     int           // default MaxRangeHosts (4096)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ParseIPRange expands [startIP, endIP] inclusive into IPv4 addresses.
func ParseIPRange(startStr, endStr string, maxHosts int) ([]net.IP, error) {
	if maxHosts <= 0 {
		maxHosts = MaxRangeHosts
	}
	sIP := net.ParseIP(strings.TrimSpace(startStr)).To4()
	eIP := net.ParseIP(strings.TrimSpace(endStr)).To4()
	if sIP == nil {
		return nil, fmt.Errorf("起始 IP 格式无效: %q", startStr)
	}
	if eIP == nil {
		return nil, fmt.Errorf("结束 IP 格式无效: %q", endStr)
	}
	startU := binary.BigEndian.Uint32(sIP)
	endU := binary.BigEndian.Uint32(eIP)
	if startU > endU {
		return nil, fmt.Errorf("起始 IP (%s) 不能大于结束 IP (%s)", sIP, eIP)
	}
	count := uint64(endU-startU) + 1
	if count > uint64(maxHosts) {
		return nil, fmt.Errorf("扫描 IP 数量 (%d) 超过单次上限 (%d)，请缩小网段范围", count, maxHosts)
	}
	ips := make([]net.IP, 0, count)
	for cur := startU; ; cur++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, cur)
		ips = append(ips, ip)
		if cur == endU {
			break
		}
	}
	return ips, nil
}

func buildDeviceInfo(resp probeMatchPacket, hostIface netif.InterfaceInfo, srcAddr *net.UDPAddr, mode string) DeviceInfo {
	mac := strings.ToLower(strings.TrimSpace(resp.MAC))
	if mac == "" {
		mac = resp.IP
	}
	if resp.HTTPPort <= 0 {
		resp.HTTPPort = 80
	}
	if resp.HTTPSPort <= 0 {
		resp.HTTPSPort = 443
	}
	srcIP := ""
	if srcAddr != nil && srcAddr.IP != nil {
		srcIP = srcAddr.IP.String()
	}
	// When discovered via unicast across NAT/VLANs, prefer source IP if reported IP is empty/0.0.0.0
	devIP := strings.TrimSpace(resp.IP)
	if (devIP == "" || devIP == "0.0.0.0") && srcIP != "" {
		devIP = srcIP
	}
	sameSubnet := netif.SameSubnet(hostIface.IP, hostIface.Netmask, devIP)
	reachable := sameSubnet || mode == "unicast" || mode == "manual"

	devName := strings.TrimSpace(resp.DeviceName)
	if devName == "" {
		devName = "reCamera Pro"
	}

	return DeviceInfo{
		Product:         resp.Product,
		DeviceName:      devName,
		Board:           resp.Board,
		MAC:             mac,
		SN:              resp.SN,
		Iface:           resp.Iface,
		IP:              devIP,
		Netmask:         resp.Netmask,
		Gateway:         resp.Gateway,
		HTTPPort:        resp.HTTPPort,
		HTTPSPort:       resp.HTTPSPort,
		HTTPSEnabled:    resp.HTTPSEnabled,
		FirmwareVersion: resp.FirmwareVersion,
		UserdataFreeMB:  resp.UserdataFreeMB,
		BFirst:          resp.BFirst,
		OTAScheme:       resp.OTAScheme,
		SameSubnet:      sameSubnet,
		Reachable:       reachable,
		DiscoveryMode:   mode,
		SourceIP:        srcIP,
		LastSeenUnix:    time.Now().Unix(),
	}
}

func sortDevices(result []DeviceInfo) {
	sort.Slice(result, func(i, j int) bool {
		if result[i].Reachable != result[j].Reachable {
			return result[i].Reachable
		}
		if result[i].SameSubnet != result[j].SameSubnet {
			return result[i].SameSubnet
		}
		if result[i].IP != result[j].IP {
			return result[i].IP < result[j].IP
		}
		return result[i].MAC < result[j].MAC
	})
}

// Scan sends multicast probes bound to opts.HostIface and collects deduplicated responses by MAC.
func Scan(ctx context.Context, opts Options) ([]DeviceInfo, error) {
	if opts.MulticastAddr == "" {
		opts.MulticastAddr = DefaultMulticastAddr
	}
	if opts.Port <= 0 {
		opts.Port = DefaultMulticastPort
	}
	if opts.Probes <= 0 {
		opts.Probes = 3
	}
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = 450 * time.Millisecond
	}
	if opts.ListenWindow <= 0 {
		opts.ListenWindow = 1800 * time.Millisecond
	}

	hostIP := net.ParseIP(opts.HostIface.IP).To4()
	mcastIP := net.ParseIP(opts.MulticastAddr).To4()
	if hostIP == nil {
		return nil, fmt.Errorf("invalid host IP: %s", opts.HostIface.IP)
	}
	if mcastIP == nil {
		return nil, fmt.Errorf("invalid multicast IP: %s", opts.MulticastAddr)
	}

	conn, err := openMulticastSocket(hostIP, mcastIP, opts.Port, DefaultRcvBufBytes)
	if err != nil {
		return nil, fmt.Errorf("open multicast socket: %w", err)
	}
	defer conn.Close()

	uuid := newUUID()
	payload, _ := json.Marshal(probePacket{
		Type:         "recamera_probe",
		ProtoVersion: 1,
		UUID:         uuid,
	})
	dst := &net.UDPAddr{IP: mcastIP, Port: opts.Port}

	deadline := time.Now().Add(opts.ListenWindow)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	go func() {
		for i := 0; i < opts.Probes; i++ {
			if ctx.Err() != nil {
				return
			}
			_, _ = conn.WriteToUDP(payload, dst)
			if i+1 < opts.Probes {
				select {
				case <-ctx.Done():
					return
				case <-time.After(opts.ProbeInterval):
				}
			}
		}
	}()

	found := make(map[string]DeviceInfo)
	buf := make([]byte, 2048)

	for {
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		_ = conn.SetReadDeadline(deadline)
		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			continue
		}

		var resp probeMatchPacket
		if err := json.Unmarshal(buf[:n], &resp); err != nil {
			continue
		}
		if resp.Type != "recamera_probe_match" || resp.UUID != uuid {
			continue
		}
		if resp.Product != "reCamera-Pro" {
			continue
		}

		dev := buildDeviceInfo(resp, opts.HostIface, srcAddr, "multicast")
		found[dev.MAC] = dev
	}

	result := make([]DeviceInfo, 0, len(found))
	for _, d := range found {
		result = append(result, d)
	}
	sortDevices(result)
	return result, nil
}

// ScanUnicastRange sends paced unicast UDP probes to every IP in [StartIP, EndIP]
// so devices across L3 routers / VLANs respond directly back over routed UDP.
func ScanUnicastRange(ctx context.Context, opts RangeOptions) ([]DeviceInfo, error) {
	if opts.Port <= 0 {
		opts.Port = DefaultMulticastPort
	}
	if opts.Rounds <= 0 {
		opts.Rounds = 2
	}
	if opts.TailWait <= 0 {
		opts.TailWait = 1200 * time.Millisecond
	}
	ips, err := ParseIPRange(opts.StartIP, opts.EndIP, opts.MaxHosts)
	if err != nil {
		return nil, err
	}

	hostIP := net.ParseIP(opts.HostIface.IP).To4()
	if hostIP == nil {
		return nil, fmt.Errorf("invalid host IP: %s", opts.HostIface.IP)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: hostIP, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("open unicast scan socket on %s: %w", hostIP, err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(DefaultRcvBufBytes)

	uuid := newUUID()
	payload, _ := json.Marshal(probePacket{
		Type:         "recamera_probe",
		ProtoVersion: 1,
		UUID:         uuid,
	})

	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		for round := 0; round < opts.Rounds; round++ {
			for i, ip := range ips {
				if ctx.Err() != nil {
					return
				}
				_, _ = conn.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: opts.Port})
				// Gentle pacing (32 packets per 15ms -> ~254 IPs in ~120ms) avoids router/ARP burst drops
				if (i+1)%32 == 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(15 * time.Millisecond):
					}
				}
			}
			if round+1 < opts.Rounds {
				select {
				case <-ctx.Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		}
	}()

	found := make(map[string]DeviceInfo)
	buf := make([]byte, 2048)

	// Start reading immediately while sender runs; once sending finishes, wait TailWait for stragglers.
	var deadline time.Time
	sendFinished := false

	for {
		if ctx.Err() != nil {
			break
		}
		if !sendFinished {
			select {
			case <-sendDone:
				sendFinished = true
				deadline = time.Now().Add(opts.TailWait)
				if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
					deadline = ctxDeadline
				}
			default:
				_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			}
		}
		if sendFinished {
			if time.Now().After(deadline) {
				break
			}
			_ = conn.SetReadDeadline(deadline)
		}

		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			continue
		}

		var resp probeMatchPacket
		if err := json.Unmarshal(buf[:n], &resp); err != nil {
			continue
		}
		if resp.Type != "recamera_probe_match" || resp.UUID != uuid {
			continue
		}
		if resp.Product != "reCamera-Pro" {
			continue
		}

		dev := buildDeviceInfo(resp, opts.HostIface, srcAddr, "unicast")
		found[dev.MAC] = dev
	}

	result := make([]DeviceInfo, 0, len(found))
	for _, d := range found {
		result = append(result, d)
	}
	sortDevices(result)
	return result, nil
}
