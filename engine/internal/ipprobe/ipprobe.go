package ipprobe

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxProbeHosts  = 1024
	defaultWorkers = 48
)

// CellState describes the live probe status of one IPv4 address in the grid.
type CellState struct {
	IP     string `json:"ip"`
	Label  string `json:"label"`  // host octet (e.g. "0".."255") or ".a.b" when spanning >1 /24
	Status string `json:"status"` // "pending" | "free" | "occupied"
	Reason string `json:"reason,omitempty"`
}

// ProgressSnapshot is broadcast over SSE during and after an IP availability scan.
type ProgressSnapshot struct {
	Active        bool        `json:"active"`
	Done          bool        `json:"done"`
	IfaceKey      string      `json:"ifaceKey"`
	HostIP        string      `json:"hostIp"`
	Gateway       string      `json:"gateway"`
	Netmask       string      `json:"netmask"`
	StartIP       string      `json:"startIp"`
	EndIP         string      `json:"endIp"`
	Total         int         `json:"total"`
	Checked       int         `json:"checked"`
	FreeCount     int         `json:"freeCount"`
	OccupiedCount int         `json:"occupiedCount"`
	PendingCount  int         `json:"pendingCount"`
	Percent       int         `json:"percent"`
	Items         []CellState `json:"items"`
}

// Options configures a single IP availability scan run.
type Options struct {
	IfaceKey   string
	HostIP     string
	Gateway    string
	Netmask    string
	StartIP    string
	EndIP      string
	KnownBusy  map[string]string // pre-known IP -> reason (e.g. "reCamera")
	SameSubnet func(targetIP string) bool
	Workers    int
}

// ParseRange validates [startStr, endStr] and returns the expanded IPv4 list.
func ParseRange(startStr, endStr string, maxHosts int) ([]net.IP, error) {
	if maxHosts <= 0 {
		maxHosts = MaxProbeHosts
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
		return nil, fmt.Errorf("单次 IP 检测最多支持 %d 个地址（当前区间 %d 个）", maxHosts, count)
	}
	ips := make([]net.IP, 0, count)
	for cur := startU; cur <= endU; cur++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		ips = append(ips, net.IPv4(b[0], b[1], b[2], b[3]))
		if cur == 0xFFFFFFFF {
			break
		}
	}
	return ips, nil
}

// Scan probes all IPv4 addresses in [opts.StartIP, opts.EndIP] concurrently and emits
// throttled ProgressSnapshot updates via onUpdate.
func Scan(ctx context.Context, opts Options, onUpdate func(ProgressSnapshot)) (*ProgressSnapshot, error) {
	ips, err := ParseRange(opts.StartIP, opts.EndIP, MaxProbeHosts)
	if err != nil {
		return nil, err
	}

	first4 := ips[0].To4()
	last4 := ips[len(ips)-1].To4()
	samePrefix3 := len(ips) > 0 && first4 != nil && last4 != nil &&
		first4[0] == last4[0] &&
		first4[1] == last4[1] &&
		first4[2] == last4[2]

	items := make([]CellState, len(ips))
	for i, ip := range ips {
		ip4 := ip.To4()
		lbl := ip.String()
		if ip4 != nil {
			if samePrefix3 {
				lbl = strconv.Itoa(int(ip4[3]))
			} else {
				lbl = fmt.Sprintf("%d.%d", ip4[2], ip4[3])
			}
		}
		items[i] = CellState{
			IP:     ip.String(),
			Label:  lbl,
			Status: "pending",
		}
	}

	var mu sync.Mutex
	checked := 0
	freeCnt := 0
	occCnt := 0
	lastEmit := time.Time{}

	buildSnap := func(active, done bool) ProgressSnapshot {
		cp := make([]CellState, len(items))
		copy(cp, items)
		pct := 0
		if len(items) > 0 {
			pct = (checked * 100) / len(items)
		}
		if done && ctx.Err() == nil {
			pct = 100
		}
		return ProgressSnapshot{
			Active:        active,
			Done:          done,
			IfaceKey:      opts.IfaceKey,
			HostIP:        opts.HostIP,
			Gateway:       opts.Gateway,
			Netmask:       opts.Netmask,
			StartIP:       ips[0].String(),
			EndIP:         ips[len(ips)-1].String(),
			Total:         len(items),
			Checked:       checked,
			FreeCount:     freeCnt,
			OccupiedCount: occCnt,
			PendingCount:  len(items) - checked,
			Percent:       pct,
			Items:         cp,
		}
	}

	if onUpdate != nil {
		onUpdate(buildSnap(true, false))
		lastEmit = time.Now()
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	if workers > len(ips) {
		workers = len(ips)
	}

	// Snapshot local ARP table once up front on non-Windows OSes as a fast hint.
	arpHints := readLocalARPHints()

	jobs := make(chan int, len(ips))
	for i := range ips {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				ipStr := ips[idx].String()
				occupied, reason := probeOneIP(ctx, opts, ipStr, arpHints)
				if ctx.Err() != nil {
					return
				}

				mu.Lock()
				if occupied {
					items[idx].Status = "occupied"
					items[idx].Reason = reason
					occCnt++
				} else {
					items[idx].Status = "free"
					freeCnt++
				}
				checked++
				shouldEmit := onUpdate != nil && (checked == len(items) || time.Since(lastEmit) >= 120*time.Millisecond)
				var snap ProgressSnapshot
				if shouldEmit {
					lastEmit = time.Now()
					snap = buildSnap(true, false)
				}
				mu.Unlock()

				if shouldEmit {
					onUpdate(snap)
				}
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	finalSnap := buildSnap(false, true)
	mu.Unlock()
	if onUpdate != nil {
		onUpdate(finalSnap)
	}
	return &finalSnap, nil
}

func probeOneIP(ctx context.Context, opts Options, targetIP string, arpHints map[string]bool) (bool, string) {
	if targetIP == opts.HostIP && opts.HostIP != "" {
		return true, "本机"
	}
	if opts.KnownBusy != nil {
		if reason, ok := opts.KnownBusy[targetIP]; ok {
			return true, reason
		}
	}

	// Same-L2 ARP probe (on Windows: iphlpapi SendARP; on Linux: ARP + ping)
	sameL2 := opts.SameSubnet == nil || opts.SameSubnet(targetIP)
	if sameL2 {
		if ok, reason := probePlatformARPOrPing(ctx, opts.HostIP, targetIP, arpHints); ok {
			return true, reason
		}
	} else {
		if ok, reason := probePlatformPingOnly(ctx, targetIP); ok {
			return true, reason
		}
	}

	// Fast TCP connect check on common LAN/camera ports (catches hosts that block ICMP)
	if probeTCPPorts(ctx, opts.HostIP, targetIP) {
		return true, "TCP"
	}
	return false, ""
}

func probeTCPPorts(ctx context.Context, hostIP, targetIP string) bool {
	ports := []string{"80", "443", "22"}
	var localAddr net.Addr
	if ip := net.ParseIP(hostIP).To4(); ip != nil && !ip.IsLoopback() {
		localAddr = &net.TCPAddr{IP: ip}
	}
	for _, port := range ports {
		if ctx.Err() != nil {
			return false
		}
		d := net.Dialer{
			Timeout:   180 * time.Millisecond,
			LocalAddr: localAddr,
		}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(targetIP, port))
		if err == nil {
			conn.Close()
			return true
		}
		// Active RST ("connection refused") also proves a host owns this IP!
		if strings.Contains(strings.ToLower(err.Error()), "refused") {
			return true
		}
	}
	return false
}
