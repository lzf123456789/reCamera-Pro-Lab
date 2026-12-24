package orchestrator

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"recamera-ota-engine/internal/client"
	"recamera-ota-engine/internal/discovery"
	"recamera-ota-engine/internal/ipprobe"
	"recamera-ota-engine/internal/netif"
)

func defaultIPResultDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "reCameraProLab_Reports")
	}
	return filepath.Join(os.TempDir(), "reCameraProLab_Reports")
}

// GetIPResultDir ensures the local IP report folder exists and returns its path.
func (o *Orchestrator) GetIPResultDir() string {
	o.mu.RLock()
	dir := o.ipResultDir
	o.mu.RUnlock()
	if dir == "" {
		dir = defaultIPResultDir()
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// ExportIPTemplateCSV generates a UTF-8 BOM CSV template (Excel-friendly on Windows)
// either pre-filled with selected/discovered devices or as an empty template with example rows.
func (o *Orchestrator) ExportIPTemplateCSV(macs []string, emptyTemplate bool) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"原IP地址", "端口", "MAC", "SN",
		"目标模式(static/dhcp)", "目标IP地址", "子网掩码", "网关", "DNS1", "DNS2",
	})

	if emptyTemplate {
		_ = w.Write([]string{
			"192.168.8.101", "443", "", "",
			"static", "192.168.8.151", "255.255.255.0", "192.168.8.1", "192.168.8.1", "114.114.114.114",
		})
		_ = w.Write([]string{
			"192.168.8.102", "443", "", "",
			"dhcp", "", "", "", "", "",
		})
		w.Flush()
		return buf.Bytes()
	}

	o.mu.RLock()
	filter := make(map[string]bool, len(macs))
	for _, m := range macs {
		k := strings.ToLower(strings.TrimSpace(m))
		if k != "" {
			filter[k] = true
		}
	}
	var devs []*ManagedDevice
	for mac, d := range o.devices {
		if len(filter) > 0 && !filter[mac] {
			continue
		}
		cp := *d
		devs = append(devs, &cp)
	}
	defaultMask := "255.255.255.0"
	defaultGW := ""
	if o.selectedIface != nil {
		if o.selectedIface.Netmask != "" {
			defaultMask = o.selectedIface.Netmask
		}
		if o.selectedIface.Gateway != "" {
			defaultGW = o.selectedIface.Gateway
		}
	}
	o.mu.RUnlock()

	sort.Slice(devs, func(i, j int) bool {
		if devs[i].IP != devs[j].IP {
			return devs[i].IP < devs[j].IP
		}
		return devs[i].MAC < devs[j].MAC
	})

	for _, d := range devs {
		port := d.HTTPPort
		if port <= 0 {
			port = 80
		}
		if d.HTTPSEnabled {
			port = d.HTTPSPort
			if port <= 0 {
				port = 443
			}
		}
		macOut := d.MAC
		if strings.HasPrefix(macOut, "manual-") {
			macOut = ""
		}
		mask := d.Netmask
		if mask == "" {
			mask = defaultMask
		}
		gw := d.Gateway
		if gw == "" {
			gw = defaultGW
		}
		_ = w.Write([]string{
			d.IP,
			strconv.Itoa(port),
			macOut,
			d.SN,
			"static",
			"", // user fills desired new static IP (or changes mode to dhcp)
			mask,
			gw,
			gw,
			"",
		})
	}
	w.Flush()
	return buf.Bytes()
}

func isValidIPv4Netmask(maskStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(maskStr)).To4()
	if ip == nil {
		return false
	}
	m := binary.BigEndian.Uint32(ip)
	if m == 0 || m == 0xFFFFFFFF {
		return false
	}
	// Contiguous leading 1s followed by trailing 0s
	inv := ^m
	return (inv & (inv + 1)) == 0
}

func validateStaticIPTuple(ipStr, maskStr, gwStr string) error {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return fmt.Errorf("目标 IP 格式无效: %q", ipStr)
	}
	if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("目标 IP 不可用: %s", ip)
	}
	if !isValidIPv4Netmask(maskStr) {
		return fmt.Errorf("子网掩码无效: %q", maskStr)
	}
	mask := net.ParseIP(strings.TrimSpace(maskStr)).To4()
	gw := net.ParseIP(strings.TrimSpace(gwStr)).To4()
	if gw == nil {
		return fmt.Errorf("网关地址格式无效: %q", gwStr)
	}

	ipU := binary.BigEndian.Uint32(ip)
	maskU := binary.BigEndian.Uint32(mask)
	gwU := binary.BigEndian.Uint32(gw)
	netAddr := ipU & maskU
	bcast := netAddr | ^maskU
	if ipU == netAddr || ipU == bcast {
		return fmt.Errorf("目标 IP 不能是网络地址或广播地址: %s", ip)
	}
	if (gwU & maskU) != netAddr {
		return fmt.Errorf("网关 %s 与目标 IP %s 不在同一子网", gw, ip)
	}
	if ipU == gwU {
		return fmt.Errorf("目标 IP 不能与网关地址相同: %s", ip)
	}
	return nil
}

// LoadIPTemplateCSV parses and validates an uploaded/selected CSV IP template,
// detecting format errors and duplicate static target IPs across rows.
func (o *Orchestrator) LoadIPTemplateCSV(fileName string, raw []byte) (*IPTemplateSummary, error) {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(cleaned))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("解析 CSV 模板失败: %w", err)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("CSV 模板为空")
	}

	colOldIP, colPort, colProto, colMAC, colSN := -1, -1, -1, -1, -1
	colMode, colNewIP, colMask, colGW, colDNS1, colDNS2 := -1, -1, -1, -1, -1, -1
	startRow := 0

	for idx, h := range records[0] {
		key := strings.ToLower(strings.TrimSpace(h))
		switch {
		case key == "原ip地址" || key == "原ip" || key == "设备ip" || key == "old_ip" || key == "oldip" || key == "source_ip" || key == "ip地址" || key == "ip":
			if colOldIP < 0 {
				colOldIP = idx
			}
		case strings.Contains(key, "端口") || key == "port":
			colPort = idx
		case strings.Contains(key, "协议") || key == "protocol" || key == "proto":
			colProto = idx
		case key == "mac" || key == "mac地址":
			colMAC = idx
		case key == "sn" || key == "序列号":
			colSN = idx
		case strings.Contains(key, "目标模式") || strings.Contains(key, "模式") || key == "mode" || key == "method":
			colMode = idx
		case strings.Contains(key, "目标ip") || strings.Contains(key, "新ip") || key == "new_ip" || key == "target_ip" || key == "targetip":
			colNewIP = idx
		case strings.Contains(key, "掩码") || key == "netmask" || key == "mask":
			colMask = idx
		case strings.Contains(key, "网关") || key == "gateway" || key == "gw":
			colGW = idx
		case key == "dns1" || strings.Contains(key, "首选dns"):
			colDNS1 = idx
		case key == "dns2" || strings.Contains(key, "备用dns"):
			colDNS2 = idx
		}
	}

	if colOldIP >= 0 || colNewIP >= 0 || colMode >= 0 {
		startRow = 1
	} else {
		// Positional fallback matching our exported template columns
		colOldIP, colPort, colMAC, colSN = 0, 1, 2, 3
		colMode, colNewIP, colMask, colGW, colDNS1, colDNS2 = 4, 5, 6, 7, 8, 9
	}

	getCol := func(rec []string, idx int) string {
		if idx < 0 || idx >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[idx])
	}

	o.mu.RLock()
	knownByIP := make(map[string]bool, len(o.devices))
	knownByMAC := make(map[string]bool, len(o.devices))
	for mac, d := range o.devices {
		knownByMAC[strings.ToLower(mac)] = true
		if d.IP != "" {
			knownByIP[d.IP] = true
		}
	}
	o.mu.RUnlock()

	summary := &IPTemplateSummary{
		FileName: fileName,
	}
	seenTargetIPs := make(map[string]int) // targetIP -> first rowNum

	for i := startRow; i < len(records); i++ {
		rec := records[i]
		allEmpty := true
		for _, cell := range rec {
			if strings.TrimSpace(cell) != "" {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			continue
		}

		oldIP := getCol(rec, colOldIP)
		proto := strings.ToLower(getCol(rec, colProto))
		portStr := getCol(rec, colPort)
		mac := strings.ToLower(getCol(rec, colMAC))
		sn := getCol(rec, colSN)
		mode := strings.ToLower(getCol(rec, colMode))
		newIP := getCol(rec, colNewIP)
		mask := getCol(rec, colMask)
		gw := getCol(rec, colGW)
		dns1 := getCol(rec, colDNS1)
		dns2 := getCol(rec, colDNS2)

		httpsEnabled := true
		if proto == "http" {
			httpsEnabled = false
		}
		port := 443
		if !httpsEnabled {
			port = 80
		}
		if portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
				port = p
				if proto == "" && p == 80 {
					httpsEnabled = false
				}
			}
		}

		if mode == "" {
			if newIP != "" {
				mode = "static"
			} else {
				mode = "static"
			}
		} else if mode == "静态" || mode == "manual" {
			mode = "static"
		} else if mode == "动态" || mode == "自动" {
			mode = "dhcp"
		}

		inList := (mac != "" && knownByMAC[mac]) || (oldIP != "" && knownByIP[oldIP])
		row := IPTemplateRow{
			RowNum:       i + 1,
			OldIP:        oldIP,
			Port:         port,
			HTTPSEnabled: httpsEnabled,
			MAC:          mac,
			SN:           sn,
			TargetMode:   mode,
			TargetIP:     newIP,
			Netmask:      mask,
			Gateway:      gw,
			DNS1:         dns1,
			DNS2:         dns2,
			InDeviceList: inList,
			Valid:        true,
		}

		if net.ParseIP(oldIP).To4() == nil {
			row.Valid = false
			row.Issue = fmt.Sprintf("原 IP 格式无效: %q", oldIP)
		} else if mode != "static" && mode != "dhcp" {
			row.Valid = false
			row.Issue = fmt.Sprintf("目标模式无效: %q（请填 static 或 dhcp）", mode)
		} else if mode == "static" {
			if newIP == "" {
				row.Valid = false
				row.Issue = "目标 IP 为空（如需跳过请删除该行，或改为 dhcp）"
			} else {
				if mask == "" {
					mask = "255.255.255.0"
					row.Netmask = mask
				}
				if gw == "" {
					if ip4 := net.ParseIP(newIP).To4(); ip4 != nil {
						if m4 := net.ParseIP(mask).To4(); m4 != nil {
							gw = net.IPv4(ip4[0]&m4[0], ip4[1]&m4[1], ip4[2]&m4[2], (ip4[3]&m4[3])|1).String()
							row.Gateway = gw
						}
					}
				}
				if err := validateStaticIPTuple(newIP, mask, gw); err != nil {
					row.Valid = false
					row.Issue = err.Error()
				} else if dns1 != "" && net.ParseIP(dns1).To4() == nil {
					row.Valid = false
					row.Issue = fmt.Sprintf("DNS1 格式无效: %q", dns1)
				} else if dns2 != "" && net.ParseIP(dns2).To4() == nil {
					row.Valid = false
					row.Issue = fmt.Sprintf("DNS2 格式无效: %q", dns2)
				} else if prevRow, dup := seenTargetIPs[newIP]; dup {
					row.Valid = false
					row.Issue = fmt.Sprintf("目标 IP %s 与第 %d 行重复", newIP, prevRow)
				} else {
					seenTargetIPs[newIP] = row.RowNum
				}
			}
		} else {
			// dhcp mode
			if dns1 != "" && net.ParseIP(dns1).To4() == nil {
				row.Valid = false
				row.Issue = fmt.Sprintf("DNS1 格式无效: %q", dns1)
			} else if dns2 != "" && net.ParseIP(dns2).To4() == nil {
				row.Valid = false
				row.Issue = fmt.Sprintf("DNS2 格式无效: %q", dns2)
			}
		}

		summary.TotalRows++
		if row.Valid {
			summary.ValidRows++
			if !row.InDeviceList {
				summary.NewDeviceRows++
			}
		} else {
			summary.InvalidRows++
		}
		summary.Rows = append(summary.Rows, row)
	}

	if summary.TotalRows == 0 {
		return nil, fmt.Errorf("CSV 模板中没有检测到有效数据行")
	}

	o.mu.Lock()
	o.ipTemplate = summary
	o.appendLogLocked("已导入批量改 IP 模板 %s: 共 %d 行 (有效 %d, 异常 %d, 待新增设备 %d)",
		fileName, summary.TotalRows, summary.ValidRows, summary.InvalidRows, summary.NewDeviceRows)
	o.mu.Unlock()
	o.notify()
	return summary, nil
}

// ClearIPTemplate removes the loaded batch-IP CSV template from memory.
func (o *Orchestrator) ClearIPTemplate() {
	o.mu.Lock()
	o.ipTemplate = nil
	o.mu.Unlock()
	o.notify()
}

type ipExecItem struct {
	key            string
	mac            string
	oldIP          string
	port           int
	httpsEnabled   bool
	useL2Multicast bool
	user           string
	pwd            string
	targetMode     string // "static" | "dhcp"
	targetIP       string
	netmask        string
	gateway        string
	dns1           string
	dns2           string
}

func canModifyDeviceIP(d *ManagedDevice) bool {
	if d == nil {
		return false
	}
	if (d.Reachable || d.SameSubnet) && !d.BFirst {
		return true
	}
	// Cross-subnet devices discovered via L2 multicast can be reconfigured via L2 encrypted multicast!
	if d.DiscoveryMode == "multicast" && d.MAC != "" && !strings.HasPrefix(d.MAC, "manual-") {
		return true
	}
	return false
}

// AllocateSequentialIPs computes n consecutive usable IPv4 addresses starting at startIP within maskStr,
// skipping network/broadcast addresses and optionally skipping hostIP/gatewayIP.
func AllocateSequentialIPs(startIP, maskStr, gatewayIP, hostIP string, count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}
	sIP := net.ParseIP(strings.TrimSpace(startIP)).To4()
	if sIP == nil {
		return nil, fmt.Errorf("起始 IP 格式无效: %q", startIP)
	}
	if !isValidIPv4Netmask(maskStr) {
		return nil, fmt.Errorf("子网掩码无效: %q", maskStr)
	}
	mIP := net.ParseIP(strings.TrimSpace(maskStr)).To4()
	gwIP := net.ParseIP(strings.TrimSpace(gatewayIP)).To4()
	if gwIP == nil {
		return nil, fmt.Errorf("网关地址格式无效: %q", gatewayIP)
	}

	startU := binary.BigEndian.Uint32(sIP)
	maskU := binary.BigEndian.Uint32(mIP)
	netAddr := startU & maskU
	bcast := netAddr | ^maskU
	gwU := binary.BigEndian.Uint32(gwIP)
	if (gwU & maskU) != netAddr {
		return nil, fmt.Errorf("网关 %s 与起始 IP %s 不在同一子网", gwIP, sIP)
	}
	var hostU uint32
	if h := net.ParseIP(strings.TrimSpace(hostIP)).To4(); h != nil {
		hostU = binary.BigEndian.Uint32(h)
	}

	out := make([]string, 0, count)
	for cur := startU; len(out) < count; cur++ {
		if cur > bcast || (cur&maskU) != netAddr {
			return nil, fmt.Errorf("子网内从 %s 起可用连续 IP 数量不足（需要 %d 个，仅找到 %d 个）", startIP, count, len(out))
		}
		if cur == netAddr || cur == bcast || cur == gwU || (hostU != 0 && cur == hostU) {
			if cur == 0xFFFFFFFF {
				break
			}
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		out = append(out, net.IPv4(b[0], b[1], b[2], b[3]).String())
		if cur == 0xFFFFFFFF {
			break
		}
	}
	if len(out) < count {
		return nil, fmt.Errorf("可用 IP 数量不足（需要 %d 个）", count)
	}
	return out, nil
}

// StartOnlineBatchIP updates selected reachable devices to either sequential static IPs or DHCP.
func (o *Orchestrator) StartOnlineBatchIP(macs []string, mode, startIP, netmask, gateway, dns1, dns2 string, autoExportResult bool) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "static" && mode != "dhcp" {
		return fmt.Errorf("不支持的 IP 模式: %s", mode)
	}

	o.mu.Lock()
	if o.ipBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改 IP 任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	iface := *o.selectedIface
	chunkSize := o.chunkSizeBytes
	concurrency := o.concurrency
	if maxAllowed := o.maxConcurrencyLocked(); concurrency > maxAllowed {
		concurrency = maxAllowed
	}
	if concurrency < MinConcurrency {
		concurrency = MinConcurrency
	}

	var selected []*ManagedDevice
	seen := make(map[string]bool)
	for _, raw := range macs {
		mac := strings.ToLower(strings.TrimSpace(raw))
		if mac == "" || seen[mac] {
			continue
		}
		seen[mac] = true
		d, ok := o.devices[mac]
		if !ok || !canModifyDeviceIP(d) {
			continue
		}
		cp := *d
		selected = append(selected, &cp)
	}
	if len(selected) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先勾选至少 1 台可达或同二层组播可见的目标设备")
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].IP != selected[j].IP {
			return selected[i].IP < selected[j].IP
		}
		return selected[i].MAC < selected[j].MAC
	})

	var assignedIPs []string
	if mode == "static" {
		if netmask == "" {
			netmask = iface.Netmask
			if netmask == "" {
				netmask = "255.255.255.0"
			}
		}
		if gateway == "" {
			gateway = iface.Gateway
		}
		var err error
		assignedIPs, err = AllocateSequentialIPs(startIP, netmask, gateway, iface.IP, len(selected))
		if err != nil {
			o.mu.Unlock()
			return err
		}
		if dns1 != "" && net.ParseIP(dns1).To4() == nil {
			o.mu.Unlock()
			return fmt.Errorf("首选 DNS 格式无效: %q", dns1)
		}
		if dns2 != "" && net.ParseIP(dns2).To4() == nil {
			o.mu.Unlock()
			return fmt.Errorf("备用 DNS 格式无效: %q", dns2)
		}
	}

	nowUnix := time.Now().Unix()
	o.ipTasks = make(map[string]*IPTask)
	items := make([]ipExecItem, 0, len(selected))
	for i, d := range selected {
		user := o.globalUser
		if user == "" {
			user = "admin"
		}
		pwd := o.globalPasswd
		if d.HasCustomPasswd {
			if d.CustomUser != "" {
				user = d.CustomUser
			}
			pwd = d.customPasswd
		}
		port := d.HTTPPort
		if d.HTTPSEnabled {
			port = d.HTTPSPort
		}
		if port <= 0 {
			if d.HTTPSEnabled {
				port = 443
			} else {
				port = 80
			}
		}
		targetIP := ""
		if mode == "static" {
			targetIP = assignedIPs[i]
		}
		items = append(items, ipExecItem{
			key:            d.MAC,
			mac:            d.MAC,
			oldIP:          d.IP,
			port:           port,
			httpsEnabled:   d.HTTPSEnabled,
			useL2Multicast: !(d.Reachable || d.SameSubnet) && d.DiscoveryMode == "multicast",
			user:           user,
			pwd:            pwd,
			targetMode:     mode,
			targetIP:       targetIP,
			netmask:        netmask,
			gateway:        gateway,
			dns1:           dns1,
			dns2:           dns2,
		})
		o.ipTasks[d.MAC] = &IPTask{
			Key:           d.MAC,
			MAC:           d.MAC,
			OldIP:         d.IP,
			TargetMode:    mode,
			TargetIP:      targetIP,
			Netmask:       netmask,
			Gateway:       gateway,
			DNS1:          dns1,
			DNS2:          dns2,
			Mode:          "online",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待修改 IP…",
			StartedAtUnix: nowUnix,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.ipBusy = true
	o.cancelIPJob = cancel
	o.appendLogLocked("在线批量改 IP 启动: 目标 %d 台, 模式=%s (并发=%d)", len(items), mode, concurrency)
	o.mu.Unlock()
	o.notify()

	go o.runIPBatch(ctx, iface, chunkSize, concurrency, items, autoExportResult)
	return nil
}

// StartTemplateBatchIP executes the loaded batch-IP CSV template.
// When autoAddMissing is true, template IPs not yet in the device list are automatically added.
func (o *Orchestrator) StartTemplateBatchIP(autoAddMissing bool, autoExportResult bool) error {
	o.mu.Lock()
	if o.ipBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改 IP 任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	if o.ipTemplate == nil || len(o.ipTemplate.Rows) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先导入填写好的 CSV 改 IP 模板")
	}
	rows := make([]IPTemplateRow, len(o.ipTemplate.Rows))
	copy(rows, o.ipTemplate.Rows)
	iface := *o.selectedIface
	chunkSize := o.chunkSizeBytes
	concurrency := o.concurrency
	if maxAllowed := o.maxConcurrencyLocked(); concurrency > maxAllowed {
		concurrency = maxAllowed
	}
	if concurrency < MinConcurrency {
		concurrency = MinConcurrency
	}
	globalUser := o.globalUser
	if globalUser == "" {
		globalUser = "admin"
	}
	globalPwd := o.globalPasswd
	o.mu.Unlock()

	nowUnix := time.Now().Unix()
	tasks := make(map[string]*IPTask)
	var items []ipExecItem

	for _, row := range rows {
		if !row.Valid {
			if row.OldIP != "" {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.OldIP)
				tasks[key] = &IPTask{
					Key:        key,
					MAC:        row.MAC,
					OldIP:      row.OldIP,
					TargetMode: row.TargetMode,
					TargetIP:   row.TargetIP,
					Netmask:    row.Netmask,
					Gateway:    row.Gateway,
					DNS1:       row.DNS1,
					DNS2:       row.DNS2,
					Mode:       "template",
					State:      "FAILED",
					Message:    "已跳过: " + row.Issue,
				}
			}
			continue
		}

		o.mu.RLock()
		var matched *ManagedDevice
		if row.MAC != "" {
			matched = o.devices[strings.ToLower(row.MAC)]
		}
		if matched == nil {
			for _, d := range o.devices {
				if d.IP == row.OldIP {
					matched = d
					break
				}
			}
		}
		var devCopy ManagedDevice
		hasMatch := matched != nil
		if hasMatch {
			devCopy = *matched
		}
		o.mu.RUnlock()

		if !hasMatch {
			if !autoAddMissing {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.OldIP)
				tasks[key] = &IPTask{
					Key:        key,
					MAC:        row.MAC,
					OldIP:      row.OldIP,
					TargetMode: row.TargetMode,
					TargetIP:   row.TargetIP,
					Netmask:    row.Netmask,
					Gateway:    row.Gateway,
					Mode:       "template",
					State:      "FAILED",
					Message:    "设备不在设备列表中（请勾选「未在设备列表中设备自动添加」或先扫描）",
				}
				continue
			}
			added, err := o.AddManualDevice(row.OldIP, row.Port, row.HTTPSEnabled)
			if err != nil {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.OldIP)
				tasks[key] = &IPTask{
					Key:        key,
					OldIP:      row.OldIP,
					TargetMode: row.TargetMode,
					TargetIP:   row.TargetIP,
					Mode:       "template",
					State:      "FAILED",
					Message:    "自动添加设备失败: " + err.Error(),
				}
				continue
			}
			devCopy = *added
		}

		key := devCopy.MAC
		if key == "" {
			key = fmt.Sprintf("row-%d-%s", row.RowNum, row.OldIP)
		}
		user := globalUser
		pwd := globalPwd
		if devCopy.HasCustomPasswd {
			if devCopy.CustomUser != "" {
				user = devCopy.CustomUser
			}
			pwd = devCopy.customPasswd
		}
		port := row.Port
		httpsEnabled := row.HTTPSEnabled
		if hasMatch {
			httpsEnabled = devCopy.HTTPSEnabled
			if httpsEnabled && devCopy.HTTPSPort > 0 {
				port = devCopy.HTTPSPort
			} else if !httpsEnabled && devCopy.HTTPPort > 0 {
				port = devCopy.HTTPPort
			}
		}

		items = append(items, ipExecItem{
			key:            key,
			mac:            devCopy.MAC,
			oldIP:          row.OldIP,
			port:           port,
			httpsEnabled:   httpsEnabled,
			useL2Multicast: hasMatch && !(devCopy.Reachable || devCopy.SameSubnet) && devCopy.DiscoveryMode == "multicast",
			user:           user,
			pwd:            pwd,
			targetMode:     row.TargetMode,
			targetIP:       row.TargetIP,
			netmask:        row.Netmask,
			gateway:        row.Gateway,
			dns1:           row.DNS1,
			dns2:           row.DNS2,
		})
		tasks[key] = &IPTask{
			Key:           key,
			MAC:           devCopy.MAC,
			OldIP:         row.OldIP,
			TargetMode:    row.TargetMode,
			TargetIP:      row.TargetIP,
			Netmask:       row.Netmask,
			Gateway:       row.Gateway,
			DNS1:          row.DNS1,
			DNS2:          row.DNS2,
			Mode:          "template",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待修改 IP…",
			StartedAtUnix: nowUnix,
		}
	}

	if len(items) == 0 {
		o.mu.Lock()
		o.ipTasks = tasks
		o.mu.Unlock()
		o.notify()
		return fmt.Errorf("模板中没有可执行的有效设备（请检查校验提示或勾选「未在设备列表中设备自动添加」）")
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	o.ipTasks = tasks
	o.ipBusy = true
	o.cancelIPJob = cancel
	o.appendLogLocked("模板批量改 IP 启动: 目标 %d 台设备 (并发=%d, 自动添加=%v, 自动导出结果=%v)",
		len(items), concurrency, autoAddMissing, autoExportResult)
	o.mu.Unlock()
	o.notify()

	go o.runIPBatch(ctx, iface, chunkSize, concurrency, items, autoExportResult)
	return nil
}

func (o *Orchestrator) runIPBatch(ctx context.Context, iface netif.InterfaceInfo, chunkSize int64, concurrency int, items []ipExecItem, autoExportResult bool) {
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var okCount, failCount int
	var cntMu sync.Mutex

	updateTask := func(key, state string, pct int, appliedIP, msg string, done bool) {
		o.mu.Lock()
		if t, ok := o.ipTasks[key]; ok {
			t.State = state
			t.ProgressPct = pct
			if appliedIP != "" {
				t.AppliedIP = appliedIP
			}
			t.Message = msg
			if done && t.StartedAtUnix > 0 {
				t.ElapsedSec = time.Now().Unix() - t.StartedAtUnix
			}
		}
		o.mu.Unlock()
		o.notify()
	}

	for _, item := range items {
		wg.Add(1)
		go func(it ipExecItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				updateTask(it.key, "FAILED", 0, "", "任务已取消", true)
				return
			}
			defer func() { <-sem }()

			appliedIP := it.targetIP
			msg := ""

			if it.useL2Multicast {
				updateTask(it.key, "RUNNING", 30, "", "跨网段设备：正在通过二层组播请求 RSA 挑战码…", false)
				o.mu.RLock()
				mPort := o.mcastPort
				o.mu.RUnlock()
				if mPort <= 0 {
					mPort = discovery.DefaultMulticastPort
				}
				updateTask(it.key, "RUNNING", 60, "", "正在通过二层组播加密下发网络配置…", false)
				mRes, err := discovery.MulticastSetIP(ctx, discovery.MulticastNetConfigRequest{
					HostIface:     iface,
					MulticastAddr: discovery.DefaultMulticastAddr,
					Port:          mPort,
					TargetMAC:     it.mac,
					Password:      it.pwd,
					Method:        it.targetMode,
					IP:            it.targetIP,
					Netmask:       it.netmask,
					Gateway:       it.gateway,
					DNS1:          it.dns1,
					DNS2:          it.dns2,
				})
				if err != nil {
					updateTask(it.key, "FAILED", 0, "", "组播改 IP 失败: "+err.Error(), true)
					o.Log("[%s] 跨网段组播改 IP 失败 (%s): %v", it.oldIP, it.mac, err)
					cntMu.Lock()
					failCount++
					cntMu.Unlock()
					return
				}
				if mRes != nil && mRes.AppliedIP != "" {
					appliedIP = mRes.AppliedIP
				}
				if it.targetMode == "static" {
					msg = fmt.Sprintf("二层组播改 IP 成功：静态 IP %s / 掩码 %s / 网关 %s", appliedIP, it.netmask, it.gateway)
				} else if appliedIP != "" {
					msg = fmt.Sprintf("二层组播切换 DHCP 成功（获取 IP: %s）", appliedIP)
				} else {
					msg = "二层组播切换 DHCP 成功（请点击刷新设备获取新 IP）"
				}
			} else {
				updateTask(it.key, "RUNNING", 15, "", "正在登录鉴权…", false)
				cli, err := client.New(iface.IP, it.oldIP, it.port, it.httpsEnabled, chunkSize)
				if err != nil {
					updateTask(it.key, "FAILED", 0, "", "创建客户端失败: "+err.Error(), true)
					cntMu.Lock()
					failCount++
					cntMu.Unlock()
					return
				}
				if err := cli.Login(ctx, it.user, it.pwd); err != nil {
					updateTask(it.key, "FAILED", 0, "", "登录失败: "+err.Error(), true)
					o.Log("[%s] 改 IP 登录失败: %v", it.oldIP, err)
					cntMu.Lock()
					failCount++
					cntMu.Unlock()
					return
				}

				if it.targetMode == "static" {
					updateTask(it.key, "RUNNING", 55, "", fmt.Sprintf("正在下发静态 IP %s…", it.targetIP), false)
				} else {
					updateTask(it.key, "RUNNING", 55, "", "正在切换为 DHCP 模式…", false)
				}

				res, err := cli.SetLanNetwork(ctx, client.LanNetworkConfig{
					Method:  it.targetMode,
					Address: it.targetIP,
					Netmask: it.netmask,
					Gateway: it.gateway,
					DNSMode: it.targetMode == "static" || (it.dns1 != "" || it.dns2 != ""),
					DNS1:    it.dns1,
					DNS2:    it.dns2,
				})
				if err != nil {
					updateTask(it.key, "FAILED", 0, "", err.Error(), true)
					o.Log("[%s] 修改 IP 失败: %v", it.oldIP, err)
					cntMu.Lock()
					failCount++
					cntMu.Unlock()
					return
				}

				if it.targetMode == "static" {
					if res.ConnectionDrop {
						// Verify briefly whether the new IP responds on TCP if in same subnet
						updateTask(it.key, "RUNNING", 85, appliedIP, fmt.Sprintf("设备已切换至 %s，正在确认连通性…", appliedIP), false)
						if netif.SameSubnet(iface.IP, iface.Netmask, appliedIP) {
							time.Sleep(1200 * time.Millisecond)
							conn, dErr := net.DialTimeout("tcp", net.JoinHostPort(appliedIP, strconv.Itoa(it.port)), 2*time.Second)
							if dErr == nil {
								conn.Close()
								msg = fmt.Sprintf("修改成功：已生效并连通新 IP %s", appliedIP)
							} else {
								msg = fmt.Sprintf("已下发新静态 IP %s（旧连接已断开，请点击刷新设备核验）", appliedIP)
							}
						} else {
							msg = fmt.Sprintf("已下发跨网段静态 IP %s（旧连接已断开）", appliedIP)
						}
					} else {
						msg = fmt.Sprintf("修改成功：静态 IP %s / 掩码 %s / 网关 %s", appliedIP, it.netmask, it.gateway)
					}
				} else {
					if res.ExpectedIP != "" {
						appliedIP = res.ExpectedIP
						msg = fmt.Sprintf("已切换为 DHCP（获取 IP: %s）", appliedIP)
					} else if res.ConnectionDrop {
						msg = "已切换为 DHCP（旧连接已断开，请刷新设备获取新 IP）"
					} else {
						msg = "已切换为 DHCP 模式"
					}
				}
			}

			// Update device table in memory with the newly assigned IP / subnet metadata
			if it.mac != "" && appliedIP != "" {
				o.mu.Lock()
				if d, ok := o.devices[strings.ToLower(it.mac)]; ok {
					d.IP = appliedIP
					if it.netmask != "" {
						d.Netmask = it.netmask
					}
					if it.gateway != "" {
						d.Gateway = it.gateway
					}
					same := netif.SameSubnet(iface.IP, iface.Netmask, appliedIP)
					d.SameSubnet = same
					d.Reachable = same
					if !same && d.State == StateDiscovered {
						d.State = StateSubnetMismatch
					} else if same && d.State == StateSubnetMismatch {
						d.State = StateDiscovered
					}
				}
				o.mu.Unlock()
			}

			updateTask(it.key, "SUCCESS", 100, appliedIP, msg, true)
			o.Log("[%s] 修改 IP 成功 -> %s (%s)", it.oldIP, it.targetMode, appliedIP)
			cntMu.Lock()
			okCount++
			cntMu.Unlock()
		}(item)
	}

	wg.Wait()

	savedFile := ""
	if autoExportResult {
		dir := o.GetIPResultDir()
		fileName := fmt.Sprintf("ip_result_%s.csv", time.Now().Format("20060102_150405"))
		dst := filepath.Join(dir, fileName)
		if err := os.WriteFile(dst, o.ExportIPResultCSV(), 0o644); err == nil {
			savedFile = dst
		}
	}

	o.mu.Lock()
	o.ipBusy = false
	o.cancelIPJob = nil
	if savedFile != "" {
		o.lastIPResult = savedFile
		o.appendLogLocked("批量改 IP 完成: 成功 %d 台, 失败 %d 台（结果已自动保存至 %s）", okCount, failCount, savedFile)
	} else {
		o.appendLogLocked("批量改 IP 完成: 成功 %d 台, 失败 %d 台", okCount, failCount)
	}
	o.mu.Unlock()
	o.notify()
}

// CancelIPBatch cancels an active batch-IP job.
func (o *Orchestrator) CancelIPBatch() {
	o.mu.Lock()
	if o.cancelIPJob != nil {
		o.cancelIPJob()
		o.appendLogLocked("用户手动中止了批量改 IP 任务")
	}
	o.mu.Unlock()
	o.notify()
}

// QuickMulticastSetIP changes a single cross-subnet (or L2-visible) device's IP immediately
// via L2 multicast RSA-encrypted challenge-response, updating the device table on success.
func (o *Orchestrator) QuickMulticastSetIP(ctx context.Context, mac, mode, targetIP, netmask, gateway, dns1, dns2, overridePwd string) (*discovery.MulticastNetConfigResult, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "static" && mode != "dhcp" {
		return nil, fmt.Errorf("无效网络模式: %s", mode)
	}

	o.mu.RLock()
	if o.selectedIface == nil {
		o.mu.RUnlock()
		return nil, fmt.Errorf("请先选择主机网卡")
	}
	iface := *o.selectedIface
	mPort := o.mcastPort
	if mPort <= 0 {
		mPort = discovery.DefaultMulticastPort
	}
	d, ok := o.devices[mac]
	if !ok {
		o.mu.RUnlock()
		return nil, fmt.Errorf("设备 %s 不在设备列表中", mac)
	}
	oldIP := d.IP
	pwd := overridePwd
	if pwd == "" {
		if d.HasCustomPasswd {
			pwd = d.customPasswd
		} else {
			pwd = o.globalPasswd
		}
	}
	o.mu.RUnlock()

	if mode == "static" {
		if netmask == "" {
			netmask = iface.Netmask
			if netmask == "" {
				netmask = "255.255.255.0"
			}
		}
		if gateway == "" {
			gateway = iface.Gateway
		}
		if err := validateStaticIPTuple(targetIP, netmask, gateway); err != nil {
			return nil, err
		}
		if dns1 != "" && net.ParseIP(dns1).To4() == nil {
			return nil, fmt.Errorf("首选 DNS 格式无效: %q", dns1)
		}
		if dns2 != "" && net.ParseIP(dns2).To4() == nil {
			return nil, fmt.Errorf("备用 DNS 格式无效: %q", dns2)
		}
	}

	o.Log("[%s] 启动二层组播加密改 IP (MAC=%s, 模式=%s, 目标=%s)...", oldIP, mac, mode, targetIP)
	res, err := discovery.MulticastSetIP(ctx, discovery.MulticastNetConfigRequest{
		HostIface:     iface,
		MulticastAddr: discovery.DefaultMulticastAddr,
		Port:          mPort,
		TargetMAC:     mac,
		Password:      pwd,
		Method:        mode,
		IP:            targetIP,
		Netmask:       netmask,
		Gateway:       gateway,
		DNS1:          dns1,
		DNS2:          dns2,
	})
	if err != nil {
		o.Log("[%s] 二层组播改 IP 失败: %v", oldIP, err)
		return res, err
	}

	applied := targetIP
	if res != nil && res.AppliedIP != "" {
		applied = res.AppliedIP
	}
	if applied != "" {
		o.mu.Lock()
		if dev, exists := o.devices[mac]; exists {
			dev.IP = applied
			if netmask != "" {
				dev.Netmask = netmask
			}
			if gateway != "" {
				dev.Gateway = gateway
			}
			same := netif.SameSubnet(iface.IP, iface.Netmask, applied)
			dev.SameSubnet = same
			dev.Reachable = same
			if same && dev.State == StateSubnetMismatch {
				dev.State = StateDiscovered
			} else if !same && dev.State == StateDiscovered {
				dev.State = StateSubnetMismatch
			}
		}
		o.appendLogLocked("[%s] 二层组播改 IP 成功 -> %s (MAC=%s)", oldIP, applied, mac)
		o.mu.Unlock()
		o.notify()
	} else {
		o.Log("[%s] 二层组播切换 DHCP 成功 (MAC=%s，请刷新设备查看新 IP)", oldIP, mac)
	}
	return res, nil
}

// ExportIPResultCSV exports per-device batch-IP execution results as UTF-8 BOM CSV.
func (o *Orchestrator) ExportIPResultCSV() []byte {
	snap := o.Snapshot()
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"MAC", "原IP地址", "目标模式", "目标IP地址", "子网掩码", "网关", "生效IP", "方式", "状态", "用时(秒)", "结果详情"})
	for _, t := range snap.IPTasks {
		_ = w.Write([]string{
			t.MAC,
			t.OldIP,
			t.TargetMode,
			t.TargetIP,
			t.Netmask,
			t.Gateway,
			t.AppliedIP,
			t.Mode,
			t.State,
			strconv.FormatInt(t.ElapsedSec, 10),
			t.Message,
		})
	}
	w.Flush()
	return buf.Bytes()
}

// ---------------- Available IP Probe Tool ----------------

// StartIPProbe launches a background IP availability scan across [startIP, endIP].
func (o *Orchestrator) StartIPProbe(ifaceKey, startIP, endIP string) error {
	var iface *netif.InterfaceInfo
	if strings.TrimSpace(ifaceKey) != "" {
		info, err := netif.FindByIPOrName(ifaceKey)
		if err != nil {
			return fmt.Errorf("未找到指定网卡: %w", err)
		}
		iface = info
	} else {
		o.mu.RLock()
		if o.selectedIface != nil {
			cp := *o.selectedIface
			iface = &cp
		}
		o.mu.RUnlock()
	}
	if iface == nil {
		return fmt.Errorf("请先选择主机网卡")
	}
	if _, err := ipprobe.ParseRange(startIP, endIP, ipprobe.MaxProbeHosts); err != nil {
		return err
	}

	o.mu.Lock()
	if o.cancelIPProbe != nil {
		o.cancelIPProbe()
		o.cancelIPProbe = nil
	}
	knownBusy := make(map[string]string, len(o.devices))
	for _, d := range o.devices {
		if d.IP != "" {
			knownBusy[d.IP] = "reCamera"
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.cancelIPProbe = cancel
	o.appendLogLocked("可用 IP 检测启动: 网卡 %s (%s), 区间 %s ~ %s", iface.Name, iface.IP, startIP, endIP)
	o.mu.Unlock()

	opts := ipprobe.Options{
		IfaceKey:  iface.IP,
		HostIP:    iface.IP,
		Gateway:   iface.Gateway,
		Netmask:   iface.Netmask,
		StartIP:   startIP,
		EndIP:     endIP,
		KnownBusy: knownBusy,
		SameSubnet: func(targetIP string) bool {
			return netif.SameSubnet(iface.IP, iface.Netmask, targetIP)
		},
	}

	go func() {
		defer func() {
			o.mu.Lock()
			if o.cancelIPProbe != nil {
				o.cancelIPProbe = nil
			}
			o.mu.Unlock()
		}()
		finalSnap, err := ipprobe.Scan(ctx, opts, func(snap ipprobe.ProgressSnapshot) {
			cp := snap
			o.mu.Lock()
			o.ipProbe = &cp
			o.mu.Unlock()
			o.notify()
		})
		if err == nil && finalSnap != nil {
			o.Log("可用 IP 检测完成: 共 %d 个，空闲 %d 个，已占用 %d 个",
				finalSnap.Total, finalSnap.FreeCount, finalSnap.OccupiedCount)
		}
	}()
	return nil
}

// CancelIPProbe stops an active IP availability scan.
func (o *Orchestrator) CancelIPProbe() {
	o.mu.Lock()
	if o.cancelIPProbe != nil {
		o.cancelIPProbe()
		o.cancelIPProbe = nil
	}
	if o.ipProbe != nil {
		o.ipProbe.Active = false
	}
	o.mu.Unlock()
	o.notify()
}

// ResetIPProbe cancels any active scan and clears the probe grid state.
func (o *Orchestrator) ResetIPProbe() {
	o.mu.Lock()
	if o.cancelIPProbe != nil {
		o.cancelIPProbe()
		o.cancelIPProbe = nil
	}
	o.ipProbe = nil
	o.mu.Unlock()
	o.notify()
}

// ExportIPProbeCSV exports the latest IP availability scan result as UTF-8 BOM CSV.
func (o *Orchestrator) ExportIPProbeCSV() []byte {
	snap := o.Snapshot()
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"IP地址", "状态", "说明"})
	if snap.IPProbe != nil {
		for _, item := range snap.IPProbe.Items {
			st := "待检测"
			if item.Status == "free" {
				st = "空闲"
			} else if item.Status == "occupied" {
				st = "占用"
			}
			_ = w.Write([]string{item.IP, st, item.Reason})
		}
	}
	w.Flush()
	return buf.Bytes()
}
