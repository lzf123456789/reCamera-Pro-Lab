package orchestrator

import (
	"bytes"
	"context"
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
	"recamera-ota-engine/internal/netif"
)

const DefaultDeviceName = "reCamera Pro"

// ExportNameTemplateCSV generates a UTF-8 BOM CSV template (Excel-friendly on Windows)
// either pre-filled with selected/discovered devices or as an empty template with example rows.
func (o *Orchestrator) ExportNameTemplateCSV(macs []string, emptyTemplate bool) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"IP地址", "端口", "MAC", "SN", "当前名称", "新名称"})

	if emptyTemplate {
		_ = w.Write([]string{"192.168.8.101", "443", "", "", DefaultDeviceName, "A栋-东门-01"})
		_ = w.Write([]string{"192.168.8.102", "443", "", "", DefaultDeviceName, "A栋-西门-02"})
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
		curName := strings.TrimSpace(d.DeviceName)
		if curName == "" {
			curName = DefaultDeviceName
		}
		_ = w.Write([]string{
			d.IP,
			strconv.Itoa(port),
			macOut,
			d.SN,
			curName,
			"", // user fills target device name
		})
	}
	w.Flush()
	return buf.Bytes()
}

// LoadNameTemplateCSV parses and validates a batch-rename CSV template.
func (o *Orchestrator) LoadNameTemplateCSV(fileName string, raw []byte) (*NameTemplateSummary, error) {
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

	colIP, colPort, colMAC, colSN, colOld, colNew := -1, -1, -1, -1, -1, -1
	startRow := 0
	for idx, h := range records[0] {
		key := strings.ToLower(strings.TrimSpace(h))
		switch {
		case key == "ip地址" || key == "ip" || key == "设备ip" || key == "device_ip":
			colIP = idx
		case strings.Contains(key, "端口") || key == "port":
			colPort = idx
		case key == "mac" || key == "mac地址":
			colMAC = idx
		case key == "sn" || key == "序列号":
			colSN = idx
		case strings.Contains(key, "当前名称") || strings.Contains(key, "原名称") || key == "old_name":
			colOld = idx
		case strings.Contains(key, "新名称") || strings.Contains(key, "目标名称") || key == "new_name" || key == "name" || key == "device_name":
			colNew = idx
		}
	}
	if colIP >= 0 || colNew >= 0 {
		startRow = 1
	} else {
		colIP, colPort, colMAC, colSN, colOld, colNew = 0, 1, 2, 3, 4, 5
	}
	if colIP < 0 || colNew < 0 {
		return nil, fmt.Errorf("模板缺少必要列：至少需包含「IP地址」和「新名称」列")
	}

	getCol := func(rec []string, idx int) string {
		if idx < 0 || idx >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[idx])
	}

	o.mu.RLock()
	knownByMAC := make(map[string]*ManagedDevice, len(o.devices))
	knownByIP := make(map[string]*ManagedDevice, len(o.devices))
	for mac, d := range o.devices {
		knownByMAC[strings.ToLower(mac)] = d
		if d.IP != "" {
			knownByIP[d.IP] = d
		}
	}
	o.mu.RUnlock()

	summary := &NameTemplateSummary{FileName: fileName}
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

		ipStr := getCol(rec, colIP)
		portStr := getCol(rec, colPort)
		macStr := strings.ToLower(getCol(rec, colMAC))
		snStr := getCol(rec, colSN)
		oldName := getCol(rec, colOld)
		newName := getCol(rec, colNew)

		port := 443
		httpsEnabled := true
		if portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
				port = p
				if p == 80 {
					httpsEnabled = false
				}
			}
		}

		var matched *ManagedDevice
		if macStr != "" {
			matched = knownByMAC[macStr]
		}
		if matched == nil && ipStr != "" {
			matched = knownByIP[ipStr]
		}
		inList := matched != nil
		if oldName == "" {
			if matched != nil && matched.DeviceName != "" {
				oldName = matched.DeviceName
			} else {
				oldName = DefaultDeviceName
			}
		}

		row := NameTemplateRow{
			RowNum:       i + 1,
			IP:           ipStr,
			Port:         port,
			HTTPSEnabled: httpsEnabled,
			MAC:          macStr,
			SN:           snStr,
			OldName:      oldName,
			NewName:      newName,
			InDeviceList: inList,
			Valid:        true,
		}

		if net.ParseIP(ipStr).To4() == nil {
			row.Valid = false
			row.Issue = fmt.Sprintf("IP 地址格式无效: %q", ipStr)
		} else if trimmed, vErr := client.ValidateDeviceName(newName); vErr != nil {
			row.Valid = false
			row.Issue = vErr.Error()
		} else {
			row.NewName = trimmed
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
	o.nameTemplate = summary
	o.appendLogLocked("已导入批量改名模板 %s: 共 %d 行 (有效 %d, 异常 %d, 待新增设备 %d)",
		fileName, summary.TotalRows, summary.ValidRows, summary.InvalidRows, summary.NewDeviceRows)
	o.mu.Unlock()
	o.notify()
	return summary, nil
}

// ClearNameTemplate clears the loaded batch-rename CSV template from memory.
func (o *Orchestrator) ClearNameTemplate() {
	o.mu.Lock()
	o.nameTemplate = nil
	o.mu.Unlock()
	o.notify()
}

// GenerateSequentialNames builds n names with prefix + zero-padded sequential numbers.
func GenerateSequentialNames(prefix string, startNum, padWidth, count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}
	if startNum < 0 {
		startNum = 1
	}
	if padWidth < 1 {
		padWidth = 1
	}
	if padWidth > 6 {
		padWidth = 6
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		numStr := fmt.Sprintf("%0*d", padWidth, startNum+i)
		candidate := prefix + numStr
		trimmed, err := client.ValidateDeviceName(candidate)
		if err != nil {
			return nil, err
		}
		out = append(out, trimmed)
	}
	return out, nil
}

type nameExecItem struct {
	key          string
	mac          string
	ip           string
	port         int
	httpsEnabled bool
	user         string
	pwd          string
	oldName      string
	newName      string
}

// StartOnlineBatchRename renames selected reachable activated devices either to a fixed name
// or to prefix + sequential numbers (e.g. "东门-01", "东门-02", ...).
func (o *Orchestrator) StartOnlineBatchRename(macs []string, mode, fixedName, prefix string, startNum, padWidth int, syncOSD, autoExportResult bool) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "fixed" && mode != "sequence" {
		return fmt.Errorf("不支持的命名模式: %s", mode)
	}

	o.mu.Lock()
	if o.nameBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改名任务正在执行中")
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
		if !ok || !(d.Reachable || d.SameSubnet) || d.BFirst {
			continue
		}
		cp := *d
		selected = append(selected, &cp)
	}
	if len(selected) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先勾选至少 1 台可达且已激活的目标设备")
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].IP != selected[j].IP {
			return selected[i].IP < selected[j].IP
		}
		return selected[i].MAC < selected[j].MAC
	})

	var targetNames []string
	if mode == "fixed" {
		trimmed, err := client.ValidateDeviceName(fixedName)
		if err != nil {
			o.mu.Unlock()
			return err
		}
		targetNames = make([]string, len(selected))
		for i := range targetNames {
			targetNames[i] = trimmed
		}
	} else {
		var err error
		targetNames, err = GenerateSequentialNames(prefix, startNum, padWidth, len(selected))
		if err != nil {
			o.mu.Unlock()
			return err
		}
	}

	nowUnix := time.Now().Unix()
	o.nameTasks = make(map[string]*NameTask)
	items := make([]nameExecItem, 0, len(selected))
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
		oldName := strings.TrimSpace(d.DeviceName)
		if oldName == "" {
			oldName = DefaultDeviceName
		}
		items = append(items, nameExecItem{
			key:          d.MAC,
			mac:          d.MAC,
			ip:           d.IP,
			port:         port,
			httpsEnabled: d.HTTPSEnabled,
			user:         user,
			pwd:          pwd,
			oldName:      oldName,
			newName:      targetNames[i],
		})
		o.nameTasks[d.MAC] = &NameTask{
			Key:           d.MAC,
			MAC:           d.MAC,
			IP:            d.IP,
			OldName:       oldName,
			NewName:       targetNames[i],
			SyncOSD:       syncOSD,
			Mode:          "online",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待修改名称…",
			StartedAtUnix: nowUnix,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.nameBusy = true
	o.cancelNameJob = cancel
	o.appendLogLocked("在线批量改名启动: 目标 %d 台, 模式=%s, 同步OSD=%v (并发=%d)",
		len(items), mode, syncOSD, concurrency)
	o.mu.Unlock()
	o.notify()

	go o.runNameBatch(ctx, iface, chunkSize, concurrency, items, syncOSD, autoExportResult)
	return nil
}

// StartTemplateBatchRename executes the loaded batch-rename CSV template.
func (o *Orchestrator) StartTemplateBatchRename(autoAddMissing, syncOSD, autoExportResult bool) error {
	o.mu.Lock()
	if o.nameBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改名任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	if o.nameTemplate == nil || len(o.nameTemplate.Rows) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先导入填写好的 CSV 改名模板")
	}
	rows := make([]NameTemplateRow, len(o.nameTemplate.Rows))
	copy(rows, o.nameTemplate.Rows)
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
	tasks := make(map[string]*NameTask)
	var items []nameExecItem

	for _, row := range rows {
		if !row.Valid {
			if row.IP != "" {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
				tasks[key] = &NameTask{
					Key:     key,
					MAC:     row.MAC,
					IP:      row.IP,
					OldName: row.OldName,
					NewName: row.NewName,
					SyncOSD: syncOSD,
					Mode:    "template",
					State:   "FAILED",
					Message: "已跳过: " + row.Issue,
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
				if d.IP == row.IP {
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
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
				tasks[key] = &NameTask{
					Key:     key,
					MAC:     row.MAC,
					IP:      row.IP,
					OldName: row.OldName,
					NewName: row.NewName,
					SyncOSD: syncOSD,
					Mode:    "template",
					State:   "FAILED",
					Message: "设备不在设备列表中（请勾选「未在设备列表中设备自动添加」或先扫描）",
				}
				continue
			}
			added, err := o.AddManualDevice(row.IP, row.Port, row.HTTPSEnabled)
			if err != nil {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
				tasks[key] = &NameTask{
					Key:     key,
					IP:      row.IP,
					OldName: row.OldName,
					NewName: row.NewName,
					SyncOSD: syncOSD,
					Mode:    "template",
					State:   "FAILED",
					Message: "自动添加设备失败: " + err.Error(),
				}
				continue
			}
			devCopy = *added
		}

		key := devCopy.MAC
		if key == "" {
			key = fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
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
		oldName := row.OldName
		if devCopy.DeviceName != "" {
			oldName = devCopy.DeviceName
		}

		items = append(items, nameExecItem{
			key:          key,
			mac:          devCopy.MAC,
			ip:           row.IP,
			port:         port,
			httpsEnabled: httpsEnabled,
			user:         user,
			pwd:          pwd,
			oldName:      oldName,
			newName:      row.NewName,
		})
		tasks[key] = &NameTask{
			Key:           key,
			MAC:           devCopy.MAC,
			IP:            row.IP,
			OldName:       oldName,
			NewName:       row.NewName,
			SyncOSD:       syncOSD,
			Mode:          "template",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待修改名称…",
			StartedAtUnix: nowUnix,
		}
	}

	if len(items) == 0 {
		o.mu.Lock()
		o.nameTasks = tasks
		o.mu.Unlock()
		o.notify()
		return fmt.Errorf("模板中没有可执行的有效设备（请检查校验提示或勾选「未在设备列表中设备自动添加」）")
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	o.nameTasks = tasks
	o.nameBusy = true
	o.cancelNameJob = cancel
	o.appendLogLocked("模板批量改名启动: 目标 %d 台设备 (并发=%d, 自动添加=%v, 同步OSD=%v)",
		len(items), concurrency, autoAddMissing, syncOSD)
	o.mu.Unlock()
	o.notify()

	go o.runNameBatch(ctx, iface, chunkSize, concurrency, items, syncOSD, autoExportResult)
	return nil
}

func (o *Orchestrator) runNameBatch(ctx context.Context, iface netif.InterfaceInfo, chunkSize int64, concurrency int, items []nameExecItem, syncOSD, autoExportResult bool) {
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var okCount, failCount int
	var cntMu sync.Mutex

	updateTask := func(key, state string, pct int, msg string, done bool) {
		o.mu.Lock()
		if t, ok := o.nameTasks[key]; ok {
			t.State = state
			t.ProgressPct = pct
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
		go func(it nameExecItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				updateTask(it.key, "FAILED", 0, "任务已取消", true)
				return
			}
			defer func() { <-sem }()

			updateTask(it.key, "RUNNING", 15, "正在登录鉴权…", false)
			cli, err := client.New(iface.IP, it.ip, it.port, it.httpsEnabled, chunkSize)
			if err != nil {
				updateTask(it.key, "FAILED", 0, "创建客户端失败: "+err.Error(), true)
				cntMu.Lock()
				failCount++
				cntMu.Unlock()
				return
			}
			if err := cli.Login(ctx, it.user, it.pwd); err != nil {
				updateTask(it.key, "FAILED", 0, "登录失败: "+err.Error(), true)
				o.Log("[%s] 改名登录失败: %v", it.ip, err)
				cntMu.Lock()
				failCount++
				cntMu.Unlock()
				return
			}

			updateTask(it.key, "RUNNING", 55, fmt.Sprintf("正在更新设备名称为「%s」…", it.newName), false)
			savedName, err := cli.SetDeviceName(ctx, it.newName)
			if err != nil {
				updateTask(it.key, "FAILED", 0, err.Error(), true)
				o.Log("[%s] 修改设备名称失败: %v", it.ip, err)
				cntMu.Lock()
				failCount++
				cntMu.Unlock()
				return
			}

			// Update device list cache immediately
			if it.mac != "" {
				o.mu.Lock()
				if d, ok := o.devices[strings.ToLower(it.mac)]; ok {
					d.DeviceName = savedName
				}
				o.mu.Unlock()
			}

			msg := fmt.Sprintf("修改成功：已更新为「%s」", savedName)
			if syncOSD {
				updateTask(it.key, "RUNNING", 80, "正在同步更新画面 OSD 通道名…", false)
				if osdErr := cli.SetOSDChannelName(ctx, savedName); osdErr != nil {
					msg = fmt.Sprintf("设备名已更新为「%s」（同步 OSD 通道名失败: %v）", savedName, osdErr)
				} else {
					msg = fmt.Sprintf("修改成功：设备名与 OSD 通道名均已更新为「%s」", savedName)
				}
			}

			updateTask(it.key, "SUCCESS", 100, msg, true)
			o.Log("[%s] 修改设备名称成功 -> %s (syncOSD=%v)", it.ip, savedName, syncOSD)
			cntMu.Lock()
			okCount++
			cntMu.Unlock()
		}(item)
	}

	wg.Wait()

	savedFile := ""
	if autoExportResult {
		dir := o.GetIPResultDir()
		fileName := fmt.Sprintf("name_result_%s.csv", time.Now().Format("20060102_150405"))
		dst := filepath.Join(dir, fileName)
		if err := os.WriteFile(dst, o.ExportNameResultCSV(), 0o644); err == nil {
			savedFile = dst
		}
	}

	o.mu.Lock()
	o.nameBusy = false
	o.cancelNameJob = nil
	if savedFile != "" {
		o.lastNameResult = savedFile
		o.appendLogLocked("批量改名完成: 成功 %d 台, 失败 %d 台（结果已自动保存至 %s）", okCount, failCount, savedFile)
	} else {
		o.appendLogLocked("批量改名完成: 成功 %d 台, 失败 %d 台", okCount, failCount)
	}
	o.mu.Unlock()
	o.notify()
}

// CancelNameBatch aborts an active batch-rename task.
func (o *Orchestrator) CancelNameBatch() {
	o.mu.Lock()
	if o.cancelNameJob != nil {
		o.cancelNameJob()
		o.appendLogLocked("用户手动中止了批量改名任务")
	}
	o.mu.Unlock()
	o.notify()
}

// ExportNameResultCSV exports per-device rename results as UTF-8 BOM CSV.
func (o *Orchestrator) ExportNameResultCSV() []byte {
	snap := o.Snapshot()
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"MAC", "IP地址", "原名称", "新名称", "方式", "状态", "用时(秒)", "结果详情"})
	for _, t := range snap.NameTasks {
		_ = w.Write([]string{
			t.MAC,
			t.IP,
			t.OldName,
			t.NewName,
			t.Mode,
			t.State,
			strconv.FormatInt(t.ElapsedSec, 10),
			t.Message,
		})
	}
	w.Flush()
	return buf.Bytes()
}
