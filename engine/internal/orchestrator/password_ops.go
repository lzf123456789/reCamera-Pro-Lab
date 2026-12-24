package orchestrator

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"recamera-ota-engine/internal/client"
)

// ExportPasswordTemplateCSV builds a UTF-8 BOM CSV template (Excel-friendly on Windows)
// either pre-filled with selected/discovered devices or as an empty template with one example row.
// Never exports cached plaintext passwords.
func (o *Orchestrator) ExportPasswordTemplateCSV(macs []string, emptyTemplate bool) []byte {
	var buf bytes.Buffer
	// UTF-8 BOM so Microsoft Excel opens Chinese headers without garbled text
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"IP地址", "端口", "MAC", "SN", "用户名", "原密码", "新密码"})

	if emptyTemplate {
		_ = w.Write([]string{"192.168.8.101", "443", "", "", "admin", "Old@1234", "New@5678"})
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
	defaultUser := o.globalUser
	if defaultUser == "" {
		defaultUser = "admin"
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
		user := defaultUser
		if d.CustomUser != "" {
			user = d.CustomUser
		}
		macOut := d.MAC
		if strings.HasPrefix(macOut, "manual-") {
			macOut = ""
		}
		_ = w.Write([]string{
			d.IP,
			strconv.Itoa(port),
			macOut,
			d.SN,
			user,
			"", // leave old password empty for user to fill (or blank to use cached credentials)
			"", // leave new password empty for user to fill
		})
	}
	w.Flush()
	return buf.Bytes()
}

// LoadPasswordTemplateCSV parses an uploaded/selected CSV template, validates each row,
// checks which devices are already in the device list, and stores the parsed template in memory.
func (o *Orchestrator) LoadPasswordTemplateCSV(fileName string, raw []byte) (*PasswordTemplateSummary, error) {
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

	// Detect column indices from header row (supports Chinese & English headers)
	colIP, colPort, colProto, colMAC, colSN, colUser, colOld, colNew := -1, -1, -1, -1, -1, -1, -1, -1
	startRow := 0
	header := records[0]
	for idx, h := range header {
		key := strings.ToLower(strings.TrimSpace(h))
		switch {
		case key == "ip" || strings.Contains(key, "ip地址") || key == "device_ip" || key == "address":
			colIP = idx
		case key == "port" || strings.Contains(key, "端口"):
			colPort = idx
		case strings.Contains(key, "协议") || key == "protocol" || key == "https" || key == "scheme":
			colProto = idx
		case key == "mac" || strings.Contains(key, "mac地址"):
			colMAC = idx
		case key == "sn" || strings.Contains(key, "序列号"):
			colSN = idx
		case key == "username" || key == "user" || strings.Contains(key, "用户名") || strings.Contains(key, "账号"):
			colUser = idx
		case strings.Contains(key, "原密码") || strings.Contains(key, "旧密码") || key == "old_password" || key == "oldpassword" || key == "old":
			colOld = idx
		case strings.Contains(key, "新密码") || key == "new_password" || key == "newpassword" || key == "new":
			colNew = idx
		}
	}
	if colIP >= 0 || colNew >= 0 {
		startRow = 1
	} else {
		// Positional fallback matching default template order
		colIP, colPort, colMAC, colSN, colUser, colOld, colNew = 0, 1, 2, 3, 4, 5, 6
	}
	if colIP < 0 || colNew < 0 {
		return nil, fmt.Errorf("模板缺少必要列：至少需包含「IP地址」和「新密码」列")
	}

	getCol := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	o.mu.RLock()
	byMAC := make(map[string]*ManagedDevice, len(o.devices))
	byIP := make(map[string]*ManagedDevice, len(o.devices))
	for mac, d := range o.devices {
		byMAC[mac] = d
		byIP[d.IP] = d
	}
	hasGlobalPwd := o.globalPasswd != ""
	o.mu.RUnlock()

	summary := &PasswordTemplateSummary{
		FileName: fileName,
	}

	for i := startRow; i < len(records); i++ {
		rec := records[i]
		// Skip empty or comment lines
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
		firstCell := strings.TrimSpace(rec[0])
		if strings.HasPrefix(firstCell, "#") {
			continue
		}

		ipStr := getCol(rec, colIP)
		macStr := strings.ToLower(getCol(rec, colMAC))
		snStr := getCol(rec, colSN)
		userStr := getCol(rec, colUser)
		if userStr == "" {
			userStr = "admin"
		}
		oldPwd := getCol(rec, colOld)
		newPwd := getCol(rec, colNew)

		protoStr := strings.ToLower(getCol(rec, colProto))
		portStr := getCol(rec, colPort)
		httpsEnabled := true
		if protoStr == "http" || protoStr == "false" || protoStr == "0" {
			httpsEnabled = false
		}
		port := 443
		if !httpsEnabled {
			port = 80
		}
		if portStr != "" {
			if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
				port = p
				if protoStr == "" {
					httpsEnabled = (port != 80)
				}
			}
		}

		var matchedDev *ManagedDevice
		if macStr != "" {
			matchedDev = byMAC[macStr]
		}
		if matchedDev == nil && ipStr != "" {
			matchedDev = byIP[ipStr]
		}
		if matchedDev != nil {
			if macStr == "" {
				macStr = matchedDev.MAC
			}
			if ipStr == "" {
				ipStr = matchedDev.IP
			}
			if snStr == "" {
				snStr = matchedDev.SN
			}
			if protoStr == "" && portStr == "" {
				httpsEnabled = matchedDev.HTTPSEnabled
				if httpsEnabled {
					port = matchedDev.HTTPSPort
				} else {
					port = matchedDev.HTTPPort
				}
			}
		}

		row := PasswordTemplateRow{
			RowNum:       i + 1,
			IP:           ipStr,
			Port:         port,
			HTTPSEnabled: httpsEnabled,
			MAC:          macStr,
			SN:           snStr,
			Username:     userStr,
			oldPassword:  oldPwd,
			newPassword:  newPwd,
			HasOldPwd:    oldPwd != "",
			HasNewPwd:    newPwd != "",
			InDeviceList: matchedDev != nil,
			Valid:        true,
		}

		if net.ParseIP(ipStr).To4() == nil {
			row.Valid = false
			row.Issue = fmt.Sprintf("无效的 IPv4 地址: %q", ipStr)
		} else if newPwd == "" {
			row.Valid = false
			row.Issue = "新密码为空（将跳过）"
		} else if verr := client.ValidatePasswordPolicy(newPwd); verr != nil {
			row.Valid = false
			row.Issue = verr.Error()
		} else if oldPwd == "" {
			if matchedDev != nil && matchedDev.BFirst {
				row.Issue = "未激活设备，将用出厂默认密码激活"
			} else if (matchedDev != nil && matchedDev.HasCustomPasswd) || hasGlobalPwd {
				row.Issue = "原密码留空，将使用软件当前缓存凭证"
			} else {
				row.Valid = false
				row.Issue = "未填写原密码且未配置默认凭证"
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
		return nil, fmt.Errorf("CSV 模板中没有有效数据行")
	}

	o.mu.Lock()
	o.pwdTemplate = summary
	o.appendLogLocked("已导入改密模板 %s: 共 %d 行 (有效 %d, 异常/跳过 %d, 需自动添加 %d)",
		fileName, summary.TotalRows, summary.ValidRows, summary.InvalidRows, summary.NewDeviceRows)
	cp := *summary
	cp.Rows = make([]PasswordTemplateRow, len(summary.Rows))
	copy(cp.Rows, summary.Rows)
	o.mu.Unlock()
	o.notify()
	return &cp, nil
}

func (o *Orchestrator) ClearPasswordTemplate() {
	o.mu.Lock()
	o.pwdTemplate = nil
	o.mu.Unlock()
	o.notify()
}

type pwdExecItem struct {
	key          string
	mac          string
	ip           string
	port         int
	httpsEnabled bool
	bFirst       bool
	user         string
	oldPwd       string
	newPwd       string
}

// StartOnlineBatchPassword changes the admin password on all selected devices to newPassword.
// If overrideOldPwd is empty, each device uses its per-device credential or the global default password.
func (o *Orchestrator) StartOnlineBatchPassword(macs []string, overrideOldPwd, newPassword string, updateGlobalDefault bool) error {
	if err := client.ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}

	o.mu.Lock()
	if o.pwdBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改密任务正在执行中")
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

	nowUnix := time.Now().Unix()
	o.pwdTasks = make(map[string]*PasswordTask)
	var items []pwdExecItem

	for _, raw := range macs {
		mac := strings.ToLower(strings.TrimSpace(raw))
		d, ok := o.devices[mac]
		if !ok || !(d.Reachable || d.SameSubnet) {
			continue
		}
		user := o.globalUser
		if d.CustomUser != "" {
			user = d.CustomUser
		}
		if user == "" {
			user = "admin"
		}
		oldPwd := overrideOldPwd
		if oldPwd == "" {
			if d.HasCustomPasswd {
				oldPwd = d.customPasswd
			} else {
				oldPwd = o.globalPasswd
			}
		}
		port := d.HTTPPort
		if d.HTTPSEnabled {
			port = d.HTTPSPort
		}
		if !d.BFirst && oldPwd == "" {
			o.pwdTasks[mac] = &PasswordTask{
				Key:         mac,
				MAC:         d.MAC,
				IP:          d.IP,
				Username:    user,
				Mode:        "online",
				State:       "FAILED",
				ProgressPct: 0,
				Message:     "未提供原密码（请填写原密码或先设置默认/独立凭证）",
			}
			continue
		}
		items = append(items, pwdExecItem{
			key:          mac,
			mac:          d.MAC,
			ip:           d.IP,
			port:         port,
			httpsEnabled: d.HTTPSEnabled,
			bFirst:       d.BFirst,
			user:         user,
			oldPwd:       oldPwd,
			newPwd:       newPassword,
		})
		o.pwdTasks[mac] = &PasswordTask{
			Key:           mac,
			MAC:           d.MAC,
			IP:            d.IP,
			Username:      user,
			Mode:          "online",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待修改密码…",
			StartedAtUnix: nowUnix,
		}
	}

	if len(items) == 0 {
		o.mu.Unlock()
		o.notify()
		return fmt.Errorf("没有可执行改密的目标设备（请勾选可达设备并确认已提供原密码）")
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.pwdBusy = true
	o.cancelPwdJob = cancel
	o.appendLogLocked("在线批量改密启动: 目标 %d 台设备 (并发=%d)", len(items), concurrency)
	o.mu.Unlock()
	o.notify()

	go o.runPasswordBatch(ctx, iface.IP, chunkSize, concurrency, items, "online", updateGlobalDefault, newPassword)
	return nil
}

// StartTemplateBatchPassword executes the currently loaded CSV password template.
// When autoAddMissing is true, template IPs not yet in the device list are automatically added.
func (o *Orchestrator) StartTemplateBatchPassword(autoAddMissing bool) error {
	o.mu.Lock()
	if o.pwdBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量改密任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	if o.pwdTemplate == nil || len(o.pwdTemplate.Rows) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先导入填写好的 CSV 改密模板")
	}
	rows := make([]PasswordTemplateRow, len(o.pwdTemplate.Rows))
	copy(rows, o.pwdTemplate.Rows)
	iface := *o.selectedIface
	chunkSize := o.chunkSizeBytes
	concurrency := o.concurrency
	if maxAllowed := o.maxConcurrencyLocked(); concurrency > maxAllowed {
		concurrency = maxAllowed
	}
	if concurrency < MinConcurrency {
		concurrency = MinConcurrency
	}
	globalPwd := o.globalPasswd
	o.mu.Unlock()

	nowUnix := time.Now().Unix()
	tasks := make(map[string]*PasswordTask)
	var items []pwdExecItem

	for _, row := range rows {
		if !row.Valid {
			if row.IP != "" {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
				tasks[key] = &PasswordTask{
					Key:      key,
					MAC:      row.MAC,
					IP:       row.IP,
					Username: row.Username,
					Mode:     "template",
					State:    "FAILED",
					Message:  "已跳过: " + row.Issue,
				}
			}
			continue
		}

		// Find matching device in o.devices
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
				tasks[key] = &PasswordTask{
					Key:      key,
					MAC:      row.MAC,
					IP:       row.IP,
					Username: row.Username,
					Mode:     "template",
					State:    "FAILED",
					Message:  "设备不在设备列表中（请勾选「未在设备列表中设备自动添加」或先扫描）",
				}
				continue
			}
			added, err := o.AddManualDevice(row.IP, row.Port, row.HTTPSEnabled)
			if err != nil {
				key := fmt.Sprintf("row-%d-%s", row.RowNum, row.IP)
				tasks[key] = &PasswordTask{
					Key:      key,
					IP:       row.IP,
					Username: row.Username,
					Mode:     "template",
					State:    "FAILED",
					Message:  "自动添加设备失败: " + err.Error(),
				}
				continue
			}
			devCopy = *added
		}

		oldPwd := row.oldPassword
		if oldPwd == "" {
			if devCopy.HasCustomPasswd {
				o.mu.RLock()
				if cur, ok := o.devices[devCopy.MAC]; ok {
					oldPwd = cur.customPasswd
				}
				o.mu.RUnlock()
			} else {
				oldPwd = globalPwd
			}
		}
		if !devCopy.BFirst && oldPwd == "" {
			tasks[devCopy.MAC] = &PasswordTask{
				Key:      devCopy.MAC,
				MAC:      devCopy.MAC,
				IP:       devCopy.IP,
				Username: row.Username,
				Mode:     "template",
				State:    "FAILED",
				Message:  "原密码为空且软件无缓存凭证",
			}
			continue
		}

		port := row.Port
		httpsEnabled := row.HTTPSEnabled
		if hasMatch && port <= 0 {
			httpsEnabled = devCopy.HTTPSEnabled
			if httpsEnabled {
				port = devCopy.HTTPSPort
			} else {
				port = devCopy.HTTPPort
			}
		}
		items = append(items, pwdExecItem{
			key:          devCopy.MAC,
			mac:          devCopy.MAC,
			ip:           devCopy.IP,
			port:         port,
			httpsEnabled: httpsEnabled,
			bFirst:       devCopy.BFirst,
			user:         row.Username,
			oldPwd:       oldPwd,
			newPwd:       row.newPassword,
		})
		tasks[devCopy.MAC] = &PasswordTask{
			Key:           devCopy.MAC,
			MAC:           devCopy.MAC,
			IP:            devCopy.IP,
			Username:      row.Username,
			Mode:          "template",
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待按模板修改密码…",
			StartedAtUnix: nowUnix,
		}
	}

	o.mu.Lock()
	o.pwdTasks = tasks
	if len(items) == 0 {
		o.mu.Unlock()
		o.notify()
		return fmt.Errorf("模板中没有可执行的有效改密项（请检查结果列表原因）")
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.pwdBusy = true
	o.cancelPwdJob = cancel
	o.appendLogLocked("模板批量改密启动: 目标 %d 台设备 (并发=%d, 自动添加=%v)", len(items), concurrency, autoAddMissing)
	o.mu.Unlock()
	o.notify()

	go o.runPasswordBatch(ctx, iface.IP, chunkSize, concurrency, items, "template", false, "")
	return nil
}

func (o *Orchestrator) runPasswordBatch(ctx context.Context, localIP string, chunkSize int64, concurrency int, items []pwdExecItem, mode string, updateGlobal bool, unifiedNewPwd string) {
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var okCount, failCount int
	var countMu sync.Mutex

	updateTask := func(key, state string, pct int, msg string, done bool) {
		o.mu.Lock()
		if t, ok := o.pwdTasks[key]; ok {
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
		go func(it pwdExecItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				updateTask(it.key, "FAILED", 0, "任务已取消", true)
				countMu.Lock()
				failCount++
				countMu.Unlock()
				return
			}
			defer func() { <-sem }()

			updateTask(it.key, "RUNNING", 20, "正在连接设备…", false)
			cli, err := client.New(localIP, it.ip, it.port, it.httpsEnabled, chunkSize)
			if err != nil {
				updateTask(it.key, "FAILED", 0, "创建客户端失败: "+err.Error(), true)
				countMu.Lock()
				failCount++
				countMu.Unlock()
				return
			}

			if it.bFirst && (it.oldPwd == "" || it.oldPwd == client.FactoryDefaultPassword) {
				updateTask(it.key, "RUNNING", 55, "未激活设备，正在初始化管理员密码…", false)
				if err := cli.ActivateFirstPassword(ctx, it.newPwd); err != nil {
					updateTask(it.key, "FAILED", 0, err.Error(), true)
					o.Log("[%s] 密码初始化失败: %v", it.ip, err)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}
			} else {
				updateTask(it.key, "RUNNING", 45, "正在校验原密码并登录…", false)
				if err := cli.Login(ctx, it.user, it.oldPwd); err != nil {
					updateTask(it.key, "FAILED", 0, "原密码校验/登录失败: "+err.Error(), true)
					o.Log("[%s] 改密前登录失败: %v", it.ip, err)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}
				updateTask(it.key, "RUNNING", 75, "正在加密下发新密码并持久化…", false)
				if err := cli.ChangePassword(ctx, it.user, it.oldPwd, it.newPwd); err != nil {
					updateTask(it.key, "FAILED", 0, err.Error(), true)
					o.Log("[%s] 修改密码失败: %v", it.ip, err)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}
			}

			// Update in-memory device credentials so subsequent OTA / Config Clone works seamlessly
			o.mu.Lock()
			if cur, ok := o.devices[it.mac]; ok {
				cur.BFirst = false
				cur.CustomUser = it.user
				cur.customPasswd = it.newPwd
				cur.HasCustomPasswd = true
				if cur.State == StateUnactivated {
					cur.State = StateDiscovered
					cur.Message = "已激活，可升级"
				}
			}
			o.mu.Unlock()

			updateTask(it.key, "SUCCESS", 100, "密码修改成功（已同步更新软件内该设备凭证）", true)
			o.Log("[%s] 密码修改成功 (模式=%s, 账号=%s)", it.ip, mode, it.user)
			countMu.Lock()
			okCount++
			countMu.Unlock()
		}(item)
	}

	wg.Wait()
	o.mu.Lock()
	o.pwdBusy = false
	o.cancelPwdJob = nil
	if updateGlobal && okCount > 0 && unifiedNewPwd != "" {
		o.globalPasswd = unifiedNewPwd
		o.appendLogLocked("已同步将软件全局默认登录密码更新为新密码")
	}
	o.appendLogLocked("批量改密完成 (%s): 成功 %d 台, 失败 %d 台", mode, okCount, failCount)
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) CancelPasswordBatch() {
	o.mu.Lock()
	if o.cancelPwdJob != nil {
		o.cancelPwdJob()
		o.appendLogLocked("用户手动中止了批量改密任务")
	}
	o.mu.Unlock()
	o.notify()
}

// ExportPasswordResultCSV exports batch password change results without any plaintext passwords.
func (o *Orchestrator) ExportPasswordResultCSV() []byte {
	snap := o.Snapshot()
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"IP地址", "MAC", "用户名", "修改模式", "状态", "详情", "用时(秒)"})
	for _, t := range snap.PasswordTasks {
		_ = w.Write([]string{
			t.IP,
			t.MAC,
			t.Username,
			t.Mode,
			t.State,
			t.Message,
			strconv.FormatInt(t.ElapsedSec, 10),
		})
	}
	w.Flush()
	return buf.Bytes()
}
