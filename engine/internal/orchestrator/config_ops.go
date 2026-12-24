package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"recamera-ota-engine/internal/client"
	"recamera-ota-engine/internal/configpkg"
)

func (o *Orchestrator) setConfigExportProgress(p *ConfigExportProgress) {
	o.mu.Lock()
	if p == nil {
		o.cfgExport = nil
	} else {
		cp := *p
		o.cfgExport = &cp
	}
	o.mu.Unlock()
	o.notify()
}

// LoadConfig inspects a local config.tar file and registers it in the config library.
func (o *Orchestrator) LoadConfig(path, sourceIP, sourceMAC, sourceVersion string) (*ConfigRecord, error) {
	info, err := configpkg.Inspect(path)
	if err != nil {
		o.Log("配置包加载失败 (%s): %v", path, err)
		return nil, err
	}
	info.SourceIP = sourceIP
	info.SourceMAC = sourceMAC
	info.SourceVersion = sourceVersion

	rec := &ConfigRecord{
		ArchiveInfo: *info,
		AddedAt:     time.Now().Format("2006-01-02 15:04:05"),
	}

	o.mu.Lock()
	if info.Valid {
		o.configLib[info.MD5] = rec
		o.cfgPkg = rec
		netNote := "DHCP"
		if info.HasStaticIP {
			netNote = fmt.Sprintf("静态 IP=%s（批量导入默认自动转 DHCP 防冲突）", info.StaticIP)
		}
		o.appendLogLocked("导入配置包成功: %s (%.2f MB, MD5=%s, 网络=%s)",
			info.FileName, float64(info.SizeBytes)/1048576.0, info.MD5, netNote)
	} else {
		o.appendLogLocked("配置包校验未通过 (%s): %s", info.FileName, info.ValidationError)
	}
	o.mu.Unlock()
	o.notify()
	return rec, nil
}

func (o *Orchestrator) SelectConfigByMD5(md5sum string) error {
	o.mu.Lock()
	rec, ok := o.configLib[strings.ToLower(md5sum)]
	if !ok {
		o.mu.Unlock()
		return fmt.Errorf("未找到指定配置包")
	}
	o.cfgPkg = rec
	o.appendLogLocked("切换当前配置包: %s (MD5=%s)", rec.FileName, rec.MD5)
	o.mu.Unlock()
	o.notify()
	return nil
}

func (o *Orchestrator) GetConfigByMD5(md5sum string) (*ConfigRecord, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if md5sum == "" {
		if o.cfgPkg == nil {
			return nil, false
		}
		cp := *o.cfgPkg
		return &cp, true
	}
	rec, ok := o.configLib[strings.ToLower(md5sum)]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (o *Orchestrator) RemoveConfigs(md5s []string) {
	o.mu.Lock()
	for _, m := range md5s {
		k := strings.ToLower(m)
		delete(o.configLib, k)
		if o.cfgPkg != nil && o.cfgPkg.MD5 == k {
			o.cfgPkg = nil
		}
	}
	if o.cfgPkg == nil {
		for _, rec := range o.configLib {
			o.cfgPkg = rec
			break
		}
	}
	o.appendLogLocked("已从配置库移除 %d 个配置包", len(md5s))
	o.mu.Unlock()
	o.notify()
}

// ExportConfigFromDevice logs into a template device, invokes GET /config/export,
// downloads /download/config.tar with live progress, and registers it in the config library.
func (o *Orchestrator) ExportConfigFromDevice(ctx context.Context, mac string) (*ConfigRecord, error) {
	macKey := strings.ToLower(strings.TrimSpace(mac))
	o.mu.RLock()
	if o.selectedIface == nil {
		o.mu.RUnlock()
		return nil, fmt.Errorf("请先选择主机网卡")
	}
	iface := *o.selectedIface
	d, ok := o.devices[macKey]
	if !ok {
		o.mu.RUnlock()
		return nil, fmt.Errorf("未找到目标样板机 (%s)", mac)
	}
	if !(d.Reachable || d.SameSubnet) {
		o.mu.RUnlock()
		return nil, fmt.Errorf("样板机 %s 当前跨网段不可达", d.IP)
	}
	if d.BFirst {
		o.mu.RUnlock()
		return nil, fmt.Errorf("样板机 %s 尚未激活设置密码", d.IP)
	}
	dev := d.DeviceInfo
	user := o.globalUser
	pwd := o.globalPasswd
	if d.HasCustomPasswd {
		if d.CustomUser != "" {
			user = d.CustomUser
		}
		pwd = d.customPasswd
	}
	chunkSize := o.chunkSizeBytes
	o.mu.RUnlock()

	o.setConfigExportProgress(&ConfigExportProgress{
		Active:    true,
		DeviceIP:  dev.IP,
		DeviceMAC: dev.MAC,
		Stage:     "exporting",
		Percent:   5,
		Message:   fmt.Sprintf("正在连接样板机 %s 并打包设备配置…", dev.IP),
	})

	port := dev.HTTPPort
	if dev.HTTPSEnabled {
		port = dev.HTTPSPort
	}
	cli, err := client.New(iface.IP, dev.IP, port, dev.HTTPSEnabled, chunkSize)
	if err != nil {
		o.setConfigExportProgress(&ConfigExportProgress{
			Active: false, DeviceIP: dev.IP, DeviceMAC: dev.MAC, Stage: "error",
			Message: "创建连接失败: " + err.Error(),
		})
		return nil, err
	}
	if err := cli.Login(ctx, user, pwd); err != nil {
		o.setConfigExportProgress(&ConfigExportProgress{
			Active: false, DeviceIP: dev.IP, DeviceMAC: dev.MAC, Stage: "error",
			Message: "登录样板机失败: " + err.Error(),
		})
		return nil, err
	}

	outDir := filepath.Join(os.TempDir(), "recamera-batch-ota", "configs")
	_ = os.MkdirAll(outDir, 0o755)
	safeIP := strings.ReplaceAll(dev.IP, ".", "_")
	fileName := fmt.Sprintf("config_%s_%s.tar", safeIP, time.Now().Format("20060102_150405"))
	dstPath := filepath.Join(outDir, fileName)

	o.Log("[%s] 开始从样板机导出配置 (/config/export)...", dev.IP)
	lastPct := -1
	_, err = cli.ExportConfig(ctx, dstPath, func(done, total int64) {
		pct := 10
		if total > 0 {
			pct = 10 + int((done*85)/total)
			if pct > 95 {
				pct = 95
			}
		}
		if pct != lastPct {
			lastPct = pct
			o.setConfigExportProgress(&ConfigExportProgress{
				Active:     true,
				DeviceIP:   dev.IP,
				DeviceMAC:  dev.MAC,
				Stage:      "downloading",
				BytesDone:  done,
				BytesTotal: total,
				Percent:    pct,
				Message:    fmt.Sprintf("正在从样板机 %s 下载配置包…", dev.IP),
			})
		}
	})
	if err != nil {
		o.setConfigExportProgress(&ConfigExportProgress{
			Active: false, DeviceIP: dev.IP, DeviceMAC: dev.MAC, Stage: "error",
			Message: err.Error(),
		})
		o.Log("[%s] 导出配置失败: %v", dev.IP, err)
		return nil, err
	}

	rec, err := o.LoadConfig(dstPath, dev.IP, dev.MAC, dev.FirmwareVersion)
	if err != nil {
		o.setConfigExportProgress(&ConfigExportProgress{
			Active: false, DeviceIP: dev.IP, DeviceMAC: dev.MAC, Stage: "error",
			Message: "配置包校验失败: " + err.Error(),
		})
		return nil, err
	}
	if !rec.Valid {
		o.setConfigExportProgress(&ConfigExportProgress{
			Active: false, DeviceIP: dev.IP, DeviceMAC: dev.MAC, Stage: "error",
			Message: "导出配置无效: " + rec.ValidationError,
		})
		return rec, fmt.Errorf("导出配置校验未通过: %s", rec.ValidationError)
	}

	o.setConfigExportProgress(&ConfigExportProgress{
		Active:     false,
		DeviceIP:   dev.IP,
		DeviceMAC:  dev.MAC,
		Stage:      "done",
		BytesDone:  rec.SizeBytes,
		BytesTotal: rec.SizeBytes,
		Percent:    100,
		Message:    fmt.Sprintf("已成功导出样板机 %s 配置 (%s)", dev.IP, rec.FileName),
	})
	return rec, nil
}

// ConfigIPMode controls how target devices' network/IP settings are handled during batch config import.
const (
	ConfigIPPreserve    = "preserve"     // device-side preserve_network=1: keeps each device's own IP/DNS/Wi-Fi untouched
	ConfigIPForceDHCP   = "dhcp"         // sanitize archive once to DHCP before uploading
	ConfigIPKeepArchive = "keep_archive" // apply archive's network config verbatim (single-device restore)
)

// StartBatchConfigImport concurrently pushes config.tar to target devices via /config/upload
// and optionally reboots each device via /system/reboot to apply the configuration atomically.
func (o *Orchestrator) StartBatchConfigImport(macs []string, configMD5 string, ipMode string, autoReboot bool) error {
	switch strings.ToLower(strings.TrimSpace(ipMode)) {
	case "", ConfigIPPreserve:
		ipMode = ConfigIPPreserve
	case ConfigIPForceDHCP:
		ipMode = ConfigIPForceDHCP
	case ConfigIPKeepArchive:
		ipMode = ConfigIPKeepArchive
	default:
		return fmt.Errorf("不支持的 IP 策略: %s", ipMode)
	}
	preserveNetwork := ipMode == ConfigIPPreserve
	stripStaticIP := ipMode == ConfigIPForceDHCP
	o.mu.Lock()
	if o.cfgBatchBusy {
		o.mu.Unlock()
		return fmt.Errorf("已有批量配置导入任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	var cfg *ConfigRecord
	if configMD5 != "" {
		cfg = o.configLib[strings.ToLower(configMD5)]
	} else {
		cfg = o.cfgPkg
	}
	if cfg == nil || !cfg.Valid {
		o.mu.Unlock()
		return fmt.Errorf("请先导出样板机配置或导入有效的 config.tar 配置包")
	}
	cfgCopy := *cfg

	var targets []string
	nowUnix := time.Now().Unix()
	o.cfgTasks = make(map[string]*ConfigDeviceTask)
	for _, raw := range macs {
		mac := strings.ToLower(strings.TrimSpace(raw))
		d, ok := o.devices[mac]
		if !ok {
			continue
		}
		if !(d.Reachable || d.SameSubnet) || d.BFirst {
			continue
		}
		targets = append(targets, mac)
		o.cfgTasks[mac] = &ConfigDeviceTask{
			MAC:           mac,
			IP:            d.IP,
			State:         "QUEUED",
			ProgressPct:   0,
			Message:       "排队等待下发配置…",
			StartedAtUnix: nowUnix,
		}
	}
	if len(targets) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("请先勾选至少 1 台可达且已激活的目标设备")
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
	o.mu.Unlock()

	// Prepare archive (optionally stripping static IP -> DHCP once for the entire batch)
	uploadPath, uploadMD5, uploadSize, sanitized, err := configpkg.PrepareForBatchImport(cfgCopy.Path, stripStaticIP)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	o.cfgBatchBusy = true
	o.cancelCfgJob = cancel
	if preserveNetwork {
		o.appendLogLocked("批量配置导入启动: 目标 %d 台, 配置 %s (模式=保留各设备原有 IP/网络配置, %.2f MB, 并发=%d, 自动重启=%v)",
			len(targets), cfgCopy.FileName, float64(uploadSize)/1048576.0, concurrency, autoReboot)
	} else if sanitized {
		o.appendLogLocked("批量配置导入启动: 目标 %d 台, 配置 %s (模式=统一转为 DHCP, 已清除静态 IP %s, %.2f MB, 并发=%d, 自动重启=%v)",
			len(targets), cfgCopy.FileName, cfgCopy.StaticIP, float64(uploadSize)/1048576.0, concurrency, autoReboot)
	} else {
		o.appendLogLocked("批量配置导入启动: 目标 %d 台, 配置 %s (模式=沿用配置包原样 IP, %.2f MB, 并发=%d, 自动重启=%v)",
			len(targets), cfgCopy.FileName, float64(uploadSize)/1048576.0, concurrency, autoReboot)
	}
	o.mu.Unlock()
	o.notify()

	go func() {
		defer func() {
			if sanitized && uploadPath != cfgCopy.Path {
				_ = os.Remove(uploadPath)
			}
		}()

		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		var okCount, failCount int
		var countMu sync.Mutex

		updateTask := func(mac, state string, pct int, msg string, done bool) {
			o.mu.Lock()
			if t, ok := o.cfgTasks[mac]; ok {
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

		for _, mac := range targets {
			wg.Add(1)
			go func(mac string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					updateTask(mac, "FAILED", 0, "任务已取消", true)
					return
				}
				defer func() { <-sem }()

				o.mu.RLock()
				d := o.devices[mac]
				dev := d.DeviceInfo
				user := o.globalUser
				pwd := o.globalPasswd
				if d.HasCustomPasswd {
					if d.CustomUser != "" {
						user = d.CustomUser
					}
					pwd = d.customPasswd
				}
				o.mu.RUnlock()

				updateTask(mac, "UPLOADING", 5, "正在登录鉴权…", false)
				port := dev.HTTPPort
				if dev.HTTPSEnabled {
					port = dev.HTTPSPort
				}
				cli, err := client.New(iface.IP, dev.IP, port, dev.HTTPSEnabled, chunkSize)
				if err != nil {
					updateTask(mac, "FAILED", 0, "创建客户端失败: "+err.Error(), true)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}
				if err := cli.Login(ctx, user, pwd); err != nil {
					updateTask(mac, "FAILED", 0, err.Error(), true)
					o.Log("[%s] 配置导入登录失败: %v", dev.IP, err)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}

				lastPct := -1
				err = cli.UploadConfig(ctx, uploadPath, uploadMD5, preserveNetwork, func(sent, total int64) {
					pct := 10
					if total > 0 {
						pct = 10 + int((sent*80)/total)
						if pct > 90 {
							pct = 90
						}
					}
					if pct != lastPct {
						lastPct = pct
						if pct >= 90 {
							updateTask(mac, "APPLYING", 92, "上传完成，设备正在原子校验并应用配置…", false)
						} else {
							updateTask(mac, "UPLOADING", pct, fmt.Sprintf("正在上传配置包 %d%%", pct), false)
						}
					}
				})
				if err != nil {
					updateTask(mac, "FAILED", 0, err.Error(), true)
					o.Log("[%s] 配置导入失败: %v", dev.IP, err)
					countMu.Lock()
					failCount++
					countMu.Unlock()
					return
				}

				if autoReboot {
					updateTask(mac, "REBOOTING", 96, "配置已写入，正在触发设备重启生效…", false)
					if err := cli.TriggerReboot(ctx); err != nil {
						updateTask(mac, "FAILED", 95, "配置已写入但触发重启失败: "+err.Error(), true)
						o.Log("[%s] 配置已写入，但触发重启失败: %v", dev.IP, err)
						countMu.Lock()
						failCount++
						countMu.Unlock()
						return
					}
					okMsg := "配置已原子导入并触发重启（本机密码与证书已保留）"
					if preserveNetwork {
						okMsg = "配置已原子导入并触发重启（已保留本机原有 IP/网络、密码与证书）"
					}
					updateTask(mac, "SUCCESS", 100, okMsg, true)
					o.Log("[%s] 配置导入成功并已触发重启 (ipMode=%s)", dev.IP, ipMode)
				} else {
					okMsg := "配置已原子导入（手动重启后生效，本机密码与证书已保留）"
					if preserveNetwork {
						okMsg = "配置已原子导入（手动重启后生效，已保留本机原有 IP/网络、密码与证书）"
					}
					updateTask(mac, "SUCCESS", 100, okMsg, true)
					o.Log("[%s] 配置导入成功（未自动重启, ipMode=%s）", dev.IP, ipMode)
				}
				countMu.Lock()
				okCount++
				countMu.Unlock()
			}(mac)
		}

		wg.Wait()
		o.mu.Lock()
		o.cfgBatchBusy = false
		o.cancelCfgJob = nil
		o.appendLogLocked("批量配置导入完成: 成功 %d 台, 失败 %d 台", okCount, failCount)
		o.mu.Unlock()
		o.notify()
	}()

	return nil
}

func (o *Orchestrator) CancelConfigBatch() {
	o.mu.Lock()
	if o.cancelCfgJob != nil {
		o.cancelCfgJob()
		o.appendLogLocked("用户手动中止了批量配置导入任务")
	}
	o.mu.Unlock()
	o.notify()
}
