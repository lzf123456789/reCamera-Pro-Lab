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
	"strings"
	"sync"
	"time"

	"recamera-ota-engine/internal/client"
	"recamera-ota-engine/internal/configpkg"
	"recamera-ota-engine/internal/discovery"
	"recamera-ota-engine/internal/firmware"
	"recamera-ota-engine/internal/ipprobe"
	"recamera-ota-engine/internal/netif"
)

type DeviceState string

const (
	StateDiscovered     DeviceState = "DISCOVERED"
	StateSubnetMismatch DeviceState = "SUBNET_MISMATCH"
	StateUnactivated    DeviceState = "UNACTIVATED"
	StateQueued         DeviceState = "QUEUED"
	StateUploading      DeviceState = "UPLOADING"
	StateVerifying      DeviceState = "VERIFYING"
	StateReady          DeviceState = "READY"
	StateUploadFailed   DeviceState = "UPLOAD_FAILED"
	StateRebooting      DeviceState = "REBOOTING"
	StateVerifyPolling  DeviceState = "VERIFY_POLLING"
	StateSuccess        DeviceState = "SUCCESS"
	StateNotApplied     DeviceState = "NOT_APPLIED"
	StateTimeoutOffline DeviceState = "TIMEOUT_OFFLINE"
)

// ManagedDevice tracks live discovery metadata + OTA job state keyed by MAC.
type ManagedDevice struct {
	discovery.DeviceInfo
	State           DeviceState `json:"state"`
	ProgressPct     int         `json:"progressPct"`
	BytesSent       int64       `json:"bytesSent"`
	BytesTotal      int64       `json:"bytesTotal"`
	Message         string      `json:"message"`
	PreUpgradeVer   string      `json:"preUpgradeVersion,omitempty"`
	StartedAtUnix   int64       `json:"startedAtUnix,omitempty"`
	ElapsedSec      int64       `json:"elapsedSec,omitempty"`
	CustomUser      string      `json:"customUser,omitempty"`
	HasCustomPasswd bool        `json:"hasCustomPassword"`
	customPasswd    string
	activeClient    *client.Client
}

// FirmwareRecord stores an imported firmware package with timestamp.
type FirmwareRecord struct {
	firmware.PackageInfo
	AddedAt string `json:"addedAt"`
}

// SearchConfig controls LAN multicast discovery and optional cross-subnet unicast IP range scanning.
type SearchConfig struct {
	EnableMulticast bool   `json:"enableMulticast"`
	EnableIPRange   bool   `json:"enableIpRange"`
	StartIP         string `json:"startIp"`
	EndIP           string `json:"endIp"`
}

// Concurrency hard limits to protect gigabit LAN / Wi-Fi bandwidth,
// host CPU/disk during parallel gzip+TLS uploads, and switch queues.
const (
	MinConcurrency             = 1
	DefaultWiredConcurrency    = 10
	MaxWiredConcurrency        = 20
	DefaultWirelessConcurrency = 4
	MaxWirelessConcurrency     = 5
)

// FirmwareImportProgress tracks PC-to-app local firmware upload & tar/MD5 verification progress.
type FirmwareImportProgress struct {
	Active     bool   `json:"active"`
	FileName   string `json:"fileName"`
	Stage      string `json:"stage"` // "uploading" | "verifying" | "done" | "error"
	BytesDone  int64  `json:"bytesDone"`
	BytesTotal int64  `json:"bytesTotal"`
	Percent    int    `json:"percent"`
	Message    string `json:"message"`
}

// ConfigRecord stores an exported or imported device config.tar archive.
type ConfigRecord struct {
	configpkg.ArchiveInfo
	AddedAt string `json:"addedAt"`
}

// ConfigExportProgress tracks exporting config.tar from a template device.
type ConfigExportProgress struct {
	Active     bool   `json:"active"`
	DeviceIP   string `json:"deviceIp"`
	DeviceMAC  string `json:"deviceMac"`
	Stage      string `json:"stage"` // "exporting" | "downloading" | "done" | "error"
	BytesDone  int64  `json:"bytesDone"`
	BytesTotal int64  `json:"bytesTotal"`
	Percent    int    `json:"percent"`
	Message    string `json:"message"`
}

// ConfigDeviceTask tracks per-device progress during batch config import.
type ConfigDeviceTask struct {
	MAC           string `json:"mac"`
	IP            string `json:"ip"`
	State         string `json:"state"` // "QUEUED" | "UPLOADING" | "APPLYING" | "REBOOTING" | "SUCCESS" | "FAILED"
	ProgressPct   int    `json:"progressPct"`
	Message       string `json:"message"`
	StartedAtUnix int64  `json:"startedAtUnix,omitempty"`
	ElapsedSec    int64  `json:"elapsedSec"`
}

// PasswordTask tracks per-device progress during online or template batch password modification.
type PasswordTask struct {
	Key           string `json:"key"`
	MAC           string `json:"mac"`
	IP            string `json:"ip"`
	Username      string `json:"username"`
	Mode          string `json:"mode"`  // "online" | "template"
	State         string `json:"state"` // "QUEUED" | "RUNNING" | "SUCCESS" | "FAILED"
	ProgressPct   int    `json:"progressPct"`
	Message       string `json:"message"`
	StartedAtUnix int64  `json:"startedAtUnix,omitempty"`
	ElapsedSec    int64  `json:"elapsedSec"`
}

// PasswordTemplateRow represents one parsed row from a password-change CSV template.
// Plaintext passwords are kept in memory only and omitted from JSON snapshots.
type PasswordTemplateRow struct {
	RowNum       int    `json:"rowNum"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	HTTPSEnabled bool   `json:"httpsEnabled"`
	MAC          string `json:"mac"`
	SN           string `json:"sn"`
	Username     string `json:"username"`
	oldPassword  string
	newPassword  string
	HasOldPwd    bool   `json:"hasOldPassword"`
	HasNewPwd    bool   `json:"hasNewPassword"`
	InDeviceList bool   `json:"inDeviceList"`
	Valid        bool   `json:"valid"`
	Issue        string `json:"issue,omitempty"`
}

// PasswordTemplateSummary is sent to the UI after importing a CSV template.
type PasswordTemplateSummary struct {
	FileName      string                `json:"fileName"`
	TotalRows     int                   `json:"totalRows"`
	ValidRows     int                   `json:"validRows"`
	InvalidRows   int                   `json:"invalidRows"`
	NewDeviceRows int                   `json:"newDeviceRows"`
	Rows          []PasswordTemplateRow `json:"rows"`
}

// IPTask tracks per-device progress during template or online batch IP modification.
type IPTask struct {
	Key           string `json:"key"`
	MAC           string `json:"mac"`
	OldIP         string `json:"oldIp"`
	TargetMode    string `json:"targetMode"` // "static" | "dhcp"
	TargetIP      string `json:"targetIp"`
	Netmask       string `json:"netmask"`
	Gateway       string `json:"gateway"`
	DNS1          string `json:"dns1"`
	DNS2          string `json:"dns2"`
	AppliedIP     string `json:"appliedIp"`
	Mode          string `json:"mode"`  // "template" | "online"
	State         string `json:"state"` // "QUEUED" | "RUNNING" | "SUCCESS" | "FAILED"
	ProgressPct   int    `json:"progressPct"`
	Message       string `json:"message"`
	StartedAtUnix int64  `json:"startedAtUnix,omitempty"`
	ElapsedSec    int64  `json:"elapsedSec"`
}

// IPTemplateRow represents one parsed row from a batch-IP CSV template.
type IPTemplateRow struct {
	RowNum       int    `json:"rowNum"`
	OldIP        string `json:"oldIp"`
	Port         int    `json:"port"`
	HTTPSEnabled bool   `json:"httpsEnabled"`
	MAC          string `json:"mac"`
	SN           string `json:"sn"`
	TargetMode   string `json:"targetMode"` // "static" | "dhcp"
	TargetIP     string `json:"targetIp"`
	Netmask      string `json:"netmask"`
	Gateway      string `json:"gateway"`
	DNS1         string `json:"dns1"`
	DNS2         string `json:"dns2"`
	InDeviceList bool   `json:"inDeviceList"`
	Valid        bool   `json:"valid"`
	Issue        string `json:"issue,omitempty"`
}

// IPTemplateSummary is sent to the UI after importing a batch-IP CSV template.
type IPTemplateSummary struct {
	FileName      string          `json:"fileName"`
	TotalRows     int             `json:"totalRows"`
	ValidRows     int             `json:"validRows"`
	InvalidRows   int             `json:"invalidRows"`
	NewDeviceRows int             `json:"newDeviceRows"`
	Rows          []IPTemplateRow `json:"rows"`
}

// NameTask tracks per-device progress during online or template batch device renaming.
type NameTask struct {
	Key           string `json:"key"`
	MAC           string `json:"mac"`
	IP            string `json:"ip"`
	OldName       string `json:"oldName"`
	NewName       string `json:"newName"`
	SyncOSD       bool   `json:"syncOsd"`
	Mode          string `json:"mode"`  // "online" | "template"
	State         string `json:"state"` // "QUEUED" | "RUNNING" | "SUCCESS" | "FAILED"
	ProgressPct   int    `json:"progressPct"`
	Message       string `json:"message"`
	StartedAtUnix int64  `json:"startedAtUnix,omitempty"`
	ElapsedSec    int64  `json:"elapsedSec"`
}

// NameTemplateRow represents one parsed row from a batch-rename CSV template.
type NameTemplateRow struct {
	RowNum       int    `json:"rowNum"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	HTTPSEnabled bool   `json:"httpsEnabled"`
	MAC          string `json:"mac"`
	SN           string `json:"sn"`
	OldName      string `json:"oldName"`
	NewName      string `json:"newName"`
	InDeviceList bool   `json:"inDeviceList"`
	Valid        bool   `json:"valid"`
	Issue        string `json:"issue,omitempty"`
}

// NameTemplateSummary is sent to the UI after importing a batch-rename CSV template.
type NameTemplateSummary struct {
	FileName      string            `json:"fileName"`
	TotalRows     int               `json:"totalRows"`
	ValidRows     int               `json:"validRows"`
	InvalidRows   int               `json:"invalidRows"`
	NewDeviceRows int               `json:"newDeviceRows"`
	Rows          []NameTemplateRow `json:"rows"`
}

// Snapshot is the full UI/API state broadcast over HTTP & SSE.
type Snapshot struct {
	SelectedIface      *netif.InterfaceInfo      `json:"selectedIface"`
	SearchConfig       SearchConfig              `json:"searchConfig"`
	Firmware           *FirmwareRecord           `json:"firmware"`
	FirmwareLibrary    []FirmwareRecord          `json:"firmwareLibrary"`
	FirmwareImport     *FirmwareImportProgress   `json:"firmwareImport,omitempty"`
	Config             *ConfigRecord             `json:"config"`
	ConfigLibrary      []ConfigRecord            `json:"configLibrary"`
	ConfigExport       *ConfigExportProgress     `json:"configExport,omitempty"`
	ConfigBatchBusy    bool                      `json:"configBatchBusy"`
	ConfigTasks        []ConfigDeviceTask        `json:"configTasks"`
	PasswordBusy       bool                      `json:"passwordBusy"`
	PasswordTasks      []PasswordTask            `json:"passwordTasks"`
	PasswordTemplate   *PasswordTemplateSummary  `json:"passwordTemplate,omitempty"`
	IPBusy             bool                      `json:"ipBusy"`
	IPTasks            []IPTask                  `json:"ipTasks"`
	IPTemplate         *IPTemplateSummary        `json:"ipTemplate,omitempty"`
	IPResultDir        string                    `json:"ipResultDir"`
	LastIPResultFile   string                    `json:"lastIpResultFile,omitempty"`
	IPProbe            *ipprobe.ProgressSnapshot `json:"ipProbe,omitempty"`
	NameBusy           bool                      `json:"nameBusy"`
	NameTasks          []NameTask                `json:"nameTasks"`
	NameTemplate       *NameTemplateSummary      `json:"nameTemplate,omitempty"`
	LastNameResultFile string                    `json:"lastNameResultFile,omitempty"`
	Concurrency        int                       `json:"concurrency"`
	MaxConcurrency  int                  `json:"maxConcurrency"`
	ChunkSizeBytes  int64                `json:"chunkSizeBytes"`
	MulticastPort   int                  `json:"multicastPort"`
	GlobalUser      string               `json:"globalUser"`
	HasGlobalPasswd bool                 `json:"hasGlobalPassword"`
	CanaryVerified  bool                 `json:"canaryVerified"`
	Busy            bool                 `json:"busy"`
	Phase           string               `json:"phase"`
	Devices         []ManagedDevice      `json:"devices"`
	Logs            []string             `json:"logs"`
	LogsEn          []string             `json:"logsEn"`
	UpdatedAtUnix   int64                `json:"updatedAtUnix"`
}

// Orchestrator coordinates discovery, firmware library, auth, throttled Push, sync recovery, and MAC verification.
type Orchestrator struct {
	mu              sync.RWMutex
	selectedIface   *netif.InterfaceInfo
	searchCfg       SearchConfig
	pkg             *FirmwareRecord
	firmwareLib     map[string]*FirmwareRecord // keyed by MD5
	fwImport        *FirmwareImportProgress
	cfgPkg          *ConfigRecord
	configLib       map[string]*ConfigRecord // keyed by MD5
	cfgExport       *ConfigExportProgress
	cfgBatchBusy    bool
	cfgTasks        map[string]*ConfigDeviceTask
	cancelCfgJob    context.CancelFunc
	pwdBusy         bool
	pwdTasks        map[string]*PasswordTask
	pwdTemplate     *PasswordTemplateSummary
	cancelPwdJob    context.CancelFunc
	ipBusy          bool
	ipTasks         map[string]*IPTask
	ipTemplate      *IPTemplateSummary
	ipResultDir     string
	lastIPResult    string
	cancelIPJob     context.CancelFunc
	ipProbe         *ipprobe.ProgressSnapshot
	cancelIPProbe   context.CancelFunc
	nameBusy        bool
	nameTasks       map[string]*NameTask
	nameTemplate    *NameTemplateSummary
	lastNameResult  string
	cancelNameJob   context.CancelFunc
	concurrency     int
	chunkSizeBytes  int64
	globalUser      string
	globalPasswd    string
	canaryByMD5     map[string]bool
	devices         map[string]*ManagedDevice
	logs            []string
	logsEn          []string
	busy            bool
	phase           string
	mcastPort       int
	cancelJob       context.CancelFunc
	subscribers     map[chan Snapshot]struct{}
	subscribersLock sync.Mutex
}

func New() *Orchestrator {
	o := &Orchestrator{
		searchCfg: SearchConfig{
			EnableMulticast: true,
			EnableIPRange:   false,
			StartIP:         "192.168.1.1",
			EndIP:           "192.168.1.254",
		},
		firmwareLib:    make(map[string]*FirmwareRecord),
		configLib:      make(map[string]*ConfigRecord),
		cfgTasks:       make(map[string]*ConfigDeviceTask),
		pwdTasks:       make(map[string]*PasswordTask),
		ipTasks:        make(map[string]*IPTask),
		nameTasks:      make(map[string]*NameTask),
		ipResultDir:    defaultIPResultDir(),
		concurrency:    DefaultWiredConcurrency,
		chunkSizeBytes: client.DefaultChunkSize,
		globalUser:     "admin",
		canaryByMD5:    make(map[string]bool),
		devices:        make(map[string]*ManagedDevice),
		phase:          "idle",
		mcastPort:      discovery.DefaultMulticastPort,
		subscribers:    make(map[chan Snapshot]struct{}),
	}
	o.appendLogLocked("reCameraPro Lab v1.0.0 已启动 (RV1126B 单槽 Recovery 批量升级引擎)")
	return o
}

func (o *Orchestrator) appendLogLocked(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	o.logs = append(o.logs, line)
	o.logsEn = append(o.logsEn, TranslateLogLineEn(line))
	if len(o.logs) > 800 {
		o.logs = o.logs[len(o.logs)-800:]
	}
	if len(o.logsEn) > 800 {
		o.logsEn = o.logsEn[len(o.logsEn)-800:]
	}
}

func (o *Orchestrator) Log(format string, args ...any) {
	o.mu.Lock()
	o.appendLogLocked(format, args...)
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) ClearLogs() {
	o.mu.Lock()
	o.logs = nil
	o.logsEn = nil
	o.appendLogLocked("日志已清空")
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) ExportLogs() []byte {
	return o.ExportLogsLang("zh")
}

func (o *Orchestrator) ExportLogsLang(lang string) []byte {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if strings.EqualFold(lang, "en") {
		return []byte(strings.Join(o.logsEn, "\n") + "\n")
	}
	return []byte(strings.Join(o.logs, "\n") + "\n")
}

func (o *Orchestrator) SetMulticastPort(port int) {
	o.mu.Lock()
	if port > 0 && port <= 65535 {
		o.mcastPort = port
	}
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) Subscribe() (chan Snapshot, func()) {
	ch := make(chan Snapshot, 8)
	o.subscribersLock.Lock()
	o.subscribers[ch] = struct{}{}
	o.subscribersLock.Unlock()
	ch <- o.Snapshot()
	unsub := func() {
		o.subscribersLock.Lock()
		delete(o.subscribers, ch)
		o.subscribersLock.Unlock()
	}
	return ch, unsub
}

func (o *Orchestrator) notify() {
	snap := o.Snapshot()
	o.subscribersLock.Lock()
	defer o.subscribersLock.Unlock()
	for ch := range o.subscribers {
		select {
		case ch <- snap:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
}

func (o *Orchestrator) Snapshot() Snapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()

	var ifaceCopy *netif.InterfaceInfo
	if o.selectedIface != nil {
		cp := *o.selectedIface
		ifaceCopy = &cp
	}
	var pkgCopy *FirmwareRecord
	canaryOK := false
	if o.pkg != nil {
		cp := *o.pkg
		pkgCopy = &cp
		canaryOK = o.canaryByMD5[o.pkg.MD5]
	}

	fwList := make([]FirmwareRecord, 0, len(o.firmwareLib))
	for _, rec := range o.firmwareLib {
		fwList = append(fwList, *rec)
	}
	sort.Slice(fwList, func(i, j int) bool {
		if fwList[i].AddedAt != fwList[j].AddedAt {
			return fwList[i].AddedAt > fwList[j].AddedAt
		}
		return fwList[i].FileName < fwList[j].FileName
	})

	devs := make([]ManagedDevice, 0, len(o.devices))
	nowUnix := time.Now().Unix()
	for _, d := range o.devices {
		cp := *d
		if cp.StartedAtUnix > 0 && (cp.State == StateUploading || cp.State == StateVerifying || cp.State == StateRebooting || cp.State == StateVerifyPolling) {
			cp.ElapsedSec = nowUnix - cp.StartedAtUnix
		}
		cp.customPasswd = ""
		cp.activeClient = nil
		devs = append(devs, cp)
	}
	sort.Slice(devs, func(i, j int) bool {
		if devs[i].Reachable != devs[j].Reachable {
			return devs[i].Reachable
		}
		if devs[i].SameSubnet != devs[j].SameSubnet {
			return devs[i].SameSubnet
		}
		if devs[i].IP != devs[j].IP {
			return devs[i].IP < devs[j].IP
		}
		return devs[i].MAC < devs[j].MAC
	})

	logsCopy := make([]string, len(o.logs))
	copy(logsCopy, o.logs)
	logsEnCopy := make([]string, len(o.logsEn))
	copy(logsEnCopy, o.logsEn)

	var fwImportCopy *FirmwareImportProgress
	if o.fwImport != nil {
		cp := *o.fwImport
		fwImportCopy = &cp
	}

	var cfgCopy *ConfigRecord
	if o.cfgPkg != nil {
		cp := *o.cfgPkg
		cfgCopy = &cp
	}
	cfgList := make([]ConfigRecord, 0, len(o.configLib))
	for _, rec := range o.configLib {
		cfgList = append(cfgList, *rec)
	}
	sort.Slice(cfgList, func(i, j int) bool {
		if cfgList[i].AddedAt != cfgList[j].AddedAt {
			return cfgList[i].AddedAt > cfgList[j].AddedAt
		}
		return cfgList[i].FileName < cfgList[j].FileName
	})

	var cfgExportCopy *ConfigExportProgress
	if o.cfgExport != nil {
		cp := *o.cfgExport
		cfgExportCopy = &cp
	}
	cfgTasksList := make([]ConfigDeviceTask, 0, len(o.cfgTasks))
	for _, t := range o.cfgTasks {
		cp := *t
		if cp.StartedAtUnix > 0 && (cp.State == "UPLOADING" || cp.State == "APPLYING" || cp.State == "REBOOTING") {
			cp.ElapsedSec = nowUnix - cp.StartedAtUnix
		}
		cfgTasksList = append(cfgTasksList, cp)
	}
	sort.Slice(cfgTasksList, func(i, j int) bool {
		if cfgTasksList[i].IP != cfgTasksList[j].IP {
			return cfgTasksList[i].IP < cfgTasksList[j].IP
		}
		return cfgTasksList[i].MAC < cfgTasksList[j].MAC
	})

	pwdTasksList := make([]PasswordTask, 0, len(o.pwdTasks))
	for _, t := range o.pwdTasks {
		cp := *t
		if cp.StartedAtUnix > 0 && cp.State == "RUNNING" {
			cp.ElapsedSec = nowUnix - cp.StartedAtUnix
		}
		pwdTasksList = append(pwdTasksList, cp)
	}
	sort.Slice(pwdTasksList, func(i, j int) bool {
		if pwdTasksList[i].IP != pwdTasksList[j].IP {
			return pwdTasksList[i].IP < pwdTasksList[j].IP
		}
		return pwdTasksList[i].Key < pwdTasksList[j].Key
	})

	var pwdTplCopy *PasswordTemplateSummary
	if o.pwdTemplate != nil {
		cp := *o.pwdTemplate
		cp.Rows = make([]PasswordTemplateRow, len(o.pwdTemplate.Rows))
		copy(cp.Rows, o.pwdTemplate.Rows)
		pwdTplCopy = &cp
	}

	ipTasksList := make([]IPTask, 0, len(o.ipTasks))
	for _, t := range o.ipTasks {
		cp := *t
		if cp.StartedAtUnix > 0 && cp.State == "RUNNING" {
			cp.ElapsedSec = nowUnix - cp.StartedAtUnix
		}
		ipTasksList = append(ipTasksList, cp)
	}
	sort.Slice(ipTasksList, func(i, j int) bool {
		if ipTasksList[i].OldIP != ipTasksList[j].OldIP {
			return ipTasksList[i].OldIP < ipTasksList[j].OldIP
		}
		return ipTasksList[i].Key < ipTasksList[j].Key
	})

	var ipTplCopy *IPTemplateSummary
	if o.ipTemplate != nil {
		cp := *o.ipTemplate
		cp.Rows = make([]IPTemplateRow, len(o.ipTemplate.Rows))
		copy(cp.Rows, o.ipTemplate.Rows)
		ipTplCopy = &cp
	}

	var ipProbeCopy *ipprobe.ProgressSnapshot
	if o.ipProbe != nil {
		cp := *o.ipProbe
		cp.Items = make([]ipprobe.CellState, len(o.ipProbe.Items))
		copy(cp.Items, o.ipProbe.Items)
		ipProbeCopy = &cp
	}

	nameTasksList := make([]NameTask, 0, len(o.nameTasks))
	for _, t := range o.nameTasks {
		cp := *t
		if cp.StartedAtUnix > 0 && cp.State == "RUNNING" {
			cp.ElapsedSec = nowUnix - cp.StartedAtUnix
		}
		nameTasksList = append(nameTasksList, cp)
	}
	sort.Slice(nameTasksList, func(i, j int) bool {
		if nameTasksList[i].IP != nameTasksList[j].IP {
			return nameTasksList[i].IP < nameTasksList[j].IP
		}
		return nameTasksList[i].Key < nameTasksList[j].Key
	})

	var nameTplCopy *NameTemplateSummary
	if o.nameTemplate != nil {
		cp := *o.nameTemplate
		cp.Rows = make([]NameTemplateRow, len(o.nameTemplate.Rows))
		copy(cp.Rows, o.nameTemplate.Rows)
		nameTplCopy = &cp
	}

	return Snapshot{
		SelectedIface:      ifaceCopy,
		SearchConfig:       o.searchCfg,
		Firmware:           pkgCopy,
		FirmwareLibrary:    fwList,
		FirmwareImport:     fwImportCopy,
		Config:             cfgCopy,
		ConfigLibrary:      cfgList,
		ConfigExport:       cfgExportCopy,
		ConfigBatchBusy:    o.cfgBatchBusy,
		ConfigTasks:        cfgTasksList,
		PasswordBusy:       o.pwdBusy,
		PasswordTasks:      pwdTasksList,
		PasswordTemplate:   pwdTplCopy,
		IPBusy:             o.ipBusy,
		IPTasks:            ipTasksList,
		IPTemplate:         ipTplCopy,
		IPResultDir:        o.ipResultDir,
		LastIPResultFile:   o.lastIPResult,
		IPProbe:            ipProbeCopy,
		NameBusy:           o.nameBusy,
		NameTasks:          nameTasksList,
		NameTemplate:       nameTplCopy,
		LastNameResultFile: o.lastNameResult,
		Concurrency:        o.concurrency,
		MaxConcurrency:  o.maxConcurrencyLocked(),
		ChunkSizeBytes:  o.chunkSizeBytes,
		MulticastPort:   o.mcastPort,
		GlobalUser:      o.globalUser,
		HasGlobalPasswd: o.globalPasswd != "",
		CanaryVerified:  canaryOK,
		Busy:            o.busy,
		Phase:           o.phase,
		Devices:         devs,
		Logs:            logsCopy,
		LogsEn:          logsEnCopy,
		UpdatedAtUnix:   nowUnix,
	}
}

func (o *Orchestrator) SetSearchConfig(cfg SearchConfig) error {
	if !cfg.EnableMulticast && !cfg.EnableIPRange {
		return fmt.Errorf("请至少勾选一种搜索方式（当前网段组播 或 其他网段 IP 扫描）")
	}
	cfg.StartIP = strings.TrimSpace(cfg.StartIP)
	cfg.EndIP = strings.TrimSpace(cfg.EndIP)
	if cfg.EnableIPRange {
		if _, err := discovery.ParseIPRange(cfg.StartIP, cfg.EndIP, discovery.MaxRangeHosts); err != nil {
			return err
		}
	}
	o.mu.Lock()
	o.searchCfg = cfg
	o.appendLogLocked("已更新搜索设置: 当前网段组播=%v, 其他网段扫描=%v (%s ~ %s)",
		cfg.EnableMulticast, cfg.EnableIPRange, cfg.StartIP, cfg.EndIP)
	o.mu.Unlock()
	o.notify()
	return nil
}

func (o *Orchestrator) SelectInterface(key string) (*netif.InterfaceInfo, error) {
	info, err := netif.FindByIPOrName(key)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	o.selectedIface = info
	if info.IsWireless && o.concurrency > MaxWirelessConcurrency {
		o.concurrency = DefaultWirelessConcurrency
		o.appendLogLocked("检测到无线网卡 (%s)，并发烧录上限自动调整为 %d 台，当前并发设为 %d 台",
			info.Name, MaxWirelessConcurrency, o.concurrency)
	}
	for _, d := range o.devices {
		d.SameSubnet = netif.SameSubnet(info.IP, info.Netmask, d.IP)
		d.Reachable = d.SameSubnet || d.DiscoveryMode == "unicast" || d.DiscoveryMode == "manual"
		if !d.Reachable {
			d.State = StateSubnetMismatch
			d.Message = "与当前所选网卡不在同一网段（二层可见，三层不可达）"
		} else if d.State == StateSubnetMismatch {
			if d.BFirst {
				d.State = StateUnactivated
				d.Message = "设备未激活，请先设置初始密码"
			} else {
				d.State = StateDiscovered
				if d.SameSubnet {
					d.Message = "在线，可升级"
				} else {
					d.Message = "跨网段路由可达，可升级"
				}
			}
		}
	}
	o.appendLogLocked("已选择主机网卡: %s (%s)", info.Name, info.CIDR)
	o.mu.Unlock()
	o.notify()
	return info, nil
}

func (o *Orchestrator) maxConcurrencyLocked() int {
	if o.selectedIface != nil && o.selectedIface.IsWireless {
		return MaxWirelessConcurrency
	}
	return MaxWiredConcurrency
}

func (o *Orchestrator) SetConcurrency(n int) (actual int, maxAllowed int, clamped bool) {
	o.mu.Lock()
	maxAllowed = o.maxConcurrencyLocked()
	actual = n
	if actual < MinConcurrency {
		actual = MinConcurrency
		clamped = true
	}
	if actual > maxAllowed {
		actual = maxAllowed
		clamped = true
	}
	o.concurrency = actual
	if clamped {
		o.appendLogLocked("并发烧录数已限制在 %d~%d 台以内（请求 %d 台，已调整为 %d 台）",
			MinConcurrency, maxAllowed, n, actual)
	}
	o.mu.Unlock()
	o.notify()
	return actual, maxAllowed, clamped
}

func (o *Orchestrator) SetGlobalCredentials(username, password string) {
	o.mu.Lock()
	if strings.TrimSpace(username) != "" {
		o.globalUser = strings.TrimSpace(username)
	}
	o.globalPasswd = password
	o.appendLogLocked("已更新默认登录凭证 (账号: %s)", o.globalUser)
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) SetDeviceCredentials(mac, username, password string) error {
	o.mu.Lock()
	d, ok := o.devices[strings.ToLower(mac)]
	if !ok {
		o.mu.Unlock()
		return fmt.Errorf("device %s not found", mac)
	}
	d.CustomUser = strings.TrimSpace(username)
	d.customPasswd = password
	d.HasCustomPasswd = password != ""
	o.appendLogLocked("[%s] 已更新独立登录凭证 (账号: %s)", d.IP, d.CustomUser)
	o.mu.Unlock()
	o.notify()
	return nil
}

func (o *Orchestrator) AddManualDevice(ipStr string, port int, httpsEnabled bool) (*ManagedDevice, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return nil, fmt.Errorf("无效的 IPv4 地址: %s", ipStr)
	}
	if port <= 0 {
		if httpsEnabled {
			port = 443
		} else {
			port = 80
		}
	}
	macKey := "manual-" + ip.String()
	o.mu.Lock()
	sameSubnet := true
	if o.selectedIface != nil {
		sameSubnet = netif.SameSubnet(o.selectedIface.IP, o.selectedIface.Netmask, ip.String())
	}
	httpPort := 80
	httpsPort := 443
	if httpsEnabled {
		httpsPort = port
	} else {
		httpPort = port
	}
	md := &ManagedDevice{
		DeviceInfo: discovery.DeviceInfo{
			Product:         "reCamera-Pro",
			DeviceName:      DefaultDeviceName,
			Board:           "RV1126B_V1",
			MAC:             macKey,
			SN:              "手动添加",
			Iface:           "manual",
			IP:              ip.String(),
			Netmask:         "255.255.255.0",
			HTTPPort:        httpPort,
			HTTPSPort:       httpsPort,
			HTTPSEnabled:    httpsEnabled,
			FirmwareVersion: "unknown",
			OTAScheme:       "recovery-v1",
			SameSubnet:      sameSubnet,
			Reachable:       true, // user explicitly added a routed IP
			DiscoveryMode:   "manual",
			LastSeenUnix:    time.Now().Unix(),
		},
		State:   StateDiscovered,
		Message: "手动添加，等待升级校验",
	}
	if !sameSubnet {
		md.Message = "跨网段手动添加，需确保三层路由可达"
	}
	o.devices[macKey] = md
	o.appendLogLocked("手动添加设备: %s:%d (HTTPS=%v)", ip.String(), port, httpsEnabled)
	cp := *md
	o.mu.Unlock()
	o.notify()
	return &cp, nil
}

func (o *Orchestrator) RemoveDevices(macs []string) {
	o.mu.Lock()
	removed := 0
	for _, raw := range macs {
		k := strings.ToLower(raw)
		if _, ok := o.devices[k]; ok {
			delete(o.devices, k)
			removed++
		}
	}
	if removed > 0 {
		o.appendLogLocked("已从设备库移除 %d 台设备", removed)
	}
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) SetFirmwareImportProgress(p *FirmwareImportProgress) {
	o.mu.Lock()
	if p == nil {
		o.fwImport = nil
	} else {
		cp := *p
		o.fwImport = &cp
	}
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) LoadFirmware(path, targetVersion string) (*firmware.PackageInfo, error) {
	fileName := filepath.Base(path)
	var initSize int64
	if st, err := os.Stat(path); err == nil {
		initSize = st.Size()
	}
	o.SetFirmwareImportProgress(&FirmwareImportProgress{
		Active:     true,
		FileName:   fileName,
		Stage:      "verifying",
		BytesDone:  0,
		BytesTotal: initSize,
		Percent:    0,
		Message:    fmt.Sprintf("正在读取并校验 %s（tar 结构与 MD5）…", fileName),
	})

	lastPct := -1
	pkg, err := firmware.InspectWithProgress(path, targetVersion, func(done, total int64) {
		pct := 0
		if total > 0 {
			pct = int((done * 100) / total)
			if pct > 99 && done < total {
				pct = 99
			}
		}
		if pct != lastPct {
			lastPct = pct
			o.SetFirmwareImportProgress(&FirmwareImportProgress{
				Active:     true,
				FileName:   fileName,
				Stage:      "verifying",
				BytesDone:  done,
				BytesTotal: total,
				Percent:    pct,
				Message:    fmt.Sprintf("正在读取并校验 %s（tar 结构与 MD5）…", fileName),
			})
		}
	})
	if err != nil {
		o.SetFirmwareImportProgress(&FirmwareImportProgress{
			Active:   false,
			FileName: fileName,
			Stage:    "error",
			Percent:  0,
			Message:  "固件加载失败: " + err.Error(),
		})
		o.Log("固件加载失败 (%s): %v", path, err)
		return nil, err
	}
	o.mu.Lock()
	rec := &FirmwareRecord{
		PackageInfo: *pkg,
		AddedAt:     time.Now().Format("2006-01-02 15:04"),
	}
	if pkg.Valid {
		o.firmwareLib[pkg.MD5] = rec
		o.pkg = rec
		o.fwImport = &FirmwareImportProgress{
			Active:     false,
			FileName:   pkg.FileName,
			Stage:      "done",
			BytesDone:  pkg.SizeBytes,
			BytesTotal: pkg.SizeBytes,
			Percent:    100,
			Message:    fmt.Sprintf("固件导入并校验完成: %s", pkg.FileName),
		}
		o.appendLogLocked("导入固件成功: %s (%.1f MB, MD5=%s)", pkg.FileName, float64(pkg.SizeBytes)/1048576.0, pkg.MD5)
	} else {
		o.fwImport = &FirmwareImportProgress{
			Active:     false,
			FileName:   pkg.FileName,
			Stage:      "error",
			BytesDone:  pkg.SizeBytes,
			BytesTotal: pkg.SizeBytes,
			Percent:    0,
			Message:    "校验未通过: " + pkg.ValidationError,
		}
		o.appendLogLocked("固件校验未通过 (%s): %s", pkg.FileName, pkg.ValidationError)
	}
	o.mu.Unlock()
	o.notify()
	return pkg, nil
}

func (o *Orchestrator) SelectFirmwareByMD5(md5sum string) error {
	o.mu.Lock()
	rec, ok := o.firmwareLib[strings.ToLower(md5sum)]
	if !ok {
		o.mu.Unlock()
		return fmt.Errorf("未找到指定固件")
	}
	o.pkg = rec
	o.appendLogLocked("切换当前固件: %s (MD5=%s)", rec.FileName, rec.MD5)
	o.mu.Unlock()
	o.notify()
	return nil
}

func (o *Orchestrator) RemoveFirmwares(md5s []string) {
	o.mu.Lock()
	for _, m := range md5s {
		k := strings.ToLower(m)
		delete(o.firmwareLib, k)
		if o.pkg != nil && o.pkg.MD5 == k {
			o.pkg = nil
		}
	}
	if o.pkg == nil {
		for _, rec := range o.firmwareLib {
			o.pkg = rec
			break
		}
	}
	o.appendLogLocked("已从固件库移除 %d 个固件包", len(md5s))
	o.mu.Unlock()
	o.notify()
}

// runConfiguredScan runs the currently enabled discovery modes (multicast and/or unicast IP range)
// and merges results by MAC, preferring unicast reachability when both find the same device.
func (o *Orchestrator) runConfiguredScan(ctx context.Context, iface netif.InterfaceInfo, port int, cfg SearchConfig, logProgress bool) ([]discovery.DeviceInfo, error) {
	merged := make(map[string]discovery.DeviceInfo)
	var firstErr error

	if cfg.EnableMulticast {
		if logProgress {
			o.Log("开始在网卡 %s (%s) 发送当前网段组播扫描 (239.255.255.250:%d)...", iface.Name, iface.CIDR, port)
		}
		mDevs, err := discovery.Scan(ctx, discovery.Options{
			HostIface: iface,
			Port:      port,
		})
		if err != nil {
			if logProgress {
				o.Log("当前网段组播扫描失败: %v", err)
			}
			firstErr = err
		} else {
			for _, d := range mDevs {
				merged[d.MAC] = d
			}
		}
	}

	if cfg.EnableIPRange {
		if logProgress {
			o.Log("开始跨网段单播扫描: %s ~ %s (UDP %d, 经网卡 %s)...", cfg.StartIP, cfg.EndIP, port, iface.Name)
		}
		uDevs, err := discovery.ScanUnicastRange(ctx, discovery.RangeOptions{
			HostIface: iface,
			StartIP:   cfg.StartIP,
			EndIP:     cfg.EndIP,
			Port:      port,
		})
		if err != nil {
			if logProgress {
				o.Log("其他网段 IP 扫描失败: %v", err)
			}
			if firstErr == nil {
				firstErr = err
			}
		} else {
			for _, d := range uDevs {
				// Unicast response proves L3 reachability, so it takes precedence over an unreachable L2-only entry.
				merged[d.MAC] = d
			}
		}
	}

	if len(merged) == 0 && firstErr != nil {
		return nil, firstErr
	}
	result := make([]discovery.DeviceInfo, 0, len(merged))
	for _, d := range merged {
		result = append(result, d)
	}
	return result, nil
}

// Scan discovers devices using the active SearchConfig on the currently selected host interface.
func (o *Orchestrator) Scan(ctx context.Context) ([]ManagedDevice, error) {
	o.mu.RLock()
	iface := o.selectedIface
	port := o.mcastPort
	cfg := o.searchCfg
	o.mu.RUnlock()

	if iface == nil {
		return nil, fmt.Errorf("请先选择主机网卡")
	}

	found, err := o.runConfiguredScan(ctx, *iface, port, cfg, true)
	if err != nil {
		return nil, err
	}

	o.mu.Lock()
	for _, dev := range found {
		existing, exists := o.devices[dev.MAC]
		if !exists {
			md := &ManagedDevice{DeviceInfo: dev}
			if !dev.Reachable {
				md.State = StateSubnetMismatch
				md.Message = "与当前所选网卡不在同一网段（二层可见，三层不可达）"
			} else if dev.BFirst {
				md.State = StateUnactivated
				md.Message = "设备未激活，请先批量设置初始密码"
			} else {
				md.State = StateDiscovered
				if dev.SameSubnet {
					md.Message = "在线，可升级"
				} else {
					md.Message = "跨网段路由可达，可升级"
				}
			}
			o.devices[dev.MAC] = md
		} else {
			// Preserve unicast reachability if a later multicast pass also sees the device
			if existing.Reachable && !dev.Reachable && existing.IP == dev.IP && existing.DiscoveryMode == "unicast" {
				dev.Reachable = true
				dev.DiscoveryMode = "unicast"
			}
			existing.DeviceInfo = dev
			if existing.State == StateDiscovered || existing.State == StateSubnetMismatch || existing.State == StateUnactivated {
				if !dev.Reachable {
					existing.State = StateSubnetMismatch
					existing.Message = "与当前所选网卡不在同一网段（二层可见，三层不可达）"
				} else if dev.BFirst {
					existing.State = StateUnactivated
					existing.Message = "设备未激活，请先批量设置初始密码"
				} else {
					existing.State = StateDiscovered
					if dev.SameSubnet {
						existing.Message = "在线，可升级"
					} else {
						existing.Message = "跨网段路由可达，可升级"
					}
				}
			}
		}
	}
	o.appendLogLocked("扫描完成: 共发现 %d 台 reCamera Pro 设备", len(found))
	o.mu.Unlock()
	o.notify()

	return o.Snapshot().Devices, nil
}

// BatchActivate sets the initial password on selected unactivated (bFirst=true) devices.
func (o *Orchestrator) BatchActivate(ctx context.Context, macs []string, newPassword string) (map[string]string, error) {
	if len(newPassword) < 6 {
		return nil, fmt.Errorf("初始密码至少 6 位，且需包含大小写字母、数字、特殊字符中的至少 3 类")
	}
	o.mu.RLock()
	iface := o.selectedIface
	o.mu.RUnlock()
	if iface == nil {
		return nil, fmt.Errorf("请先选择主机网卡")
	}

	o.Log("开始批量激活 %d 台未设密设备...", len(macs))
	results := make(map[string]string)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, rawMAC := range macs {
		mac := strings.ToLower(rawMAC)
		o.mu.RLock()
		d, ok := o.devices[mac]
		if !ok || !d.Reachable {
			o.mu.RUnlock()
			continue
		}
		devCopy := d.DeviceInfo
		o.mu.RUnlock()

		wg.Add(1)
		go func(mac string, dev discovery.DeviceInfo) {
			defer wg.Done()
			port := dev.HTTPPort
			if dev.HTTPSEnabled {
				port = dev.HTTPSPort
			}
			cli, err := client.New(iface.IP, dev.IP, port, dev.HTTPSEnabled, o.chunkSizeBytes)
			if err == nil {
				err = cli.ActivateFirstPassword(ctx, newPassword)
			}
			o.mu.Lock()
			if cur, ok := o.devices[mac]; ok {
				if err != nil {
					cur.Message = "激活失败: " + err.Error()
					o.appendLogLocked("[%s] 激活失败: %v", dev.IP, err)
					mu.Lock()
					results[mac] = err.Error()
					mu.Unlock()
				} else {
					cur.BFirst = false
					cur.State = StateDiscovered
					cur.CustomUser = "admin"
					cur.customPasswd = newPassword
					cur.HasCustomPasswd = true
					cur.Message = "激活成功，已缓存新密码"
					o.appendLogLocked("[%s] 激活成功并已缓存新密码", dev.IP)
					mu.Lock()
					results[mac] = "ok"
					mu.Unlock()
				}
			}
			o.mu.Unlock()
			o.notify()
		}(mac, devCopy)
	}
	wg.Wait()
	return results, nil
}

// StartStagePush runs Stage A: throttled concurrent login + 512KB resumable Push + MD5 verify.
func (o *Orchestrator) StartStagePush(macs []string, autoTrigger bool) error {
	o.mu.Lock()
	if o.busy {
		o.mu.Unlock()
		return fmt.Errorf("已有任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("请先选择主机网卡")
	}
	if o.pkg == nil || !o.pkg.Valid {
		o.mu.Unlock()
		return fmt.Errorf("请先导入并选择有效的 update_ota.tar 固件包")
	}

	nowUnix := time.Now().Unix()
	var targets []string
	for _, raw := range macs {
		mac := strings.ToLower(raw)
		d, ok := o.devices[mac]
		if !ok {
			continue
		}
		if !d.Reachable {
			d.State = StateSubnetMismatch
			d.Message = "跨网段不可达设备禁止升级（请在搜索设置中开启其他网段扫描验证路由）"
			continue
		}
		if d.BFirst {
			d.State = StateUnactivated
			d.Message = "未激活设备，请先设置初始密码"
			continue
		}
		if d.UserdataFreeMB > 0 && d.UserdataFreeMB < o.pkg.RequiredFreeMB {
			d.State = StateUploadFailed
			d.Message = fmt.Sprintf("/userdata 剩余 %dMB 不足（需 >= %dMB）", d.UserdataFreeMB, o.pkg.RequiredFreeMB)
			continue
		}
		d.State = StateQueued
		d.ProgressPct = 0
		d.BytesSent = 0
		d.BytesTotal = o.pkg.SizeBytes
		d.PreUpgradeVer = d.FirmwareVersion
		d.StartedAtUnix = nowUnix
		d.ElapsedSec = 0
		d.Message = "排队等待分发槽位"
		targets = append(targets, mac)
	}

	if len(targets) == 0 {
		o.mu.Unlock()
		o.notify()
		return fmt.Errorf("没有符合升级条件的目标设备")
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.cancelJob = cancel
	o.busy = true
	o.phase = "uploading"
	concurrency := o.concurrency
	if maxAllowed := o.maxConcurrencyLocked(); concurrency > maxAllowed {
		concurrency = maxAllowed
		o.concurrency = maxAllowed
	}
	if concurrency < MinConcurrency {
		concurrency = MinConcurrency
		o.concurrency = MinConcurrency
	}
	iface := *o.selectedIface
	pkg := o.pkg.PackageInfo
	chunkSize := o.chunkSizeBytes
	o.appendLogLocked("阶段 A 启动: 向 %d 台设备分发 %s (并发上限=%d, 自动同步重启=%v)", len(targets), pkg.FileName, concurrency, autoTrigger)
	o.mu.Unlock()
	o.notify()

	go func() {
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		var readyMACs []string
		var readyMu sync.Mutex

		for _, mac := range targets {
			wg.Add(1)
			go func(mac string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()

				o.mu.Lock()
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
				d.State = StateUploading
				d.Message = "正在登录鉴权..."
				o.appendLogLocked("[%s] 开始登录鉴权 (账号=%s)", dev.IP, user)
				o.mu.Unlock()
				o.notify()

				port := dev.HTTPPort
				if dev.HTTPSEnabled {
					port = dev.HTTPSPort
				}
				cli, err := client.New(iface.IP, dev.IP, port, dev.HTTPSEnabled, chunkSize)
				if err != nil {
					o.setDeviceError(mac, StateUploadFailed, "创建客户端失败: "+err.Error())
					return
				}
				if err := cli.Login(ctx, user, pwd); err != nil {
					o.setDeviceError(mac, StateUploadFailed, err.Error())
					return
				}

				useFastStream := cli.SupportsStreamUpload(ctx)
				o.mu.Lock()
				if useFastStream {
					o.devices[mac].Message = "极速流式压缩上传中 (gzip)..."
					o.appendLogLocked("[%s] 登录成功，检测到 otarecvd，启用单连接流式+gzip 极速上传", dev.IP)
				} else {
					o.devices[mac].Message = "正在 512KB 分片上传固件..."
					o.appendLogLocked("[%s] 登录成功，设备未启用 otarecvd，自动降级为 512KB 分片上传", dev.IP)
				}
				o.mu.Unlock()
				o.notify()

				lastPct := -1
				progressCb := func(sent, total int64) {
					pct := 0
					if total > 0 {
						pct = int((sent * 100) / total)
					}
					if pct != lastPct {
						lastPct = pct
						o.mu.Lock()
						if cur, ok := o.devices[mac]; ok {
							cur.BytesSent = sent
							cur.BytesTotal = total
							cur.ProgressPct = pct
							if pct >= 100 {
								cur.State = StateVerifying
								cur.Message = "上传完成，设备校验与落盘中..."
							} else if useFastStream {
								cur.Message = fmt.Sprintf("流式压缩上传中 %d%%", pct)
							} else {
								cur.Message = fmt.Sprintf("分片上传中 %d%%", pct)
							}
						}
						o.mu.Unlock()
						o.notify()
					}
				}

				var streamRes *client.StreamUploadResult
				if useFastStream {
					streamRes, err = cli.UploadStreamGzip(ctx, pkg.Path, pkg.MD5, progressCb)
				} else {
					err = cli.UploadResumable(ctx, pkg.Path, pkg.MD5, progressCb)
				}
				if err != nil {
					o.setDeviceError(mac, StateUploadFailed, err.Error())
					return
				}

				o.mu.Lock()
				if cur, ok := o.devices[mac]; ok {
					cur.State = StateReady
					cur.ProgressPct = 100
					cur.BytesSent = pkg.SizeBytes
					cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
					cur.activeClient = cli
					if streamRes != nil && streamRes.WireBytes > 0 {
						ratio := float64(streamRes.RawBytes) / float64(streamRes.WireBytes)
						cur.Message = fmt.Sprintf("极速流式就绪 (压缩传输 %.1fMB, %.1fx, %ds)",
							float64(streamRes.WireBytes)/1048576.0, ratio, cur.ElapsedSec)
						o.appendLogLocked("[%s] 极速上传完成: 原包 %.1fMB → 传输 %.1fMB (%.1fx), 耗时 %ds, 已进入 READY",
							dev.IP, float64(streamRes.RawBytes)/1048576.0, float64(streamRes.WireBytes)/1048576.0, ratio, cur.ElapsedSec)
					} else {
						cur.Message = "固件校验通过，已就绪 (READY)"
						o.appendLogLocked("[%s] 上传与 MD5 校验通过，进入 READY 状态 (耗时 %ds)", dev.IP, cur.ElapsedSec)
					}
				}
				o.mu.Unlock()
				o.notify()

				readyMu.Lock()
				readyMACs = append(readyMACs, mac)
				readyMu.Unlock()
			}(mac)
		}

		wg.Wait()

		o.mu.Lock()
		o.busy = false
		o.phase = "ready_to_reboot"
		o.appendLogLocked("阶段 A 完成: %d/%d 台设备已就绪 (READY)", len(readyMACs), len(targets))
		o.mu.Unlock()
		o.notify()

		if autoTrigger && ctx.Err() == nil && len(readyMACs) > 0 {
			_ = o.SyncTriggerRecovery(readyMACs, 4*time.Minute)
		}
	}()

	return nil
}

// SyncTriggerRecovery runs Stage B (simultaneous POST /system/recovery to READY devices)
// followed by Stage C (MAC-based multicast verification polling).
func (o *Orchestrator) SyncTriggerRecovery(macs []string, verifyTimeout time.Duration) error {
	if verifyTimeout <= 0 {
		verifyTimeout = 4 * time.Minute
	}

	o.mu.Lock()
	if o.busy {
		o.mu.Unlock()
		return fmt.Errorf("已有任务正在执行中")
	}
	if o.selectedIface == nil {
		o.mu.Unlock()
		return fmt.Errorf("未选择主机网卡")
	}

	var targets []string
	if len(macs) == 0 {
		for mac, d := range o.devices {
			if d.State == StateReady {
				targets = append(targets, mac)
			}
		}
	} else {
		for _, raw := range macs {
			mac := strings.ToLower(raw)
			if d, ok := o.devices[mac]; ok && d.State == StateReady {
				targets = append(targets, mac)
			}
		}
	}

	if len(targets) == 0 {
		o.mu.Unlock()
		return fmt.Errorf("没有处于 READY（已就绪）状态的设备")
	}

	ctx, cancel := context.WithCancel(context.Background())
	o.cancelJob = cancel
	o.busy = true
	o.phase = "rebooting"
	iface := *o.selectedIface
	port := o.mcastPort
	targetVer := ""
	pkgMD5 := ""
	if o.pkg != nil {
		targetVer = o.pkg.TargetVersion
		pkgMD5 = o.pkg.MD5
	}
	o.appendLogLocked("阶段 B 启动: 向 %d 台 READY 设备同步下发 Recovery 刷写指令", len(targets))
	o.mu.Unlock()
	o.notify()

	go func() {
		sem := make(chan struct{}, MaxWiredConcurrency)
		var wg sync.WaitGroup
		pending := make(map[string]string)
		var pendMu sync.Mutex

		for _, mac := range targets {
			wg.Add(1)
			go func(mac string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				o.mu.Lock()
				d := o.devices[mac]
				cli := d.activeClient
				dev := d.DeviceInfo
				user := o.globalUser
				pwd := o.globalPasswd
				if d.HasCustomPasswd {
					if d.CustomUser != "" {
						user = d.CustomUser
					}
					pwd = d.customPasswd
				}
				d.State = StateRebooting
				d.Message = "正在下发同步刷机指令..."
				preVer := d.PreUpgradeVer
				o.mu.Unlock()
				o.notify()

				if cli == nil {
					p := dev.HTTPPort
					if dev.HTTPSEnabled {
						p = dev.HTTPSPort
					}
					var err error
					cli, err = client.New(iface.IP, dev.IP, p, dev.HTTPSEnabled, o.chunkSizeBytes)
					if err == nil {
						err = cli.Login(ctx, user, pwd)
					}
					if err != nil {
						o.setDeviceError(mac, StateUploadFailed, "触发前登录失败: "+err.Error())
						return
					}
				}

				if err := cli.TriggerRecovery(ctx); err != nil {
					o.setDeviceError(mac, StateUploadFailed, "触发 Recovery 失败: "+err.Error())
					return
				}

				o.mu.Lock()
				if cur, ok := o.devices[mac]; ok {
					cur.State = StateVerifyPolling
					cur.activeClient = nil
					cur.Message = "已进入 Recovery 刷写，等待重启上线验收..."
					o.appendLogLocked("[%s] 已触发 Recovery，等待刷写重启", dev.IP)
				}
				o.mu.Unlock()
				o.notify()

				pendMu.Lock()
				pending[mac] = preVer
				pendMu.Unlock()
			}(mac)
		}
		wg.Wait()

		o.mu.Lock()
		o.phase = "verifying"
		o.appendLogLocked("阶段 C 启动: 等待设备刷写完成并按 MAC 组播验收 (超时 %ds)", int(verifyTimeout.Seconds()))
		o.mu.Unlock()
		o.notify()

		select {
		case <-ctx.Done():
			o.finishJob("cancelled")
			return
		case <-time.After(12 * time.Second):
		}

		// Stage C: Poll via UDP multicast (catches DHCP IP changes) AND direct HTTPS fallback
		// on the device's last known IP (handles new firmware images that don't yet bundle discoverd).
		deadline := time.Now().Add(verifyTimeout)
		for len(pending) > 0 && time.Now().Before(deadline) && ctx.Err() == nil {
			o.mu.RLock()
			curSearchCfg := o.searchCfg
			o.mu.RUnlock()
			seenByMulticast := make(map[string]bool)
			found, err := o.runConfiguredScan(ctx, iface, port, curSearchCfg, false)
			if err == nil {
				for _, dev := range found {
					preVer, watching := pending[dev.MAC]
					if !watching {
						continue
					}
					seenByMulticast[dev.MAC] = true
					o.mu.Lock()
					cur, ok := o.devices[dev.MAC]
					if ok {
						cur.DeviceInfo = dev
					}
					o.mu.Unlock()

					matched := false
					if targetVer != "" && dev.FirmwareVersion == targetVer {
						matched = true
					} else if targetVer == "" && dev.FirmwareVersion != "" && dev.FirmwareVersion != preVer {
						matched = true
					}

					if !matched && dev.Reachable {
						o.mu.RLock()
						user := o.globalUser
						pwd := o.globalPasswd
						if cur != nil && cur.HasCustomPasswd {
							if cur.CustomUser != "" {
								user = cur.CustomUser
							}
							pwd = cur.customPasswd
						}
						o.mu.RUnlock()
						p := dev.HTTPPort
						if dev.HTTPSEnabled {
							p = dev.HTTPSPort
						}
						if cli, err := client.New(iface.IP, dev.IP, p, dev.HTTPSEnabled, o.chunkSizeBytes); err == nil {
							if cli.Login(ctx, user, pwd) == nil {
								if st, err := cli.GetUpdateStatus(ctx); err == nil && st.Status == "success" {
									matched = true
								}
							}
						}
					}

					o.mu.Lock()
					if cur, ok := o.devices[dev.MAC]; ok {
						if matched {
							cur.State = StateSuccess
							cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
							cur.Message = fmt.Sprintf("升级成功（版本 %s，IP %s）", dev.FirmwareVersion, dev.IP)
							if pkgMD5 != "" {
								o.canaryByMD5[pkgMD5] = true
							}
							o.appendLogLocked("[%s] 验收通过! 新版本=%s (总耗时 %ds)", dev.IP, dev.FirmwareVersion, cur.ElapsedSec)
							delete(pending, dev.MAC)
						} else if time.Since(deadline.Add(-verifyTimeout)) > 45*time.Second {
							cur.State = StateNotApplied
							cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
							cur.Message = fmt.Sprintf("设备已上线但版本未变（当前 %s），可重试", dev.FirmwareVersion)
							o.appendLogLocked("[%s] 警告: 已重新上线但版本未变 (%s)", dev.IP, dev.FirmwareVersion)
							delete(pending, dev.MAC)
						}
					}
					o.mu.Unlock()
					o.notify()
				}
			}

			// Direct IP fallback check for devices that didn't reply to multicast (e.g. discoverd not baked in yet)
			for mac, preVer := range pending {
				if seenByMulticast[mac] {
					continue
				}
				o.mu.RLock()
				cur, ok := o.devices[mac]
				if !ok || !cur.Reachable {
					o.mu.RUnlock()
					continue
				}
				dev := cur.DeviceInfo
				user := o.globalUser
				pwd := o.globalPasswd
				if cur.HasCustomPasswd {
					if cur.CustomUser != "" {
						user = cur.CustomUser
					}
					pwd = cur.customPasswd
				}
				o.mu.RUnlock()

				p := dev.HTTPPort
				if dev.HTTPSEnabled {
					p = dev.HTTPSPort
				}
				probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
				cli, err := client.New(iface.IP, dev.IP, p, dev.HTTPSEnabled, o.chunkSizeBytes)
				var st *client.UpdateStatus
				if err == nil && cli.Login(probeCtx, user, pwd) == nil {
					st, err = cli.GetUpdateStatus(probeCtx)
				}
				probeCancel()
				if err != nil || st == nil {
					continue
				}

				matched := st.Status == "success" ||
					(targetVer != "" && st.CurrentVersion == targetVer) ||
					(targetVer == "" && st.CurrentVersion != "" && st.CurrentVersion != preVer)
				o.mu.Lock()
				if cur, ok := o.devices[mac]; ok {
					if st.CurrentVersion != "" {
						cur.FirmwareVersion = st.CurrentVersion
					}
					if matched {
						cur.State = StateSuccess
						cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
						cur.Message = fmt.Sprintf("升级成功（版本 %s，IP %s）", cur.FirmwareVersion, dev.IP)
						if pkgMD5 != "" {
							o.canaryByMD5[pkgMD5] = true
						}
						o.appendLogLocked("[%s] 直连验收通过! 新版本=%s (总耗时 %ds)", dev.IP, cur.FirmwareVersion, cur.ElapsedSec)
						delete(pending, mac)
					} else if time.Since(deadline.Add(-verifyTimeout)) > 45*time.Second {
						cur.State = StateNotApplied
						cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
						cur.Message = fmt.Sprintf("设备已上线但版本未变（当前 %s），可重试", cur.FirmwareVersion)
						o.appendLogLocked("[%s] 警告: 设备已上线但版本未变 (%s)", dev.IP, cur.FirmwareVersion)
						delete(pending, mac)
					}
				}
				o.mu.Unlock()
				o.notify()
			}

			if len(pending) == 0 {
				break
			}
			select {
			case <-ctx.Done():
				o.finishJob("cancelled")
				return
			case <-time.After(5 * time.Second):
			}
		}

		o.mu.Lock()
		for mac := range pending {
			if cur, ok := o.devices[mac]; ok {
				cur.State = StateTimeoutOffline
				cur.ElapsedSec = time.Now().Unix() - cur.StartedAtUnix
				cur.Message = "验收超时未上线，请导出失败清单并用 SD 卡 / USB 排查"
				o.appendLogLocked("[%s] 超时未上线 (MAC=%s)", cur.IP, mac)
			}
		}
		o.appendLogLocked("同步升级任务结束")
		o.mu.Unlock()
		o.finishJob("done")
	}()

	return nil
}

func (o *Orchestrator) Cancel() {
	o.mu.Lock()
	if o.cancelJob != nil {
		o.cancelJob()
	}
	o.busy = false
	o.phase = "idle"
	o.appendLogLocked("用户手动中止了当前任务")
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) finishJob(phase string) {
	o.mu.Lock()
	o.busy = false
	o.phase = phase
	o.mu.Unlock()
	o.notify()
}

func (o *Orchestrator) setDeviceError(mac string, st DeviceState, msg string) {
	o.mu.Lock()
	if d, ok := o.devices[mac]; ok {
		d.State = st
		d.ElapsedSec = time.Now().Unix() - d.StartedAtUnix
		d.Message = msg
		o.appendLogLocked("[%s] %s", d.IP, msg)
	}
	o.mu.Unlock()
	o.notify()
}

// ExportCSV generates a UTF-8 BOM CSV report (all devices or failed-only).
func (o *Orchestrator) ExportCSV(failedOnly bool) []byte {
	snap := o.Snapshot()
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"MAC", "SN", "IP", "Netmask", "Board", "CurrentVersion", "State", "ElapsedSec", "Message"})
	for _, d := range snap.Devices {
		if failedOnly && (d.State == StateSuccess || d.State == StateDiscovered || d.State == StateReady) {
			continue
		}
		_ = w.Write([]string{
			d.MAC, d.SN, d.IP, d.Netmask, d.Board, d.FirmwareVersion, string(d.State), fmt.Sprintf("%d", d.ElapsedSec), d.Message,
		})
	}
	w.Flush()
	return buf.Bytes()
}
