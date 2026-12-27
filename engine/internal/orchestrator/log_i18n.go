package orchestrator

import (
	"regexp"
	"strings"
)

type logRule struct {
	re   *regexp.Regexp
	repl string
}

var (
	reLogTimestamp = regexp.MustCompile(`^(\[\d{2}:\d{2}:\d{2}\]\s*)(.*)$`)
	reLogIPPrefix  = regexp.MustCompile(`^(\[[^\]]+\]\s*)(.*)$`)

	// Ordered pattern rules covering all orchestrator, config, password, and IP log templates.
	logEnRules = []logRule{
		// Startup / General / Settings
		{regexp.MustCompile(`^reCameraPro Lab (v[^\s]+) 已启动 \(RV1126B 单槽 Recovery 批量升级引擎\)$`),
			"reCameraPro Lab $1 started (RV1126B Single-Slot Recovery Batch OTA Engine)"},
		{regexp.MustCompile(`^日志已清空$`), "Logs cleared"},
		{regexp.MustCompile(`^已更新搜索设置: 当前网段组播=(true|false), 其他网段扫描=(true|false) \((.*)\)$`),
			"Search settings updated: multicast=$1, ipRange=$2 ($3)"},
		{regexp.MustCompile(`^检测到无线网卡 \((.+)\)，并发烧录上限自动调整为 (\d+) 台，当前并发设为 (\d+) 台$`),
			"Wi-Fi adapter detected ($1); max concurrency auto-capped at $2, current set to $3"},
		{regexp.MustCompile(`^已选择主机网卡: (.+)$`),
			"Selected host NIC: $1"},
		{regexp.MustCompile(`^并发烧录数已限制在 (\d+)~(\d+) 台以内（请求 (\d+) 台，已调整为 (\d+) 台）$`),
			"Concurrency clamped to $1–$2 (requested $3, adjusted to $4)"},
		{regexp.MustCompile(`^已更新默认登录凭证 \(账号: (.+)\)$`),
			"Default login credentials updated (user: $1)"},
		{regexp.MustCompile(`^已更新独立登录凭证 \(账号: (.+)\)$`),
			"Per-device credentials updated (user: $1)"},
		{regexp.MustCompile(`^手动添加设备: (.+)$`),
			"Device added manually: $1"},
		{regexp.MustCompile(`^已从设备库移除 (\d+) 台设备$`),
			"Removed $1 device(s) from inventory"},

		// Firmware Library
		{regexp.MustCompile(`^固件加载失败 \((.+)\): (.*)$`),
			"Failed to load firmware ($1): $2"},
		{regexp.MustCompile(`^导入固件成功: (.+)$`),
			"Firmware imported: $1"},
		{regexp.MustCompile(`^固件校验未通过 \((.+)\): (.*)$`),
			"Firmware validation failed ($1): $2"},
		{regexp.MustCompile(`^切换当前固件: (.+)$`),
			"Active firmware switched to: $1"},
		{regexp.MustCompile(`^已从固件库移除 (\d+) 个固件包$`),
			"Removed $1 firmware package(s) from library"},

		// Discovery & Activation
		{regexp.MustCompile(`^开始在网卡 (.+) 发送当前网段组播扫描 \((.+)\)\.\.\.$`),
			"Starting L2 multicast scan on NIC $1 ($2)..."},
		{regexp.MustCompile(`^当前网段组播扫描失败: (.*)$`),
			"Multicast scan failed: $1"},
		{regexp.MustCompile(`^开始跨网段单播扫描: (.+) \(UDP (\d+), 经网卡 (.+)\)\.\.\.$`),
			"Starting cross-subnet unicast scan: $1 (UDP $2, via NIC $3)..."},
		{regexp.MustCompile(`^其他网段 IP 扫描失败: (.*)$`),
			"Cross-subnet IP scan failed: $1"},
		{regexp.MustCompile(`^扫描完成: 共发现 (\d+) 台 reCamera Pro 设备$`),
			"Scan completed: discovered $1 reCamera Pro device(s)"},
		{regexp.MustCompile(`^开始批量激活 (\d+) 台未设密设备\.\.\.$`),
			"Starting batch activation for $1 unactivated device(s)..."},
		{regexp.MustCompile(`^激活失败: (.*)$`),
			"Activation failed: $1"},
		{regexp.MustCompile(`^激活成功并已缓存新密码$`),
			"Activated successfully; new password cached in memory"},

		// Batch OTA Upgrade (Stages A / B / C)
		{regexp.MustCompile(`^阶段 A 启动: 向 (\d+) 台设备分发 (.+) \(并发上限=(\d+), 自动同步重启=(true|false)\)$`),
			"Stage A started: pushing $2 to $1 device(s) (concurrency=$3, autoReboot=$4)"},
		{regexp.MustCompile(`^开始登录鉴权 \(账号=(.+)\)$`),
			"Authenticating (user=$1)"},
		{regexp.MustCompile(`^登录成功，检测到 otarecvd，启用单连接流式\+gzip 极速上传$`),
			"Authenticated; otarecvd detected — using streaming + gzip fast upload"},
		{regexp.MustCompile(`^登录成功，设备未启用 otarecvd，自动降级为 512KB 分片上传$`),
			"Authenticated; otarecvd unavailable — falling back to 512KB chunked upload"},
		{regexp.MustCompile(`^极速上传完成: 原包 ([\d.]+MB) → 传输 ([\d.]+MB) \(([\d.]+x)\), 耗时 (\d+s), 已进入 READY$`),
			"Fast upload complete: raw $1 -> wire $2 ($3) in $4, state=READY"},
		{regexp.MustCompile(`^上传与 MD5 校验通过，进入 READY 状态 \(耗时 (\d+s)\)$`),
			"Upload & MD5 verified, state=READY ($1)"},
		{regexp.MustCompile(`^阶段 A 完成: (\d+)/(\d+) 台设备已就绪 \(READY\)$`),
			"Stage A complete: $1/$2 device(s) READY"},
		{regexp.MustCompile(`^阶段 B 启动: 向 (\d+) 台 READY 设备同步下发 Recovery 刷写指令$`),
			"Stage B started: triggering synchronized Recovery flash on $1 READY device(s)"},
		{regexp.MustCompile(`^已触发 Recovery，等待刷写重启$`),
			"Recovery triggered; waiting for flash and reboot"},
		{regexp.MustCompile(`^阶段 C 启动: 等待设备刷写完成并按 MAC 组播验收 \(超时 (\d+s)\)$`),
			"Stage C started: waiting for flash completion & MAC verification (timeout $1)"},
		{regexp.MustCompile(`^验收通过! 新版本=(.+) \(总耗时 (\d+s)\)$`),
			"Verified! New version=$1 (elapsed $2)"},
		{regexp.MustCompile(`^直连验收通过! 新版本=(.+) \(总耗时 (\d+s)\)$`),
			"Direct verification passed! New version=$1 (elapsed $2)"},
		{regexp.MustCompile(`^警告: 已重新上线但版本未变 \((.+)\)$`),
			"Warning: device back online but version unchanged ($1)"},
		{regexp.MustCompile(`^警告: 设备已上线但版本未变 \((.+)\)$`),
			"Warning: device online but version unchanged ($1)"},
		{regexp.MustCompile(`^超时未上线 \((.+)\)$`),
			"Timed out waiting for device to come online ($1)"},
		{regexp.MustCompile(`^同步升级任务结束$`),
			"Synchronized batch OTA job finished"},
		{regexp.MustCompile(`^用户手动中止了当前任务$`),
			"Current job cancelled by user"},

		// Config Cloning
		{regexp.MustCompile(`^配置包加载失败 \((.+)\): (.*)$`),
			"Failed to load config package ($1): $2"},
		{regexp.MustCompile(`^导入配置包成功: (.+), 网络=(.+)\)$`),
			"Config package imported: $1, net=$2)"},
		{regexp.MustCompile(`^配置包校验未通过 \((.+)\): (.*)$`),
			"Config package validation failed ($1): $2"},
		{regexp.MustCompile(`^切换当前配置包: (.+)$`),
			"Active config package switched to: $1"},
		{regexp.MustCompile(`^已从配置库移除 (\d+) 个配置包$`),
			"Removed $1 config package(s) from library"},
		{regexp.MustCompile(`^开始从样板机导出配置 \(/config/export\)\.\.\.$`),
			"Exporting config from reference device (/config/export)..."},
		{regexp.MustCompile(`^导出配置失败: (.*)$`),
			"Config export failed: $1"},
		{regexp.MustCompile(`^批量配置导入启动: 目标 (\d+) 台, 配置 (.+) \(模式=保留各设备原有 IP/网络配置, ([\d.]+ MB), 并发=(\d+), 自动重启=(true|false)\)$`),
			"Batch config import started: $1 target(s), pkg=$2 (mode=preserve_network, $3, concurrency=$4, autoReboot=$5)"},
		{regexp.MustCompile(`^批量配置导入启动: 目标 (\d+) 台, 配置 (.+) \(模式=统一转为 DHCP, 已清除静态 IP ([^,]+), ([\d.]+ MB), 并发=(\d+), 自动重启=(true|false)\)$`),
			"Batch config import started: $1 target(s), pkg=$2 (mode=dhcp, cleared static IP $3, $4, concurrency=$5, autoReboot=$6)"},
		{regexp.MustCompile(`^批量配置导入启动: 目标 (\d+) 台, 配置 (.+) \(模式=沿用配置包原样 IP, ([\d.]+ MB), 并发=(\d+), 自动重启=(true|false)\)$`),
			"Batch config import started: $1 target(s), pkg=$2 (mode=keep_archive, $3, concurrency=$4, autoReboot=$5)"},
		{regexp.MustCompile(`^配置导入登录失败: (.*)$`),
			"Config import login failed: $1"},
		{regexp.MustCompile(`^配置导入失败: (.*)$`),
			"Config import failed: $1"},
		{regexp.MustCompile(`^配置已写入，但触发重启失败: (.*)$`),
			"Config written, but reboot trigger failed: $1"},
		{regexp.MustCompile(`^配置导入成功并已触发重启 \((.+)\)$`),
			"Config imported and reboot triggered ($1)"},
		{regexp.MustCompile(`^配置导入成功（未自动重启, (.+)）$`),
			"Config imported (no auto-reboot, $1)"},
		{regexp.MustCompile(`^批量配置导入完成: 成功 (\d+) 台, 失败 (\d+) 台$`),
			"Batch config import finished: $1 succeeded, $2 failed"},
		{regexp.MustCompile(`^用户手动中止了批量配置导入任务$`),
			"Batch config import cancelled by user"},

		// Batch Password Modification
		{regexp.MustCompile(`^已导入改密模板 (.+): 共 (\d+) 行 \(有效 (\d+), 异常/跳过 (\d+), 需自动添加 (\d+)\)$`),
			"Password CSV template imported ($1): $2 rows ($3 valid, $4 invalid/skipped, $5 to auto-add)"},
		{regexp.MustCompile(`^在线批量改密启动: 目标 (\d+) 台设备 \(并发=(\d+)\)$`),
			"Online batch password change started: $1 target(s) (concurrency=$2)"},
		{regexp.MustCompile(`^模板批量改密启动: 目标 (\d+) 台设备 \(并发=(\d+), 自动添加=(true|false)\)$`),
			"Template batch password change started: $1 target(s) (concurrency=$2, autoAdd=$3)"},
		{regexp.MustCompile(`^密码初始化失败: (.*)$`),
			"Initial password activation failed: $1"},
		{regexp.MustCompile(`^改密前登录失败: (.*)$`),
			"Login before password change failed: $1"},
		{regexp.MustCompile(`^修改密码失败: (.*)$`),
			"Password change failed: $1"},
		{regexp.MustCompile(`^密码修改成功 \(模式=(.+), 账号=(.+)\)$`),
			"Password updated successfully (mode=$1, user=$2)"},
		{regexp.MustCompile(`^已同步将软件全局默认登录密码更新为新密码$`),
			"Global session default password synced to new password"},
		{regexp.MustCompile(`^批量改密完成 \((.+)\): 成功 (\d+) 台, 失败 (\d+) 台$`),
			"Batch password change finished ($1): $2 succeeded, $3 failed"},
		{regexp.MustCompile(`^用户手动中止了批量改密任务$`),
			"Batch password change cancelled by user"},

		// Batch IP Modification & Available IP Probe
		{regexp.MustCompile(`^已导入批量改 IP 模板 (.+): 共 (\d+) 行 \(有效 (\d+), 异常 (\d+), 待新增设备 (\d+)\)$`),
			"Batch IP CSV template imported ($1): $2 rows ($3 valid, $4 invalid, $5 to auto-add)"},
		{regexp.MustCompile(`^在线批量改 IP 启动: 目标 (\d+) 台, 模式=(.+) \(并发=(\d+)\)$`),
			"Online batch IP update started: $1 target(s), mode=$2 (concurrency=$3)"},
		{regexp.MustCompile(`^模板批量改 IP 启动: 目标 (\d+) 台设备 \(并发=(\d+), 自动添加=(true|false), 自动导出结果=(true|false)\)$`),
			"Template batch IP update started: $1 target(s) (concurrency=$2, autoAdd=$3, autoExport=$4)"},
		{regexp.MustCompile(`^跨网段组播改 IP 失败 \((.+)\): (.*)$`),
			"Cross-subnet L2 multicast IP change failed ($1): $2"},
		{regexp.MustCompile(`^改 IP 登录失败: (.*)$`),
			"Login for IP change failed: $1"},
		{regexp.MustCompile(`^修改 IP 失败: (.*)$`),
			"IP update failed: $1"},
		{regexp.MustCompile(`^修改 IP 成功 -> (.+)$`),
			"IP updated -> $1"},
		{regexp.MustCompile(`^批量改 IP 完成: 成功 (\d+) 台, 失败 (\d+) 台（结果已自动保存至 (.+)）$`),
			"Batch IP update finished: $1 succeeded, $2 failed (report auto-saved to $3)"},
		{regexp.MustCompile(`^批量改 IP 完成: 成功 (\d+) 台, 失败 (\d+) 台$`),
			"Batch IP update finished: $1 succeeded, $2 failed"},
		{regexp.MustCompile(`^用户手动中止了批量改 IP 任务$`),
			"Batch IP update cancelled by user"},
		{regexp.MustCompile(`^启动二层组播加密改 IP \(MAC=([^,]+), 模式=([^,]+), 目标=(.+)\)\.\.\.$`),
			"Starting L2 multicast encrypted IP change (MAC=$1, mode=$2, target=$3)..."},
		{regexp.MustCompile(`^二层组播改 IP 失败: (.*)$`),
			"L2 multicast IP change failed: $1"},
		{regexp.MustCompile(`^二层组播改 IP 成功 -> (.+)$`),
			"L2 multicast IP updated -> $1"},
		{regexp.MustCompile(`^二层组播切换 DHCP 成功 \(MAC=([^，]+)，请刷新设备查看新 IP\)$`),
			"L2 multicast switched to DHCP (MAC=$1; refresh devices to see new IP)"},
		{regexp.MustCompile(`^可用 IP 检测启动: 网卡 (.+), 区间 (.+)$`),
			"Available IP check started: NIC $1, range $2"},
		{regexp.MustCompile(`^可用 IP 检测完成: 共 (\d+) 个，空闲 (\d+) 个，已占用 (\d+) 个$`),
			"Available IP check completed: $1 total, $2 free, $3 used"},

		// Batch device rename logs
		{regexp.MustCompile(`^已导入批量改名模板 (.+): 共 (\d+) 行 \(有效 (\d+), 异常 (\d+), 待新增设备 (\d+)\)$`),
			"Imported batch rename template $1: $2 rows ($3 valid, $4 invalid, $5 new)"},
		{regexp.MustCompile(`^在线批量改名启动: 目标 (\d+) 台, 模式=([^,]+), 同步OSD=([^ ]+) \(并发=(\d+)\)$`),
			"Online batch rename started: $1 target(s), mode=$2, syncOSD=$3 (concurrency=$4)"},
		{regexp.MustCompile(`^模板批量改名启动: 目标 (\d+) 台设备 \(并发=(\d+), 自动添加=([^,]+), 同步OSD=([^)]+)\)$`),
			"Template batch rename started: $1 target(s) (concurrency=$2, autoAdd=$3, syncOSD=$4)"},
		{regexp.MustCompile(`^改名登录失败: (.*)$`),
			"Login for rename failed: $1"},
		{regexp.MustCompile(`^修改设备名称失败: (.*)$`),
			"Device rename failed: $1"},
		{regexp.MustCompile(`^修改设备名称成功 -> (.+) \(syncOSD=([^)]+)\)$`),
			"Device renamed -> $1 (syncOSD=$2)"},
		{regexp.MustCompile(`^批量改名完成: 成功 (\d+) 台, 失败 (\d+) 台（结果已自动保存至 (.+)）$`),
			"Batch rename finished: $1 succeeded, $2 failed (report auto-saved to $3)"},
		{regexp.MustCompile(`^批量改名完成: 成功 (\d+) 台, 失败 (\d+) 台$`),
			"Batch rename finished: $1 succeeded, $2 failed"},
		{regexp.MustCompile(`^用户手动中止了批量改名任务$`),
			"Batch rename cancelled by user"},

		// Common failDevice() messages forwarded to logs
		{regexp.MustCompile(`^登录失败: (.*)$`), "Login failed: $1"},
		{regexp.MustCompile(`^上传失败: (.*)$`), "Upload failed: $1"},
		{regexp.MustCompile(`^上传中断: (.*)$`), "Upload interrupted: $1"},
		{regexp.MustCompile(`^校验失败: (.*)$`), "Verification failed: $1"},
		{regexp.MustCompile(`^触发 Recovery 失败: (.*)$`), "Recovery trigger failed: $1"},
		{regexp.MustCompile(`^触发重启失败: (.*)$`), "Reboot trigger failed: $1"},
		{regexp.MustCompile(`^跨网段不可达设备禁止升级.*$`),
			"Cross-subnet unreachable device cannot be upgraded (configure L3 scan in Search Settings)"},
		{regexp.MustCompile(`^未激活设备，请先设置初始密码$`),
			"Device unactivated; please set an initial password first"},
		{regexp.MustCompile(`^/userdata 剩余 (\d+MB) 不足（需 >= (\d+MB)）$`),
			"Insufficient /userdata free space: $1 (requires >= $2)"},
		{regexp.MustCompile(`^验收超时未上线，请导出失败清单并用 SD 卡 / USB 排查$`),
			"Timed out waiting for reboot; export failed CSV and inspect via SD card / USB"},
	}

	logTailReplacer = strings.NewReplacer(
		"静态IP ", "Static ",
		"（请先设置默认凭证或单台独立凭证）", " (please configure default or per-device credentials)",
		"（原密码可能错误 / 401）", " (wrong current password / 401)",
		"密码错误", "wrong password",
		"鉴权失败", "authentication failed",
		"登录失败", "login failed",
		"连接超时", "connection timed out",
		"连接失败", "connection failed",
		"未收到设备应答", "no response from device",
		"设备应用网络配置失败", "device failed to apply network config",
		"任务已取消", "task cancelled",
		"已取消", "cancelled",
	)
)

// TranslateLogLineEn translates a timestamped Chinese orchestrator log line into English.
func TranslateLogLineEn(line string) string {
	tsPrefix := ""
	body := line
	if m := reLogTimestamp.FindStringSubmatch(line); m != nil {
		tsPrefix = m[1]
		body = m[2]
	}

	ipPrefix := ""
	if m := reLogIPPrefix.FindStringSubmatch(body); m != nil {
		ipPrefix = m[1]
		body = m[2]
	}

	translated := body
	for _, r := range logEnRules {
		if r.re.MatchString(translated) {
			translated = r.re.ReplaceAllString(translated, r.repl)
			break
		}
	}
	translated = logTailReplacer.Replace(translated)
	return tsPrefix + ipPrefix + translated
}
