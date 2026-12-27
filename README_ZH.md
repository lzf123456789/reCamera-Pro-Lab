# reCameraProLab

[English](README.md) | **简体中文**

**reCameraProLab** 是一款面向 **reCamera Pro（RV1126B）** 系列的轻量级、纯离线局域网批量部署与固件运维桌面软件。

采用 **Go 并发核心引擎 + 原生 Win32 WebView2 桌面壳**（同时提供可选 Rust Tauri v2 打包壳），单文件仅约 7~8 MB、零外网依赖、低内存占用，适用于客户现场批量交付与产线运维。

---

## 核心功能

### 1. 设备发现与设备库（`设备库`）
- **主机网卡绑定**：支持选择任意 IPv4 有线或 Wi-Fi 网卡，自动识别子网掩码与默认网关。
- **二层 UDP 组播发现**：通过 `239.255.255.250:37029`（TTL=1）1~2 秒发现同一二层交换机广播域内的全部相机，即使设备与电脑跨网段或存在 IP 冲突也可准确识别。
- **跨网段单播扫描**：支持按起止 IP 区间进行三层跨路由/跨 VLAN 单播探测（单次最高 4,096 个 IP）。
- **批量首次激活与凭证管理**：支持出厂未激活设备（`bFirst=true`）一键批量初始化设密，支持全局默认凭证与单台独立凭证（仅驻留内存，不落明文磁盘）。

![设备发现与设备库](docs/images/devices.png)

### 2. 批量同步 OTA 升级（`固件库` & `批量升级`）
- **固件库自动校验**：导入任意文件名的未压缩 `update_ota.tar` 升级包，实时展示导入进度条，自动校验内部 `boot.img`、`rootfs.img`、`RK_OTA_update.sh` 完整性并以 MD5 去重。

![固件库管理](docs/images/firmware.png)

- **两阶段同步刷写**：
  - **阶段 A（并发限流分发校验）**：优先走高速流式接收通道（自动回退 512 KB 分片断点续传），完成 MD5 与 tar 校验进入 `READY` 状态，期间不影响设备正常运行。
  - **阶段 B（同步触发 Recovery 与 MAC 验收）**：统一触发全部 `READY` 设备进入单槽 Recovery 刷写，重启后按 MAC/SN 自动核对版本（兼容 DHCP 换 IP）。
- **动态并发上限保护**：按网卡类型强制限流（有线默认 10 台、上限 20 台；Wi-Fi 默认 4 台、上限 5 台），内置小批量样机先行验证提示。

![批量同步 OTA 升级](docs/images/batch-ota.png)

### 3. 样板机配置克隆（`配置克隆`）
- **导出与批量同步**：支持直接从调好的样板机导出 `config.tar` 或导入本地配置包，并发原子下发到多台同型号设备并可选自动重启生效。
- **三种目标 IP 同步策略**：
  1. **保留各设备原有 IP / 网络配置（默认推荐）**：通过设备端 `preserve_network=1` 事务保护，零额外带宽原样保留每台设备的静态/DHCP、DNS 与 Wi-Fi 配置。
  2. **统一转为 DHCP**：在纯 GNU tar 格式下自动改写 `rknetd.ini`、`rkipc.ini` 与 `eth0_dns_mode`，避免新机批量部署 IP 冲突。
  3. **沿用配置包原样 IP**：适合单台故障机原样恢复（多台勾选时带防冲突二次确认）。
- 全程自动保护目标设备原有登录密码、JWT 密钥与 SSL 证书私钥。

![样板机配置克隆](docs/images/config-clone.png)

### 4. 批量修改密码（`批量改密`）
- **在线统一改密**：支持多台设备统一改为相同强密码（本地与设备端双重校验 ≥6 位且含至少 3 类字符；未激活机自动用出厂密码激活；设备端原子同步更新 `admin` 与 `root`；成功后自动同步软件内存凭证）。
- **CSV 模板差异化改密**：支持导出已选/全部设备或空模板（UTF-8 BOM，Excel 打开不乱码，绝不导出已有明文密码），离线填完导入逐行预校验，支持自动添加未在列表中的设备，并可导出无明文密码的结果清单。
- 页面内置完整离线 **「帮助手册」**。

![批量修改密码](docs/images/batch-password.png)

### 5. 批量修改 IP 与可用 IP 检测（`批量改IP`）
- **模板修改与在线批量修改**：
  - 支持导出已有设备或空模板（支持 `static` 与 `dhcp` 混合配置），导入时自动校验掩码、同网段网关及**整表目标 IP 重复冲突**；支持自动添加未在列表中的设备，以及任务完成后**结果自动导出至本地**（默认 `~/reCameraProLab_Reports`）并一键 **打开文件夹**。
  - 在线模式支持连续递增分配静态 IP（自动跳过 `.0`、`.255`、网关与本机 IP）或一键切换为 DHCP。
- **跨网段二层组播加密改 IP**：
  - 当设备与本机处于同一交换机广播域但不在同一 IP 网段（如本机 `192.168.8.x`、相机 `192.168.246.x`）时，无需修改电脑 IP，在「设备库」或「批量改IP」中直接按 MAC 通过 **RSA-2048 + 一次性 Nonce 挑战-应答** 加密改回同网段或切换 DHCP。
- **可视化可用 IP 检测工具（`IP检测工具`）**：
  - 8 列实时可视化矩阵直观区分 **空闲（白色）**、**占用（红色）**、**待检测（淡蓝）**，Windows 下免管理员权限调用系统原生二层 `SendARP`（防禁 Ping 漏检）+ 常用端口探测，支持导出检测结果 CSV 及点击空闲格子快速填入目标 IP。

![批量修改 IP](docs/images/batch-ip.png)

### 6. 批量修改设备名称（`批量改名`）
- **在线批量改名**：支持按 IP 顺序自动递增命名（自定义名称前缀、起始序号与补零位数，实时预览如 `reCamera Pro-01, reCamera Pro-02...`），也支持为选中设备批量设置统一名称。
- **CSV 模板差异化改名**：支持导出当前设备名称或空模板（UTF-8 BOM，Excel 打开不乱码），离线编辑后导入逐行预校验，支持任务完成后结果自动导出至本地并一键 **打开文件夹**。
- **可选同步视频 OSD 与跨升级保留**：支持勾选同步更新视频画面 OSD 通道名；设备自定义名称（UTF-8，最长 64 字节，出厂默认 `reCamera Pro`）独立持久化，OTA 升级与配置克隆时自动保留不被覆盖。

![批量修改设备名称](docs/images/batch-rename.png)

---

## 目录结构

```text
reCamera-Pro-Lab/
├── README.md                 # 英文说明文档
├── README_ZH.md              # 简体中文说明文档
├── docs/images/              # README 界面截图资源
├── engine/                   # Go 核心引擎 + 内嵌离线 Web UI
│   ├── cmd/recamera-ota-engine/  # 程序入口、CLI 模式与 Win32 WebView2 原生窗口宿主
│   └── internal/
│       ├── client/           # 设备 HTTPS/HTTP 客户端（RSA 登录、OTA、配置、改密、改 IP、改名/OSD）
│       ├── configpkg/        # config.tar 结构校验与 GNU tar DHCP 脱敏改写
│       ├── discovery/        # UDP 组播/单播发现与二层组播加密改 IP 客户端
│       ├── filedialog/       # Windows 原生文件打开/保存框与系统文件夹打开
│       ├── firmware/         # 流式 tar 结构校验与 MD5 计算
│       ├── ipprobe/          # 跨平台网段可用 IP 检测引擎（SendARP / ICMP / TCP）
│       ├── netif/            # 本机 IPv4 网卡与默认网关枚举
│       ├── orchestrator/     # 有界并发批量编排（OTA、配置、改密、改 IP、改名）与 SSE 实时状态广播
│       └── server/           # 本地控制 API、SSE 推送与内嵌中英双语前端页面（ui/index.html）
└── desktop/                  # 可选 Rust Tauri v2 桌面安装包外壳
    ├── build-windows.ps1
    └── src-tauri/
```

---

## 编译与运行

### 环境要求
- **Go 1.22+**（纯标准库实现，支持 `CGO_ENABLED=0` 跨平台静态编译）
- Windows 运行桌面界面需系统内置 **WebView2 Runtime**（Windows 10/11 默认自带）

### 运行单元测试
```bash
cd engine
go test -race -v ./...
```

### 编译 Windows 单文件原生桌面软件（Linux / Windows 均可直接交叉编译）
```bash
cd engine
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-H=windowsgui -s -w" \
  -o ../dist/reCameraProLab-win-x64.exe ./cmd/recamera-ota-engine
```

### 编译 Linux 可执行文件
```bash
cd engine
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
  -o ../dist/reCameraProLab-linux-x64 ./cmd/recamera-ota-engine
```

### 构建可选 Rust Tauri v2 安装包（Windows）
在已安装 Rust（MSVC 工具链）、Go 及 `tauri-cli`（`cargo install tauri-cli`）的 Windows 环境执行：
```powershell
cd desktop
.\build-windows.ps1
```

---

## 命令行自动化模式（产线 / CI）

同一可执行文件也支持纯命令行模式：

```bash
# 列出本机可用 IPv4 网卡
./reCameraProLab-linux-x64 --list-ifaces

# 在指定网卡扫描局域网设备
./reCameraProLab-linux-x64 --nic 192.168.8.122 --scan

# 批量上传校验固件，全部 READY 后自动同步触发 Recovery 刷写
./reCameraProLab-linux-x64 --nic 192.168.8.122 \
  --firmware /path/to/update_ota.tar \
  --target-version V1.3.2 \
  --password YourAdminPassword \
  --concurrency 10 \
  --sync-trigger
```

---

## 安全与并发说明
- **零明文落盘**：设备凭证与导入的改密模板明文仅保存于当前进程内存，不写入磁盘，也不在导出模板或结果报告中输出明文密码。
- **端到端加密鉴权**：登录、改密与二层跨网段改 IP 均使用 RSA 公钥加密；二层组播改 IP 额外结合 20 秒一次性 Nonce 防重放与错误次数限流。
- **有界并发与防死锁状态机**：所有批量任务统一采用有界信号量通道 + `context.WithCancel` + `sync.RWMutex`，配合非阻塞 SSE 广播，确保高并发下 UI 流畅且不阻塞工作协程。
