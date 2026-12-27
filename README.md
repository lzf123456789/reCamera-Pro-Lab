# reCameraProLab

**English** | [简体中文](README_ZH.md)

**reCameraProLab** is a lightweight, 100% offline LAN batch deployment, firmware upgrade, and fleet maintenance desktop tool for **reCamera Pro (RV1126B)** cameras.

Built with a **Go concurrency core + native Win32 WebView2 desktop shell** (and optional Rust Tauri v2 wrapper), it delivers a single-binary (~7–8 MB), zero-CDN, low-memory workflow for field engineers and factory delivery teams.

---

## Key Features

### 1. Device Discovery & Inventory
- **Host NIC Binding**: Select any IPv4 wired or Wi-Fi network adapter with automatic subnet and default gateway detection.
- **L2 Multicast Discovery**: Sends UDP multicast probes (`239.255.255.250:37029`, TTL=1) to discover all cameras in the same L2 broadcast domain within 1–2 seconds—even when cameras are on a different IP subnet or have conflicting IPs.
- **Cross-Subnet Unicast Scan**: Optional L3 IP-range unicast scanning (up to 4,096 IPs per scan) for routed/cross-VLAN deployments.
- **Batch First-Boot Activation**: Initialize factory-unactivated devices (`bFirst=true`) in bulk, plus per-device or global in-memory credential management (never persisted as plaintext on disk).

![Device Discovery & Inventory](docs/images/devices.png)

### 2. Batch Synchronized OTA Upgrade
- **Firmware Library & Validation**: Imports uncompressed `update_ota.tar` packages (regardless of filename) with real-time progress bar, structural validation (`boot.img`, `rootfs.img`, `RK_OTA_update.sh`), and MD5 deduplication.

![Firmware Library](docs/images/firmware.png)

- **Two-Stage Safe Rollout**:
  - **Stage A (Concurrent Throttled Push)**: Streams firmware over high-speed `otarecvd` (with automatic fallback to 512 KB resumable chunked upload) and verifies integrity (`READY`) without interrupting live operation.
  - **Stage B (Synchronized Recovery Flash & Verification)**: Triggers `/system/recovery` across all `READY` devices simultaneously and verifies upgrade completion by MAC/SN (survives DHCP IP changes).
- **Dynamic Concurrency Caps**: Enforces safe concurrency limits by adapter type (Wired: default 10, max 20; Wi-Fi: default 4, max 5) plus built-in canary upgrade guidance.

![Batch OTA Upgrade](docs/images/batch-ota.png)

### 3. Template Configuration Cloning
- **Export & Import**: Export a calibrated template camera's `config.tar` directly over `/config/export` or import a local `config.tar` archive, then batch-deploy atomically across target devices.
- **Three Network / IP Sync Policies**:
  1. **Preserve Each Device's Original IP / Network (Default)**: Uses device-side `preserve_network=1` atomic preservation to keep each target camera's existing static/DHCP IPv4, DNS, and Wi-Fi profiles untouched with zero extra bandwidth.
  2. **Convert All to DHCP**: Sanitizes `rknetd.ini`, `rkipc.ini`, and `eth0_dns_mode` to DHCP in pure GNU tar format to prevent IP conflicts during fresh unboxing.
  3. **Keep Archive IP Verbatim**: Intended for single-device restore (includes multi-device IP conflict confirmation).
- Automatically preserves device-local credentials, JWT secrets, and SSL certificates/keys.

![Template Configuration Cloning](docs/images/config-clone.png)

### 4. Batch Password Modification
- **Online Batch Modify**: Set a unified strong password across selected cameras (validates policy: ≥6 chars and ≥3 character classes; auto-handles unactivated devices; atomically updates both `admin` and `root` on device; auto-syncs cached credentials).
- **CSV Template Modify**: Export selected/all devices or an empty UTF-8 BOM CSV template (never exports existing plaintext passwords), fill offline in Excel, validate row-by-row on import, optionally auto-add missing devices, and export password-free result reports.
- Includes a built-in offline **Help Manual**.

![Batch Password Modification](docs/images/batch-password.png)

### 5. Batch IP Modification & Available IP Detector
- **CSV Template & Online Sequential Modify**:
  - Export selected/all devices or an empty template (`static` / `dhcp`), validate IPv4/netmask/gateway consistency and duplicate target IPs before execution, auto-add missing devices, and auto-export timestamped result CSVs to `~/reCameraProLab_Reports` with one-click **Open Folder**.
  - Online mode supports sequential static IP allocation (auto-skipping `.0`, `.255`, gateway, and host IP) or one-click switch to DHCP.
- **L2 Multicast Encrypted Cross-Subnet IP Change**:
  - Devices on a different IP subnet (e.g., PC `192.168.8.x` vs. camera `192.168.246.x` on the same L2 switch) can be reconfigured directly by MAC without changing the host PC's IP—using a 2-step RSA-2048 + single-use nonce challenge-response authenticated against the device admin password.
- **Visual Available IP Detector**:
  - Real-time 8-column IP grid showing **Free (white)**, **Occupied (red)**, and **Pending (blue)** addresses, powered by privilege-free Windows native L2 `SendARP` (or ARP/ICMP on Linux) + multi-port TCP probing, with CSV export and click-to-fill idle IPs.

![Batch IP Modification](docs/images/batch-ip.png)

### 6. Batch Device Renaming
- **Online Batch Rename**: Assign sequential device names by IP order with a customizable prefix, start index, and zero-padded digits (with live preview, e.g. `reCamera Pro-01, reCamera Pro-02...`), or apply a unified name to all selected devices.
- **CSV Template Modify**: Export current device names or an empty UTF-8 BOM CSV template, edit offline in Excel, validate on import, and auto-export timestamped rename reports locally with one-click **Open Folder**.
- **Optional Video OSD Sync & Persistence**: Optionally synchronize each new device name to its video OSD channel overlay; custom names (UTF-8, up to 64 bytes; default `reCamera Pro`) are persisted per device and automatically preserved across OTA upgrades and Config Cloning.

![Batch Device Renaming](docs/images/batch-rename.png)

---

## Project Structure

```text
reCamera-Pro-Lab/
├── README.md                 # English documentation
├── README_ZH.md              # Simplified Chinese documentation
├── docs/images/              # UI screenshots for README
├── engine/                   # Go core engine + embedded offline UI
│   ├── cmd/recamera-ota-engine/  # Entry point, CLI & native Win32 WebView2 host
│   └── internal/
│       ├── client/           # Device HTTPS/HTTP API client (RSA login, OTA, config, password, LAN, rename/OSD)
│       ├── configpkg/        # GNU tar inspection & DHCP sanitization
│       ├── discovery/        # UDP multicast/unicast discovery & L2 encrypted IP config
│       ├── filedialog/       # Native Windows Open/Save dialogs & folder opener
│       ├── firmware/         # Streaming tar validation & MD5 inspection
│       ├── ipprobe/          # Cross-platform LAN IP availability scanner (SendARP / ICMP / TCP)
│       ├── netif/            # IPv4 interface & default gateway enumeration
│       ├── orchestrator/     # Concurrency-bounded batch orchestrators (OTA, config, password, IP, rename) & SSE state
│       └── server/           # Local HTTP API, SSE event stream & embedded bilingual UI (ui/index.html)
└── desktop/                  # Optional Rust Tauri v2 desktop wrapper
    ├── build-windows.ps1
    └── src-tauri/
```

---

## Build & Run

### Prerequisites
- **Go 1.22+** (standard library only, `CGO_ENABLED=0` cross-compilation supported)
- **Windows WebView2 Runtime** (pre-installed on Windows 10/11) for native desktop window mode

### Run Unit Tests
```bash
cd engine
go test -race -v ./...
```

### Build Single-File Windows Desktop App (from Linux or Windows)
```bash
cd engine
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-H=windowsgui -s -w" \
  -o ../dist/reCameraProLab-win-x64.exe ./cmd/recamera-ota-engine
```

### Build Linux Binary
```bash
cd engine
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
  -o ../dist/reCameraProLab-linux-x64 ./cmd/recamera-ota-engine
```

### Build Optional Rust Tauri v2 Installer (Windows)
Requires Rust (MSVC toolchain), Go, and `tauri-cli` (`cargo install tauri-cli`):
```powershell
cd desktop
.\build-windows.ps1
```

---

## CLI Automation Mode

The same binary also supports headless CLI automation for factory lines or CI pipelines:

```bash
# List available IPv4 network interfaces
./reCameraProLab-linux-x64 --list-ifaces

# Scan devices on a specific host NIC
./reCameraProLab-linux-x64 --nic 192.168.8.122 --scan

# Batch upload, verify MD5, and synchronously trigger Recovery flash
./reCameraProLab-linux-x64 --nic 192.168.8.122 \
  --firmware /path/to/update_ota.tar \
  --target-version V1.3.2 \
  --password YourAdminPassword \
  --concurrency 10 \
  --sync-trigger
```

---

## Security & Concurrency Design
- **Zero Plaintext Disk Persistence**: Global and per-device passwords stay strictly in process memory; exported templates and result CSVs never contain plaintext passwords.
- **Encrypted Credential Transport**: Login, password changes, and L2 cross-subnet IP commands use RSA public-key encryption; L2 multicast commands enforce single-use 20s nonces and rate-limited password checks.
- **Bounded Concurrency & Deadlock-Free State**: Every batch operation uses a bounded semaphore channel (`sem`) + `context.WithCancel` + `sync.RWMutex` with non-blocking SSE snapshot broadcasting.
