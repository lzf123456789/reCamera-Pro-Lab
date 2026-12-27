package server

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"recamera-ota-engine/internal/filedialog"
	"recamera-ota-engine/internal/netif"
	"recamera-ota-engine/internal/orchestrator"
)

//go:embed ui/*
var uiFS embed.FS

// Server exposes the local-only control API (127.0.0.1) and embedded UI.
type Server struct {
	orch   *orchestrator.Orchestrator
	mux    *http.ServeMux
	server *http.Server
	addr   string
}

func New(orch *orchestrator.Orchestrator) *Server {
	s := &Server{
		orch: orch,
		mux:  http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Start(bindAddr string) (string, error) {
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return "", err
	}
	s.addr = ln.Addr().String()
	s.server = &http.Server{Handler: s.mux}
	go func() {
		_ = s.server.Serve(ln)
	}()
	return s.addr, nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.server != nil {
		return s.server.Shutdown(ctx)
	}
	return nil
}

func (s *Server) registerRoutes() {
	subUI, _ := fs.Sub(uiFS, "ui")
	s.mux.Handle("/", http.FileServer(http.FS(subUI)))

	s.mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/interfaces", func(w http.ResponseWriter, r *http.Request) {
		ifaces, err := netif.ListIPv4Interfaces()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"interfaces": ifaces})
	})

	s.mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.orch.Snapshot())
	})

	s.mux.HandleFunc("/api/events", s.handleSSE)

	s.mux.HandleFunc("/api/select-interface", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Key string `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		info, err := s.orch.SelectInterface(req.Key)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, info)
	})

	s.mux.HandleFunc("/api/search-config", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			EnableMulticast bool   `json:"enableMulticast"`
			EnableIPRange   bool   `json:"enableIpRange"`
			StartIP         string `json:"startIp"`
			EndIP           string `json:"endIp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.orch.SetSearchConfig(orchestrator.SearchConfig{
			EnableMulticast: req.EnableMulticast,
			EnableIPRange:   req.EnableIPRange,
			StartIP:         req.StartIP,
			EndIP:           req.EndIP,
		}); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		devs, err := s.orch.Scan(ctx)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
	})

	s.mux.HandleFunc("/api/devices/manual", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IP           string `json:"ip"`
			Port         int    `json:"port"`
			HTTPSEnabled bool   `json:"httpsEnabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		dev, err := s.orch.AddManualDevice(req.IP, req.Port, req.HTTPSEnabled)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, dev)
	})

	s.mux.HandleFunc("/api/devices/remove", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs []string `json:"macs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.orch.RemoveDevices(req.MACs)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/firmware/pick", func(w http.ResponseWriter, r *http.Request) {
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true})
			return
		}
		path, err := filedialog.PickFirmware()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if path == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		pkg, err := s.orch.LoadFirmware(path, "")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"package": pkg})
	})

	s.mux.HandleFunc("/api/firmware/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path          string `json:"path"`
			TargetVersion string `json:"targetVersion"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		pkg, err := s.orch.LoadFirmware(req.Path, req.TargetVersion)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, pkg)
	})

	s.mux.HandleFunc("/api/firmware/activate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MD5 string `json:"md5"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.orch.SelectFirmwareByMD5(req.MD5); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/firmware/remove", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MD5s []string `json:"md5s"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.orch.RemoveFirmwares(req.MD5s)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/firmware/upload-local", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		fileName := r.Header.Get("X-File-Name")
		if fileName == "" {
			fileName = "update_ota.tar"
		}
		fileName = filepath.Base(fileName)
		targetVer := r.Header.Get("X-Target-Version")

		tmpDir := filepath.Join(os.TempDir(), "recamera-batch-ota")
		_ = os.MkdirAll(tmpDir, 0o755)
		dstPath := filepath.Join(tmpDir, fileName)
		out, err := os.Create(dstPath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		totalLen := r.ContentLength
		s.orch.SetFirmwareImportProgress(&orchestrator.FirmwareImportProgress{
			Active:     true,
			FileName:   fileName,
			Stage:      "uploading",
			BytesDone:  0,
			BytesTotal: totalLen,
			Percent:    0,
			Message:    fmt.Sprintf("正在上传本地固件 %s 到软件…", fileName),
		})
		buf := make([]byte, 512*1024)
		var copied int64
		lastPct := -1
		var copyErr error
		for {
			n, rerr := r.Body.Read(buf)
			if n > 0 {
				if _, werr := out.Write(buf[:n]); werr != nil {
					copyErr = werr
					break
				}
				copied += int64(n)
				pct := 0
				if totalLen > 0 {
					pct = int((copied * 100) / totalLen)
					if pct > 99 && copied < totalLen {
						pct = 99
					}
				}
				if pct != lastPct {
					lastPct = pct
					s.orch.SetFirmwareImportProgress(&orchestrator.FirmwareImportProgress{
						Active:     true,
						FileName:   fileName,
						Stage:      "uploading",
						BytesDone:  copied,
						BytesTotal: totalLen,
						Percent:    pct,
						Message:    fmt.Sprintf("正在上传本地固件 %s 到软件…", fileName),
					})
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				copyErr = rerr
				break
			}
		}
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			s.orch.SetFirmwareImportProgress(&orchestrator.FirmwareImportProgress{
				Active:   false,
				FileName: fileName,
				Stage:    "error",
				Message:  fmt.Sprintf("上传失败: %v", copyErr),
			})
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("save firmware: %v %v", copyErr, closeErr))
			return
		}
		pkg, err := s.orch.LoadFirmware(dstPath, targetVer)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, pkg)
	})

	s.mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Concurrency   *int   `json:"concurrency"`
			MulticastPort int    `json:"multicastPort"`
			Username      string `json:"username"`
			Password      string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		resp := map[string]any{"ok": true}
		if req.Concurrency != nil {
			actual, maxAllowed, clamped := s.orch.SetConcurrency(*req.Concurrency)
			resp["concurrency"] = actual
			resp["maxConcurrency"] = maxAllowed
			resp["clamped"] = clamped
		}
		if req.MulticastPort > 0 {
			s.orch.SetMulticastPort(req.MulticastPort)
		}
		if req.Username != "" || req.Password != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		writeJSON(w, http.StatusOK, resp)
	})

	s.mux.HandleFunc("/api/device/credentials", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MAC      string `json:"mac"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.orch.SetDeviceCredentials(req.MAC, req.Username, req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/activate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs        []string `json:"macs"`
			NewPassword string   `json:"newPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		res, err := s.orch.BatchActivate(ctx, req.MACs, req.NewPassword)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": res})
	})

	s.mux.HandleFunc("/api/push", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs        []string `json:"macs"`
			AutoTrigger bool     `json:"autoTrigger"`
			Concurrency int      `json:"concurrency"`
			Username    string   `json:"username"`
			Password    string   `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Concurrency > 0 {
			s.orch.SetConcurrency(req.Concurrency)
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartStagePush(req.MACs, req.AutoTrigger); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/sync-trigger", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs           []string `json:"macs"`
			TimeoutSeconds int      `json:"timeoutSeconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		timeout := 4 * time.Minute
		if req.TimeoutSeconds > 0 {
			timeout = time.Duration(req.TimeoutSeconds) * time.Second
		}
		if err := s.orch.SyncTriggerRecovery(req.MACs, timeout); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.Cancel()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		s.orch.ClearLogs()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/logs/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="recamera-pro-lab.log"`)
		_, _ = w.Write(s.orch.ExportLogsLang(r.URL.Query().Get("lang")))
	})

	s.mux.HandleFunc("/api/export-csv", func(w http.ResponseWriter, r *http.Request) {
		failedOnly := r.URL.Query().Get("failedOnly") == "1"
		data := s.orch.ExportCSV(failedOnly)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		name := "recamera-ota-report.csv"
		if failedOnly {
			name = "recamera-ota-failed.csv"
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		_, _ = w.Write(data)
	})

	// ---------------- Device Config Export & Batch Clone APIs ----------------

	s.mux.HandleFunc("/api/config-pkg/export", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MAC      string `json:"mac"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		rec, err := s.orch.ExportConfigFromDevice(ctx, req.MAC)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": rec})
	})

	s.mux.HandleFunc("/api/config-pkg/pick", func(w http.ResponseWriter, r *http.Request) {
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true})
			return
		}
		path, err := filedialog.PickConfig()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if path == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		rec, err := s.orch.LoadConfig(path, "", "", "")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": rec})
	})

	s.mux.HandleFunc("/api/config-pkg/upload-local", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		fileName := r.Header.Get("X-File-Name")
		if fileName == "" {
			fileName = "config.tar"
		}
		fileName = filepath.Base(fileName)
		tmpDir := filepath.Join(os.TempDir(), "recamera-batch-ota", "configs")
		_ = os.MkdirAll(tmpDir, 0o755)
		dstPath := filepath.Join(tmpDir, fileName)
		out, err := os.Create(dstPath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, copyErr := io.Copy(out, r.Body)
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("save config.tar: %v %v", copyErr, closeErr))
			return
		}
		rec, err := s.orch.LoadConfig(dstPath, "", "", "")
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	s.mux.HandleFunc("/api/config-pkg/activate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MD5 string `json:"md5"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.orch.SelectConfigByMD5(req.MD5); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/config-pkg/remove", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MD5s []string `json:"md5s"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.orch.RemoveConfigs(req.MD5s)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/config-pkg/save", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MD5 string `json:"md5"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		rec, ok := s.orch.GetConfigByMD5(req.MD5)
		if !ok {
			writeErr(w, http.StatusNotFound, "未找到指定配置包")
			return
		}
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "md5": rec.MD5})
			return
		}
		dst, err := filedialog.SaveConfigAs(rec.FileName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		in, err := os.Open(rec.Path)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer in.Close()
		out, err := os.Create(dst)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存配置包失败: %v %v", copyErr, closeErr))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/config-pkg/download", func(w http.ResponseWriter, r *http.Request) {
		md5sum := r.URL.Query().Get("md5")
		rec, ok := s.orch.GetConfigByMD5(md5sum)
		if !ok {
			writeErr(w, http.StatusNotFound, "未找到指定配置包")
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rec.FileName))
		http.ServeFile(w, r, rec.Path)
	})

	s.mux.HandleFunc("/api/config-pkg/batch-import", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs          []string `json:"macs"`
			MD5           string   `json:"md5"`
			IPMode        string   `json:"ipMode"`
			StripStaticIP *bool    `json:"stripStaticIp"`
			AutoReboot    bool     `json:"autoReboot"`
			Username      string   `json:"username"`
			Password      string   `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		ipMode := req.IPMode
		if ipMode == "" {
			if req.StripStaticIP != nil {
				if *req.StripStaticIP {
					ipMode = orchestrator.ConfigIPForceDHCP
				} else {
					ipMode = orchestrator.ConfigIPKeepArchive
				}
			} else {
				ipMode = orchestrator.ConfigIPPreserve
			}
		}
		if err := s.orch.StartBatchConfigImport(req.MACs, req.MD5, ipMode, req.AutoReboot); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/config-pkg/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.CancelConfigBatch()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// ---------------- Batch Password Modification APIs ----------------

	s.mux.HandleFunc("/api/password/template/export", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs  []string `json:"macs"`
			Empty bool     `json:"empty"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		defaultName := "recamera-password-devices.csv"
		if req.Empty {
			defaultName = "recamera-password-template.csv"
		}
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportPasswordTemplateCSV(req.MACs, req.Empty)
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存 CSV 模板失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/password/template/download", func(w http.ResponseWriter, r *http.Request) {
		empty := r.URL.Query().Get("empty") == "1"
		var macs []string
		if raw := strings.TrimSpace(r.URL.Query().Get("macs")); raw != "" {
			for _, m := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(m); trimmed != "" {
					macs = append(macs, trimmed)
				}
			}
		}
		data := s.orch.ExportPasswordTemplateCSV(macs, empty)
		fileName := "recamera-password-devices.csv"
		if empty {
			fileName = "recamera-password-template.csv"
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
		_, _ = w.Write(data)
	})

	s.mux.HandleFunc("/api/password/template/pick", func(w http.ResponseWriter, r *http.Request) {
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true})
			return
		}
		path, err := filedialog.PickCSV()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if path == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取 CSV 模板失败: %v", err))
			return
		}
		sum, err := s.orch.LoadPasswordTemplateCSV(filepath.Base(path), raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum, "path": path})
	})

	s.mux.HandleFunc("/api/password/template/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		fileName := r.Header.Get("X-File-Name")
		if fileName == "" {
			fileName = "password-template.csv"
		}
		fileName = filepath.Base(fileName)
		raw, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取上传 CSV 失败: %v", err))
			return
		}
		sum, err := s.orch.LoadPasswordTemplateCSV(fileName, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum})
	})

	s.mux.HandleFunc("/api/password/template/clear", func(w http.ResponseWriter, r *http.Request) {
		s.orch.ClearPasswordTemplate()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/password/batch-online", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs                []string `json:"macs"`
			OldPassword         string   `json:"oldPassword"`
			NewPassword         string   `json:"newPassword"`
			UpdateGlobalDefault bool     `json:"updateGlobalDefault"`
			Username            string   `json:"username"`
			Password            string   `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartOnlineBatchPassword(req.MACs, req.OldPassword, req.NewPassword, req.UpdateGlobalDefault); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/password/batch-template", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AutoAddMissing bool   `json:"autoAddMissing"`
			Username       string `json:"username"`
			Password       string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartTemplateBatchPassword(req.AutoAddMissing); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/password/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.CancelPasswordBatch()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/password/export-result/save", func(w http.ResponseWriter, r *http.Request) {
		defaultName := "recamera-password-result.csv"
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportPasswordResultCSV()
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存结果清单失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/password/export-result", func(w http.ResponseWriter, r *http.Request) {
		data := s.orch.ExportPasswordResultCSV()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="recamera-password-result.csv"`)
		_, _ = w.Write(data)
	})

	// ---------------- Batch IP Modification & Available IP Probe APIs ----------------

	s.mux.HandleFunc("/api/ip/template/export", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs  []string `json:"macs"`
			Empty bool     `json:"empty"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		defaultName := "recamera-ip-devices.csv"
		if req.Empty {
			defaultName = "recamera-ip-template.csv"
		}
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportIPTemplateCSV(req.MACs, req.Empty)
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存 IP 模板失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/ip/template/download", func(w http.ResponseWriter, r *http.Request) {
		empty := r.URL.Query().Get("empty") == "1"
		var macs []string
		if raw := strings.TrimSpace(r.URL.Query().Get("macs")); raw != "" {
			for _, m := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(m); trimmed != "" {
					macs = append(macs, trimmed)
				}
			}
		}
		data := s.orch.ExportIPTemplateCSV(macs, empty)
		fileName := "recamera-ip-devices.csv"
		if empty {
			fileName = "recamera-ip-template.csv"
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
		_, _ = w.Write(data)
	})

	s.mux.HandleFunc("/api/ip/template/pick", func(w http.ResponseWriter, r *http.Request) {
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true})
			return
		}
		path, err := filedialog.PickCSV()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if path == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取 CSV 模板失败: %v", err))
			return
		}
		sum, err := s.orch.LoadIPTemplateCSV(filepath.Base(path), raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum, "path": path})
	})

	s.mux.HandleFunc("/api/ip/template/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		fileName := r.Header.Get("X-File-Name")
		if fileName == "" {
			fileName = "ip-template.csv"
		}
		fileName = filepath.Base(fileName)
		raw, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取上传 CSV 失败: %v", err))
			return
		}
		sum, err := s.orch.LoadIPTemplateCSV(fileName, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum})
	})

	s.mux.HandleFunc("/api/ip/template/clear", func(w http.ResponseWriter, r *http.Request) {
		s.orch.ClearIPTemplate()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/batch-template", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AutoAddMissing   bool   `json:"autoAddMissing"`
			AutoExportResult bool   `json:"autoExportResult"`
			Username         string `json:"username"`
			Password         string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartTemplateBatchIP(req.AutoAddMissing, req.AutoExportResult); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/batch-online", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs             []string `json:"macs"`
			Mode             string   `json:"mode"`
			StartIP          string   `json:"startIp"`
			Netmask          string   `json:"netmask"`
			Gateway          string   `json:"gateway"`
			DNS1             string   `json:"dns1"`
			DNS2             string   `json:"dns2"`
			AutoExportResult bool     `json:"autoExportResult"`
			Username         string   `json:"username"`
			Password         string   `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartOnlineBatchIP(req.MACs, req.Mode, req.StartIP, req.Netmask, req.Gateway, req.DNS1, req.DNS2, req.AutoExportResult); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.CancelIPBatch()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/multicast-set", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MAC      string `json:"mac"`
			Mode     string `json:"mode"`
			IP       string `json:"ip"`
			Netmask  string `json:"netmask"`
			Gateway  string `json:"gateway"`
			DNS1     string `json:"dns1"`
			DNS2     string `json:"dns2"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		res, err := s.orch.QuickMulticastSetIP(ctx, req.MAC, req.Mode, req.IP, req.Netmask, req.Gateway, req.DNS1, req.DNS2, req.Password)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	s.mux.HandleFunc("/api/ip/export-result/save", func(w http.ResponseWriter, r *http.Request) {
		defaultName := "recamera-ip-result.csv"
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportIPResultCSV()
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存 IP 修改结果失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/ip/export-result", func(w http.ResponseWriter, r *http.Request) {
		data := s.orch.ExportIPResultCSV()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="recamera-ip-result.csv"`)
		_, _ = w.Write(data)
	})

	s.mux.HandleFunc("/api/ip/open-result-dir", func(w http.ResponseWriter, r *http.Request) {
		dir := s.orch.GetIPResultDir()
		if err := filedialog.OpenFolder(dir); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "dir": dir, "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": dir})
	})

	s.mux.HandleFunc("/api/ip/probe/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IfaceKey string `json:"ifaceKey"`
			StartIP  string `json:"startIp"`
			EndIP    string `json:"endIp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.orch.StartIPProbe(req.IfaceKey, req.StartIP, req.EndIP); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/probe/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.CancelIPProbe()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/probe/reset", func(w http.ResponseWriter, r *http.Request) {
		s.orch.ResetIPProbe()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/ip/probe/export/save", func(w http.ResponseWriter, r *http.Request) {
		defaultName := "recamera-ip-probe.csv"
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportIPProbeCSV()
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存 IP 检测结果失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/ip/probe/export", func(w http.ResponseWriter, r *http.Request) {
		data := s.orch.ExportIPProbeCSV()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="recamera-ip-probe.csv"`)
		_, _ = w.Write(data)
	})

	// ---------------- Batch Device Rename APIs ----------------

	s.mux.HandleFunc("/api/name/template/export", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs  []string `json:"macs"`
			Empty bool     `json:"empty"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		defaultName := "recamera-name-devices.csv"
		if req.Empty {
			defaultName = "recamera-name-template.csv"
		}
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportNameTemplateCSV(req.MACs, req.Empty)
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存改名模板失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/name/template/download", func(w http.ResponseWriter, r *http.Request) {
		empty := r.URL.Query().Get("empty") == "1"
		var macs []string
		if raw := strings.TrimSpace(r.URL.Query().Get("macs")); raw != "" {
			for _, m := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(m); trimmed != "" {
					macs = append(macs, trimmed)
				}
			}
		}
		data := s.orch.ExportNameTemplateCSV(macs, empty)
		fileName := "recamera-name-devices.csv"
		if empty {
			fileName = "recamera-name-template.csv"
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fileName))
		_, _ = w.Write(data)
	})

	s.mux.HandleFunc("/api/name/template/pick", func(w http.ResponseWriter, r *http.Request) {
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true})
			return
		}
		path, err := filedialog.PickCSV()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if path == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取 CSV 模板失败: %v", err))
			return
		}
		sum, err := s.orch.LoadNameTemplateCSV(filepath.Base(path), raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum, "path": path})
	})

	s.mux.HandleFunc("/api/name/template/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		fileName := r.Header.Get("X-File-Name")
		if fileName == "" {
			fileName = "name-template.csv"
		}
		fileName = filepath.Base(fileName)
		raw, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024))
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取上传 CSV 失败: %v", err))
			return
		}
		sum, err := s.orch.LoadNameTemplateCSV(fileName, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"template": sum})
	})

	s.mux.HandleFunc("/api/name/template/clear", func(w http.ResponseWriter, r *http.Request) {
		s.orch.ClearNameTemplate()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/name/batch-online", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MACs             []string `json:"macs"`
			Mode             string   `json:"mode"` // "sequence" | "fixed"
			FixedName        string   `json:"fixedName"`
			Prefix           string   `json:"prefix"`
			StartNum         int      `json:"startNum"`
			PadWidth         int      `json:"padWidth"`
			SyncOSD          bool     `json:"syncOsd"`
			AutoExportResult bool     `json:"autoExportResult"`
			Username         string   `json:"username"`
			Password         string   `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartOnlineBatchRename(req.MACs, req.Mode, req.FixedName, req.Prefix, req.StartNum, req.PadWidth, req.SyncOSD, req.AutoExportResult); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/name/batch-template", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AutoAddMissing   bool   `json:"autoAddMissing"`
			SyncOSD          bool   `json:"syncOsd"`
			AutoExportResult bool   `json:"autoExportResult"`
			Username         string `json:"username"`
			Password         string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Password != "" || req.Username != "" {
			s.orch.SetGlobalCredentials(req.Username, req.Password)
		}
		if err := s.orch.StartTemplateBatchRename(req.AutoAddMissing, req.SyncOSD, req.AutoExportResult); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/name/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.orch.CancelNameBatch()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	s.mux.HandleFunc("/api/name/export-result/save", func(w http.ResponseWriter, r *http.Request) {
		defaultName := "recamera-name-result.csv"
		if !filedialog.Supported() {
			writeJSON(w, http.StatusOK, map[string]any{"unsupported": true, "fileName": defaultName})
			return
		}
		dst, err := filedialog.SaveCSVAs(defaultName)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if dst == "" {
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
			return
		}
		data := s.orch.ExportNameResultCSV()
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("保存改名结果失败: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "savedPath": dst})
	})

	s.mux.HandleFunc("/api/name/export-result", func(w http.ResponseWriter, r *http.Request) {
		data := s.orch.ExportNameResultCSV()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="recamera-name-result.csv"`)
		_, _ = w.Write(data)
	})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := s.orch.Subscribe()
	defer unsub()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case snap := <-ch:
			b, _ := json.Marshal(snap)
			fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
