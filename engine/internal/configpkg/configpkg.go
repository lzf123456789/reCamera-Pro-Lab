package configpkg

import (
	"archive/tar"
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ArchiveInfo holds verified metadata for a reCamera Pro config.tar exported by /config/export.
type ArchiveInfo struct {
	Path            string `json:"path"`
	FileName        string `json:"fileName"`
	SizeBytes       int64  `json:"sizeBytes"`
	MD5             string `json:"md5"`
	EntryCount      int    `json:"entryCount"`
	SourceIP        string `json:"sourceIp,omitempty"`
	SourceMAC       string `json:"sourceMac,omitempty"`
	SourceVersion   string `json:"sourceVersion,omitempty"`
	NetworkMethod   string `json:"networkMethod,omitempty"` // "dhcp" or "static"
	StaticIP        string `json:"staticIp,omitempty"`
	HasStaticIP     bool   `json:"hasStaticIp"`
	HasStaticDNS    bool   `json:"hasStaticDns,omitempty"`
	Valid           bool   `json:"valid"`
	ValidationError string `json:"validationError,omitempty"`
}

func normalizeTarName(name string) string {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	clean = strings.TrimPrefix(clean, "./")
	clean = strings.TrimPrefix(clean, "/")
	return clean
}

// parseEthernetSection extracts method and address from [network.ethernet] in rkipc.ini.
func parseEthernetSection(ini []byte) (method string, address string) {
	inEth := false
	for _, rawLine := range strings.Split(string(ini), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			inEth = strings.EqualFold(sec, "network.ethernet")
			continue
		}
		if !inEth {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.Trim(strings.TrimSpace(line[eq+1:]), "\"'")
		switch k {
		case "method":
			method = strings.ToLower(v)
		case "address":
			address = v
		}
	}
	return method, address
}

// sanitizeEthernetToDHCP rewrites [network.ethernet] method = static -> dhcp while preserving everything else.
func sanitizeEthernetToDHCP(ini []byte) ([]byte, bool) {
	lines := strings.Split(string(ini), "\n")
	inEth := false
	changed := false
	for i, raw := range lines {
		hasCR := strings.HasSuffix(raw, "\r")
		trimmed := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			sec := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			inEth = strings.EqualFold(sec, "network.ethernet")
			continue
		}
		if !inEth || trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		eq := strings.IndexByte(raw, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(raw[:eq]))
		val := strings.ToLower(strings.Trim(strings.TrimSpace(strings.TrimSuffix(raw[eq+1:], "\r")), "\"'"))
		if key == "method" && val == "static" {
			newLine := raw[:eq+1] + " dhcp"
			if hasCR {
				newLine += "\r"
			}
			lines[i] = newLine
			changed = true
		}
	}
	return []byte(strings.Join(lines, "\n")), changed
}

// Inspect validates that path is a clean uncompressed config.tar acceptable by ImportConfigArchiveAtomically.
func Inspect(filePath string) (*ArchiveInfo, error) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat config archive: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", absPath)
	}
	if st.Size() == 0 {
		return nil, fmt.Errorf("config archive is empty")
	}

	info := &ArchiveInfo{
		Path:      absPath,
		FileName:  filepath.Base(absPath),
		SizeBytes: st.Size(),
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hasher := md5.New()
	tr := tar.NewReader(io.TeeReader(f, hasher))

	hasRkipcIni := false
	var rknetdMethod, rknetdAddr string
	var rkipcMethod, rkipcAddr string
	hasRknetd := false

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			info.Valid = false
			info.ValidationError = fmt.Sprintf("不是有效的未压缩 config.tar 配置包: %v", err)
			return info, nil
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeGNULongName:
		default:
			info.Valid = false
			info.ValidationError = fmt.Sprintf("配置包包含不支持的文件类型 (%q: %s)", hdr.Typeflag, hdr.Name)
			return info, nil
		}
		info.EntryCount++
		norm := normalizeTarName(hdr.Name)
		isReg := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
		if isReg && (norm == "rkipc.ini" || norm == "rknetd.ini" || norm == "system/eth0_dns_mode") {
			data, rerr := io.ReadAll(io.LimitReader(tr, 2*1024*1024))
			if rerr != nil {
				return nil, fmt.Errorf("read %s: %w", norm, rerr)
			}
			if _, cerr := io.Copy(io.Discard, tr); cerr != nil {
				return nil, cerr
			}
			switch norm {
			case "rkipc.ini":
				if hdr.Size > 0 {
					hasRkipcIni = true
					rkipcMethod, rkipcAddr = parseEthernetSection(data)
				}
			case "rknetd.ini":
				if hdr.Size > 0 {
					hasRknetd = true
					rknetdMethod, rknetdAddr = parseEthernetSection(data)
				}
			case "system/eth0_dns_mode":
				if strings.EqualFold(strings.TrimSpace(string(data)), "static") {
					info.HasStaticDNS = true
				}
			}
			continue
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return nil, fmt.Errorf("read config entry %s: %w", hdr.Name, err)
		}
	}
	if _, err := io.Copy(hasher, f); err != nil {
		return nil, fmt.Errorf("finalize md5: %w", err)
	}
	info.MD5 = strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))

	// Match RkLunch.sh select_network_config_file(): rknetd.ini takes precedence over rkipc.ini.
	if hasRknetd && rknetdMethod != "" {
		info.NetworkMethod = rknetdMethod
		info.StaticIP = rknetdAddr
	} else {
		info.NetworkMethod = rkipcMethod
		info.StaticIP = rkipcAddr
	}
	if rknetdMethod == "static" {
		info.HasStaticIP = true
		info.NetworkMethod = "static"
		if rknetdAddr != "" {
			info.StaticIP = rknetdAddr
		}
	} else if rkipcMethod == "static" {
		info.HasStaticIP = true
		if info.NetworkMethod == "" {
			info.NetworkMethod = "static"
		}
		if info.StaticIP == "" {
			info.StaticIP = rkipcAddr
		}
	}

	if !hasRkipcIni {
		info.Valid = false
		info.ValidationError = "配置包缺少核心配置文件 rkipc.ini（需由设备配置导出生成）"
		return info, nil
	}

	info.Valid = true
	return info, nil
}

// PrepareForBatchImport returns the path, MD5, and size to upload to target devices.
// When stripStaticIP is true and rkipc.ini uses static ethernet IP, it writes a clean
// GNU-format tar (no PAX headers, compatible with config_transaction.cpp) with
// [network.ethernet] method = dhcp so batch deployment never causes LAN IP collisions.
func PrepareForBatchImport(srcPath string, stripStaticIP bool) (uploadPath string, md5Hex string, sizeBytes int64, sanitized bool, err error) {
	info, err := Inspect(srcPath)
	if err != nil {
		return "", "", 0, false, err
	}
	if !info.Valid {
		return "", "", 0, false, fmt.Errorf("无效的配置包: %s", info.ValidationError)
	}
	if !stripStaticIP || (!info.HasStaticIP && !info.HasStaticDNS) {
		return info.Path, info.MD5, info.SizeBytes, false, nil
	}

	tmpDir := filepath.Join(os.TempDir(), "recamera-batch-ota")
	_ = os.MkdirAll(tmpDir, 0o755)
	dstPath := filepath.Join(tmpDir, fmt.Sprintf("config-dhcp-%s.tar", info.MD5[:12]))

	srcFile, err := os.Open(info.Path)
	if err != nil {
		return "", "", 0, false, err
	}
	defer srcFile.Close()

	dstFile, err := os.Create(dstPath)
	if err != nil {
		return "", "", 0, false, err
	}

	hasher := md5.New()
	mw := io.MultiWriter(dstFile, hasher)
	tw := tar.NewWriter(mw)
	tr := tar.NewReader(srcFile)

	for {
		hdr, rerr := tr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			tw.Close()
			dstFile.Close()
			_ = os.Remove(dstPath)
			return "", "", 0, false, fmt.Errorf("read source config.tar: %w", rerr)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA && hdr.Typeflag != tar.TypeDir {
			continue
		}

		// Force GNU tar format without sub-second timestamps or PAX headers so
		// config_transaction.cpp's strict parser accepts every header cleanly.
		outHdr := &tar.Header{
			Typeflag: hdr.Typeflag,
			Name:     hdr.Name,
			Mode:     hdr.Mode & 0o777,
			Uid:      hdr.Uid,
			Gid:      hdr.Gid,
			Size:     hdr.Size,
			ModTime:  hdr.ModTime.Truncate(time.Second),
			Format:   tar.FormatGNU,
		}
		if outHdr.Typeflag == tar.TypeRegA {
			outHdr.Typeflag = tar.TypeReg
		}
		if outHdr.Mode == 0 {
			if outHdr.Typeflag == tar.TypeDir {
				outHdr.Mode = 0o755
			} else {
				outHdr.Mode = 0o644
			}
		}

		norm := normalizeTarName(hdr.Name)
		if outHdr.Typeflag == tar.TypeReg && (norm == "rkipc.ini" || norm == "rknetd.ini" || norm == "system/eth0_dns_mode") {
			orig, err := io.ReadAll(tr)
			if err != nil {
				tw.Close()
				dstFile.Close()
				_ = os.Remove(dstPath)
				return "", "", 0, false, err
			}
			var rewritten []byte
			if norm == "system/eth0_dns_mode" {
				if strings.EqualFold(strings.TrimSpace(string(orig)), "static") {
					rewritten = []byte("dhcp\n")
				} else {
					rewritten = orig
				}
			} else {
				rewritten, _ = sanitizeEthernetToDHCP(orig)
			}
			outHdr.Size = int64(len(rewritten))
			if err := tw.WriteHeader(outHdr); err != nil {
				tw.Close()
				dstFile.Close()
				_ = os.Remove(dstPath)
				return "", "", 0, false, err
			}
			if _, err := io.Copy(tw, bytes.NewReader(rewritten)); err != nil {
				tw.Close()
				dstFile.Close()
				_ = os.Remove(dstPath)
				return "", "", 0, false, err
			}
			continue
		}

		if err := tw.WriteHeader(outHdr); err != nil {
			tw.Close()
			dstFile.Close()
			_ = os.Remove(dstPath)
			return "", "", 0, false, err
		}
		if outHdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			if _, err := io.Copy(tw, tr); err != nil {
				tw.Close()
				dstFile.Close()
				_ = os.Remove(dstPath)
				return "", "", 0, false, err
			}
		}
	}

	if err := tw.Close(); err != nil {
		dstFile.Close()
		_ = os.Remove(dstPath)
		return "", "", 0, false, err
	}
	st, err := dstFile.Stat()
	closeErr := dstFile.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		return "", "", 0, false, fmt.Errorf("finalize sanitized config.tar: %v %v", err, closeErr)
	}

	return dstPath, strings.ToLower(hex.EncodeToString(hasher.Sum(nil))), st.Size(), true, nil
}
