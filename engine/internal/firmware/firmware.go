package firmware

import (
	"archive/tar"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PackageInfo holds verified metadata for a local update_ota.tar file.
type PackageInfo struct {
	Path            string   `json:"path"`
	FileName        string   `json:"fileName"`
	SizeBytes       int64    `json:"sizeBytes"`
	RequiredFreeMB  uint64   `json:"requiredFreeMB"`
	MD5             string   `json:"md5"`
	Entries         []string `json:"entries"`
	TargetVersion   string   `json:"targetVersion,omitempty"`
	Valid           bool     `json:"valid"`
	ValidationError string   `json:"validationError,omitempty"`
}

var requiredEntries = []string{"boot.img", "rootfs.img", "RK_OTA_update.sh"}

// Inspect validates that path is a valid uncompressed update_ota.tar containing
// the required images and updater script, and computes its streaming MD5.
func Inspect(path string, targetVersion string) (*PackageInfo, error) {
	return InspectWithProgress(path, targetVersion, nil)
}

type progressReader struct {
	r            io.Reader
	total        int64
	readBytes    int64
	lastReported int64
	step         int64
	onProgress   func(done, total int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.readBytes += int64(n)
		if p.onProgress != nil && (p.readBytes-p.lastReported >= p.step || p.readBytes >= p.total) {
			p.lastReported = p.readBytes
			p.onProgress(p.readBytes, p.total)
		}
	}
	return n, err
}

// InspectWithProgress validates update_ota.tar and streams read progress via onProgress.
func InspectWithProgress(path string, targetVersion string, onProgress func(done, total int64)) (*PackageInfo, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat firmware package: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", absPath)
	}
	if st.Size() == 0 {
		return nil, fmt.Errorf("firmware package is empty")
	}

	info := &PackageInfo{
		Path:           absPath,
		FileName:       filepath.Base(absPath),
		SizeBytes:      st.Size(),
		RequiredFreeMB: uint64((st.Size()*2)/(1024*1024)) + 50,
		TargetVersion:  strings.TrimSpace(targetVersion),
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if onProgress != nil {
		onProgress(0, st.Size())
	}
	step := st.Size() / 100
	if step < 256*1024 {
		step = 256 * 1024
	}
	var src io.Reader = f
	if onProgress != nil {
		src = &progressReader{
			r:          f,
			total:      st.Size(),
			step:       step,
			onProgress: onProgress,
		}
	}

	// Single-pass tar inspection + streaming MD5 calculation
	hasher := md5.New()
	tr := tar.NewReader(io.TeeReader(src, hasher))

	found := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			info.Valid = false
			info.ValidationError = fmt.Sprintf("不是有效的未压缩 tar 固件包: %v", err)
			return info, nil
		}
		base := filepath.Base(hdr.Name)
		info.Entries = append(info.Entries, base)
		if hdr.Size > 0 {
			found[base] = true
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return nil, fmt.Errorf("read tar entry %s: %w", hdr.Name, err)
		}
	}
	// Drain any trailing tar zero blocks into MD5
	if _, err := io.Copy(hasher, src); err != nil {
		return nil, fmt.Errorf("finalize md5: %w", err)
	}
	if onProgress != nil {
		onProgress(st.Size(), st.Size())
	}
	info.MD5 = strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))

	var missing []string
	for _, req := range requiredEntries {
		if !found[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		info.Valid = false
		info.ValidationError = fmt.Sprintf("固件包缺少必要文件或文件为空: %s", strings.Join(missing, ", "))
		return info, nil
	}

	info.Valid = true
	return info, nil
}
