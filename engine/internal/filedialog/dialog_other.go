//go:build !windows

package filedialog

import (
	"errors"
	"os/exec"
)

func Supported() bool { return false }

func PickFirmware() (string, error) {
	return "", errors.New("native file dialog not supported on this platform")
}

func PickConfig() (string, error) {
	return "", errors.New("native file dialog not supported on this platform")
}

func SaveConfigAs(defaultName string) (string, error) {
	return "", errors.New("native save dialog not supported on this platform")
}

func PickCSV() (string, error) {
	return "", errors.New("native file dialog not supported on this platform")
}

func SaveCSVAs(defaultName string) (string, error) {
	return "", errors.New("native save dialog not supported on this platform")
}

// OpenFolder opens dirPath in the desktop file manager on Linux/macOS when available.
func OpenFolder(dirPath string) error {
	if dirPath == "" {
		return errors.New("folder path is empty")
	}
	if _, err := exec.LookPath("xdg-open"); err == nil {
		return exec.Command("xdg-open", dirPath).Start()
	}
	return errors.New("未找到系统文件管理器 (xdg-open)")
}
