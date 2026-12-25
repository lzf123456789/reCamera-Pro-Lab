//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/jchv/go-webview2"
)

var (
	user32                        = syscall.NewLazyDLL("user32.dll")
	shcore                        = syscall.NewLazyDLL("shcore.dll")
	setProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	setProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	getDpiForSystem               = user32.NewProc("GetDpiForSystem")
	getSystemMetrics              = user32.NewProc("GetSystemMetrics")
	setProcessDpiAwareness        = shcore.NewProc("SetProcessDpiAwareness")
)

// enableHighDPI turns on Per-Monitor V2 DPI awareness before any Win32 window or
// WebView2 instance is created so Windows renders native crisp pixels on 4K/HiDPI screens.
func enableHighDPI() {
	const dpiContextPerMonitorAwareV2 = ^uintptr(3)
	if setProcessDpiAwarenessContext.Find() == nil {
		if r, _, _ := setProcessDpiAwarenessContext.Call(dpiContextPerMonitorAwareV2); r != 0 {
			return
		}
	}
	if setProcessDpiAwareness.Find() == nil {
		if r, _, _ := setProcessDpiAwareness.Call(2); r == 0 {
			return
		}
	}
	if setProcessDPIAware.Find() == nil {
		_, _, _ = setProcessDPIAware.Call()
	}
}

func systemDPI() int {
	if getDpiForSystem.Find() == nil {
		if dpi, _, _ := getDpiForSystem.Call(); dpi >= 96 && dpi <= 480 {
			return int(dpi)
		}
	}
	return 96
}

func scaledWindowSize(logicalW, logicalH int) (int, int) {
	dpi := systemDPI()
	w := logicalW * dpi / 96
	h := logicalH * dpi / 96

	const (
		smCXScreen = 0
		smCYScreen = 1
	)
	if getSystemMetrics.Find() == nil {
		if sw, _, _ := getSystemMetrics.Call(smCXScreen); sw > 0 {
			maxW := int(sw) * 90 / 100
			if w > maxW {
				w = maxW
			}
		}
		if sh, _, _ := getSystemMetrics.Call(smCYScreen); sh > 0 {
			maxH := int(sh) * 90 / 100
			if h > maxH {
				h = maxH
			}
		}
	}
	return w, h
}

// runDesktopWindow opens a genuine standalone native Windows desktop window
// powered by Microsoft Edge WebView2 (zero browser tabs, zero localhost bar).
func runDesktopWindow(urlStr string) error {
	enableHighDPI()

	physW, physH := scaledWindowSize(1280, 820)
	minW, minH := scaledWindowSize(980, 640)

	dataDir := filepath.Join(os.TempDir(), "reCameraProLab-WebView2")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "reCameraPro Lab — 批量部署与固件升级",
			Width:  uint(physW),
			Height: uint(physH),
			Center: true,
		},
	})
	if w == nil {
		if err := exec.Command("msedge.exe", "--app="+urlStr, "--window-size=1280,820").Start(); err == nil {
			return fmt.Errorf("webview2 unavailable, launched Edge app window")
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", urlStr).Start()
		return fmt.Errorf("webview2 unavailable, opened fallback browser")
	}
	defer w.Destroy()

	_ = w.Bind("setNativeWindowTitle", func(title string) error {
		w.Dispatch(func() {
			w.SetTitle(title)
		})
		return nil
	})

	w.SetSize(minW, minH, webview2.HintMin)
	w.Navigate(urlStr)
	w.Run()
	return nil
}
