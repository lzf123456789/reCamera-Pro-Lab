//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
)

func runDesktopWindow(urlStr string) error {
	fmt.Printf("reCameraPro Lab 本地控制台已启动: %s\n", urlStr)
	fmt.Println("提示: 在 Windows 上会自动打开原生独立桌面窗口；当前为 Linux/macOS 模式，按 Ctrl+C 退出。")
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", urlStr)
	} else {
		cmd = exec.Command("xdg-open", urlStr)
	}
	_ = cmd.Start()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return nil
}
