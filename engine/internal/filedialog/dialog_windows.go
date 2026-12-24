//go:build windows

package filedialog

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	ole32                = syscall.NewLazyDLL("ole32.dll")
	comdlg32             = syscall.NewLazyDLL("comdlg32.dll")
	coInitializeEx       = ole32.NewProc("CoInitializeEx")
	coUninitialize       = ole32.NewProc("CoUninitialize")
	getOpenFileNameW     = comdlg32.NewProc("GetOpenFileNameW")
	getSaveFileNameW     = comdlg32.NewProc("GetSaveFileNameW")
	commDlgExtendedError = comdlg32.NewProc("CommDlgExtendedError")
)

// openFileNameW matches Win64 COMDLG32 OPENFILENAMEW (152 bytes on amd64).
type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        unsafe.Pointer
	dwReserved        uint32
	flagsEx           uint32
}

// Compile-time ABI check: Win64 OPENFILENAMEW must be exactly 152 bytes.
var _ [152]byte = [unsafe.Sizeof(openFileNameW{})]byte{}

// Supported reports whether a native OS file picker is available.
func Supported() bool { return true }

// PickFirmware opens the native Windows Explorer Open File dialog for firmware packages.
func PickFirmware() (string, error) {
	return pickOpenFile("reCamera 固件包 (*.tar)\x00*.tar\x00所有文件 (*.*)\x00*.*\x00\x00", "选择 reCamera Pro 固件包 (update_ota.tar)")
}

// PickConfig opens the native Windows Explorer Open File dialog for config.tar archives.
func PickConfig() (string, error) {
	return pickOpenFile("reCamera 配置包 (*.tar)\x00*.tar\x00所有文件 (*.*)\x00*.*\x00\x00", "选择 reCamera Pro 配置包 (config.tar)")
}

// PickCSV opens the native Windows Explorer Open File dialog for batch password CSV templates.
func PickCSV() (string, error) {
	return pickOpenFile("CSV 表格 (*.csv)\x00*.csv\x00所有文件 (*.*)\x00*.*\x00\x00", "选择批量改密 CSV 模板")
}

// SaveConfigAs opens the native Windows Explorer Save File dialog for exporting config.tar.
func SaveConfigAs(defaultName string) (string, error) {
	return saveFileAs(
		"reCamera 配置包 (*.tar)\x00*.tar\x00所有文件 (*.*)\x00*.*\x00\x00",
		"另存为 reCamera Pro 配置包",
		"tar",
		defaultName,
	)
}

// SaveCSVAs opens the native Windows Explorer Save File dialog for exporting CSV files.
func SaveCSVAs(defaultName string) (string, error) {
	return saveFileAs(
		"CSV 表格 (*.csv)\x00*.csv\x00所有文件 (*.*)\x00*.*\x00\x00",
		"另存为批量模板 / 结果 CSV",
		"csv",
		defaultName,
	)
}

// OpenFolder opens dirPath in Windows Explorer.
func OpenFolder(dirPath string) error {
	if dirPath == "" {
		return fmt.Errorf("folder path is empty")
	}
	cmd := exec.Command("explorer.exe", dirPath)
	return cmd.Start()
}

func saveFileAs(filterStr, titleStr, defExtStr, defaultName string) (string, error) {
	type res struct {
		path string
		err  error
	}
	ch := make(chan res, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- res{err: fmt.Errorf("save dialog panic: %v", r)}
			}
		}()

		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		const coinitApartmentThreaded = 0x2
		hr, _, _ := coInitializeEx.Call(0, coinitApartmentThreaded)
		if hr == 0 || hr == 1 {
			defer coUninitialize.Call()
		}

		const (
			ofnExplorer        = 0x00080000
			ofnOverwritePrompt = 0x00000002
			ofnPathMustExist   = 0x00000800
			ofnNoChangeDir     = 0x00000008
		)
		filter := utf16.Encode([]rune(filterStr))
		title := utf16.Encode([]rune(titleStr + "\x00"))
		defExt := utf16.Encode([]rune(defExtStr + "\x00"))
		fileBuf := make([]uint16, 4096)
		if defaultName != "" {
			encoded := utf16.Encode([]rune(defaultName))
			if len(encoded) < len(fileBuf)-1 {
				copy(fileBuf, encoded)
			}
		}

		ofn := openFileNameW{
			lStructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
			hwndOwner:    0,
			lpstrFilter:  &filter[0],
			nFilterIndex: 1,
			lpstrFile:    &fileBuf[0],
			nMaxFile:     uint32(len(fileBuf)),
			lpstrTitle:   &title[0],
			lpstrDefExt:  &defExt[0],
			flags:        ofnExplorer | ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir,
		}

		ret, _, _ := getSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
		runtime.KeepAlive(filter)
		runtime.KeepAlive(title)
		runtime.KeepAlive(defExt)
		runtime.KeepAlive(fileBuf)

		if ret == 0 {
			extErr, _, _ := commDlgExtendedError.Call()
			if extErr != 0 {
				ch <- res{err: fmt.Errorf("打开保存对话框失败 (CommDlgExtendedError=0x%X)", extErr)}
				return
			}
			ch <- res{}
			return
		}
		ch <- res{path: syscall.UTF16ToString(fileBuf)}
	}()

	r := <-ch
	return r.path, r.err
}

func pickOpenFile(filterStr, titleStr string) (string, error) {
	type res struct {
		path string
		err  error
	}
	ch := make(chan res, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- res{err: fmt.Errorf("file dialog panic: %v", r)}
			}
		}()

		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		const coinitApartmentThreaded = 0x2
		hr, _, _ := coInitializeEx.Call(0, coinitApartmentThreaded)
		if hr == 0 || hr == 1 {
			defer coUninitialize.Call()
		}

		const (
			ofnExplorer      = 0x00080000
			ofnFileMustExist = 0x00001000
			ofnPathMustExist = 0x00000800
			ofnNoChangeDir   = 0x00000008
		)
		filter := utf16.Encode([]rune(filterStr))
		title := utf16.Encode([]rune(titleStr + "\x00"))
		fileBuf := make([]uint16, 4096)

		ofn := openFileNameW{
			lStructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
			hwndOwner:    0, // must NOT pass another thread's HWND
			lpstrFilter:  &filter[0],
			nFilterIndex: 1,
			lpstrFile:    &fileBuf[0],
			nMaxFile:     uint32(len(fileBuf)),
			lpstrTitle:   &title[0],
			flags:        ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
		}

		ret, _, _ := getOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
		runtime.KeepAlive(filter)
		runtime.KeepAlive(title)
		runtime.KeepAlive(fileBuf)

		if ret == 0 {
			extErr, _, _ := commDlgExtendedError.Call()
			if extErr != 0 {
				ch <- res{err: fmt.Errorf("打开系统文件框失败 (CommDlgExtendedError=0x%X)", extErr)}
				return
			}
			ch <- res{} // user cancelled
			return
		}
		ch <- res{path: syscall.UTF16ToString(fileBuf)}
	}()

	r := <-ch
	return r.path, r.err
}
