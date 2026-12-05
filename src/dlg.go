//go:build windows

package main

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	modComdlg32 = syscall.NewLazyDLL("comdlg32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetSaveFileNameW    = modComdlg32.NewProc("GetSaveFileNameW")
	procGetOpenFileNameW    = modComdlg32.NewProc("GetOpenFileNameW")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procGetConsoleWindow    = modKernel32.NewProc("GetConsoleWindow")
)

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
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

const (
	ofnOverwritePrompt = 0x00000002
	ofnHideReadOnly    = 0x00000004
	ofnNoChangeDir     = 0x00000008
	ofnPathMustExist   = 0x00000800
	ofnFileMustExist   = 0x00001000
	ofnExplorer        = 0x00080000
)

// utf16z 转 UTF-16 并以 0 结尾，允许字符串里带 0（用作 filter 的分隔符）
func utf16z(s string) *uint16 {
	rs := []rune(s)
	buf := make([]uint16, len(rs)+1)
	for i, r := range rs {
		buf[i] = uint16(r)
	}
	return &buf[0]
}

// fileDialog 弹出系统文件对话框。save=true 是保存，false 是打开。
func fileDialog(save bool, title, defName, filter string) (string, error) {
	if h, _, _ := procGetConsoleWindow.Call(); h != 0 {
		_, _, _ = procSetForegroundWindow.Call(h)
	}

	buf := make([]uint16, 2048)
	if defName != "" {
		c := syscall.StringToUTF16(defName)
		copy(buf, c)
	}
	ofn := openFileNameW{}
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
	ofn.lpstrFile = &buf[0]
	ofn.nMaxFile = uint32(len(buf))
	ofn.lpstrFilter = utf16z(filter)
	ofn.lpstrTitle = utf16z(title)
	ofn.nFilterIndex = 1
	ofn.flags = ofnExplorer | ofnNoChangeDir | ofnPathMustExist

	var ret uintptr
	if save {
		ofn.flags |= ofnOverwritePrompt | ofnHideReadOnly
		ofn.lpstrDefExt = utf16z("zip")
		ret, _, _ = procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	} else {
		ofn.flags |= ofnFileMustExist
		ret, _, _ = procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	}
	if ret == 0 {
		return "", fmt.Errorf("已取消")
	}
	return syscall.UTF16ToString(buf), nil
}

func configExportDialog() (any, error) {
	def := "DNSFilter-配置-" + time.Now().Format("20060102-1504") + ".zip"
	p, err := fileDialog(true, "选择配置保存位置",
		def, "配置文件 (*.zip)\x00*.zip\x00所有文件 (*.*)\x00*.*\x00")
	if err != nil {
		return nil, err
	}
	return configExport(p)
}

func configImportDialog() (any, error) {
	p, err := fileDialog(false, "选择要导入的配置文件",
		"", "配置文件 (*.zip)\x00*.zip\x00所有文件 (*.*)\x00*.*\x00")
	if err != nil {
		return nil, err
	}
	return configImport(p)
}
