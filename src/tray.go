package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmNull          = 0x0000
	wmTrayMsg       = 0x0400 + 1

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2

	nifMessage = 0x1
	nifIcon    = 0x2
	nifTip     = 0x4
	nifInfo    = 0x10

	imageIcon      = 1
	lrLoadFromFile = 0x00000010
	lrDefaultSize  = 0x00000040

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfChecked   = 0x00000008
	mfGrayed    = 0x00000001

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	idOpen   = 1001
	idUpdate = 1002
	idLog    = 1003
	idAuto   = 1004
	idAbout  = 1005
	idQuit   = 1006

	niiInfo = 0x1

	runKeyName = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue   = "DNSFilter-PC-Tray"
)

var (
	user32           = syscall.NewLazyDLL("user32.dll")
	shell32          = syscall.NewLazyDLL("shell32.dll")
	advapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegisterCls  = user32.NewProc("RegisterClassExW")
	procCreateWndEx  = user32.NewProc("CreateWindowExW")
	procDefWndProc   = user32.NewProc("DefWindowProcW")
	procGetMessage   = user32.NewProc("GetMessageW")
	procTranslateMsg = user32.NewProc("TranslateMessage")
	procDispatchMsg  = user32.NewProc("DispatchMessageW")
	procCreatePopup  = user32.NewProc("CreatePopupMenu")
	procAppendMenu   = user32.NewProc("AppendMenuW")
	procTrackPopup   = user32.NewProc("TrackPopupMenu")
	procSetFore      = user32.NewProc("SetForegroundWindow")
	procPostMsg      = user32.NewProc("PostMessageW")
	procGetCursorPos = user32.NewProc("GetCursorPos")
	procLoadImage    = user32.NewProc("LoadImageW")
	procDestroyMenu  = user32.NewProc("DestroyMenu")
	procPostQuit     = user32.NewProc("PostQuitMessage")
	procDestroyWnd   = user32.NewProc("DestroyWindow")
	procShellNotify  = shell32.NewProc("Shell_NotifyIconW")
	procCreateMutex  = kernel32.NewProc("CreateMutexW")
	procRegSetValue  = advapi32.NewProc("RegSetValueExW")
	procRegQueryVal  = advapi32.NewProc("RegQueryValueExW")
	procRegOpenKey   = advapi32.NewProc("RegOpenKeyExW")
	procRegCreateKey = advapi32.NewProc("RegCreateKeyExW")
	procRegDeleteVal = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey  = advapi32.NewProc("RegCloseKey")
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type msgStruct struct {
	hwnd     syscall.Handle
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	pt       struct{ X, Y int32 }
	lPrivate uint32
}

type notifyIcon struct {
	cbSize           uint32
	hWnd             syscall.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            syscall.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     syscall.Handle
}

var (
	trayWnd  syscall.Handle
	trayIcon syscall.Handle
	trayNID  notifyIcon
	traySrv  *http.Server
	trayBusy int32
)

func setSz(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	u := utf16.Encode([]rune(s))
	n := len(u)
	if n > len(dst)-1 {
		n = len(dst) - 1
	}
	copy(dst, u[:n])
}

func u16ptr(s string) *uint16 {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	return &u[0]
}

// ---------------- 图标 ----------------

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func roundRectSDF(px, py, w, h, r float64) float64 {
	qx := math.Abs(px-w/2) - (w/2 - r)
	qy := math.Abs(py-h/2) - (h/2 - r)
	ax, ay := math.Max(qx, 0), math.Max(qy, 0)
	return math.Hypot(ax, ay) + math.Min(math.Max(qx, qy), 0) - r
}

func segDist(px, py, x1, y1, x2, y2 float64) float64 {
	dx, dy := x2-x1, y2-y1
	if dx == 0 && dy == 0 {
		return math.Hypot(px-x1, py-y1)
	}
	t := ((px-x1)*dx + (py-y1)*dy) / (dx*dx + dy*dy)
	t = clamp01(t)
	return math.Hypot(px-(x1+t*dx), py-(y1+t*dy))
}

// drawIconPNG 画一个「禁止环 + 斜杠」的盾形底图标
func drawIconPNG(size int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	w := float64(size)
	rad := math.Max(w*0.18, 2)
	cx, cy := w/2, w/2
	ring := w * 0.33
	th := math.Max(w*0.09, 1.2)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx, fy := float64(x)+0.5, float64(y)+0.5
			dr := roundRectSDF(fx, fy, w, w, rad)
			if dr > 1 {
				continue
			}
			bgA := clamp01(0.5 - dr)
			c := color.RGBA{R: 15, G: 23, B: 42, A: uint8(bgA * 255)}

			dRing := math.Abs(math.Hypot(fx-cx, fy-cy)-ring) - th/2
			dSlash := segDist(fx, fy, cx-ring*0.6, cy-ring*0.6, cx+ring*0.6, cy+ring*0.6) - th/2
			dd := math.Min(dRing, dSlash)
			if dd < 1 {
				a := clamp01(0.5 - dd)
				fg := color.RGBA{R: 232, G: 236, B: 244, A: uint8(a * 255)}
				c = blend(c, fg)
			}
			img.SetRGBA(x, y, c)
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func blend(bg, fg color.RGBA) color.RGBA {
	fa := float64(fg.A) / 255
	ba := float64(bg.A) / 255
	outA := fa + ba*(1-fa)
	if outA == 0 {
		return color.RGBA{}
	}
	r := (float64(fg.R)*fa + float64(bg.R)*ba*(1-fa)) / outA
	g := (float64(fg.G)*fa + float64(bg.G)*ba*(1-fa)) / outA
	bb := (float64(fg.B)*fa + float64(bg.B)*ba*(1-fa)) / outA
	return color.RGBA{R: uint8(r), G: uint8(g), B: uint8(bb), A: uint8(outA * 255)}
}

func writeIconFile(path string) error {
	sizes := []int{16, 20, 24, 32, 40, 48, 64}
	var pngs [][]byte
	for _, s := range sizes {
		pngs = append(pngs, drawIconPNG(s))
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	_ = binary.Write(&b, binary.LittleEndian, uint16(len(pngs)))
	off := 6 + 16*len(pngs)
	for i, p := range pngs {
		sz := sizes[i]
		bw := byte(sz)
		if sz >= 256 {
			bw = 0
		}
		b.Write([]byte{bw, bw, 0, 0})
		_ = binary.Write(&b, binary.LittleEndian, uint16(1))
		_ = binary.Write(&b, binary.LittleEndian, uint16(32))
		_ = binary.Write(&b, binary.LittleEndian, uint32(len(p)))
		_ = binary.Write(&b, binary.LittleEndian, uint32(off))
		off += len(p)
	}
	for _, p := range pngs {
		b.Write(p)
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

func trayIconPath() string {
	f := filepath.Join(rootDir, "bin", "dnsfilter.ico")
	if fi, err := os.Stat(f); err == nil && fi.Size() > 1000 {
		return f
	}
	_ = os.MkdirAll(filepath.Join(rootDir, "bin"), 0o755)
	if err := writeIconFile(f); err != nil {
		logf("tray", "图标生成失败: %v", err)
		return ""
	}
	return f
}

// ---------------- 菜单动作 ----------------

func trayTipText() string {
	n := countLines(filepath.Join(rulDir, "block.txt"))
	st := readState()
	if st.Hijack == 1 {
		return fmt.Sprintf("%s · 已接管 DNS · 规则 %s 条", appName, comma(n))
	}
	if st.Mosdns == 1 {
		return fmt.Sprintf("%s · 解析运行中（未接管）· 规则 %s 条", appName, comma(n))
	}
	return fmt.Sprintf("%s · 服务未运行", appName)
}

func comma(n int) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	c := 0
	for i := len(s) - 1; i >= 0; i-- {
		out = append([]byte{s[i]}, out...)
		c++
		if c%3 == 0 && i > 0 {
			out = append([]byte{','}, out...)
		}
	}
	return string(out)
}

func trayOpenPanel() {
	if traySrv == nil {
		if srv, err := startPanelServer(); err == nil {
			traySrv = srv
		}
	}
	openBrowser("http://127.0.0.1:8099/")
}

func trayUpdate() {
	if trayBusy == 1 {
		return
	}
	trayBusy = 1
	go func() {
		defer func() { trayBusy = 0 }()
		cmd := exec.Command(filepath.Join(rootDir, "dnsfilter.exe"), "rulec", "--apply")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		out, err := cmd.CombinedOutput()
		msg := strings.TrimSpace(string(out))
		if len(msg) > 200 {
			msg = msg[len(msg)-200:]
		}
		if err != nil {
			logf("tray", "规则更新失败: %v %s", err, msg)
			trayBalloon("规则更新失败", msg, 0x2)
			return
		}
		logf("tray", "规则更新完成: %s", msg)
		trayBalloon("规则已更新", msg, niiInfo)
		trayRefreshTip()
	}()
}

func trayOpenLog() {
	f := filepath.Join(logDir, "dns-filter.log")
	cmd := exec.Command("notepad.exe", f)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func trayBalloon(title, text string, flags uint32) {
	ni := trayNID
	ni.uFlags = nifInfo | nifIcon | nifTip
	ni.dwInfoFlags = flags
	ni.uVersion = 300
	setSz(ni.szInfoTitle[:], title)
	setSz(ni.szInfo[:], text)
	procShellNotify.Call(nimModify, uintptr(unsafe.Pointer(&ni)))
}

func trayRefreshTip() {
	if trayWnd == 0 {
		return
	}
	ni := trayNID
	ni.uFlags = nifTip
	setSz(ni.szTip[:], trayTipText())
	procShellNotify.Call(nimModify, uintptr(unsafe.Pointer(&ni)))
}

func trayQuit() {
	procShellNotify.Call(nimDelete, uintptr(unsafe.Pointer(&trayNID)))
	if traySrv != nil {
		_ = traySrv.Close()
	}
	logf("tray", "托盘已退出")
	procPostQuit.Call(0)
}

// ---------------- 托盘登录自启（计划任务，普通权限） ----------------

const trayTaskName = "DNSFilter-PC-Tray"

func trayTaskCreate() error {
	tr := "\"" + filepath.Join(rootDir, "DNSFilterTray.exe") + "\" tray"
	cmd := exec.Command("schtasks", "/Create", "/F", "/TN", trayTaskName, "/SC", "ONLOGON",
		"/RL", "LIMITED", "/TR", tr)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func trayTaskDelete() {
	cmd := exec.Command("schtasks", "/Delete", "/F", "/TN", trayTaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
}

// trayStart 让计划任务以普通权限把托盘拉起来（避免托盘继承管理员 token）
func trayStart() {
	cmd := exec.Command("schtasks", "/Run", "/TN", trayTaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
}

func trayRunning() bool {
	cmd := exec.Command("tasklist", "/FI", "IMAGENAME eq DNSFilterTray.exe", "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "dnsfiltertray.exe")
}

// ---------------- 菜单 ----------------

func trayMenu() {
	hMenu, _, _ := procCreatePopup.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(id uint32, text string, flag uintptr) {
		procAppendMenu.Call(hMenu, flag, uintptr(id), uintptr(unsafe.Pointer(u16ptr(text))))
	}
	appendItem(idOpen, "打开面板", mfString)
	if trayBusy == 1 {
		appendItem(idUpdate, "正在更新规则…", mfString|mfGrayed)
	} else {
		appendItem(idUpdate, "更新订阅并应用", mfString)
	}
	procAppendMenu.Call(hMenu, mfSeparator, 0, 0)
	appendItem(idLog, "查看运行日志", mfString)
	appendItem(idAuto, "开机自启：安装时已注册", mfString)

	st := readState()
	if st.Hijack == 1 {
		appendItem(idAbout, "状态：DNS 已接管", mfString)
	} else if st.Mosdns == 1 {
		appendItem(idAbout, "状态：解析中（未接管）", mfString)
	} else {
		appendItem(idAbout, "状态：服务未运行", mfString)
	}
	procAppendMenu.Call(hMenu, mfSeparator, 0, 0)
	appendItem(idQuit, "退出托盘", mfString)

	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetFore.Call(uintptr(trayWnd))
	procTrackPopup.Call(hMenu, tpmRightButton|tpmBottomAlign, uintptr(pt.X), uintptr(pt.Y), 0,
		uintptr(trayWnd), 0)
	// 官方 workaround：不补这条消息，菜单可能不消失
	procPostMsg.Call(uintptr(trayWnd), wmNull, 0, 0)
}

func trayWndProc(hwnd syscall.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	defer func() { _ = recover() }()
	switch uMsg {
	case wmCommand:
		switch int(wParam & 0xffff) {
		case idOpen:
			trayOpenPanel()
		case idUpdate:
			trayUpdate()
		case idLog:
			trayOpenLog()
		case idAuto:
			trayBalloon("开机自启", "已由安装程序注册为登录自启（计划任务 DNSFilter-PC-Tray）。\n如需取消，运行 uninstall.bat。", niiInfo)
		case idAbout:
			st := readState()
			trayBalloon("DNSFilter-PC "+verStr,
				fmt.Sprintf("DNS 接管=%v  解析进程=%v  规则=%s 条\n面板：http://127.0.0.1:8099/",
					st.Hijack == 1, st.Mosdns == 1, comma(countLines(filepath.Join(rulDir, "block.txt")))), niiInfo)
		case idQuit:
			trayQuit()
		}
	case wmTrayMsg:
		switch lParam {
		case wmLButtonDblClk:
			trayOpenPanel()
		case wmRButtonUp:
			trayMenu()
		}
	case wmDestroy:
		procPostQuit.Call(0)
	}
	r, _, _ := procDefWndProc.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return r
}

// ---------------- 托盘主循环 ----------------

func runTray() {
	// 窗口和消息循环必须锁在同一 OS 线程，否则消息永远送不到 WndProc
	runtime.LockOSThread()

	// 单实例：已有托盘就直接把面板打开后退出
	mainName := u16ptr("Local\\DNSFilter_PC_Tray")
	h, _, e := procCreateMutex.Call(0, 0, uintptr(unsafe.Pointer(mainName)))
	if h != 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == 183 {
			// ERROR_ALREADY_EXISTS：另一个托盘实例已在运行
			logf("tray", "托盘已在运行，改为打开面板")
			openBrowser("http://127.0.0.1:8099/")
			return
		}
	}

	if srv, err := startPanelServer(); err == nil {
		traySrv = srv
	} else {
		logf("tray", "8099 端口不可用（可能已有面板在运行）: %v", err)
	}

	iconPath := trayIconPath()
	if iconPath != "" {
		v, _, _ := procLoadImage.Call(0, uintptr(unsafe.Pointer(u16ptr(iconPath))),
			imageIcon, 0, 0, lrLoadFromFile|lrDefaultSize)
		trayIcon = syscall.Handle(v)
		if v == 0 {
			logf("tray", "图标加载失败，托盘将使用默认图标")
		}
	}

	className := u16ptr("DNSFilterTrayWnd")
	wc := wndClassEx{
		style:         0,
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     0,
		lpszClassName: className,
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	atom, _, _ := procRegisterCls.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		logf("tray", "窗口类注册失败")
		return
	}

	title := u16ptr("DNSFilter-PC")
	// CreateWindowExW(dwExStyle, lpClassName, lpWindowName, dwStyle, x, y, w, h, parent, menu, inst, param)
	w, _, _ := procCreateWndEx.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, 0, 0)
	trayWnd = syscall.Handle(w)
	if trayWnd == 0 {
		logf("tray", "隐藏窗口创建失败")
		return
	}

	trayNID = notifyIcon{}
	trayNID.cbSize = uint32(unsafe.Sizeof(trayNID))
	trayNID.hWnd = trayWnd
	trayNID.uID = 1
	trayNID.uFlags = nifMessage | nifIcon | nifTip
	trayNID.uCallbackMessage = wmTrayMsg
	trayNID.hIcon = trayIcon
	setSz(trayNID.szTip[:], trayTipText())
	r, _, _ := procShellNotify.Call(nimAdd, uintptr(unsafe.Pointer(&trayNID)))
	if r == 0 {
		logf("tray", "Shell_NotifyIcon 添加失败")
	}
	logf("tray", "托盘已启动，面板 8099 就绪")

	// 每 30 秒刷新一次提示与状态
	go func() {
		for {
			time.Sleep(30 * time.Second)
			trayRefreshTip()
			if traySrv == nil && panelAlive() == false {
				if srv, err := startPanelServer(); err == nil {
					traySrv = srv
				}
			}
		}
	}()

	var m msgStruct
	for {
		gr, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(gr) <= 0 {
			break
		}
		procTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMsg.Call(uintptr(unsafe.Pointer(&m)))
	}
	if traySrv != nil {
		_ = traySrv.Close()
	}
	procDestroyWnd.Call(uintptr(trayWnd))
}