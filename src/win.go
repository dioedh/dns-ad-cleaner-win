package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

var (
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess = kernel32.NewProc("OpenProcess")
	procCloseHandle = kernel32.NewProc("CloseHandle")
)

const createNoWindow = 0x08000000

// pidAlive 用 OpenProcess 探测进程是否还活着（退出后句柄申请失败）
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(uintptr(0x1000), 0, uintptr(pid))
	if h == 0 {
		return false
	}
	procCloseHandle.Call(h)
	return true
}

// procIsOurs 防止 PID 被系统回收复用后误判「已有实例在运行」
func procIsOurs(pid int) bool {
	if pid <= 0 {
		return false
	}
	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "dnsfilter.exe")
}

// pidAliveNamed：跨完整性级别的存活判定。OpenProcess 对 SYSTEM 会话进程返回拒绝访问，
// 此时退化为 tasklist 查询 PID 与镜像名，避免面板把正在运行的内核报成 false。
func pidAliveNamed(pid int, exe string) bool {
	if pid <= 0 {
		return false
	}
	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	s := strings.ToLower(string(out))
	return strings.Contains(s, fmt.Sprintf("\"%d\"", pid)) && strings.Contains(s, strings.ToLower(exe)+".exe")
}

func ps(script string) (string, error) {
	hdr := "$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;$OutputEncoding=[Text.Encoding]::UTF8;"
	enc := utf16.Encode([]rune(hdr + script))
	buf := make([]byte, len(enc)*2)
	for i, r := range enc {
		buf[i*2] = byte(r)
		buf[i*2+1] = byte(r >> 8)
	}
	b64 := base64.StdEncoding.EncodeToString(buf)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func activeAlias() string {
	out, _ := ps("(Find-NetRoute -RemoteIPAddress 223.5.5.5 | Select-Object -First 1).InterfaceAlias")
	return strings.TrimSpace(out)
}

func ifIndex(alias string) int {
	out, _ := ps("(Get-NetAdapter -Name " + q(alias) + ").ifIndex")
	var i int
	_, _ = fmt.Sscanf(strings.TrimSpace(out), "%d", &i)
	return i
}

func dnsOf(alias, family string) []string {
	out, _ := ps("((Get-DnsClientServerAddress -InterfaceAlias " + q(alias) + " -AddressFamily " + family + ").ServerAddresses) -join '|'")
	out = strings.TrimSpace(out)
	if out == "" {
		return nil
	}
	var r []string
	for _, s := range strings.Split(out, "|") {
		s = strings.TrimSpace(s)
		if s != "" {
			r = append(r, s)
		}
	}
	return r
}

func dnsIsDHCP(idx int) bool {
	if idx <= 0 {
		return true
	}
	out, _ := ps(fmt.Sprintf("(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'InterfaceIndex=%d').DHCPEnabled", idx))
	return strings.EqualFold(strings.TrimSpace(out), "True")
}

func setDNS(alias, family string, servers []string) error {
	if len(servers) == 0 {
		return fmt.Errorf("no servers")
	}
	list := "'" + strings.Join(servers, "','") + "'"
	_, err := ps("Set-DnsClientServerAddress -InterfaceAlias " + q(alias) + " -ServerAddresses (" + list + ")")
	return err
}

func resetDNS(alias, family string) error {
	_, err := ps("Set-DnsClientServerAddress -InterfaceAlias " + q(alias) + " -ResetServerAddresses")
	return err
}

func flushDNS() {
	cmd := exec.Command("ipconfig", "/flushdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
}

// ---------------- DNS 备份 / 还原 ----------------

type famCfg struct {
	DHCP    bool     `json:"dhcp"`
	Servers []string `json:"servers"`
}

type dnsBackup struct {
	Alias string `json:"alias"`
	V4    famCfg `json:"v4"`
	V6    famCfg `json:"v6"`
	TS    string `json:"ts"`
}

func backupPath() string { return filepath.Join(runDir, "dns.backup.json") }

func captureDNS(alias string) dnsBackup {
	idx := ifIndex(alias)
	return dnsBackup{
		Alias: alias,
		V4:    famCfg{DHCP: dnsIsDHCP(idx), Servers: dnsOf(alias, "IPv4")},
		V6:    famCfg{DHCP: dnsIsDHCP(idx), Servers: dnsOf(alias, "IPv6")},
		TS:    time.Now().Format("2006-01-02 15:04:05"),
	}
}

func saveBackup(b dnsBackup) {
	j, _ := json.MarshalIndent(b, "", "  ")
	_ = os.WriteFile(backupPath(), j, 0o644)
}

func readBackup() (dnsBackup, bool) {
	var b dnsBackup
	if raw, err := os.ReadFile(backupPath()); err == nil {
		if json.Unmarshal(raw, &b) == nil && b.Alias != "" {
			return b, true
		}
	}
	return b, false
}

func realServersOf(alias string) []string {
	var out []string
	for _, s := range dnsOf(alias, "IPv4") {
		if strings.HasPrefix(s, "127.") || s == "0.0.0.0" {
			continue
		}
		if net.ParseIP(s) == nil {
			continue
		}
		out = append(out, s)
	}
	return out
}

func saveSysDNS(list []string) {
	_ = os.WriteFile(filepath.Join(runDir, "sysdns.txt"), []byte(strings.Join(list, " ")), 0o644)
}

func readSysDNS() []string {
	b, err := os.ReadFile(filepath.Join(runDir, "sysdns.txt"))
	if err != nil {
		return nil
	}
	return strings.Fields(string(b))
}

// applyHijack 把系统 DNS 指到本机（等价于安卓侧把 udp53 重定向到 5353）
func applyHijack(sw switches) error {
	alias := activeAlias()
	if alias == "" {
		return fmt.Errorf("取不到活动网卡")
	}
	bk, ok := readBackup()
	if !ok || bk.Alias != alias {
		bk = captureDNS(alias)
		saveBackup(bk)
		logf("daemon", "已备份原 DNS（%s）：v4=%v v6=%v", alias, bk.V4.Servers, bk.V6.Servers)
	}
	real := realServersOf(alias)
	if len(real) > 0 {
		saveSysDNS(real)
	}
	if err := setDNS(alias, "IPv4", []string{"127.0.0.1"}); err != nil {
		return fmt.Errorf("设置 IPv4 DNS 失败: %v", err)
	}
	if sw["ENABLE_V6_HIJACK"] == "1" {
		if len(bk.V6.Servers) > 0 || bk.V6.DHCP {
			_ = setDNS(alias, "IPv6", []string{"::1"})
		}
	}
	flushDNS()
	logf("daemon", "劫持已挂上：%s DNS → 127.0.0.1（v6=%s）", alias, sw["ENABLE_V6_HIJACK"])
	return nil
}

func revertHijack() {
	bk, ok := readBackup()
	if !ok {
		return
	}
	// DHCP 下发的 DNS 由系统自动恢复，绝不手写回链路本地地址（fe80:: 无 scope 会写坏）
	if bk.V4.DHCP {
		_ = resetDNS(bk.Alias, "IPv4")
	} else if len(bk.V4.Servers) > 0 {
		_ = setDNS(bk.Alias, "IPv4", bk.V4.Servers)
	} else {
		_ = resetDNS(bk.Alias, "IPv4")
	}
	if bk.V6.DHCP {
		_ = resetDNS(bk.Alias, "IPv6")
	} else if len(bk.V6.Servers) > 0 {
		_ = setDNS(bk.Alias, "IPv6", bk.V6.Servers)
	}
	flushDNS()
	logf("daemon", "劫持已摘除，%s DNS 已还原（v4dhcp=%v v6dhcp=%v）", bk.Alias, bk.V4.DHCP, bk.V6.DHCP)
}

// ---------------- DoT(853) 拦截 ----------------

func setDoTBlock(on bool) {
	if on {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=DNSFilter-Block-DoT",
			"dir=out", "protocol=TCP", "remoteport=853", "action=block", "enable=yes")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
		if err := cmd.Run(); err != nil {
			logf("daemon", "DoT 拦截启用失败（需管理员）: %v", err)
			return
		}
		logf("daemon", "DoT(853) 拦截已启用")
		return
	}
	cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=DNSFilter-Block-DoT")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run() // 规则不存在时也会返回非 0，属正常
}

// ---------------- 计划任务 / 提权 ----------------

const taskName = "DNSFilter-PC"

func isAdmin() bool {
	cmd := exec.Command("net", "session")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd.Run() == nil
}

func startDetached(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008}
	return cmd.Start()
}

func taskCreate() error {
	tr := "\"" + filepath.Join(rootDir, "dnsfilter.exe") + "\" daemon"
	cmd := exec.Command("schtasks", "/Create", "/F", "/TN", taskName, "/SC", "ONSTART",
		"/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", tr)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, decodeOEM(out))
	}
	return nil
}

func taskDelete() {
	cmd := exec.Command("schtasks", "/Delete", "/F", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
}

func decodeOEM(b []byte) string {
	s := strings.ReplaceAll(string(b), "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func openBrowser(url string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Start()
}
