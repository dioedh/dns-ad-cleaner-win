package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	mosRunning int32
	mosPidCur  int32
	mosCmd     *exec.Cmd
)

// ---------------- DNS 报文 ----------------

func buildQuery(name string) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:], 0x1234)
	binary.BigEndian.PutUint16(buf[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(buf[4:], 1)
	for _, part := range strings.Split(name, ".") {
		buf = append(buf, byte(len(part)))
		buf = append(buf, part...)
	}
	buf = append(buf, 0, 0, 1, 0, 1)
	return buf
}

func probeLocal() bool {
	conn, err := net.Dial("udp", mosTarget())
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(buildQuery("www.baidu.com")); err != nil {
		return false
	}
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil || n <= 20 {
		return false
	}
	rcode := resp[3] & 0x0F
	return rcode == 0 || rcode == 3
}

func servfail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	// 保留头部与问题段，只把 rcode 置为 SERVFAIL，避免客户端判定为畸形包
	r := make([]byte, len(q))
	copy(r, q)
	r[2] |= 0x80
	r[3] = (r[3] & 0xF0) | 2
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	return r
}

// ---------------- 53 → 5353 转发（等价于安卓的 iptables REDIRECT） ----------------

type forwarder struct {
	udp  []*net.UDPConn
	tcp  []net.Listener
	stop chan struct{}
}

func startForwarder(v6 bool) (*forwarder, error) {
	fw := &forwarder{stop: make(chan struct{})}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if err != nil {
		return nil, err
	}
	fw.udp = append(fw.udp, uc)
	tl, err := net.Listen("tcp", "127.0.0.1:53")
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	fw.tcp = append(fw.tcp, tl)
	if v6 {
		if u6, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 53}); e == nil {
			fw.udp = append(fw.udp, u6)
		}
		if t6, e := net.Listen("tcp6", "[::1]:53"); e == nil {
			fw.tcp = append(fw.tcp, t6)
		}
	}
	for _, c := range fw.udp {
		go fw.serveUDP(c)
	}
	for _, l := range fw.tcp {
		go fw.serveTCP(l)
	}
	logf("daemon", "53 转发已就绪（v6=%v）", v6)
	return fw, nil
}

func (f *forwarder) serveUDP(c *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := c.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-f.stop:
				return
			default:
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(q []byte, a *net.UDPAddr) {
			up, err := net.Dial("udp", mosTarget())
			if err != nil {
				if r := servfail(q); r != nil {
					_, _ = c.WriteToUDP(r, a)
				}
				return
			}
			defer up.Close()
			_ = up.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := up.Write(q); err != nil {
				if r := servfail(q); r != nil {
					_, _ = c.WriteToUDP(r, a)
				}
				return
			}
			r := make([]byte, 4096)
			rn, err := up.Read(r)
			if err != nil || rn == 0 {
				if s := servfail(q); s != nil {
					_, _ = c.WriteToUDP(s, a)
				}
				return
			}
			_, _ = c.WriteToUDP(r[:rn], a)
		}(pkt, addr)
	}
}

func (f *forwarder) serveTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-f.stop:
				return
			default:
				continue
			}
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(6 * time.Second))
			head := make([]byte, 2)
			if _, err := io.ReadFull(c, head); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(head))
			body := make([]byte, n)
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			up, err := net.Dial("tcp", mosTarget())
			if err != nil {
				writeTCP(c, servfail(body))
				return
			}
			defer up.Close()
			_ = up.SetDeadline(time.Now().Add(4 * time.Second))
			frame := append([]byte{byte(n >> 8), byte(n)}, body...)
			if _, err := up.Write(frame); err != nil {
				writeTCP(c, servfail(body))
				return
			}
			rh := make([]byte, 2)
			if _, err := io.ReadFull(up, rh); err != nil {
				writeTCP(c, servfail(body))
				return
			}
			rn := int(binary.BigEndian.Uint16(rh))
			rb := make([]byte, rn)
			if _, err := io.ReadFull(up, rb); err != nil {
				writeTCP(c, servfail(body))
				return
			}
			_, _ = c.Write(append(rh, rb...))
		}(conn)
	}
}

func writeTCP(c net.Conn, resp []byte) {
	if resp == nil {
		return
	}
	_, _ = c.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
}

func (f *forwarder) close() {
	close(f.stop)
	for _, c := range f.udp {
		_ = c.Close()
	}
	for _, l := range f.tcp {
		_ = l.Close()
	}
}

// ---------------- mosdns ----------------

func mosBin() string { return filepath.Join(rootDir, "bin", "mosdns.exe") }

func startMosdns(sw switches) error {
	if !fileExists(mosBin()) {
		return fmt.Errorf("缺少 bin/mosdns.exe")
	}
	stopMosdns()
	if err := buildConf(sw); err != nil {
		return err
	}
	cmd := exec.Command(mosBin(), "start", "-c", filepath.Join(runDir, "config.runtime.yaml"), "-d", runDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	// 内核日志由本进程接管落盘，才能在运行中滚动，避免 mosdns.log 无限增长
	pr, pw, perr := os.Pipe()
	if perr == nil {
		cmd.Stdout, cmd.Stderr = pw, pw
	}
	if err := cmd.Start(); err != nil {
		if pw != nil {
			_ = pw.Close()
		}
		if pr != nil {
			_ = pr.Close()
		}
		return err
	}
	if pw != nil {
		_ = pw.Close()
	}
	if pr != nil {
		go pumpLog(pr, filepath.Join(logDir, "mosdns.log"), maxMosSz)
	}
	mosCmd = cmd
	atomic.StoreInt32(&mosRunning, 1)
	atomic.StoreInt32(&mosPidCur, int32(cmd.Process.Pid))
	_ = os.WriteFile(filepath.Join(runDir, "mosdns.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)

	go func(c *exec.Cmd) {
		_ = c.Wait()
		// 只有「当前这一代」退出才清标志，避免旧实例的回收把新实例误判为已死
		if atomic.LoadInt32(&mosPidCur) == int32(c.Process.Pid) {
			atomic.StoreInt32(&mosRunning, 0)
		}
		logf("daemon", "mosdns 进程退出 pid=%d", c.Process.Pid)
	}(cmd)

	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		if probeLocal() {
			logf("daemon", "mosdns 已启动 pid=%d", cmd.Process.Pid)
			return nil
		}
		if atomic.LoadInt32(&mosRunning) == 0 {
			break
		}
	}
	return fmt.Errorf("mosdns 未在 20s 内应答 %s", mosTarget())
}

func stopMosdns() {
	if mosCmd != nil && mosCmd.Process != nil {
		_ = mosCmd.Process.Kill()
	}
	if pid := mosPidFromFile(); pid > 0 && pidAlive(pid) {
		if pr, err := os.FindProcess(pid); err == nil {
			_ = pr.Kill()
		}
	}
	atomic.StoreInt32(&mosRunning, 0)
	_ = os.Remove(filepath.Join(runDir, "mosdns.pid"))
}

// ---------------- 主流程 ----------------

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func readPid(f string) int {
	b, err := os.ReadFile(f)
	if err != nil {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return v
}

func runDaemon() {
	self := os.Getpid()
	lock := filepath.Join(runDir, "daemon.pid")
	if old := readPid(lock); old > 0 && old != self && pidAlive(old) && procIsOurs(old) {
		logf("daemon", "已有实例 pid=%d 在运行，本实例退出", old)
		return
	}
	_ = os.WriteFile(lock, []byte(strconv.Itoa(self)), 0o644)
	defer os.Remove(lock)
	_ = os.Remove(filepath.Join(runDir, "stop.flag"))

	curPort = pickPort()
	sw := loadSwitches()
	logf("daemon", "mosdns 内部端口：%d，管理员=%v", curPort, isAdmin())
	if countLines(filepath.Join(rulDir, "block.txt")) == 0 {
		logf("daemon", "拦截规则为空，先编译一次")
		_ = compile(sw, "", false)
	}
	// 编译结果可能为空（首次安装、订阅离线），mosdns 仍要求文件存在，否则直接 FATAL 起不来
	ensureRuleFiles()
	if len(readSysDNS()) == 0 {
		if a := activeAlias(); a != "" {
			if r := realServersOf(a); len(r) > 0 {
				saveSysDNS(r)
				logf("daemon", "记录系统 DNS：%v", r)
			}
		}
	}
	if err := startMosdns(sw); err != nil {
		logf("daemon", "mosdns 启动失败：%v", err)
		writeState(0, 0, "mosdns 未启动", sw)
	}

	conflict := ""
	if _, err := startForwarder(sw["ENABLE_V6_HIJACK"] == "1"); err != nil {
		conflict = "53 端口被其它程序占用"
		logf("daemon", "绑定 53 失败：%v，让路不劫持", err)
	}

	hijackOn := false
	if conflict == "" && atomic.LoadInt32(&mosRunning) == 1 && sw["HIJACK_ENABLE"] == "1" {
		if err := applyHijack(sw); err != nil {
			logf("daemon", "挂载劫持失败：%v", err)
		} else {
			hijackOn = true
		}
	}
	if sw["ENABLE_DOH_BLOCK"] == "1" {
		setDoTBlock(true)
	} else {
		setDoTBlock(false)
	}
	writeState(b2i(atomic.LoadInt32(&mosRunning) == 1), b2i(hijackOn), conflict, sw)

	stopFile := filepath.Join(runDir, "stop.flag")
	bad, loop := 0, 0
	failopen := false

	for {
		time.Sleep(5 * time.Second)
		loop++
		if loop%12 == 0 {
			capLogs()
		}
		if fileExists(stopFile) {
			logf("daemon", "收到停止信号，摘劫持并退出")
			revertHijack()
			stopMosdns()
			setDoTBlock(false)
			writeState(0, 0, conflict, sw)
			_ = os.Remove(stopFile)
			return
		}

		if fileExists(filepath.Join(runDir, "reload.flag")) {
			_ = os.Remove(filepath.Join(runDir, "reload.flag"))
			logf("daemon", "收到重载请求，重启 mosdns 加载新规则")
			if err := startMosdns(sw); err != nil {
				logf("daemon", "重载失败：%v", err)
			}
		}
		if atomic.LoadInt32(&mosRunning) == 0 {
			logf("daemon", "mosdns 已退出，看门狗重启")
			if err := startMosdns(sw); err != nil {
				logf("daemon", "重启失败：%v，摘掉劫持避免断网", err)
				if hijackOn {
					revertHijack()
					hijackOn = false
				}
			}
		}

		if hijackOn && !failopen {
			if probeLocal() {
				bad = 0
			} else {
				bad++
				logf("daemon", "DNS 探测无应答（连续 %d 次）", bad)
				if bad >= 2 {
					logf("daemon", "连续 %d 次无应答，fail-open 摘掉劫持（退回系统 DNS）", bad)
					revertHijack()
					hijackOn = false
					failopen = true
				}
			}
		} else if failopen && !hijackOn {
			if probeLocal() {
				logf("daemon", "DNS 已恢复应答，重新接管劫持")
				if err := applyHijack(sw); err == nil {
					hijackOn = true
					failopen = false
					bad = 0
				}
			}
		}

		if loop%12 == 0 {
			checkDrift(sw, &hijackOn)
			checkSubUpdate(sw)
		}
		writeState(b2i(atomic.LoadInt32(&mosRunning) == 1), b2i(hijackOn), conflict, sw)
	}
}

// checkDrift 网卡被 DHCP 重置（换 WiFi/重连）后自动补挂，并跟随系统 DNS 变化
func checkDrift(sw switches, hijackOn *bool) {
	if !*hijackOn {
		return
	}
	alias := activeAlias()
	if alias == "" {
		return
	}
	cur := dnsOf(alias, "IPv4")
	pointed := false
	for _, s := range cur {
		if s == "127.0.0.1" {
			pointed = true
		}
	}
	if pointed {
		return
	}
	logf("daemon", "网卡 DNS 已被重置（%v），重新挂载", cur)
	real := realServersOf(alias)
	old := readSysDNS()
	if len(real) > 0 && strings.Join(real, ",") != strings.Join(old, ",") {
		saveSysDNS(real)
		logf("daemon", "网络 DNS 变化 %v → %v，重启 mosdns 换上游", old, real)
		_ = startMosdns(sw)
	}
	if err := applyHijack(sw); err != nil {
		logf("daemon", "重新挂载失败：%v", err)
		*hijackOn = false
	}
}

// checkSubUpdate 到期自动拉取全部启用订阅并重载
func checkSubUpdate(sw switches) {
	if sw["SUB_AUTO_UPDATE"] != "1" {
		return
	}
	h := sw.num("SUB_UPDATE_HOURS", 6)
	if h < 1 {
		h = 1
	}
	if h > 720 {
		h = 720
	}
	bp := filepath.Join(rulDir, "block.txt")
	fi, err := os.Stat(bp)
	if err != nil {
		return
	}
	if time.Since(fi.ModTime()) < time.Duration(h)*time.Hour {
		return
	}
	stamp := filepath.Join(runDir, "subupdate.ts")
	if sfi, err := os.Stat(stamp); err == nil && time.Since(sfi.ModTime()) < 10*time.Minute {
		return
	}
	_ = os.WriteFile(stamp, []byte(time.Now().Format(time.RFC3339)), 0o644)
	logf("daemon", "订阅自动更新：距上次 %d 小时（周期 %dh），开始拉取", int(time.Since(fi.ModTime()).Hours()), h)
	if err := startDetached(filepath.Join(rootDir, "dnsfilter.exe"), "rulec", "--apply"); err != nil {
		logf("daemon", "拉起规则编译失败：%v", err)
	}
}

func stopAll() {
	_ = os.WriteFile(filepath.Join(runDir, "stop.flag"), []byte("1"), 0o644)
	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		if readPid(filepath.Join(runDir, "daemon.pid")) == 0 {
			break
		}
	}
	revertHijack()
	stopMosdns()
	setDoTBlock(false)
	writeState(0, 0, "", loadSwitches())
	_ = os.Remove(filepath.Join(runDir, "stop.flag"))
	logf("daemon", "服务已停止，DNS 已还原")
}

func doInstall() {
	if !isAdmin() {
		fmt.Println("[x] 需要管理员权限，请右键以管理员身份运行 install.bat")
		return
	}
	ensureDefaults()
	if err := taskCreate(); err != nil {
		fmt.Println("[x] 注册开机自启失败：" + err.Error())
	} else {
		fmt.Println("[*] 已注册开机自启：计划任务 " + taskName)
	}
	if old := readPid(filepath.Join(runDir, "daemon.pid")); old > 0 && pidAlive(old) && procIsOurs(old) {
		_ = os.WriteFile(filepath.Join(runDir, "stop.flag"), []byte("1"), 0o644)
		for i := 0; i < 30; i++ {
			time.Sleep(500 * time.Millisecond)
			if !pidAlive(old) {
				break
			}
		}
		_ = os.Remove(filepath.Join(runDir, "stop.flag"))
	}
	if err := startDetached(filepath.Join(rootDir, "dnsfilter.exe"), "daemon"); err != nil {
		fmt.Println("[x] 启动服务失败：" + err.Error())
		return
	}
	for i := 0; i < 50; i++ {
		time.Sleep(500 * time.Millisecond)
		if st := buildStatus(loadSwitches()); st["mosdns"] == true {
			break
		}
	}
	// 首次安装没有订阅缓存，规则为空就一直不拦；这里主动拉一次并编译
	if countLines(filepath.Join(rulDir, "block.txt")) == 0 {
		fmt.Println("[*] 首次安装：拉取订阅并生成规则…")
		runRulec([]string{"--apply"})
	}
	st := buildStatus(loadSwitches())
	fmt.Printf("[*] 服务已启动：mosdns=%v 劫持=%v 规则=%v\n", st["mosdns"], st["hijack"], st["block"])

	// 托盘：注册登录自启（普通权限）并立即拉起
	if err := trayTaskCreate(); err != nil {
		fmt.Println("[!] 托盘自启注册失败：" + err.Error())
	} else {
		fmt.Println("[*] 已注册托盘登录自启：计划任务 " + trayTaskName)
	}
	trayStart()
	fmt.Println("[*] 托盘已拉起（通知区域图标，面板 8099）")
}

func doUninstall() {
	if !isAdmin() {
		fmt.Println("[x] 需要管理员权限，请右键以管理员身份运行 uninstall.bat")
		return
	}
	// 先收托盘，避免它继续占着 8099
	cmd := exec.Command("taskkill", "/IM", "DNSFilterTray.exe", "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
	trayTaskDelete()
	stopAll()
	taskDelete()
	fmt.Println("[*] 已停止托盘、服务，还原 DNS，删除开机自启；config 目录保留，重装可续用")
}

func ensureRuleFiles() {
	_ = os.MkdirAll(rulDir, 0o755)
	for _, n := range []string{"block.txt", "whitelist.txt"} {
		f := filepath.Join(rulDir, n)
		if !fileExists(f) {
			_ = os.WriteFile(f, nil, 0o644)
		}
	}
}

func ensureDefaults() {
	def := map[string]string{
		"switches.conf":     defSwitches,
		"sub_list.txt":      defSubs,
		"manual_rules.txt":  defManual,
		"whitelist.txt":     defWhitelist,
		"upstream.txt":      defUpstream,
		"config.yaml.tpl":   defaultTpl,
	}
	for name, body := range def {
		f := filepath.Join(cfgDir, name)
		if !fileExists(f) {
			_ = os.WriteFile(f, []byte(body), 0o644)
		}
	}
	_ = os.MkdirAll(rulDir, 0o755)
	_ = os.MkdirAll(runDir, 0o755)
	_ = os.MkdirAll(logDir, 0o755)
}

// capLogs 是日志总闸：所有日志连同备份超过 40MB 时先清掉备份，
// 配合各自的滚动上限，保证长期运行不会把磁盘写满。
func capLogs() {
	files := []string{
		filepath.Join(logDir, "dns-filter.log"), filepath.Join(logDir, "dns-filter.log.1"),
		filepath.Join(logDir, "mosdns.log"), filepath.Join(logDir, "mosdns.log.1"),
		filepath.Join(rulDir, "rejects.log"), filepath.Join(rulDir, "rejects.log.1"),
	}
	const totalCap = 40 * 1024 * 1024
	var total int64
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			total += fi.Size()
		}
	}
	if total <= totalCap {
		return
	}
	for _, f := range files {
		if strings.HasSuffix(f, ".1") {
			_ = os.Remove(f)
		}
	}
	logf("daemon", "日志总量 %d 字节超过总闸，已清理备份", total)
}

// pumpLog 持续消费子进程输出并按上限滚动，保证内核日志不会把磁盘写满。
func pumpLog(r io.ReadCloser, path string, limit int64) {
	defer r.Close()
	br := bufio.NewReaderSize(r, 64*1024)
	var f *os.File
	open := func() {
		if st, err := os.Stat(path); err == nil && st.Size() > limit {
			_ = os.Remove(path + ".1")
			_ = os.Rename(path, path+".1")
		}
		f, _ = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	open()
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 && f != nil {
			if st, e := f.Stat(); e == nil && st.Size() > limit {
				_ = f.Close()
				open()
			}
			_, _ = f.WriteString(line)
		}
		if err != nil {
			break
		}
	}
	if f != nil {
		_ = f.Close()
	}
}
