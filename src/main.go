package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	appName  = "DNS 广告净化器"
	verStr   = "v1.1.4"
	maxLogSz = 4 * 1024 * 1024 // 处理日志上限，滚动保留 1 份备份
	maxRejSz = 2 * 1024 * 1024 // 拦截日志上限
	maxMosSz = 8 * 1024 * 1024 // 内核日志上限
)

var (
	rootDir string
	cfgDir  string
	rulDir  string
	runDir  string
	logDir  string
)

func initPaths() {
	exe, err := os.Executable()
	if err != nil {
		rootDir, _ = os.Getwd()
	} else {
		rootDir = filepath.Dir(exe)
	}
	cfgDir = filepath.Join(rootDir, "config")
	rulDir = filepath.Join(rootDir, "rules")
	runDir = filepath.Join(rootDir, "run")
	logDir = filepath.Join(rootDir, "log")
	for _, d := range []string{cfgDir, rulDir, runDir, logDir,
		filepath.Join(runDir, "sub"), filepath.Join(runDir, "blob")} {
		_ = os.MkdirAll(d, 0o755)
	}
}

func p(parts ...string) string {
	return filepath.Join(append([]string{rootDir}, parts...)...)
}

func logf(tag, format string, a ...any) {
	line := time.Now().Format("2006-01-02 15:04:05") + " [" + tag + "] " + fmt.Sprintf(format, a...)
	f := filepath.Join(logDir, "dns-filter.log")
	if st, err := os.Stat(f); err == nil && st.Size() > maxLogSz {
		_ = os.Rename(f, f+".1")
	}
	fh, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer fh.Close()
	_, _ = fh.WriteString(line + "\r\n")
}

// ---------------- 开关 ----------------

type switches map[string]string

var swDefaults = map[string]string{
	"HIJACK_ENABLE": "1", "AUTO_TAKEOVER": "1", "CHAIN_UPSTREAM": "1", "FORCE_TAKEOVER": "0",
	"ENABLE_V6_HIJACK": "1", "ENABLE_DOH_BLOCK": "0", "ENABLE_QUERY_LOG": "0", "ENABLE_REGEX": "0",
	"STRICT_RULES": "1", "SUB_AUTO_UPDATE": "1", "SUB_UPDATE_HOURS": "6", "WL_ENABLE": "1",
	"BL_ENABLE": "1", "MAX_RULES": "0", "CACHE_SIZE": "65536",
}

func loadSwitches() switches {
	s := switches{}
	for k, v := range swDefaults {
		s[k] = v
	}
	if b, err := os.ReadFile(filepath.Join(cfgDir, "switches.conf")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			i := strings.Index(ln, "=")
			if i <= 0 {
				continue
			}
			s[strings.TrimSpace(ln[:i])] = strings.TrimSpace(ln[i+1:])
		}
	}
	// 常开串联自我校正：面板/旧模板误写 0 会导致整场不拦截
	for _, k := range []string{"HIJACK_ENABLE", "AUTO_TAKEOVER", "CHAIN_UPSTREAM"} {
		if s[k] != "1" {
			s[k] = "1"
			s.saveKey(k, "1")
		}
	}
	return s
}

func (s switches) saveKey(k, v string) {
	f := filepath.Join(cfgDir, "switches.conf")
	b, _ := os.ReadFile(f)
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	found := false
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), k+"=") {
			lines[i] = k + "=" + v
			found = true
		}
	}
	out := strings.Join(lines, "\n")
	if !found {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += k + "=" + v + "\n"
	}
	_ = os.WriteFile(f, []byte(out), 0o644)
}

func (s switches) num(k string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s[k]))
	if err != nil {
		return def
	}
	if v < 0 {
		return def
	}
	return v
}

// ---------------- 计数 ----------------

func countLines(f string) int {
	b, err := os.ReadFile(f)
	if err != nil {
		return 0
	}
	n := strings.Count(string(b), "\n")
	if len(b) > 0 && !strings.HasSuffix(string(b), "\n") {
		n++
	}
	return n
}

func countActive(f string, sep ...string) int {
	b, err := os.ReadFile(f)
	if err != nil {
		return 0
	}
	n := 0
	for _, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "!") {
			continue
		}
		n++
	}
	return n
}

// ---------------- 状态 ----------------

type stateFile struct {
	Mosdns   int    `json:"mosdns"`
	Hijack   int    `json:"hijack"`
	V6       int    `json:"v6"`
	FW       string `json:"fw"`
	Conflict string `json:"conflict"`
	Updated  string `json:"updated"`
}

func readState() stateFile {
	var st stateFile
	if b, err := os.ReadFile(filepath.Join(runDir, "state.json")); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func writeState(mos, hij int, conflict string, sw switches) {
	st := stateFile{Mosdns: mos, Hijack: hij, FW: "loopback", Conflict: conflict,
		Updated: time.Now().Format("2006-01-02 15:04:05")}
	if sw["ENABLE_V6_HIJACK"] == "1" {
		st.V6 = 1
	}
	b, _ := json.Marshal(st)
	_ = os.WriteFile(filepath.Join(runDir, "state.json"), b, 0o644)
}

func mosPidFromFile() int {
	b, err := os.ReadFile(filepath.Join(runDir, "mosdns.pid"))
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

func mosAliveExternal() bool {
	pid := mosPidFromFile()
	if pidAlive(pid) {
		return true
	}
	// SYSTEM 会话的内核无法用 OpenProcess(0x1000) 打开（拒绝访问），用 tasklist 兜底
	return pidAliveNamed(pid, "mosdns")
}

func buildStatus(sw switches) map[string]any {
	st := readState()
	hij := st.Hijack == 1
	upd := "-"
	if fi, err := os.Stat(filepath.Join(rulDir, "block.txt")); err == nil {
		upd = fi.ModTime().Format("2006-01-02 15:04")
	}
	return map[string]any{
		"ver":       verStr,
		"mosdns":    mosAliveExternal(),
		"hijack":    hij,
		"conflict":  st.Conflict,
		"block":     countLines(filepath.Join(rulDir, "block.txt")),
		"whitelist": countLines(filepath.Join(rulDir, "whitelist.txt")),
		"rejects":   countLines(filepath.Join(rulDir, "rejects.log")),
		"manual":    countActive(filepath.Join(cfgDir, "manual_rules.txt")),
		"subs":      countActive(filepath.Join(cfgDir, "sub_list.txt")),
		"updated":   upd,
		"sw": map[string]any{
			"v6":          sw["ENABLE_V6_HIJACK"] == "1",
			"doh_block":   sw["ENABLE_DOH_BLOCK"] == "1",
			"query_log":   sw["ENABLE_QUERY_LOG"] == "1",
			"regex":       sw["ENABLE_REGEX"] == "1",
			"strict":      sw["STRICT_RULES"] == "1",
			"hours":       sw.num("SUB_UPDATE_HOURS", 6),
			"auto_update": sw["SUB_AUTO_UPDATE"] == "1",
			"whitelist":   sw["WL_ENABLE"] == "1",
			"blacklist":   sw["BL_ENABLE"] == "1",
		},
	}
}

func usage() {
	fmt.Println("用法: dnsfilter.exe [daemon|stop|panel|tray|rulec --apply|--recompile|install|uninstall|status|version]")
}

func main() {
	initPaths()
	if len(os.Args) < 2 {
		// 托盘版 exe 双击（无参数）直接进托盘
		if strings.Contains(strings.ToLower(filepath.Base(os.Args[0])), "tray") {
			runTray()
			return
		}
		usage()
		return
	}
	switch os.Args[1] {
	case "daemon":
		runDaemon()
	case "stop":
		stopAll()
	case "panel":
		runPanel()
	case "tray":
		runTray()
	case "rulec":
		runRulec(os.Args[2:])
	case "init":
		ensureDefaults()
		fmt.Println("配置已初始化")
	case "install":
		doInstall()
	case "uninstall":
		doUninstall()
	case "status":
		b, _ := json.MarshalIndent(buildStatus(loadSwitches()), "", "  ")
		fmt.Println(string(b))
	case "version":
		fmt.Println(verStr)
	default:
		usage()
	}
}
