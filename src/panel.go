package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// startPanelServer 只负责把 8099 服务拉起来（托盘与命令行共用）
func startPanelServer() (*http.Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:8099")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cgi-bin/api", apiHandler)
	mux.Handle("/", http.FileServer(http.Dir(filepath.Join(rootDir, "webroot"))))
	// 只接受回环主机名，挡住 DNS rebinding；同时补基础安全响应头
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'")
		if !panelHostOK(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: guard}
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

// panelHostOK 限定回环地址，防止外部域名解析到 127.0.0.1 后直接调用面板。
func panelHostOK(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1:8099" || h == "localhost:8099" || h == "[::1]:8099"
}

// panelOriginOK 拒绝跨站页面发起的调用；同源请求不带 Origin 时放行。
func panelOriginOK(o string) bool {
	o = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o), "/"))
	if o == "" {
		return true
	}
	return o == "http://127.0.0.1:8099" || o == "http://localhost:8099" || o == "http://[::1]:8099"
}

func runPanel() {
	ttl := filepath.Join(runDir, "panel.ttl")
	_ = os.WriteFile(ttl, []byte(time.Now().Format(time.RFC3339)), 0o644)

	srv, err := startPanelServer()
	if err != nil {
		if panelAlive() {
			fmt.Println("面板已在运行：http://127.0.0.1:8099/")
			openBrowser("http://127.0.0.1:8099/")
			return
		}
		fmt.Println("端口 8099 被其他程序占用，面板无法启动")
		return
	}
	if os.Getenv("DNSFILTER_NOBROWSER") == "" {
		openBrowser("http://127.0.0.1:8099/")
	}
	fmt.Println("面板已启动：http://127.0.0.1:8099/  （闲置 2 小时自动关闭）")

	for {
		time.Sleep(30 * time.Second)
		fi, err := os.Stat(ttl)
		if err != nil || time.Since(fi.ModTime()) > 2*time.Hour {
			logf("panel", "面板 TTL 到期，已关闭")
			_ = srv.Close()
			return
		}
	}
}

func panelAlive() bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:8099/index.html")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.Contains(string(b), "app.js")
}

func apiHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"ok":false,"msg":"method not allowed"}`))
		return
	}
	if !panelOriginOK(r.Header.Get("Origin")) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"msg":"forbidden"}`))
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	action := strings.TrimSpace(lines[0])
	args := make([]string, 0, len(lines)-1)
	for _, ln := range lines[1:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			args = append(args, "")
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(ln); err == nil {
			args = append(args, string(b))
		} else {
			args = append(args, ln)
		}
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	data, err := dispatchAPI(action, arg, args)
	if err != nil {
		b, _ := json.Marshal(map[string]any{"ok": false, "msg": err.Error()})
		_, _ = w.Write(b)
		return
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "data": data})
	_, _ = w.Write(b)
}

func dispatchAPI(action string, arg func(int) string, args []string) (any, error) {
	sw := loadSwitches()
	switch action {
	case "status":
		return buildStatus(sw), nil
	case "sub.list":
		return subList()
	case "sub.add":
		return subAdd(arg(0))
	case "sub.del":
		return subDel(arg(0))
	case "sub.toggle":
		return subToggle(arg(0))
	case "sub.test":
		return subTest(arg(0))
	case "apply", "update":
		return spawnJob("--apply")
	case "recompile":
		return spawnJob("--recompile")
	case "job.status":
		return jobStatus(arg(0))
	case "manual.get":
		return manualGet(arg(0), arg(1))
	case "whitelist.get":
		return fileGet(filepath.Join(cfgDir, "whitelist.txt"))
	case "upstream.get":
		return upstreamGet()
	case "blob.begin":
		return blobBegin()
	case "blob.add":
		return blobAdd(arg(0), arg(1))
	case "blob.save":
		return blobSave(arg(0), arg(1))
	case "blob.cancel":
		return map[string]any{"canceled": 1}, nil
	case "config.get":
		return configGet(sw), nil
	case "config.set":
		return configSet(arg(0), arg(1), sw)
	case "config.export":
		return configExportDialog()
	case "config.exportPath":
		return configExport(arg(0))
	case "config.import":
		return configImportDialog()
	case "config.importPath":
		return configImport(arg(0))
	case "log.tail":
		return logTail(arg(0), arg(1))
	case "log.info":
		return logInfo(arg(0)), nil
	case "log.clear":
		return logClear(arg(0))
	case "version":
		return map[string]any{"ver": verStr}, nil
	}
	return nil, fmt.Errorf("unknown action")
}

// ---------------- 订阅 ----------------

type subItem struct {
	Idx   int    `json:"idx"`
	Name  string `json:"name"`
	URL   string `json:"url"`
	On    int    `json:"on"`
	Count string `json:"count"`
}

func readSubLines() []string {
	b, err := os.ReadFile(filepath.Join(cfgDir, "sub_list.txt"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
}

func subList() (any, error) {
	out := []subItem{}
	for i, ln := range readSubLines() {
		idx := i + 1
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Split(t, "|")
		name := strings.TrimSpace(f[0])
		url := ""
		if len(f) > 1 {
			url = strings.TrimSpace(f[1])
		}
		on := 1
		if len(f) > 2 && strings.TrimSpace(f[2]) == "0" {
			on = 0
		}
		cnt := "-"
		if cf := filepath.Join(runDir, "sub", strconv.Itoa(idx-1)+".list"); fileExists(cf) {
			cnt = strconv.Itoa(countLines(cf))
		}
		out = append(out, subItem{Idx: idx, Name: name, URL: url, On: on, Count: cnt})
	}
	return out, nil
}

func subAdd(raw string) (any, error) {
	f := strings.Split(raw, "|")
	name := strings.TrimSpace(f[0])
	url := ""
	if len(f) > 1 {
		url = strings.TrimSpace(f[1])
	}
	if url == "" {
		url, name = name, "订阅"
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("只支持 http/https 链接")
	}
	if len(url) > 1024 {
		return nil, fmt.Errorf("URL 过长")
	}
	name = strings.ReplaceAll(name, "|", " ")
	line := name + "|" + url + "|1\n"
	fh, err := os.OpenFile(filepath.Join(cfgDir, "sub_list.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	_, err = fh.WriteString(line)
	if err != nil {
		return nil, err
	}
	return map[string]any{"added": 1}, nil
}

func mutateSubLine(idxStr string, fn func(f []string) []string) error {
	idx, err := strconv.Atoi(strings.TrimSpace(idxStr))
	if err != nil || idx < 1 {
		return fmt.Errorf("参数非法")
	}
	lines := readSubLines()
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if idx > len(lines) {
		return fmt.Errorf("该行不存在")
	}
	if fn != nil {
		lines[idx-1] = strings.Join(fn(strings.Split(lines[idx-1], "|")), "|")
	} else {
		lines = append(lines[:idx-1], lines[idx:]...)
	}
	return os.WriteFile(filepath.Join(cfgDir, "sub_list.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func subDel(idx string) (any, error) {
	if err := mutateSubLine(idx, nil); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": 1}, nil
}

func subToggle(idx string) (any, error) {
	if err := mutateSubLine(idx, func(f []string) []string {
		on := "1"
		if len(f) > 2 && strings.TrimSpace(f[2]) == "1" {
			on = "0"
		}
		for len(f) < 3 {
			f = append(f, "")
		}
		f[2] = on
		return f
	}); err != nil {
		return nil, err
	}
	return map[string]any{"toggled": 1}, nil
}

func subTest(idxStr string) (any, error) {
	idx, err := strconv.Atoi(strings.TrimSpace(idxStr))
	if err != nil || idx < 1 {
		return nil, fmt.Errorf("参数非法")
	}
	lines := readSubLines()
	if idx > len(lines) {
		return nil, fmt.Errorf("该行没有有效URL")
	}
	f := strings.Split(lines[idx-1], "|")
	url := ""
	if len(f) > 1 {
		url = strings.TrimSpace(f[1])
	}
	if !strings.HasPrefix(url, "http") {
		return nil, fmt.Errorf("该行没有有效URL")
	}
	c := &http.Client{Timeout: 8 * time.Second}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "DeleteDNSFilter/1.0")
	resp, err := c.Do(req)
	code := "000"
	if err == nil {
		code = strconv.Itoa(resp.StatusCode)
		resp.Body.Close()
	}
	return map[string]any{"http": code}, nil
}

// ---------------- 异步任务 ----------------

func spawnJob(flag string) (any, error) {
	id := fmt.Sprintf("%d%02d", time.Now().Unix(), rand.Intn(100))
	jobSet(id, "running", "已开始")
	if err := startDetached(filepath.Join(rootDir, "dnsfilter.exe"), "rulec", flag, "--job", id); err != nil {
		return nil, err
	}
	return map[string]any{"job": id}, nil
}

func jobStatus(id string) (any, error) {
	if !validID(id) {
		return nil, fmt.Errorf("任务ID非法")
	}
	b, err := os.ReadFile(filepath.Join(runDir, "job-"+id+".json"))
	if err != nil {
		return map[string]string{"state": "none"}, nil
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil {
		return map[string]string{"state": "none"}, nil
	}
	return m, nil
}

func validID(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// ---------------- 文本读写 ----------------

func fileGet(f string) (any, error) {
	b, err := os.ReadFile(f)
	if err != nil {
		b = nil
	}
	return map[string]any{
		"total": countLines(f),
		"b64":   base64.StdEncoding.EncodeToString(b),
	}, nil
}

func manualGet(offStr, limStr string) (any, error) {
	off, _ := strconv.Atoi(offStr)
	if off < 1 {
		off = 1
	}
	lim, _ := strconv.Atoi(limStr)
	if lim < 1 {
		lim = 200
	}
	if lim > 500 {
		lim = 500
	}
	f := filepath.Join(cfgDir, "manual_rules.txt")
	b, _ := os.ReadFile(f)
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	total := len(lines)
	var sel []string
	for i := off - 1; i < total && i < off-1+lim; i++ {
		sel = append(sel, lines[i])
	}
	txt := strings.Join(sel, "\n")
	return map[string]any{
		"total":  total,
		"offset": off,
		"b64":    base64.StdEncoding.EncodeToString([]byte(txt)),
	}, nil
}

func upstreamGet() (any, error) {
	f := filepath.Join(cfgDir, "upstream.txt")
	var keep []string
	if b, err := os.ReadFile(f); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			keep = append(keep, t)
		}
	}
	sys := strings.Join(readSysDNS(), " ")
	return map[string]any{
		"b64": base64.StdEncoding.EncodeToString([]byte(strings.Join(keep, "\n"))),
		"sys": sys,
	}, nil
}

func blobBegin() (any, error) {
	id := fmt.Sprintf("%d%02d", time.Now().Unix(), rand.Intn(100))
	f, err := os.Create(filepath.Join(runDir, "blob", id+".b64"))
	if err != nil {
		return nil, err
	}
	f.Close()
	return map[string]any{"id": id}, nil
}

func blobAdd(id, chunk string) (any, error) {
	if !validID(id) {
		return nil, fmt.Errorf("非法缓冲ID")
	}
	f := filepath.Join(runDir, "blob", id+".b64")
	fh, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("缓冲不存在")
	}
	defer fh.Close()
	if _, err := fh.WriteString(chunk); err != nil {
		return nil, err
	}
	fi, _ := os.Stat(f)
	if fi != nil && fi.Size() > 2*1024*1024 {
		_ = os.Remove(f)
		return nil, fmt.Errorf("内容超过 2MB")
	}
	sz := int64(0)
	if fi != nil {
		sz = fi.Size()
	}
	return map[string]any{"size": sz}, nil
}

func blobSave(id, target string) (any, error) {
	if !validID(id) {
		return nil, fmt.Errorf("非法缓冲ID")
	}
	src := filepath.Join(runDir, "blob", id+".b64")
	raw, err := os.ReadFile(src)
	if err != nil {
		return nil, fmt.Errorf("缓冲不存在")
	}
	txt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("缓冲内容损坏")
	}
	content := strings.ReplaceAll(string(txt), "\r\n", "\n")
	var dst string
	switch target {
	case "manual":
		dst = filepath.Join(cfgDir, "manual_rules.txt")
	case "whitelist":
		dst = filepath.Join(cfgDir, "whitelist.txt")
	case "upstream":
		dst = filepath.Join(cfgDir, "upstream.txt")
		var keep []string
		for _, ln := range strings.Split(content, "\n") {
			t := strings.TrimSpace(ln)
			if t == "" {
				continue
			}
			if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") ||
				strings.HasPrefix(t, "tls://") || strings.HasPrefix(t, "quic://") ||
				strings.HasPrefix(t, "udp://") || t == "system" || isIPLike(t) {
				keep = append(keep, t)
			}
			if len(keep) >= 4 {
				break
			}
		}
		if len(keep) == 0 {
			_ = os.Remove(src)
			return nil, fmt.Errorf("上游地址格式不合法")
		}
		content = strings.Join(keep, "\n") + "\n"
	default:
		return nil, fmt.Errorf("目标非法")
	}
	_ = os.Remove(src)
	if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
		return nil, err
	}
	return map[string]any{"saved": 1, "lines": countLines(dst)}, nil
}

func isIPLike(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if strings.Count(s, ":") == 1 {
		host := s[:strings.Index(s, ":")]
		return net.ParseIP(host) != nil
	}
	return false
}

// ---------------- 开关 / 日志 ----------------

func configGet(sw switches) any {
	return map[string]any{
		"v6":          b2i(sw["ENABLE_V6_HIJACK"] == "1"),
		"doh_block":   b2i(sw["ENABLE_DOH_BLOCK"] == "1"),
		"query_log":   b2i(sw["ENABLE_QUERY_LOG"] == "1"),
		"regex":       b2i(sw["ENABLE_REGEX"] == "1"),
		"strict":      b2i(sw["STRICT_RULES"] == "1"),
		"hours":       sw.num("SUB_UPDATE_HOURS", 6),
		"auto_update": b2i(sw["SUB_AUTO_UPDATE"] == "1"),
		"whitelist":   b2i(sw["WL_ENABLE"] == "1"),
		"blacklist":   b2i(sw["BL_ENABLE"] == "1"),
	}
}

func configSet(key, val string, sw switches) (any, error) {
	v, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || v < 0 || v > 999999 {
		return nil, fmt.Errorf("值必须是数字")
	}
	var k string
	switch key {
	case "v6":
		k = "ENABLE_V6_HIJACK"
	case "doh_block":
		k = "ENABLE_DOH_BLOCK"
	case "query_log":
		k = "ENABLE_QUERY_LOG"
	case "regex":
		k = "ENABLE_REGEX"
	case "strict":
		k = "STRICT_RULES"
	case "auto_update":
		k = "SUB_AUTO_UPDATE"
	case "whitelist":
		k = "WL_ENABLE"
	case "blacklist":
		k = "BL_ENABLE"
	case "hours":
		k = "SUB_UPDATE_HOURS"
		if v < 1 || v > 720 {
			return nil, fmt.Errorf("周期需在 1-720 小时之间")
		}
	default:
		return nil, fmt.Errorf("未知开关")
	}
	sw.saveKey(k, strconv.Itoa(v))
	sw[k] = strconv.Itoa(v)
	return map[string]any{"set": 1}, nil
}

func logFilePath(which string) string {
	if which == "rejects" {
		return filepath.Join(rulDir, "rejects.log")
	}
	return filepath.Join(logDir, "dns-filter.log")
}

func logTail(which, nStr string) (any, error) {
	n, _ := strconv.Atoi(nStr)
	if n < 1 {
		n = 200
	}
	if n > 500 {
		n = 500
	}
	fh, err := os.Open(logFilePath(which))
	if err != nil {
		return map[string]string{"b64": ""}, nil
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return map[string]string{"b64": ""}, nil
	}
	// 只读文件尾部，避免大日志整份进内存
	const tailMax = 512 * 1024
	off := int64(0)
	if st.Size() > tailMax {
		off = st.Size() - tailMax
	}
	_, _ = fh.Seek(off, io.SeekStart)
	b, _ := io.ReadAll(fh)
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return map[string]string{"b64": base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))}, nil
}

func logInfo(which string) any {
	f := logFilePath(which)
	name, lim := "处理日志", int64(maxLogSz)
	if which == "rejects" {
		name, lim = "拦截日志", int64(maxRejSz)
	}
	var size, total int64
	if fi, err := os.Stat(f); err == nil {
		size = fi.Size()
		total = size
	}
	if fi, err := os.Stat(f + ".1"); err == nil {
		total += fi.Size()
	}
	return map[string]any{"name": name, "size": size, "limit": lim, "total": total, "lines": countLines(f), "path": f}
}

func logClear(which string) (any, error) {
	f := logFilePath(which)
	_ = os.Remove(f + ".1")
	fh, err := os.OpenFile(f, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	_ = fh.Close()
	return map[string]any{"cleared": 1}, nil
}
