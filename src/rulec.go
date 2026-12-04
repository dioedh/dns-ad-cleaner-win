package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var domainRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$`)

func jobSet(id, state, msg string) {
	if id == "" {
		return
	}
	b, _ := json.Marshal(map[string]string{
		"state": state, "msg": msg, "t": time.Now().Format("2006-01-02 15:04:05")})
	_ = os.WriteFile(filepath.Join(runDir, "job-"+id+".json"), b, 0o644)
}

func runRulec(args []string) {
	apply, fetch, job := false, false, ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--apply":
			apply, fetch = true, true
		case "--recompile":
			apply, fetch = true, false
		case "--job":
			if i+1 < len(args) {
				i++
				job = args[i]
			}
		}
	}
	lock := filepath.Join(runDir, "rulec.lockd")
	if err := os.Mkdir(lock, 0o755); err != nil {
		if fi, e := os.Stat(lock); e == nil && time.Since(fi.ModTime()) > 5*time.Minute {
			_ = os.RemoveAll(lock)
			if os.Mkdir(lock, 0o755) != nil {
				logf("rulec", "锁竞争失败")
				jobSet(job, "fail", "任务繁忙")
				return
			}
		} else {
			logf("rulec", "已有编译任务在进行，跳过本次")
			jobSet(job, "fail", "任务繁忙，请稍后重试")
			return
		}
	}
	defer os.RemoveAll(lock)

	loadPort()
	sw := loadSwitches()
	jobSet(job, "running", "编译中")
	if fetch {
		fetchAll(sw)
	}
	if err := compile(sw, job, apply); err != nil {
		logf("rulec", "编译失败：%v", err)
		jobSet(job, "fail", err.Error())
	}
}

// ---------------- 订阅拉取 ----------------

func fetchAll(sw switches) {
	b, err := os.ReadFile(filepath.Join(cfgDir, "sub_list.txt"))
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 8 * time.Second}
	idx, ok, fail := 0, 0, 0
	for _, raw := range strings.Split(string(b), "\n") {
		idx++
		ln := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Split(ln, "|")
		name := strings.TrimSpace(f[0])
		if name == "" {
			continue
		}
		url := ""
		en := "1"
		if len(f) > 1 {
			url = strings.TrimSpace(f[1])
		}
		if len(f) > 2 {
			en = strings.TrimSpace(f[2])
		}
		if url == "" || !(strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")) {
			logf("rulec", "订阅 #%d URL 非法，跳过", idx)
			continue
		}
		if en == "0" {
			continue
		}
		out := filepath.Join(runDir, "sub", strconv.Itoa(idx-1)+".list")
		if fetchOne(client, url, out) {
			ok++
			logf("rulec", "订阅 #%d 拉取成功 %d 行", idx, countLines(out))
		} else {
			fail++
			logf("rulec", "订阅 #%d 拉取失败，沿用缓存", idx)
		}
	}
	_ = os.WriteFile(filepath.Join(runDir, "sub.last"), []byte(fmt.Sprintf("%d/%d", ok, fail)), 0o644)
}

func fetchOne(c *http.Client, url, out string) bool {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "DeleteDNSFilter/1.0")
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || len(body) == 0 {
		return false
	}
	head := body
	if len(head) > 200 {
		head = head[:200]
	}
	if strings.Contains(strings.ToLower(string(head)), "<!doctype html") {
		return false
	}
	tmp := out + ".part"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return false
	}
	if err := os.Rename(tmp, out); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

// ---------------- 归一化与编译 ----------------

type rejItem struct{ line, reason string }

func subLists() []string {
	m, _ := filepath.Glob(filepath.Join(runDir, "sub", "*.list"))
	sort.Strings(m)
	return m
}

func compile(sw switches, jobID string, apply bool) error {
	files := subLists()
	if mf := filepath.Join(cfgDir, "manual_rules.txt"); fileExists(mf) {
		files = append(files, mf)
	}
	if len(files) == 0 {
		logf("rulec", "无规则输入，保持现有规则不动")
		jobSet(jobID, "done", "无输入")
		return nil
	}

	var hosts, wlRaw, regexes []string
	var rejects []rejItem

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(string(b), "\n") {
			s := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
			if s == "" || s[0] == '!' || s[0] == '#' || s[0] == '[' {
				continue
			}
			if strings.HasPrefix(s, "@@") {
				w := strings.TrimPrefix(s, "@@")
				w = strings.TrimPrefix(w, "||")
				w = strings.TrimPrefix(w, "*.")
				if i := strings.Index(w, "^"); i >= 0 {
					w = w[:i]
				}
				if i := strings.IndexAny(w, " \t"); i >= 0 {
					w = w[:i]
				}
				wlRaw = append(wlRaw, w)
				continue
			}
			if strings.Contains(s, "##") || strings.Contains(s, "#@#") ||
				strings.Contains(s, "#$#") || strings.Contains(s, "#%#") {
				rejects = append(rejects, rejItem{s, "CSS元素规则DNS层不支持"})
				continue
			}
			if strings.Contains(s, "$") {
				if sw["STRICT_RULES"] == "1" {
					rejects = append(rejects, rejItem{s, "含修饰符(严格模式丢弃)"})
					continue
				}
				s = s[:strings.Index(s, "$")]
			}
			if len(s) >= 2 && strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") {
				if sw["ENABLE_REGEX"] == "1" {
					if len(regexes) < 200 {
						regexes = append(regexes, s[1:len(s)-1])
					} else {
						rejects = append(rejects, rejItem{s, "正则超过200条上限"})
					}
				} else {
					rejects = append(rejects, rejItem{s, "正则未开启"})
				}
				continue
			}
			if strings.Contains(s, "/") {
				rejects = append(rejects, rejItem{s, "含路径DNS层不支持"})
				continue
			}
			if fl := strings.Fields(s); len(fl) >= 2 {
				switch fl[0] {
				case "0.0.0.0", "127.0.0.1", "::", "::1":
					hosts = append(hosts, fl[1])
					continue
				}
			}
			d := strings.TrimPrefix(s, "||")
			d = strings.TrimPrefix(d, "*.")
			if i := strings.Index(d, "^"); i >= 0 {
				d = d[:i]
			}
			d = strings.TrimPrefix(d, "|")
			hosts = append(hosts, d)
		}
	}

	// 去重 + 合法性校验
	validSet := map[string]bool{}
	var valid []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if domainRe.MatchString(h) {
			if !validSet[h] {
				validSet[h] = true
				valid = append(valid, h)
			}
		} else if h != "" {
			rejects = append(rejects, rejItem{h, "非法域名或非ASCII(IDN不支持)"})
		}
	}
	sort.Strings(valid)

	blOff := sw["BL_ENABLE"] != "1"
	if blOff {
		valid = nil
		logf("rulec", "黑名单已关闭，本次不生成拦截规则")
	}

	// 白名单 = 用户白名单 + 规则内 @@
	var wlCand []string
	if sw["WL_ENABLE"] == "1" {
		if b, err := os.ReadFile(filepath.Join(cfgDir, "whitelist.txt")); err == nil {
			for _, raw := range strings.Split(string(b), "\n") {
				s := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
				if s == "" || s[0] == '!' || s[0] == '#' {
					continue
				}
				s = strings.TrimPrefix(s, "domain:")
				s = strings.TrimPrefix(s, "full:")
				s = strings.TrimPrefix(s, "||")
				s = strings.TrimSuffix(s, "^")
				if strings.Contains(s, ".") {
					wlCand = append(wlCand, s)
				}
			}
		}
		wlCand = append(wlCand, wlRaw...)
	}
	wlSet := map[string]bool{}
	var wl []string
	for _, h := range wlCand {
		h = strings.ToLower(strings.TrimSpace(h))
		if domainRe.MatchString(h) && !wlSet[h] {
			wlSet[h] = true
			wl = append(wl, h)
		}
	}
	sort.Strings(wl)

	// 白名单差集：自身或任一父域命中即剔除
	var final []string
	for _, h := range valid {
		drop := false
		cur := h
		for {
			if wlSet[cur] {
				drop = true
				break
			}
			i := strings.Index(cur, ".")
			if i < 0 {
				break
			}
			cur = cur[i+1:]
		}
		if !drop {
			final = append(final, h)
		}
	}

	cnt := len(final)
	if max := sw.num("MAX_RULES", 0); max > 0 && cnt > max {
		logf("rulec", "规则 %d 超上限 %d，截断", cnt, max)
		final = final[:max]
		cnt = max
	}
	if cnt <= 0 && !blOff {
		logf("rulec", "编译结果为空，拒绝替换（防断网）")
		jobSet(jobID, "fail", "结果为空，保留旧规则")
		return fmt.Errorf("结果为空，保留旧规则")
	}

	// 生成产物
	var block []string
	if blOff {
		block = append(block, "domain:__dnsfilter_bl_off__")
	} else {
		for _, d := range final {
			block = append(block, "domain:"+d)
		}
		for _, r := range regexes {
			block = append(block, "regexp:"+r)
		}
	}
	var wlOut []string
	if len(wl) > 0 {
		for _, d := range wl {
			wlOut = append(wlOut, "domain:"+d)
		}
	} else {
		wlOut = append(wlOut, "domain:__dnsfilter_wl_off__")
	}

	bp := filepath.Join(rulDir, "block.txt")
	if b, err := os.ReadFile(bp); err == nil {
		_ = os.WriteFile(bp+".bak", b, 0o644)
	}
	if err := os.WriteFile(bp+".new", []byte(strings.Join(block, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(rulDir, "whitelist.txt.new"), []byte(strings.Join(wlOut, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(bp+".new", bp); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(rulDir, "whitelist.txt.new"), filepath.Join(rulDir, "whitelist.txt")); err != nil {
		return err
	}

	if len(rejects) > 0 {
		rp := filepath.Join(rulDir, "rejects.log")
		if fi, err := os.Stat(rp); err == nil && fi.Size() > maxRejSz {
			_ = os.Remove(rp + ".1")
			_ = os.Rename(rp, rp+".1")
		}
		var sb strings.Builder
		seen := map[string]bool{}
		for _, r := range rejects {
			key := r.line + "\x00" + r.reason
			if seen[key] {
				continue
			}
			seen[key] = true
			sb.WriteString("X\t" + r.line + "\t" + r.reason + "\n")
		}
		buf := []byte(sb.String())
		// 单次写入也可能超限（规则量暴涨），按行边界截取尾部，硬性封顶
		if int64(len(buf)) > maxRejSz {
			cut := len(buf) - int(maxRejSz)
			if i := strings.IndexByte(string(buf[cut:]), '\n'); i >= 0 {
				cut += i + 1
			}
			buf = buf[cut:]
		}
		_ = os.WriteFile(rp, buf, 0o644)
	}

	logf("rulec", "编译完成：域名 %d 条，白名单 %d 条，拒绝 %d 条", cnt, len(wl), len(rejects))

	if apply {
		if err := reloadMosdns(); err != nil {
			if b, e := os.ReadFile(bp + ".bak"); e == nil {
				_ = os.WriteFile(bp, b, 0o644)
			}
			logf("rulec", "重载失败，已回滚")
			jobSet(jobID, "fail", "重载失败，已回滚")
			return fmt.Errorf("重载失败，已回滚")
		}
		jobSet(jobID, "done", fmt.Sprintf("已应用：%d 条", cnt))
	} else {
		jobSet(jobID, "done", fmt.Sprintf("已编译：%d 条", cnt))
	}
	return nil
}

// reloadMosdns 重载 mosdns：面板是普通权限、守护是管理员，跨完整性级别 kill 会被拒，
// 所以优先落 reload.flag 交给看门狗重启；同权限时才直接 kill。
func reloadMosdns() error {
	pid := mosPidFromFile()
	if pid <= 0 || !pidAlive(pid) {
		logf("rulec", "mosdns 未运行，跳过重载")
		return fmt.Errorf("mosdns 未运行")
	}
	if !isAdmin() && readPid(filepath.Join(runDir, "daemon.pid")) > 0 {
		_ = os.WriteFile(filepath.Join(runDir, "reload.flag"), []byte("1"), 0o644)
		for i := 0; i < 40; i++ {
			time.Sleep(500 * time.Millisecond)
			np := mosPidFromFile()
			if np > 0 && np != pid && pidAlive(np) && probeLocal() {
				logf("rulec", "mosdns 已重载（看门狗）pid=%d", np)
				return nil
			}
		}
		return fmt.Errorf("重载超时")
	}
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Kill()
	}
	for i := 0; i < 30; i++ {
		time.Sleep(500 * time.Millisecond)
		np := mosPidFromFile()
		if np > 0 && np != pid && pidAlive(np) && probeLocal() {
			logf("rulec", "mosdns 已重载 pid=%d", np)
			return nil
		}
	}
	return fmt.Errorf("重载超时")
}

func fileExists(f string) bool {
	fi, err := os.Stat(f)
	return err == nil && !fi.IsDir()
}
