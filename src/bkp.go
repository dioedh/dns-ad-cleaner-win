package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 导出/导入的映射表：zip 内路径 -> config/ 下文件名。
// rules/ 下的命名与安卓端保持同一套协议，两端可以互导。
var bkpMap = [][2]string{
	{"rules/block.txt", "manual_rules.txt"},
	{"rules/white.txt", "whitelist.txt"},
	{"rules/subs.txt", "sub_list.txt"},
	{"rules/switches.conf", "switches.conf"},
	{"rules/upstream.txt", "upstream.txt"},
	{"rules/config.yaml.tpl", "config.yaml.tpl"},
}

type bkpManifest struct {
	App      string `json:"app"`
	Ver      string `json:"ver"`
	Time     string `json:"time"`
	Platform string `json:"platform"`
	Block    int    `json:"block"`
	White    int    `json:"white"`
	Subs     int    `json:"subs"`
}

func countRuleLines(b []byte) int {
	n := 0
	for _, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "!") {
			continue
		}
		n++
	}
	return n
}

func configExport(dst string) (any, error) {
	dst = strings.TrimSpace(dst)
	if dst == "" {
		return nil, fmt.Errorf("未选择保存位置")
	}
	if !strings.HasSuffix(strings.ToLower(dst), ".zip") {
		dst += ".zip"
	}
	if dir := filepath.Dir(dst); dir != "" && dir != "." {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("目录不存在：%s", dir)
		}
	}

	f, err := os.Create(dst)
	if err != nil {
		return nil, fmt.Errorf("无法写入：%v", err)
	}
	zw := zip.NewWriter(f)
	n := 0
	man := bkpManifest{App: "dns-filter", Ver: verStr, Time: time.Now().Format("2006-01-02 15:04:05"), Platform: "pc"}
	for _, m := range bkpMap {
		b, err := os.ReadFile(filepath.Join(cfgDir, m[1]))
		if err != nil {
			continue
		}
		w, err := zw.Create(m[0])
		if err != nil {
			continue
		}
		if _, err := w.Write(b); err != nil {
			continue
		}
		switch m[1] {
		case "manual_rules.txt":
			man.Block = countRuleLines(b)
		case "whitelist.txt":
			man.White = countRuleLines(b)
		case "sub_list.txt":
			man.Subs = countRuleLines(b)
		}
		n++
	}
	if mw, err := zw.Create("manifest.json"); err == nil {
		jb, _ := json.MarshalIndent(man, "", "  ")
		_, _ = mw.Write(jb)
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	var size int64
	if st, err := os.Stat(dst); err == nil {
		size = st.Size()
	}
	logf("panel", "导出配置 -> %s（%d 个文件，%d 字节，拦截 %d / 白名单 %d / 订阅 %d）",
		dst, n, size, man.Block, man.White, man.Subs)
	return map[string]any{"path": dst, "files": n, "size": size,
		"block": man.Block, "white": man.White, "subs": man.Subs}, nil
}

func configImport(src string) (any, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, fmt.Errorf("未选择文件")
	}
	r, err := zip.OpenReader(src)
	if err != nil {
		return nil, fmt.Errorf("不是有效的配置包：%v", err)
	}
	defer r.Close()

	// 覆盖前先留一份旧配置
	bakDir := filepath.Join(rootDir, "backup")
	_ = os.MkdirAll(bakDir, 0o755)
	ts := time.Now().Format("20060102-150405")
	saved := 0
	for _, m := range bkpMap {
		b, err := os.ReadFile(filepath.Join(cfgDir, m[1]))
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(bakDir, m[1]+"."+ts), b, 0o644); err == nil {
			saved++
		}
	}

	// 两种命名都认：新协议 rules/xxx，旧版 config/xxx
	valid := map[string]string{}
	for _, m := range bkpMap {
		valid[m[0]] = m[1]
		valid["config/"+m[1]] = m[1]
	}

	n := 0
	platform := ""
	for _, zf := range r.File {
		name := strings.ReplaceAll(zf.Name, "\\", "/")
		if name == "manifest.json" {
			if rc, err := zf.Open(); err == nil {
				b, _ := io.ReadAll(io.LimitReader(rc, 4096))
				_ = rc.Close()
				var mm bkpManifest
				if json.Unmarshal(b, &mm) == nil {
					platform = mm.Platform
				}
			}
			continue
		}
		target, ok := valid[name]
		if !ok {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		_ = rc.Close()
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(cfgDir, target), b, 0o644); err != nil {
			continue
		}
		n++
	}
	if n == 0 {
		return nil, fmt.Errorf("包里没有可识别的规则文件")
	}
	logf("panel", "导入配置 <- %s（%d 个文件，来源 %s，旧配置备份 %d 个到 %s）", src, n, platform, saved, bakDir)
	return map[string]any{"files": n, "backup": saved, "backupDir": bakDir, "platform": platform}, nil
}
