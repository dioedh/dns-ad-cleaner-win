package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const defaultTpl = `log:
  level: __LEVEL__

plugins:
  - tag: cache
    type: cache
    args:
      size: __CACHE_SIZE__
      lazy_cache_ttl: 86400

  - tag: upstream
    type: forward
    args:
      concurrent: __CONC__
      upstreams:
__UPSTREAM_LIST__

  - tag: wl
    type: domain_set
    args:
      files:
        - "__DATA__/rules/whitelist.txt"

  - tag: bl
    type: domain_set
    args:
      files:
        - "__DATA__/rules/block.txt"

  - tag: main
    type: sequence
    args:
      - exec: $cache
      - matches: qname $wl
        exec: $upstream
      - matches: qtype 255
        exec: reject 3
      - matches: qname $bl
        exec: reject 3
      - exec: $upstream

  - tag: udp_server
    type: udp_server
    args:
      entry: main
      listen: "127.0.0.1:__PORT__"

  - tag: udp_server6
    type: udp_server
    args:
      entry: main
      listen: "[::1]:__PORT__"

  - tag: tcp_server
    type: tcp_server
    args:
      entry: main
      listen: "127.0.0.1:__PORT__"
`

// curPort 是 mosdns 实际监听端口：5353 常被 Windows 侧 mDNS/其它程序占用，启动时自动挑
var curPort = 5353

func mosTarget() string { return fmt.Sprintf("127.0.0.1:%d", curPort) }

func portFree(p int) bool {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
	if err != nil {
		return false
	}
	defer uc.Close()
	tl, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	_ = tl.Close()
	return true
}

func pickPort() int {
	if b, err := os.ReadFile(filepath.Join(runDir, "port.txt")); err == nil {
		if v, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil && v > 1024 && portFree(v) {
			return v
		}
	}
	for _, p := range []int{5353, 15353, 25353, 35353, 45353, 55353} {
		if portFree(p) {
			_ = os.WriteFile(filepath.Join(runDir, "port.txt"), []byte(strconv.Itoa(p)), 0o644)
			return p
		}
	}
	return 15353
}

// loadPort 只读已记录的端口，不做可用性探测（重载时端口正被 mosdns 占着）
func loadPort() {
	if b, err := os.ReadFile(filepath.Join(runDir, "port.txt")); err == nil {
		if v, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil && v > 1024 {
			curPort = v
		}
	}
}

func tplPath() string { return filepath.Join(cfgDir, "config.yaml.tpl") }

func loadTpl() string {
	if b, err := os.ReadFile(tplPath()); err == nil && len(b) > 200 {
		return string(b)
	}
	_ = os.WriteFile(tplPath(), []byte(defaultTpl), 0o644)
	return defaultTpl
}

// upstreamList 与安卓侧一致：最多 4 个，system 展开为当前网络下发的 DNS（走 TCP 防自环）
func upstreamList() ([]string, []string) {
	var ups []string
	var sysAll []string
	add := func(v string) {
		if len(ups) < 4 && v != "" {
			ups = append(ups, v)
		}
	}
	if b, err := os.ReadFile(filepath.Join(cfgDir, "upstream.txt")); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if ln == "system" {
				for _, ip := range readSysDNS() {
					add("udp://" + ip + ":53")
					sysAll = append(sysAll, ip)
					if len(ups) >= 4 {
						break
					}
				}
				continue
			}
			switch {
			case strings.HasPrefix(ln, "http://"), strings.HasPrefix(ln, "https://"),
				strings.HasPrefix(ln, "tls://"), strings.HasPrefix(ln, "quic://"),
				strings.HasPrefix(ln, "udp://"), strings.HasPrefix(ln, "tcp://"):
				add(ln)
			default:
				if strings.Contains(ln, ":") {
					add("udp://" + ln)
				} else {
					add("udp://" + ln + ":53")
				}
			}
			if len(ups) >= 4 {
				break
			}
		}
	}
	return ups, sysAll
}

func buildConf(sw switches) error {
	tpl := loadTpl()
	ups, _ := upstreamList()
	var sb strings.Builder
	for _, u := range ups {
		sb.WriteString("        - addr: \"" + u + "\"\n")
	}
	ul := sb.String()
	if ul == "" {
		ul = "        - addr: \"https://223.5.5.5/dns-query\"\n        - addr: \"udp://119.29.29.29\"\n"
	}
	lvl := "warn"
	if sw["ENABLE_QUERY_LOG"] == "1" {
		lvl = "info"
	}
	cnt := len(ups)
	if cnt == 0 {
		cnt = 2
	}
	dataDir := strings.ReplaceAll(rootDir, "\\", "/")
	out := strings.ReplaceAll(tpl, "__UPSTREAM_LIST__", strings.TrimRight(ul, "\n"))
	out = strings.ReplaceAll(out, "__LEVEL__", lvl)
	out = strings.ReplaceAll(out, "__CONC__", fmt.Sprintf("%d", cnt))
	out = strings.ReplaceAll(out, "__CACHE_SIZE__", sw["CACHE_SIZE"])
	out = strings.ReplaceAll(out, "__DATA__", dataDir)
	if strings.Contains(out, "__PORT__") {
		out = strings.ReplaceAll(out, "__PORT__", strconv.Itoa(curPort))
	} else {
		out = strings.ReplaceAll(out, ":5353", ":"+strconv.Itoa(curPort))
	}
	if err := os.WriteFile(filepath.Join(runDir, "config.runtime.yaml"), []byte(out), 0o644); err != nil {
		return err
	}
	logf("daemon", "上游配置：%d 个 %v", cnt, ups)
	return nil
}
