package main

const defSwitches = `# DNS 广告净化器 开关（key=value，改完在面板点应用或重启服务生效）
# 1 开 / 0 关

# 启用 DNS 劫持（系统 DNS 指向本机）
HIJACK_ENABLE=1
# 自动接管：探测到 53 已被占用时自动让路
AUTO_TAKEOVER=1
# 串联本机其它 DNS 服务作上游
CHAIN_UPSTREAM=1
# 强制接管（旧开关）
FORCE_TAKEOVER=0
# IPv6 DNS 劫持
ENABLE_V6_HIJACK=1
# 拦截 DoT(853) 出站（防火墙规则），高危：开了私有 DNS 的会断
ENABLE_DOH_BLOCK=0
# DNS 查询日志（占空间、增加磁盘写入）
ENABLE_QUERY_LOG=0
# 允许正则规则（最多 200 条，性能与误杀风险自负）
ENABLE_REGEX=0
# 严格模式：含不支持语法/修饰符的规则整条丢弃并记录
STRICT_RULES=1
# 订阅自动刷新开关
SUB_AUTO_UPDATE=1
# 订阅自动刷新周期（小时，1-720）
SUB_UPDATE_HOURS=6
# 白名单启用
WL_ENABLE=1
# 黑名单启用
BL_ENABLE=1
# 规则条数上限，0 = 不限制
MAX_RULES=0
# DNS 缓存条数（每条约 300-400 字节）
CACHE_SIZE=65536
`

const defSubs = `AdGuard 官方 DNS 过滤 | https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt | 1
# ── 订阅链接列表 ──
# 格式：名称|URL|启用(1开 0关)，每行一条
# 支持：AdGuard Filter / 纯域名列表 / hosts
# 以 # 开头的行是注释，不会被拉取
`

const defManual = `# 手动拦截规则（AdGuard 写法，直接贴即可）
# ---------------------------------------------------------------
# example.com            拦该域名及所有子域
# ||example.com^         同上
# 0.0.0.0 example.com    hosts 写法
# *.example.com          通配
# @@||example.com^       例外放行（优先于一切拦截）
# ! 注释 或 # 注释
# /^ad[0-9]+\./          正则（需在设置里开启正则）
#
# 注意：DNS 层只能拦域名，
#   $dnstype 等修饰符、含路径的规则、## 元素规则会被拒绝并记录原因
# ---------------------------------------------------------------

# 示例：拦某广告域名
# ||ads.example.com^
`

const defWhitelist = `# 白名单：优先级最高，命中即放行
# 一行一个域名，拦它的同时它的子域也放行
# 例：mi.com
`

const defUpstream = `# 上游 DNS：system = 跟随当前网络下发的 DNS（换网自动适配）
# 也可以写固定地址，最多 4 条，例：tcp://223.5.5.5:53
system
`
