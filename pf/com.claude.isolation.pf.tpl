# ==============================================================================
# macOS 内核 pf 防火墙 - 按账户限制非回环直连与主账号代理端口隔离规则
# 挂载位置：com.apple/900.claude_isolation（不修改系统 /etc/pf.conf）
# 作用范围：仅匹配 user = __ISOLATED_USER__ 的 TCP/UDP 套接字
# ==============================================================================

isolated_user = "__ISOLATED_USER__"
proxy_port = "__PROXY_PORT__"

# 封禁回环网卡上的主账号常用代理端口、本地 DNS (53)、Mihomo 控制端口及 IPv6 对照探针端口 (19091)
blocked_lo_ports = "{ 53, 1080, 1086, 1087, 6152, 6153, 7890:7899, 8080, 8118, 9090, 9097, 10808, 10809, __CONTROLLER_PORT__, 19091 }"

# 1. 允许隔离账户连接本机专属链式代理端口（127.0.0.1:__PROXY_PORT__）
pass out quick on lo0 inet proto { tcp, udp } from 127.0.0.1 to 127.0.0.1 port $proxy_port user $isolated_user

# 2. 阻断隔离账户访问主账号代理端口、本地 53 端口、控制面 API 及对照探针端口
block return out quick on lo0 proto { tcp, udp } from any to any port $blocked_lo_ports user $isolated_user

# 3. 放行隔离账户在 lo0 上的其余本地回环端口（用于 OAuth 本地回调与本地开发服务）
pass out quick on lo0 proto { tcp, udp } all user $isolated_user

# 4. 按账户阻断非回环网卡上的 IPv4 与 IPv6 TCP/UDP 直连
block return out quick on ! lo0 inet proto { tcp, udp } all user $isolated_user
block return out quick on ! lo0 inet6 proto { tcp, udp } all user $isolated_user
