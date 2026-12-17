# ==============================================================================
# macOS 内核 pf 防火墙 - 独立账户零直连 + 系统代理按用户无感透明劫持锚点规则
# 挂载位置：com.apple/900.claude_isolation（同时被 rdr-anchor 与 anchor 自动加载，不改 /etc/pf.conf）
# 作用范围：仅匹配 user = __ISOLATED_USER__，主账号 FlClash / Safari / 微信 100% 不受影响
# ==============================================================================

isolated_user = "__ISOLATED_USER__"
proxy_port = "__PROXY_PORT__"

# 主账号常见代理软件占用的全局系统代理端口（FlClash/Clash Verge/Surge/V2Ray）
sys_proxy_ports = "{ 1080, 1086, 1087, 6152, 6153, 7890:7899, 8080, 8118, 10808, 10809 }"

# 必须严格封禁的本地 DNS 与代理管理控制面端口
blocked_admin_ports = "{ 53, 9090, 9097, __CONTROLLER_PORT__ }"

# ==================== 1. RDR 透明重定向规则 (rdr-anchor) ====================
# 仅针对已被标记为 CLAUDE_SYSPROXY 的隔离账户流量，将其访问系统代理端口的请求无感劫持到专属静态住宅代理端口！
# （主账号流量无此 mbuf 标记，继续照常走主账号自己的 FlClash，互不干扰）
rdr pass on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port $sys_proxy_ports tagged CLAUDE_SYSPROXY -> 127.0.0.1 port $proxy_port

# ==================== 2. Filter 过滤与打标规则 (anchor) ====================
# 2.1 允许隔离账户直接连接专属链式代理端口（127.0.0.1:__PROXY_PORT__）
pass out quick on lo0 inet proto { tcp, udp } from 127.0.0.1 to 127.0.0.1 port $proxy_port user $isolated_user

# 2.2 对隔离账户发往系统代理端口的 IPv4 TCP 包打上内核 mbuf 标记 CLAUDE_SYSPROXY（no state 交由 rdr 状态机接管）
#     同时阻断 IPv6 [::1] 系统代理端口使其毫秒级回退至 IPv4 走 rdr，彻底防止误入主账号双栈监听的 FlClash
block return out quick on lo0 inet6 proto { tcp, udp } from any to any port $sys_proxy_ports user $isolated_user
block return out quick on lo0 inet proto udp from any to any port $sys_proxy_ports user $isolated_user
pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port $sys_proxy_ports user $isolated_user flags any no state tag CLAUDE_SYSPROXY

# 2.3 严禁隔离账户触碰本地 53 端口及 FlClash/Mihomo 管理控制面 API
block return out quick on lo0 proto { tcp, udp } from any to any port $blocked_admin_ports user $isolated_user

# 2.4 放行隔离账户在 lo0 上的其余本地回环端口（保障 Claude Code /login OAuth 回调与本地开发服务）
pass out quick on lo0 proto { tcp, udp } all user $isolated_user

# 2.5 内核级硬阻断：彻底封死隔离账户在所有非回环网卡（en0/en1/utun*/awdl0 等）上的 IPv4 与 IPv6 直连
block return out quick on ! lo0 inet proto { tcp, udp } all user $isolated_user
block return out quick on ! lo0 inet6 proto { tcp, udp } all user $isolated_user
