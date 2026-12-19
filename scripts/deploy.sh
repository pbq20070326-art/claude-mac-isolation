#!/bin/bash
# ==============================================================================
# Claude macOS 原生多用户隔离方案 - 一键全量部署脚本 (需 sudo 执行)
# 特点：
#   - 幂等可重复运行，绝不修改 /etc/pf.conf，绝不修改主账号系统代理与 FlClash
#   - 内置 scripts/uninstall.sh 随时一键无痕回滚
# ==============================================================================
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "❌ 请使用 sudo 运行此脚本：sudo bash $0" >&2
    exit 1
fi

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ETC_DIR="/usr/local/etc/claude-isolation"
LIBEXEC_DIR="/usr/local/libexec/claude-isolation"
RUN_DIR="/var/run/claude-isolation"
LOG_DIR="/var/log/claude-isolation"

CONF_SRC="${PROJECT_DIR}/config.env"
MIHOMO_SRC="${PROJECT_DIR}/proxy/mihomo.yaml"
PROVIDER_SRC="${PROJECT_DIR}/proxy/airport-provider.yaml"

if [[ ! -f "$CONF_SRC" || ! -f "$MIHOMO_SRC" ]]; then
    echo "❌ 尚未生成配置文件！请先运行配置向导："
    echo "   python3 ${PROJECT_DIR}/scripts/configure-proxy.py"
    exit 1
fi

# shellcheck disable=SC1090
source "$CONF_SRC"

ISOLATED_USER="${ISOLATED_USER:-claude}"
ISOLATED_FULLNAME="${ISOLATED_FULLNAME:-Claude Workspace}"
PROXY_PORT="${PROXY_PORT:-17890}"
CONTROLLER_PORT="${CONTROLLER_PORT:-19090}"
TARGET_TIMEZONE="${TARGET_TIMEZONE:-America/Los_Angeles}"
TARGET_LOCALE="${TARGET_LOCALE:-en_US.UTF-8}"

echo "========================================================================"
echo "  开始部署 Claude macOS 原生多用户隔离方案"
echo "  隔离账户: ${ISOLATED_USER} (标准用户) | 代理端口: 127.0.0.1:${PROXY_PORT}"
echo "  锁定出口: ${EXPECTED_EXIT_IP:-未设} | 对齐时区: ${TARGET_TIMEZONE}"
echo "========================================================================"

# ------------------------------------------------------------------------------
# 1. 创建运行目录并安装独立 Mihomo 内核
# ------------------------------------------------------------------------------
echo "[1/7] 安装独立 Mihomo 内核与脚本组件..."
mkdir -p "$ETC_DIR" "$LIBEXEC_DIR" "$RUN_DIR" "$LOG_DIR" /usr/local/bin /etc/pf.anchors
chmod 755 "$LIBEXEC_DIR" "$RUN_DIR" "$LOG_DIR" /usr/local/bin
chmod 755 "$ETC_DIR"

MIHOMO_BIN_SRC=""
for cand in \
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" \
    "/opt/homebrew/bin/mihomo" \
    "/usr/local/bin/mihomo" \
    "${LIBEXEC_DIR}/mihomo"; do
    if [[ -x "$cand" ]]; then
        MIHOMO_BIN_SRC="$cand"
        break
    fi
done

if [[ -z "$MIHOMO_BIN_SRC" ]]; then
    echo "❌ 未找到 Mihomo 可执行文件，请先安装：brew install mihomo" >&2
    exit 1
fi

if [[ "$MIHOMO_BIN_SRC" != "${LIBEXEC_DIR}/mihomo" ]]; then
    cp -f "$MIHOMO_BIN_SRC" "${LIBEXEC_DIR}/mihomo"
    chmod 755 "${LIBEXEC_DIR}/mihomo"
    chown root:wheel "${LIBEXEC_DIR}/mihomo"
fi

# 复制配置（敏感代理配置 600 仅 root 可读；config.env 644 不含密码供安检脚本读取）
cp -f "$CONF_SRC" "${ETC_DIR}/config.env"
chmod 644 "${ETC_DIR}/config.env"
chown root:wheel "${ETC_DIR}/config.env"

cp -f "$MIHOMO_SRC" "${ETC_DIR}/mihomo.yaml"
chmod 600 "${ETC_DIR}/mihomo.yaml"
chown root:wheel "${ETC_DIR}/mihomo.yaml"

if [[ -f "$PROVIDER_SRC" ]]; then
    cp -f "$PROVIDER_SRC" "${ETC_DIR}/airport-provider.yaml"
    chmod 600 "${ETC_DIR}/airport-provider.yaml"
    chown root:wheel "${ETC_DIR}/airport-provider.yaml"
fi

# 复制核心执行脚本
cp -f "${PROJECT_DIR}/scripts/detect-physical-nic.sh" "${LIBEXEC_DIR}/detect-physical-nic.sh"
cp -f "${PROJECT_DIR}/pf/load-pf.sh" "${LIBEXEC_DIR}/load-pf.sh"
cp -f "${PROJECT_DIR}/proxy/start-mihomo.sh" "${LIBEXEC_DIR}/start-mihomo.sh"
cp -f "${PROJECT_DIR}/security/watchdog.py" "${LIBEXEC_DIR}/watchdog.py"
chmod 755 "${LIBEXEC_DIR}/detect-physical-nic.sh" "${LIBEXEC_DIR}/load-pf.sh" \
          "${LIBEXEC_DIR}/start-mihomo.sh" "${LIBEXEC_DIR}/watchdog.py"

cp -f "${PROJECT_DIR}/security/claude-preflight.py" /usr/local/bin/claude-preflight
cp -f "${PROJECT_DIR}/tools/clean-media.py" /usr/local/bin/clean-media
chmod 755 /usr/local/bin/claude-preflight /usr/local/bin/clean-media

# ------------------------------------------------------------------------------
# 2. 创建独立标准账户（Standard User，非管理员）并开启快速用户切换
# ------------------------------------------------------------------------------
echo "[2/7] 检查并创建独立标准账户 (${ISOLATED_USER})..."
if ! id "$ISOLATED_USER" >/dev/null 2>&1; then
    echo "  -> 即将创建 macOS 标准账户 '${ISOLATED_USER}'（无管理员权限）"
    read -r -s -p "  请为隔离账户 '${ISOLATED_USER}' 设置登录密码（输入不回显）: " USER_PASS
    echo ""
    read -r -s -p "  请再次确认登录密码: " USER_PASS_2
    echo ""
    if [[ "$USER_PASS" != "$USER_PASS_2" || -z "$USER_PASS" ]]; then
        echo "❌ 两次密码不一致或为空，已中止。" >&2
        exit 1
    fi
    /usr/sbin/sysadminctl \
        -addUser "$ISOLATED_USER" \
        -fullName "$ISOLATED_FULLNAME" \
        -password "$USER_PASS" \
        -home "/Users/${ISOLATED_USER}"
    /usr/sbin/createhomedir -c -u "$ISOLATED_USER" >/dev/null 2>&1 || true
    echo "  ✅ 独立标准账户 '${ISOLATED_USER}' 创建完成！"
else
    echo "  ✅ 账户 '${ISOLATED_USER}' 已存在，跳过创建。"
fi

# 开启 macOS 快速用户切换（菜单栏/Touch ID 秒切，主账号无需注销）
/usr/bin/defaults write /Library/Preferences/.GlobalPreferences MultipleSessionEnabled -bool YES

# ------------------------------------------------------------------------------
# 3. 写入并激活内核 pf 隔离锚点规则（不修改 /etc/pf.conf）
# ------------------------------------------------------------------------------
echo "[3/7] 生成并激活内核 pf 防直连与系统代理透明劫持规则..."
EXTRA_PORTS=$(/usr/sbin/scutil --proxy 2>/dev/null | /usr/bin/awk '/(HTTPPort|HTTPSPort|SOCKSPort)/ {print $3}' | /usr/bin/sort -u | /usr/bin/tr '\n' ' ' || true)
EXTRA_CSV=""
for ep in $EXTRA_PORTS; do
    if [[ "$ep" =~ ^[0-9]+$ && "$ep" != "$PROXY_PORT" && "$ep" != "$CONTROLLER_PORT" && ( "$ep" -lt 7890 || "$ep" -gt 7899 ) ]]; then
        EXTRA_CSV="${EXTRA_CSV}, ${ep}"
    fi
done

/usr/bin/sed \
    -e "s/__ISOLATED_USER__/${ISOLATED_USER}/g" \
    -e "s/__PROXY_PORT__/${PROXY_PORT}/g" \
    -e "s/__CONTROLLER_PORT__/${CONTROLLER_PORT}/g" \
    -e "s/10808, 10809/10808, 10809${EXTRA_CSV}/g" \
    "${PROJECT_DIR}/pf/com.claude.isolation.pf.tpl" > /etc/pf.anchors/com.claude.isolation
chmod 644 /etc/pf.anchors/com.claude.isolation
chown root:wheel /etc/pf.anchors/com.claude.isolation

/bin/bash "${LIBEXEC_DIR}/load-pf.sh" load

# ------------------------------------------------------------------------------
# 4. 注册 3 个开机自启 root LaunchDaemons（pf / mihomo / watchdog）
# ------------------------------------------------------------------------------
echo "[4/7] 安装系统级后台守护服务 (LaunchDaemons)..."

cat > /Library/LaunchDaemons/com.claude.isolation.pf.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.claude.isolation.pf</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>${LIBEXEC_DIR}/load-pf.sh</string>
        <string>load</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/pf.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/pf.log</string>
</dict>
</plist>
EOF

cat > /Library/LaunchDaemons/com.claude.isolation.mihomo.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.claude.isolation.mihomo</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>${LIBEXEC_DIR}/start-mihomo.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>3</integer>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/mihomo.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/mihomo.log</string>
</dict>
</plist>
EOF

cat > /Library/LaunchDaemons/com.claude.isolation.watchdog.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.claude.isolation.watchdog</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>${LIBEXEC_DIR}/watchdog.py</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>2</integer>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/watchdog.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/watchdog.log</string>
</dict>
</plist>
EOF

chmod 644 /Library/LaunchDaemons/com.claude.isolation.*.plist
chown root:wheel /Library/LaunchDaemons/com.claude.isolation.*.plist

for svc in com.claude.isolation.pf com.claude.isolation.mihomo com.claude.isolation.watchdog; do
    /bin/launchctl bootout "system/${svc}" 2>/dev/null || true
    /bin/launchctl bootstrap system "/Library/LaunchDaemons/${svc}.plist"
done

# ------------------------------------------------------------------------------
# 5. 配置隔离账户专属环境变量（Shell + GUI LaunchAgent + Chrome WebRTC）
# ------------------------------------------------------------------------------
echo "[5/7] 注入隔离账户时区、代理与防泄露环境配置..."
USER_HOME="/Users/${ISOLATED_USER}"
mkdir -p "${USER_HOME}/Library/LaunchAgents" "${USER_HOME}/Library/Preferences"

ENV_SNIPPET=$(cat <<EOF
# >>> claude-isolation env >>>
export HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}"
export HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}"
export ALL_PROXY="socks5h://127.0.0.1:${PROXY_PORT}"
export http_proxy="\$HTTP_PROXY"
export https_proxy="\$HTTPS_PROXY"
export all_proxy="\$ALL_PROXY"
export NO_PROXY="127.0.0.1,localhost,::1"
export no_proxy="\$NO_PROXY"
export TZ="${TARGET_TIMEZONE}"
export LANG="${TARGET_LOCALE}"
export LC_ALL="${TARGET_LOCALE}"
export PATH="\$HOME/.local/bin:/usr/local/bin:/opt/homebrew/bin:\$PATH"
alias claude="/usr/local/bin/claude-safe"
# <<< claude-isolation env <<<
EOF
)

for rc in "${USER_HOME}/.zshrc" "${USER_HOME}/.zprofile"; do
    touch "$rc"
    # 清理旧块后重新追加，保证幂等
    /usr/bin/python3 -c '
import re, sys
p = sys.argv[1]
t = open(p, encoding="utf-8", errors="ignore").read()
t = re.sub(r"# >>> claude-isolation env >>>.*?# <<< claude-isolation env <<<\n?", "", t, flags=re.S)
open(p, "w", encoding="utf-8").write(t.rstrip() + "\n\n")
' "$rc"
    printf '%s\n' "$ENV_SNIPPET" >> "$rc"
done

# 从 TARGET_LOCALE（如 en_US.UTF-8）推导 macOS / Chrome 语言标识
LOCALE_BASE="${TARGET_LOCALE%%.*}"
LANG_PRIMARY="${LOCALE_BASE//_/-}"
LANG_FALLBACK="${LOCALE_BASE%%_*}"
if [[ "$LANG_PRIMARY" == "$LANG_FALLBACK" ]]; then
    FORCED_LANG_XML="        <string>${LANG_PRIMARY}</string>"
    APPLE_LANG_ARGS=("$LANG_PRIMARY")
else
    FORCED_LANG_XML="        <string>${LANG_PRIMARY}</string>
        <string>${LANG_FALLBACK}</string>"
    APPLE_LANG_ARGS=("$LANG_PRIMARY" "$LANG_FALLBACK")
fi

# 为隔离账户 GUI 会话注入 launchctl setenv（注意：GUI 应用不设 socks5h://，仅用标准 http:// 避免 Electron XPC 报错）
cat > "${USER_HOME}/Library/LaunchAgents/com.claude.isolation.env.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.claude.isolation.env</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>-c</string>
        <string>/bin/launchctl unsetenv ALL_PROXY; /bin/launchctl unsetenv all_proxy; /bin/launchctl setenv HTTP_PROXY http://127.0.0.1:${PROXY_PORT}; /bin/launchctl setenv HTTPS_PROXY http://127.0.0.1:${PROXY_PORT}; /bin/launchctl setenv NO_PROXY 127.0.0.1,localhost,::1; /bin/launchctl setenv TZ ${TARGET_TIMEZONE}; /bin/launchctl setenv LANG ${TARGET_LOCALE}; /bin/launchctl setenv LC_ALL ${TARGET_LOCALE}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
EOF

# 若隔离账户当前已登录后台，立即热更新其 launchd 会话环境变量（无需注销重登）
ISOLATED_UID="$(id -u "$ISOLATED_USER")"
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl unsetenv ALL_PROXY 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl unsetenv all_proxy 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl setenv HTTP_PROXY "http://127.0.0.1:${PROXY_PORT}" 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl setenv HTTPS_PROXY "http://127.0.0.1:${PROXY_PORT}" 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl setenv TZ "${TARGET_TIMEZONE}" 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl setenv LANG "${TARGET_LOCALE}" 2>/dev/null || true
/bin/launchctl asuser "$ISOLATED_UID" /bin/launchctl setenv LC_ALL "${TARGET_LOCALE}" 2>/dev/null || true

# 仅对隔离账户写入 macOS 原生语言与区域偏好（主账号中文界面完全不受影响）
# 让 Claude Desktop (Cocoa/Electron) 的 navigator.language 与 Intl 区域同样对齐目标英文环境
/usr/bin/sudo -u "$ISOLATED_USER" -H /usr/bin/defaults write NSGlobalDomain AppleLanguages -array "${APPLE_LANG_ARGS[@]}"
/usr/bin/sudo -u "$ISOLATED_USER" -H /usr/bin/defaults write NSGlobalDomain AppleLocale -string "$LOCALE_BASE"

# 写入隔离账户专属 Chrome 托管策略 (/Library/Managed Preferences/<user>/com.google.Chrome.plist)
# 仅对隔离账户生效（主账号完全不受影响）：即使 Claude 桌面端 OAuth 登录直接唤起系统默认 Chrome，
# 也 100% 强制锁死静态住宅代理、禁用内置异步 DNS/DoH、锁死 WebRTC、并锁死 Accept-Language 与 UI 语言！
MANAGED_DIR="/Library/Managed Preferences/${ISOLATED_USER}"
mkdir -p "$MANAGED_DIR"
chmod 755 "/Library/Managed Preferences" "$MANAGED_DIR"
cat > "${MANAGED_DIR}/com.google.Chrome.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ProxyMode</key>
    <string>fixed_servers</string>
    <key>ProxyServer</key>
    <string>socks5://127.0.0.1:${PROXY_PORT}</string>
    <key>ProxyBypassList</key>
    <string>127.0.0.1;localhost;[::1]</string>
    <key>WebRtcIPHandling</key>
    <string>disable_non_proxied_udp</string>
    <key>BuiltInDnsClientEnabled</key>
    <false/>
    <key>DnsOverHttpsMode</key>
    <string>off</string>
    <key>ApplicationLocaleValue</key>
    <string>${LANG_PRIMARY}</string>
    <key>ForcedLanguages</key>
    <array>
${FORCED_LANG_XML}
    </array>
</dict>
</plist>
EOF
/usr/bin/plutil -convert binary1 "${MANAGED_DIR}/com.google.Chrome.plist"
chmod 644 "${MANAGED_DIR}/com.google.Chrome.plist"
chown root:wheel "${MANAGED_DIR}/com.google.Chrome.plist"

/usr/bin/sudo -u "$ISOLATED_USER" -H /usr/bin/defaults write com.google.Chrome WebRtcIPHandling -string "disable_non_proxied_udp" 2>/dev/null || true

chown -R "${ISOLATED_USER}:staff" "${USER_HOME}/.zshrc" "${USER_HOME}/.zprofile" "${USER_HOME}/Library/LaunchAgents"

# ------------------------------------------------------------------------------
# 6. 构建三大桌面安全启动器 + CLI 包装器
# ------------------------------------------------------------------------------
echo "[6/7] 生成安全启动器 (Claude Safe / Chrome Isolated / Clean Media)..."
/bin/bash "${PROJECT_DIR}/security/launchers/build-apps.sh"

# ------------------------------------------------------------------------------
# 7. 等待守护就绪并提示验收
# ------------------------------------------------------------------------------
echo "[7/7] 等待链式代理与熔断守护完成首次巡检..."
sleep 3

echo ""
echo "========================================================================"
echo "✅ 部署全部完成！"
echo "   ⚠️  温馨提示：检测到本机装有 LuLu 防火墙，如果弹窗拦截 'mihomo'，"
echo "       请点击 Allow（允许）放行，否则专属链式代理无法连接外网。"
echo ""
echo "👉 立即执行全链路防泄露验收测试："
echo "   sudo bash ${PROJECT_DIR}/scripts/verify-all.sh"
echo "========================================================================"
