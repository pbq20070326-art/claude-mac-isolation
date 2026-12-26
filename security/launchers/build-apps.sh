#!/bin/bash
# ==============================================================================
# 为隔离账户构建专属安全启动器（原生 Mach-O osacompile .app + CLI 包装器）
# 1. Chrome Isolated.app  -> 10项安检通过后，启动专属独立 Profile 谷歌浏览器（锁 WebRTC/DNS/TZ）
# 2. Claude Safe.app      -> 10项安检通过后，携带代理/远程DNS/WebRTC/TZ 启动 Claude Desktop
# 3. Clean Media.app      -> 拖拽图片/视频到图标或双击选择文件，一键抹除 EXIF/GPS/时区/xattr
# 4. /usr/local/bin/claude-safe -> 终端安全启动 Claude Code CLI（先跑 10 项安检）
# ==============================================================================
set -euo pipefail

CONF_FILE="/usr/local/etc/claude-isolation/config.env"
LIBEXEC_DIR="/usr/local/libexec/claude-isolation"
# shellcheck disable=SC1090
source "$CONF_FILE"

ISOLATED_USER="${ISOLATED_USER:-claude}"
PROXY_PORT="${PROXY_PORT:-17890}"
TARGET_TIMEZONE="${TARGET_TIMEZONE:-America/Los_Angeles}"
TARGET_LOCALE="${TARGET_LOCALE:-en_US.UTF-8}"

USER_HOME="/Users/${ISOLATED_USER}"
USER_APPS="${USER_HOME}/Applications"
mkdir -p "$USER_APPS" "$LIBEXEC_DIR"

# 如果系统 /Applications/Google Chrome.app 或 Claude.app 带有下载隔离标记，顺手清除防止标准账户被 Gatekeeper 拦住
for sys_app in "/Applications/Google Chrome.app" "/Applications/Claude.app" "${USER_APPS}/Claude.app"; do
    if [[ -d "$sys_app" ]]; then
        /usr/bin/xattr -dr com.apple.quarantine "$sys_app" 2>/dev/null || true
    fi
done

# ------------------------------------------------------------------------------
# 1. 写入底层启动脚本 launch-chrome.sh（带完整日志，绝不静默失败）
# ------------------------------------------------------------------------------
cat > "${LIBEXEC_DIR}/launch-chrome.sh" <<'EOS'
#!/bin/bash
set -uo pipefail
LOG="/tmp/claude-chrome-launch.log"
exec >>"$LOG" 2>&1
echo "=== $(date) 启动 Chrome Isolated (user=$(id -un)) ==="

source /usr/local/etc/claude-isolation/config.env

export HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}"
export HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}"
export ALL_PROXY="socks5h://127.0.0.1:${PROXY_PORT}"
export http_proxy="$HTTP_PROXY"
export https_proxy="$HTTPS_PROXY"
export all_proxy="$ALL_PROXY"
export NO_PROXY="127.0.0.1,localhost,::1"
export no_proxy="$NO_PROXY"
export TZ="${TARGET_TIMEZONE}"
export LANG="${TARGET_LOCALE}"
export LC_ALL="${TARGET_LOCALE}"

/usr/bin/defaults write com.google.Chrome WebRtcIPHandling -string "disable_non_proxied_udp" 2>/dev/null || true

# 启动前强制执行 10 项安检（任一失败弹窗拦截）
if ! /usr/local/bin/claude-preflight --gui; then
    echo "安检未通过，已拦截启动。"
    exit 1
fi

CHROME_BIN=""
for p in "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
    if [[ -x "$p" ]]; then
        CHROME_BIN="$p"
        break
    fi
done

if [[ -z "$CHROME_BIN" ]]; then
    /usr/bin/osascript -e 'display dialog "10 项安检已通过！但尚未安装 Google Chrome。\n\n请将 Google Chrome.app 拖入 /Applications 后再双击启动。" with title "未找到 Google Chrome" buttons {"知道了"} default button 1' || true
    exit 1
fi

/usr/bin/osascript -e "display notification \"静态住宅 IP (${EXPECTED_EXIT_IP}) · 时区 ${TARGET_TIMEZONE} · WebRTC 已锁死\" with title \"🛡️ Chrome 专属隔离通道已就绪\"" 2>/dev/null || true

# 使用隔离账户原生 Chrome 数据目录（配合 /Library/Managed Preferences/claude/com.google.Chrome.plist 托管策略），
# 确保从 Claude 桌面端点 Google OAuth 登录跳浏览器时，直接复用同一个隔离 Chrome 实例，绝不双开或断流！
# 由 TARGET_LOCALE 推导 Chrome 界面语言与 Accept-Language（如 en_US.UTF-8 -> en-US / en-US,en）
LOCALE_BASE="${TARGET_LOCALE%%.*}"
LANG_TAG="${LOCALE_BASE//_/-}"
LANG_FALLBACK="${LOCALE_BASE%%_*}"
if [[ "$LANG_TAG" == "$LANG_FALLBACK" ]]; then
    ACCEPT_LANG="$LANG_TAG"
else
    ACCEPT_LANG="${LANG_TAG},${LANG_FALLBACK}"
fi

# 注意：非 MDM 的 Mac 上 macOS ManagedClient 会在用户登录时清空 /Library/Managed Preferences，
# 所以语言/WebRTC 以命令行参数强制锁定，托管策略仅作加固。
nohup "$CHROME_BIN" \
    --proxy-server="socks5://127.0.0.1:${PROXY_PORT}" \
    --proxy-bypass-list="127.0.0.1;localhost;[::1]" \
    --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" \
    --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
    --enforce-webrtc-ip-permission-check \
    --disable-features=AsyncDns,DnsOverHttps \
    --lang="${LANG_TAG}" \
    --accept-lang="${ACCEPT_LANG}" \
    --no-first-run >/dev/null 2>&1 &
EOS
chmod 755 "${LIBEXEC_DIR}/launch-chrome.sh"

# ------------------------------------------------------------------------------
# 2. 写入底层启动脚本 launch-claude.sh
# ------------------------------------------------------------------------------
cat > "${LIBEXEC_DIR}/launch-claude.sh" <<'EOS'
#!/bin/bash
set -uo pipefail
LOG="/tmp/claude-desktop-launch.log"
exec >>"$LOG" 2>&1
echo "=== $(date) 启动 Claude Safe (user=$(id -un)) ==="

source /usr/local/etc/claude-isolation/config.env

export HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}"
export HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}"
export ALL_PROXY="socks5h://127.0.0.1:${PROXY_PORT}"
export http_proxy="$HTTP_PROXY"
export https_proxy="$HTTPS_PROXY"
export all_proxy="$ALL_PROXY"
export NO_PROXY="127.0.0.1,localhost,::1"
export no_proxy="$NO_PROXY"
export TZ="${TARGET_TIMEZONE}"
export LANG="${TARGET_LOCALE}"
export LC_ALL="${TARGET_LOCALE}"

if ! /usr/local/bin/claude-preflight --gui; then
    echo "安检未通过，已拦截启动。"
    exit 1
fi

CLAUDE_APP=""
CLAUDE_BIN=""
for app in "$HOME/Applications/Claude.app" "/Applications/Claude.app"; do
    if [[ -x "$app/Contents/MacOS/Claude" ]]; then
        CLAUDE_APP="$app"
        CLAUDE_BIN="$app/Contents/MacOS/Claude"
        break
    fi
done

if [[ -z "$CLAUDE_BIN" ]]; then
    /usr/bin/osascript -e 'display dialog "10 项安检已通过！但尚未安装 Claude Desktop。\n\n请先通过 Chrome Isolated 访问 https://claude.ai/download 下载 Claude.app 并拖入本用户的 ~/Applications 文件夹。" with title "未找到 Claude Desktop" buttons {"知道了"} default button 1' || true
    exit 1
fi

# 清除新下载 Claude.app 的 macOS 隔离属性（避免 Gatekeeper 静默拦截）
/usr/bin/xattr -dr com.apple.quarantine "$CLAUDE_APP" 2>/dev/null || true

/usr/bin/osascript -e "display notification \"静态住宅 IP (${EXPECTED_EXIT_IP}) 与时区 (${TARGET_TIMEZONE}) 已锁定\" with title \"🛡️ Claude 10 项安检通过\"" 2>/dev/null || true

# 注意：
# 1. 新版 Claude Desktop 禁止命令行携带 --proxy-server 等网络覆写开关，必须无参数启动。
# 2. Electron/Chromium 不识别 curl 专用的 socks5h:// 协议，会导致 ERR_PROXY_CONNECTION_FAILED；
#    因此安检完成后取消 ALL_PROXY，仅保留标准 HTTP_PROXY/HTTPS_PROXY="http://127.0.0.1:17890"
#    （Mihomo mixed-port 原生支持 HTTP CONNECT 远程域名解析，零 DNS 泄露）。
unset ALL_PROXY all_proxy
nohup "$CLAUDE_BIN" >>"$LOG" 2>&1 &
EOS
chmod 755 "${LIBEXEC_DIR}/launch-claude.sh"

# ------------------------------------------------------------------------------
# 3. 用原生 osacompile 生成 Mach-O 桌面应用（macOS 访达 100% 原生信任启动）
# ------------------------------------------------------------------------------
rm -rf "${USER_APPS}/Chrome Isolated.app" "${USER_APPS}/Claude Safe.app" "${USER_APPS}/Clean Media.app"

/usr/bin/osacompile -o "${USER_APPS}/Chrome Isolated.app" -e '
on run
    do shell script "/usr/local/libexec/claude-isolation/launch-chrome.sh >/dev/null 2>&1 &"
end run
'

/usr/bin/osacompile -o "${USER_APPS}/Claude Safe.app" -e '
on run
    do shell script "/usr/local/libexec/claude-isolation/launch-claude.sh >/dev/null 2>&1 &"
end run
'

/usr/bin/osacompile -o "${USER_APPS}/Clean Media.app" -e '
on open droppedItems
    set argStr to ""
    repeat with anItem in droppedItems
        set argStr to argStr & " " & quoted form of (POSIX path of anItem)
    end repeat
    try
        set res to do shell script "/usr/local/bin/clean-media" & argStr
        display dialog res with title "✅ 图片/视频元数据已一键抹除" buttons {"完成"} default button 1
    on error errMsg
        display dialog errMsg with title "⚠️ 清理提示" buttons {"知道了"} default button 1
    end try
end open

on run
    set chosenFiles to choose file with prompt "选择要一键抹除 EXIF / GPS / 时区元数据的图片或视频：" with multiple selections allowed
    open chosenFiles
end run
'

# ------------------------------------------------------------------------------
# 4. 安装 CLI 安全包装器 /usr/local/bin/claude-safe
# ------------------------------------------------------------------------------
cat > /usr/local/bin/claude-safe <<'EOS'
#!/bin/bash
set -euo pipefail
source /usr/local/etc/claude-isolation/config.env

export HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}"
export HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}"
export ALL_PROXY="socks5h://127.0.0.1:${PROXY_PORT}"
export http_proxy="$HTTP_PROXY"
export https_proxy="$HTTPS_PROXY"
export all_proxy="$ALL_PROXY"
export NO_PROXY="127.0.0.1,localhost,::1"
export no_proxy="$NO_PROXY"
export TZ="${TARGET_TIMEZONE}"
export LANG="${TARGET_LOCALE}"
export LC_ALL="${TARGET_LOCALE}"

/usr/local/bin/claude-preflight

REAL_CLAUDE=""
for p in "$HOME/.local/bin/claude" "$HOME/.npm-global/bin/claude" "/opt/homebrew/bin/claude" "/usr/local/bin/claude"; do
    if [[ -x "$p" ]]; then
        REAL_CLAUDE="$p"
        break
    fi
done

if [[ -z "$REAL_CLAUDE" ]]; then
    echo "❌ 10 项安检已通过，但当前隔离账户尚未安装 Claude Code CLI。"
    echo "   请执行以下命令安装（安装流量也会自动走静态住宅 IP）："
    echo "   curl -fsSL https://claude.ai/install.sh | bash"
    exit 1
fi

exec "$REAL_CLAUDE" "$@"
EOS
chmod 755 /usr/local/bin/claude-safe

# 修正隔离账户 ~/Applications 归属权
chown -R "${ISOLATED_USER}:staff" "$USER_APPS"
echo "✅ 已重建原生 Mach-O 启动器：Chrome Isolated.app、Claude Safe.app、Clean Media.app 及 claude-safe CLI"
