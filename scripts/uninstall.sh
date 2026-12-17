#!/bin/bash
# ==============================================================================
# 一键无痕回滚 / 卸载脚本
# 安全卸载所有 LaunchDaemons、清空 pf 隔离锚点、清理安装文件，100% 不影响主账号与 /etc/pf.conf
# ==============================================================================
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "❌ 请使用 sudo 运行卸载脚本：sudo bash $0" >&2
    exit 1
fi

echo "正在停止并卸载 Claude 隔离守护服务..."
for svc in com.claude.isolation.watchdog com.claude.isolation.mihomo com.claude.isolation.pf; do
    /bin/launchctl bootout "system/${svc}" 2>/dev/null || true
    rm -f "/Library/LaunchDaemons/${svc}.plist"
done

echo "正在清空内核 pf 隔离锚点 (com.apple/900.claude_isolation)..."
/sbin/pfctl -a "com.apple/900.claude_isolation" -F all 2>/dev/null || true
rm -f /etc/pf.anchors/com.claude.isolation

echo "正在清理安装文件与运行目录..."
rm -rf /usr/local/etc/claude-isolation
rm -rf /usr/local/libexec/claude-isolation
rm -rf /var/run/claude-isolation
rm -rf /var/log/claude-isolation
rm -f "/Library/Managed Preferences/claude/com.google.Chrome.plist" 2>/dev/null || true
rm -f /usr/local/bin/claude-preflight /usr/local/bin/claude-safe /usr/local/bin/clean-media

echo ""
echo "✅ 所有隔离服务、pf 规则与脚本已彻底卸载！"
echo "ℹ️  说明：独立标准账户（如 claude）及其个人文件未被自动删除，以防误删数据。"
echo "   如需彻底删除该账户，可在「系统设置 -> 用户与群组」中手动删除。"
