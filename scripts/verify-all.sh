#!/bin/bash
# ==============================================================================
# 部署后全链路防泄露自动化验收脚本
# 在主账号终端以 sudo 执行，自动切入隔离账户上下文跑完 10 项硬核安检并验证主账号零影响
# ==============================================================================
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "❌ 请使用 sudo 运行验收脚本：sudo bash $0" >&2
    exit 1
fi

CONF_FILE="/usr/local/etc/claude-isolation/config.env"
# shellcheck disable=SC1090
source "$CONF_FILE"

ISOLATED_USER="${ISOLATED_USER:-claude}"

echo "=== [验收 1/3] 检查后台守护进程状态 ==="
for svc in com.claude.isolation.mihomo com.claude.isolation.watchdog; do
    if /bin/launchctl print "system/${svc}" 2>/dev/null | grep -q "state = running"; then
        echo "  ✅ ${svc}: running"
    else
        echo "  ❌ ${svc}: 未运行！查看日志 /var/log/claude-isolation/"
    fi
done

echo ""
echo "=== [验收 2/3] 检查内核 pf 防直连规则 ==="
/bin/bash /usr/local/libexec/claude-isolation/load-pf.sh status

echo ""
echo "=== [验收 3/3] 模拟隔离账户 (${ISOLATED_USER}) 实跑 10 项启动前安检 ==="
/usr/bin/sudo -u "$ISOLATED_USER" -H /bin/bash -c "
export HTTP_PROXY='http://127.0.0.1:${PROXY_PORT}'
export HTTPS_PROXY='http://127.0.0.1:${PROXY_PORT}'
export ALL_PROXY='socks5h://127.0.0.1:${PROXY_PORT}'
export NO_PROXY='127.0.0.1,localhost,::1'
export TZ='${TARGET_TIMEZONE}'
export LANG='${TARGET_LOCALE}'
export LC_ALL='${TARGET_LOCALE}'
/usr/local/bin/claude-preflight
"
