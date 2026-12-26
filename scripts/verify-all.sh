#!/bin/bash
# ==============================================================================
# 部署后自动化验收脚本
# 逐项校验守护服务状态、内核 pf 锚点规则及隔离账户 10 项启动前安检；
# 任何一项必要服务缺失或检查未通过，均使整体验收返回非零退出码（exit 1）。
# ==============================================================================
set -uo pipefail

ID_BIN="${ID_BIN:-/usr/bin/id}"
if [[ "$("$ID_BIN" -u)" -ne 0 ]]; then
    echo "❌ 请使用 sudo 运行验收脚本：sudo bash $0" >&2
    exit 1
fi

CONF_FILE="${CONF_FILE:-/usr/local/etc/claude-isolation/config.env}"
LAUNCHCTL_BIN="${LAUNCHCTL_BIN:-/bin/launchctl}"
LOAD_PF_SCRIPT="${LOAD_PF_SCRIPT:-/usr/local/libexec/claude-isolation/load-pf.sh}"
PREFLIGHT_BIN="${PREFLIGHT_BIN:-/usr/local/bin/claude-preflight}"
SUDO_BIN="${SUDO_BIN:-/usr/bin/sudo}"

if [[ ! -f "$CONF_FILE" ]]; then
    echo "❌ 找不到配置文件: $CONF_FILE" >&2
    exit 1
fi

# shellcheck disable=SC1090
source "$CONF_FILE"

ISOLATED_USER="${ISOLATED_USER:-claude}"
FAIL_COUNT=0

echo "=== [验收 1/3] 检查后台守护进程状态 ==="
for svc in com.claude.isolation.mihomo com.claude.isolation.watchdog; do
    SVC_OUT="$("$LAUNCHCTL_BIN" print "system/${svc}" 2>/dev/null || true)"
    if grep -q "state = running" <<<"$SVC_OUT"; then
        echo "  ✅ ${svc}: running"
    else
        echo "  ❌ ${svc}: 未运行！请检查日志 /var/log/claude-isolation/" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
done

echo ""
echo "=== [验收 2/3] 检查内核 pf 隔离规则 ==="
if /bin/bash "$LOAD_PF_SCRIPT" status; then
    echo "  ✅ 内核 pf 已启用且隔离锚点规则非空"
else
    echo "  ❌ 内核 pf 未启用或隔离锚点规则缺失！" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi

echo ""
echo "=== [验收 3/3] 模拟隔离账户 (${ISOLATED_USER}) 运行 10 项启动前安检 ==="
if "$SUDO_BIN" -u "$ISOLATED_USER" -H /bin/bash -c "
export HTTP_PROXY='http://127.0.0.1:${PROXY_PORT}'
export HTTPS_PROXY='http://127.0.0.1:${PROXY_PORT}'
export ALL_PROXY='socks5h://127.0.0.1:${PROXY_PORT}'
export NO_PROXY='127.0.0.1,localhost,::1'
export TZ='${TARGET_TIMEZONE}'
export LANG='${TARGET_LOCALE}'
export LC_ALL='${TARGET_LOCALE}'
'$PREFLIGHT_BIN'
"; then
    echo "  ✅ 隔离账户启动前安检通过"
else
    echo "  ❌ 隔离账户启动前安检未通过！" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi

echo ""
if [[ "$FAIL_COUNT" -gt 0 ]]; then
    echo "❌ 整体验收未通过（共 ${FAIL_COUNT} 个环节失败）。" >&2
    exit 1
fi

echo "✅ 整体验收全部通过（守护进程、PF 规则、隔离安检均已核验）。"
exit 0
