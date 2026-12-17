#!/bin/bash
# ==============================================================================
# pf 内核防火墙隔离锚点控制脚本（由 root LaunchDaemon 与熔断守护调用）
# 支持模式：
#   load      - 加载正常隔离规则（仅放行专属链式代理，阻断一切外部直连）
#   lockdown  - 紧急熔断全封锁模式（连本地代理端口也一并切断，彻底断网）
#   unload    - 卸载隔离锚点规则（恢复无限制状态）
#   status    - 查看当前锚点激活状态
# ==============================================================================
set -euo pipefail

ANCHOR_NAME="com.apple/900.claude_isolation"
ANCHOR_FILE="/etc/pf.anchors/com.claude.isolation"
CONF_FILE="/usr/local/etc/claude-isolation/config.env"

if [[ -f "$CONF_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONF_FILE"
fi

ISOLATED_USER="${ISOLATED_USER:-claude}"
ACTION="${1:-load}"

ensure_pf_enabled() {
    if ! /sbin/pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
        /sbin/pfctl -E >/dev/null 2>&1 || /sbin/pfctl -e >/dev/null 2>&1 || true
    fi
}

case "$ACTION" in
    load)
        if ! /usr/bin/id "$ISOLATED_USER" >/dev/null 2>&1; then
            echo "[pf-loader] 隔离用户 $ISOLATED_USER 尚未创建，跳过加载。" >&2
            exit 1
        fi
        if [[ ! -f "$ANCHOR_FILE" ]]; then
            echo "[pf-loader] 找不到规则文件 $ANCHOR_FILE" >&2
            exit 1
        fi
        /sbin/pfctl -nf "$ANCHOR_FILE" >/dev/null 2>&1
        ensure_pf_enabled
        /sbin/pfctl -a "$ANCHOR_NAME" -f "$ANCHOR_FILE" >/dev/null 2>&1
        echo "[pf-loader] 已激活内核隔离规则 ($ANCHOR_NAME, user=$ISOLATED_USER)"
        ;;
    lockdown)
        if /usr/bin/id "$ISOLATED_USER" >/dev/null 2>&1; then
            ensure_pf_enabled
            printf 'block return out quick proto { tcp, udp } all user "%s"\n' "$ISOLATED_USER" \
                | /sbin/pfctl -a "$ANCHOR_NAME" -f - >/dev/null 2>&1
            echo "[pf-loader] 【紧急熔断】已进入全断网封锁状态 (user=$ISOLATED_USER)"
        fi
        ;;
    unload)
        /sbin/pfctl -a "$ANCHOR_NAME" -F all >/dev/null 2>&1 || true
        echo "[pf-loader] 已清空隔离锚点规则 ($ANCHOR_NAME)"
        ;;
    status)
        echo "=== PF 全局状态 ==="
        /sbin/pfctl -s info 2>/dev/null | head -n 5
        echo "=== 隔离锚点规则 ($ANCHOR_NAME) ==="
        /sbin/pfctl -a "$ANCHOR_NAME" -sr 2>/dev/null
        ;;
    *)
        echo "用法: $0 {load|lockdown|unload|status}" >&2
        exit 1
        ;;
esac
