#!/bin/bash
# ==============================================================================
# pf 防火墙隔离锚点控制脚本（严格校验实际内核状态，绝不静默吞掉失败）
# 支持模式：
#   load      - 加载正常隔离规则并核验 PF 已启用且规则在位
#   lockdown  - 紧急全封锁模式并核验锚点仅剩阻断规则（无任何 pass 规则）
#   unload    - 清空隔离锚点规则
#   status    - 查看当前 PF 状态与锚点规则（未启用或无规则时返回非零退出码）
# ==============================================================================
set -euo pipefail

ANCHOR_NAME="com.apple/900.claude_isolation"
ANCHOR_FILE="/etc/pf.anchors/com.claude.isolation"
CONF_FILE="/usr/local/etc/claude-isolation/config.env"
PFCTL_BIN="${PFCTL_BIN:-/sbin/pfctl}"
ID_BIN="${ID_BIN:-/usr/bin/id}"

if [[ -f "$CONF_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONF_FILE"
fi

ISOLATED_USER="${ISOLATED_USER:-claude}"
ACTION="${1:-load}"

is_pf_enabled() {
    "$PFCTL_BIN" -s info 2>/dev/null | grep -q "Status: Enabled"
}

ensure_pf_enabled() {
    if ! is_pf_enabled; then
        "$PFCTL_BIN" -E >/dev/null 2>&1 || "$PFCTL_BIN" -e >/dev/null 2>&1 || true
    fi
    if ! is_pf_enabled; then
        echo "[pf-loader] 错误：无法启用内核 PF 防火墙（Status != Enabled）" >&2
        return 1
    fi
    return 0
}

case "$ACTION" in
    load)
        if ! "$ID_BIN" "$ISOLATED_USER" >/dev/null 2>&1; then
            echo "[pf-loader] 错误：隔离用户 $ISOLATED_USER 不存在，拒绝加载。" >&2
            exit 1
        fi
        if [[ ! -f "$ANCHOR_FILE" ]]; then
            echo "[pf-loader] 错误：找不到规则文件 $ANCHOR_FILE" >&2
            exit 1
        fi
        "$PFCTL_BIN" -nf "$ANCHOR_FILE" >/dev/null 2>&1
        ensure_pf_enabled
        "$PFCTL_BIN" -a "$ANCHOR_NAME" -f "$ANCHOR_FILE" >/dev/null 2>&1
        LOADED_RULES="$("$PFCTL_BIN" -a "$ANCHOR_NAME" -sr 2>/dev/null || true)"
        if ! grep -q "block return out quick on ! lo0" <<<"$LOADED_RULES"; then
            echo "[pf-loader] 错误：锚点规则写入后复核未命中非回环阻断项" >&2
            exit 1
        fi
        echo "[pf-loader] 已加载并复核隔离规则 ($ANCHOR_NAME, user=$ISOLATED_USER)"
        ;;
    lockdown)
        if ! "$ID_BIN" "$ISOLATED_USER" >/dev/null 2>&1; then
            echo "[pf-loader] 错误：隔离用户 $ISOLATED_USER 不存在，无法执行封锁" >&2
            exit 1
        fi
        ensure_pf_enabled
        printf 'block return out quick proto { tcp, udp } all user "%s"\n' "$ISOLATED_USER" \
            | "$PFCTL_BIN" -a "$ANCHOR_NAME" -f - >/dev/null 2>&1
        LOCK_RULES="$("$PFCTL_BIN" -a "$ANCHOR_NAME" -sr 2>/dev/null || true)"
        if [[ -z "$LOCK_RULES" ]] || grep -q "^pass " <<<"$LOCK_RULES" || ! grep -q "^block " <<<"$LOCK_RULES"; then
            echo "[pf-loader] 错误：紧急封锁规则复核失败" >&2
            exit 1
        fi
        echo "[pf-loader] 已进入全封锁状态并完成内核规则复核 (user=$ISOLATED_USER)"
        ;;
    unload)
        "$PFCTL_BIN" -a "$ANCHOR_NAME" -F all >/dev/null 2>&1
        REMAIN="$("$PFCTL_BIN" -a "$ANCHOR_NAME" -sr 2>/dev/null || true)"
        if [[ -n "${REMAIN// /}" ]]; then
            echo "[pf-loader] 错误：锚点规则未能清空" >&2
            exit 1
        fi
        echo "[pf-loader] 已清空隔离锚点规则 ($ANCHOR_NAME)"
        ;;
    status)
        echo "=== PF 全局状态 ==="
        INFO_OUT="$("$PFCTL_BIN" -s info 2>/dev/null || true)"
        echo "$INFO_OUT" | head -n 5
        echo "=== 隔离锚点规则 ($ANCHOR_NAME) ==="
        RULES_OUT="$("$PFCTL_BIN" -a "$ANCHOR_NAME" -sr 2>/dev/null || true)"
        echo "$RULES_OUT"
        if ! grep -q "Status: Enabled" <<<"$INFO_OUT"; then
            echo "[pf-loader] 状态异常：PF 未启用" >&2
            exit 1
        fi
        if [[ -z "${RULES_OUT// /}" ]]; then
            echo "[pf-loader] 状态异常：隔离锚点规则为空" >&2
            exit 1
        fi
        ;;
    *)
        echo "用法: $0 {load|lockdown|unload|status}" >&2
        exit 1
        ;;
esac
