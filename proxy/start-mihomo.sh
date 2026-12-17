#!/bin/bash
# ==============================================================================
# 专属链式代理（Mihomo）守护启动包装脚本
# 职责：
#   1. 探测当前活跃的真实物理网卡（绕过主账号 FlClash 的 utun 虚拟网卡）
#   2. 动态生成带物理网卡绑定的运行时配置 mihomo.runtime.yaml
#   3. 记录绑定网卡状态供 10 项安检与熔断守护核验
#   4. 拉起专属 Mihomo 进程（127.0.0.1:17890）
# ==============================================================================
set -euo pipefail

ETC_DIR="/usr/local/etc/claude-isolation"
LIBEXEC_DIR="/usr/local/libexec/claude-isolation"
RUN_DIR="/var/run/claude-isolation"
LOG_DIR="/var/log/claude-isolation"

mkdir -p "$RUN_DIR" "$LOG_DIR"
chmod 755 "$RUN_DIR" "$LOG_DIR"

CONF_FILE="$ETC_DIR/config.env"
if [[ -f "$CONF_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONF_FILE"
fi

PHYSICAL_NIC="${PHYSICAL_NIC:-auto}"
if [[ "$PHYSICAL_NIC" == "auto" || -z "$PHYSICAL_NIC" ]]; then
    ACTIVE_NIC="$("$LIBEXEC_DIR/detect-physical-nic.sh")"
else
    ACTIVE_NIC="$PHYSICAL_NIC"
fi

echo "$ACTIVE_NIC" > "$RUN_DIR/bound_nic"
chmod 644 "$RUN_DIR/bound_nic"

BASE_CFG="$ETC_DIR/mihomo.yaml"
RUNTIME_CFG="$ETC_DIR/mihomo.runtime.yaml"

if [[ ! -f "$BASE_CFG" ]]; then
    echo "[start-mihomo] 错误：找不到代理配置文件 $BASE_CFG，请先运行 configure-proxy.py" >&2
    exit 1
fi

# 替换 __PHYSICAL_NIC__ 占位符或动态覆盖 interface-name
/usr/bin/sed "s/__PHYSICAL_NIC__/${ACTIVE_NIC}/g" "$BASE_CFG" > "$RUNTIME_CFG"
chmod 600 "$RUNTIME_CFG"

echo "[start-mihomo] 启动专属链式代理 (绑定物理网卡: ${ACTIVE_NIC}, 监听: 127.0.0.1:${PROXY_PORT:-17890})"
exec "$LIBEXEC_DIR/mihomo" -d "$ETC_DIR" -f "$RUNTIME_CFG"
