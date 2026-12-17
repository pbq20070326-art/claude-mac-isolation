#!/bin/bash
# ==============================================================================
# 智能探测当前活跃的真实物理网卡（如 Wi-Fi en0 / 有线网卡 en1）
# 核心特性：即使主账号开启了 FlClash / Clash Verge 的 TUN 模式（劫持默认路由到 utunX），
# 本脚本依然通过 macOS 硬件端口注册表 + configd DHCP/路由器状态精准定位真实物理网卡！
# ==============================================================================
set -euo pipefail

detect_nic() {
    # 方法 1：枚举 macOS 所有注册的物理硬件端口（排除虚拟网卡 utun/awdl/llw/bridge）
    local hw_devs=()
    while IFS= read -r line; do
        if [[ "$line" =~ ^Device:\ (en[0-9]+)$ ]]; then
            hw_devs+=("${BASH_REMATCH[1]}")
        fi
    done < <(/usr/sbin/networksetup -listallhardwareports 2>/dev/null || true)

    # 兜底候选列表
    if [[ ${#hw_devs[@]} -eq 0 ]]; then
        hw_devs=(en0 en1 en2 en3 en4 en5 en6)
    fi

    # 优先选择同时具备 IPv4 地址和物理局域网网关（Router）的物理接口
    for dev in "${hw_devs[@]}"; do
        local ip=""
        local router=""
        ip=$(/usr/sbin/ipconfig getifaddr "$dev" 2>/dev/null || true)
        router=$(/usr/sbin/ipconfig getoption "$dev" router 2>/dev/null || true)
        if [[ -n "$ip" && -n "$router" ]]; then
            echo "$dev"
            return 0
        fi
    done

    # 次选：具备有效 IPv4 地址且状态为 active 的物理接口
    for dev in "${hw_devs[@]}"; do
        local ip=""
        ip=$(/usr/sbin/ipconfig getifaddr "$dev" 2>/dev/null || true)
        if [[ -n "$ip" ]]; then
            echo "$dev"
            return 0
        fi
    done

    # 最终兜底：返回 en0
    echo "en0"
    return 0
}

detect_nic
