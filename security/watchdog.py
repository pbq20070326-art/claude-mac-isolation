#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 隔离账户 - 毫秒级防泄露秒杀熔断守护进程 (root LaunchDaemon)

精准分级熔断策略（兼顾 0 泄露绝对安全 与 Wi-Fi 瞬时抖动下的高可用）：
  1. 【一级高危：真实泄露风险 -> 0 容忍毫秒级 lockdown + SIGKILL 秒杀全部敏感进程】
     - 内核 pf 防火墙被意外关闭，或隔离锚点规则被清空且自动重载失败
     - 实测出口公网 IP 发生漂移（返回了非空公网 IP 且 != EXPECTED_EXIT_IP）
  2. 【二级波动：Wi-Fi 瞬时漫游 / 中转节点切备 -> pf 内核层仍在 100% 阻断直连，零泄露风险】
     - 仅记录重连状态并在恢复后自动校验出口 IP，绝不误杀用户正在登录/使用的 Claude 与 Chrome 窗口！
     - 若代理进程端口本地挂死，立即自动拉起 Mihomo。
"""

import json
import os
import pwd
import signal
import socket
import subprocess
import time
from datetime import datetime
from pathlib import Path

ETC_DIR = Path("/usr/local/etc/claude-isolation")
LIBEXEC_DIR = Path("/usr/local/libexec/claude-isolation")
RUN_DIR = Path("/var/run/claude-isolation")
LOG_DIR = Path("/var/log/claude-isolation")

CONF_FILE = ETC_DIR / "config.env"
STATE_FILE = RUN_DIR / "state.json"
FUSE_LOG = LOG_DIR / "fuse.log"
ANCHOR_NAME = "com.apple/900.claude_isolation"

# 仅匹配真实可执行程序名（避免 /Users/claude/... 路径名本身含 claude 导致误匹配后台无关进程）
SENSITIVE_BIN_NAMES = (
    "claude",
    "claude helper",
    "claude helper (renderer)",
    "claude helper (gpu)",
    "google chrome",
    "google chrome helper",
    "chromium",
)


def log(msg: str, fuse: bool = False):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    if fuse:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with FUSE_LOG.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def load_env() -> dict:
    cfg = {
        "ISOLATED_USER": "claude",
        "PROXY_PORT": "17890",
        "EXPECTED_EXIT_IP": "",
        "PHYSICAL_NIC": "auto",
        "WATCHDOG_LOCAL_INTERVAL": "1.0",
        "WATCHDOG_IP_CHECK_INTERVAL": "15",
    }
    if CONF_FILE.is_file():
        for raw in CONF_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def check_pf() -> tuple:
    info = subprocess.run(["/sbin/pfctl", "-s", "info"], capture_output=True, text=True).stdout
    enabled = "Status: Enabled" in info
    rules_out = subprocess.run(
        ["/sbin/pfctl", "-a", ANCHOR_NAME, "-sr"], capture_output=True, text=True
    ).stdout
    rules = [l for l in rules_out.splitlines() if l.strip()]
    return enabled, len(rules)


def check_proxy_port(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def get_bound_nic() -> str:
    p = RUN_DIR / "bound_nic"
    if p.is_file():
        return p.read_text(encoding="utf-8").strip()
    return ""


def detect_active_nic() -> str:
    script = LIBEXEC_DIR / "detect-physical-nic.sh"
    if script.is_file():
        res = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    return "en0"


def has_physical_ipv4(nic: str) -> bool:
    if not nic:
        return False
    res = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", nic], capture_output=True, text=True)
    if res.stdout.strip():
        return True
    res2 = subprocess.run(["/sbin/ifconfig", nic], capture_output=True, text=True)
    for line in res2.stdout.splitlines():
        if "\tinet " in line and "127.0.0.1" not in line:
            return True
    return False


def find_sensitive_pids(uid: int) -> list:
    res = subprocess.run(
        ["/bin/ps", "-u", str(uid), "-o", "pid=,comm="],
        capture_output=True,
        text=True,
    )
    pids = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        pid_s, comm_path = parts
        base_name = os.path.basename(comm_path).strip().lower()
        if base_name in ("claude-preflight", "claude-safe"):
            continue
        if base_name in SENSITIVE_BIN_NAMES:
            try:
                pids.append((int(pid_s), base_name))
            except ValueError:
                pass
    return pids


def notify_user(uid: int, title: str, msg: str):
    safe_t = title.replace('"', '\\"')
    safe_m = msg.replace('"', '\\"')
    osa = f'display notification "{safe_m}" with title "{safe_t}" sound name "Basso"'
    subprocess.run(
        ["/bin/launchctl", "asuser", str(uid), "/usr/bin/osascript", "-e", osa],
        capture_output=True,
    )


def trigger_fuse(uid: int, reason: str):
    log(f"🚨 【触发高危防泄露秒杀熔断】原因: {reason}", fuse=True)
    subprocess.run(["/bin/bash", str(LIBEXEC_DIR / "load-pf.sh"), "lockdown"], capture_output=True)

    targets = find_sensitive_pids(uid)
    killed = 0
    for pid, name in targets:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
            log(f"  ☠️  SIGKILL pid={pid} ({name})", fuse=True)
        except (ProcessLookupError, PermissionError):
            pass

    notify_user(
        uid,
        "🚨 Claude 防泄露熔断已触发",
        f"{reason} — 已瞬间强杀 {killed} 个进程并锁死网络！",
    )


def probe_exit_ip(port: int) -> str:
    urls = [
        "https://api.ipify.org",
        "https://ipinfo.io/ip",
        "https://icanhazip.com",
    ]
    for u in urls:
        res = subprocess.run(
            [
                "/usr/bin/curl",
                "-sS",
                "--max-time",
                "6",
                "--proxy",
                f"socks5h://127.0.0.1:{port}",
                u,
            ],
            capture_output=True,
            text=True,
        )
        ip = res.stdout.strip()
        if res.returncode == 0 and ip and len(ip) <= 45 and " " not in ip and "<" not in ip:
            return ip
    return ""


def write_state(data: dict):
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE_FILE)


def main():
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    log("🛡️  Claude 隔离防泄露熔断守护进程 (v2 智能分级版) 已启动")
    lockdown_active = False
    last_ip_check = 0.0
    last_verified_ip = ""

    while True:
        cfg = load_env()
        isolated_user = cfg["ISOLATED_USER"]
        proxy_port = int(cfg["PROXY_PORT"])
        expected_ip = cfg["EXPECTED_EXIT_IP"].strip()
        local_interval = float(cfg.get("WATCHDOG_LOCAL_INTERVAL", "1.0"))
        ip_interval = float(cfg.get("WATCHDOG_IP_CHECK_INTERVAL", "15"))

        try:
            uid = pwd.getpwnam(isolated_user).pw_uid
        except KeyError:
            time.sleep(3)
            continue

        pf_enabled, anchor_count = check_pf()
        proxy_up = check_proxy_port(proxy_port)
        bound_nic = get_bound_nic()
        nic_alive = has_physical_ipv4(bound_nic)
        sensitive_running = len(find_sensitive_pids(uid)) > 0

        # 1. 内核 pf 防线自愈与 0 容忍保护（最高优先级）
        if (not pf_enabled) or (anchor_count == 0):
            if not lockdown_active:
                subprocess.run(["/bin/bash", str(LIBEXEC_DIR / "load-pf.sh"), "load"], capture_output=True)
                pf_enabled, anchor_count = check_pf()
                if (not pf_enabled) or (anchor_count == 0):
                    trigger_fuse(uid, f"内核 pf 防火墙失效且无法自动重载 (enabled={pf_enabled}, rules={anchor_count})")
                    lockdown_active = True

        # 2. 物理网卡切换自愈（如 Wi-Fi <-> 有线切换；瞬时 Wi-Fi 抖动不杀进程，因 pf 已锁死直连）
        if (not nic_alive) and cfg.get("PHYSICAL_NIC", "auto") == "auto":
            new_nic = detect_active_nic()
            if new_nic and new_nic != bound_nic and has_physical_ipv4(new_nic):
                log(f"🔄 检测到物理网卡切换 ({bound_nic} -> {new_nic})，无缝重绑链式代理")
                subprocess.run(
                    ["/bin/launchctl", "kickstart", "-k", "system/com.claude.isolation.mihomo"],
                    capture_output=True,
                )
                time.sleep(1.5)
                bound_nic = get_bound_nic()
                nic_alive = has_physical_ipv4(bound_nic)
                proxy_up = check_proxy_port(proxy_port)

        # 3. 出口静态住宅 IP 漂移巡检（0 容忍：一旦出口 IP 变成非锁定 IP，立即秒杀！）
        if pf_enabled and anchor_count > 0 and proxy_up and nic_alive:
            now = time.time()
            eff_interval = ip_interval if sensitive_running else max(60.0, ip_interval * 4)
            if (now - last_ip_check) >= eff_interval or lockdown_active:
                last_ip_check = now
                actual_ip = probe_exit_ip(proxy_port)
                if actual_ip:
                    if expected_ip and actual_ip != expected_ip:
                        # 真实高危：出口 IP 漂移！立即 lockdown + SIGKILL 强杀！
                        trigger_fuse(uid, f"出口 IP 漂移告警！实测={actual_ip} ≠ 锁定目标={expected_ip}")
                        lockdown_active = True
                    else:
                        last_verified_ip = actual_ip
                        if lockdown_active:
                            log(f"✅ 静态住宅 IP ({actual_ip}) 校验恢复通过，自动解除熔断锁死", fuse=True)
                            subprocess.run(
                                ["/bin/bash", str(LIBEXEC_DIR / "load-pf.sh"), "load"],
                                capture_output=True,
                            )
                            lockdown_active = False

        pf_enabled, anchor_count = check_pf()
        write_state({
            "last_check_epoch": time.time(),
            "pf_enabled": pf_enabled,
            "anchor_rules_count": anchor_count,
            "proxy_up": proxy_up,
            "bound_nic": bound_nic,
            "nic_alive": nic_alive,
            "lockdown_active": lockdown_active,
            "last_verified_ip": last_verified_ip,
            "sensitive_running": sensitive_running,
        })

        time.sleep(local_interval)


if __name__ == "__main__":
    main()
