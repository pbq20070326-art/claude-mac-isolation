#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 隔离账户 - 本地巡检与异常断网保护守护进程 (root LaunchDaemon)

核心机制（按静态安全审查整改）：
  1. 秒级非阻塞主循环（1.0s）：
     - 核验内核 pf 启用状态与隔离锚点实际规则（区分 normal / lockdown / degraded）；
     - 独立校验防火墙封锁与进程终止两个结果，绝不因命令未检查退出码而误报“已锁死”；
     - 若封锁或恢复命令失败，保持告警/重试状态，绝不错误跳过后续巡检。
  2. 独立后台线程定期核对出口 IP（默认活跃 15s / 空闲 60s）：
     - 即使外部测 IP 服务全部超时（最多 18s），也绝不阻塞 1s 主循环与心跳写入；
     - 明确记录 ip_check_status (verified / mismatch / unknown) 与 last_ip_verified_epoch。
  3. 实时对照组探测（供 claude-preflight 消除假阳性）：
     - 以 root 身份探测 19090 / 7890 / 9090 / 53 实际监听状态与主机全局 IPv6 状态；
     - 在 [::1]:19091 维持轻量只读 IPv6 回环对照端口（立即关闭连接，pf 禁止隔离用户访问），
       使无外网 IPv6 的环境也能提供真实的 inet6 拦截对照。
  4. 快速用户切换（/dev/console）系统代理自动跟随：
     - 切入隔离账户桌面时自动切换系统代理至 127.0.0.1:proxy_port，切回主账号即自动还原。
"""

import json
import os
import pwd
import re
import signal
import socket
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

ETC_DIR = Path("/usr/local/etc/claude-isolation")
LIBEXEC_DIR = Path("/usr/local/libexec/claude-isolation")
RUN_DIR = Path("/var/run/claude-isolation")
LOG_DIR = Path("/var/log/claude-isolation")

CONF_FILE = ETC_DIR / "config.env"
STATE_FILE = RUN_DIR / "state.json"
SAVED_PROXY_FILE = RUN_DIR / "saved_sysproxy.json"
FUSE_LOG = LOG_DIR / "fuse.log"
ANCHOR_NAME = "com.apple/900.claude_isolation"
IPV6_CONTROL_PORT = 19091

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
        "CONTROLLER_PORT": "19090",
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


def check_pf_detailed() -> tuple:
    """返回 (pf_enabled: bool, anchor_count: int, mode: 'normal'|'lockdown'|'degraded')"""
    info_res = subprocess.run(["/sbin/pfctl", "-s", "info"], capture_output=True, text=True)
    enabled = (info_res.returncode == 0) and ("Status: Enabled" in info_res.stdout)

    rules_res = subprocess.run(
        ["/sbin/pfctl", "-a", ANCHOR_NAME, "-sr"], capture_output=True, text=True
    )
    if rules_res.returncode != 0:
        return enabled, 0, "degraded"

    rules = [l.strip() for l in rules_res.stdout.splitlines() if l.strip()]
    count = len(rules)
    if not enabled or count == 0:
        return enabled, count, "degraded"

    has_pass = any(r.startswith("pass ") for r in rules)
    has_block_all_user = any(r.startswith("block return out quick") for r in rules)
    has_non_lo_block = any("on ! lo0" in r and r.startswith("block ") for r in rules)

    if (not has_pass) and has_block_all_user:
        return True, count, "lockdown"
    if has_pass and has_non_lo_block and count >= 4:
        return True, count, "normal"
    return True, count, "degraded"


def apply_pf_action(action: str, script_path: Path = None) -> tuple:
    """
    执行 load-pf.sh load|lockdown，严格核验退出码与实际内核状态。
    返回 (ok: bool, detail: str, actual_mode: str)。
    """
    script = script_path or (LIBEXEC_DIR / "load-pf.sh")
    expected_mode = "lockdown" if action == "lockdown" else "normal"
    res = subprocess.run(["/bin/bash", str(script), action], capture_output=True, text=True)
    pf_enabled, anchor_count, actual_mode = check_pf_detailed()

    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip() or f"exit={res.returncode}"
        return False, f"命令执行失败(exit={res.returncode}): {err}；当前内核状态={actual_mode}", actual_mode

    if actual_mode != expected_mode:
        return (
            False,
            f"命令虽返回0，但内核实际状态不符(期望={expected_mode}, 实测={actual_mode}, enabled={pf_enabled}, rules={anchor_count})",
            actual_mode,
        )

    return True, f"已确认内核状态={actual_mode} (rules={anchor_count})", actual_mode


def check_tcp_open(host: str, port: int, family=socket.AF_INET, timeout: float = 0.4) -> bool:
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


def check_host_has_global_ipv6() -> bool:
    """检查宿主机是否拥有全局 IPv6 单播地址（非 ::1、非 fe80:: 链路本地）"""
    res = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True)
    for line in res.stdout.splitlines():
        s = line.strip()
        if not s.startswith("inet6 "):
            continue
        addr = s.split()[1].split("%")[0].lower()
        if addr in ("::1", "::") or addr.startswith(("fe80:", "fc", "fd")):
            continue
        return True
    return False


class IPv6ControlListener:
    """在 [::1]:19091 维持轻量级只读对照套接字，供安检核验 pf inet6 拦截规则"""

    def __init__(self, port: int = IPV6_CONTROL_PORT):
        self.port = port
        self._sock = None
        self._stop = threading.Event()
        self.running = False

    def start(self):
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("::1", self.port))
            s.listen(8)
            s.settimeout(1.0)
            self._sock = s
            self.running = True
            t = threading.Thread(target=self._serve, daemon=True)
            t.start()
        except OSError as e:
            self.running = False
            log(f"⚠️ 无法启动 IPv6 对照探针 [::1]:{self.port}: {e}")

    def _serve(self):
        while not self._stop.is_set() and self._sock is not None:
            try:
                conn, _ = self._sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self._stop.set()
        self.running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass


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


def trigger_fuse(uid: int, reason: str, notify: bool = True) -> dict:
    """
    独立执行并校验两项保护动作：
      1. 防火墙全封锁 (load-pf.sh lockdown + 内核状态复核)
      2. 敏感进程终止 (SIGKILL + 残留进程复核)
    绝不在封锁失败时误报“已锁死网络”。
    """
    log(f"🚨 【触发异常断网保护】原因: {reason}", fuse=True)

    pf_locked, pf_msg, actual_mode = apply_pf_action("lockdown")
    if pf_locked:
        log(f"  🔒 防火墙封锁成功: {pf_msg}", fuse=True)
    else:
        log(f"  ❌ 防火墙封锁失败: {pf_msg}", fuse=True)

    targets = find_sensitive_pids(uid)
    killed = 0
    for pid, name in targets:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
            log(f"  ☠️  SIGKILL pid={pid} ({name})", fuse=True)
        except (ProcessLookupError, PermissionError):
            pass

    remaining = len(find_sensitive_pids(uid))
    if remaining > 0:
        log(f"  ⚠️ 进程终止后仍有 {remaining} 个残留敏感进程", fuse=True)

    if notify:
        if pf_locked and remaining == 0:
            notify_user(
                uid,
                "🚨 Claude 异常断网保护已生效",
                f"{reason} — 已终止 {killed} 个相关进程，并复核 PF 全封锁已生效。",
            )
        elif not pf_locked:
            notify_user(
                uid,
                "❌ 严重警告：PF 防火墙封锁失败",
                f"{reason} — 尝试终止进程(已杀{killed}/残留{remaining})，但防火墙封锁未生效！请立即手动断网排查。",
            )
        else:
            notify_user(
                uid,
                "⚠️ Claude 保护已触发（存在残留进程）",
                f"{reason} — PF 全封锁已生效，但仍有 {remaining} 个残留进程，请手动退出。",
            )

    return {
        "pf_locked": pf_locked,
        "pf_mode": actual_mode,
        "pf_msg": pf_msg,
        "killed": killed,
        "remaining": remaining,
    }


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


class ExitIPProber:
    """非阻塞后台出口 IP 探活器：彻底避免外部查询超时（最高 18s）卡住 1s 主循环"""

    def __init__(self, probe_fn=probe_exit_ip):
        self._probe_fn = probe_fn
        self._lock = threading.Lock()
        self._in_flight = False
        self.status = "unknown"  # verified | mismatch | unknown
        self.last_probe_ip = ""
        self.last_verified_ip = ""
        self.last_verified_epoch = 0.0
        self.last_probe_epoch = 0.0
        self._has_new_result = False

    def trigger_async(self, port: int, expected_ip: str) -> bool:
        with self._lock:
            if self._in_flight:
                return False
            self._in_flight = True
        t = threading.Thread(target=self._run, args=(port, expected_ip), daemon=True)
        t.start()
        return True

    def _run(self, port: int, expected_ip: str):
        try:
            ip = self._probe_fn(port)
        except Exception:
            ip = ""
        now = time.time()
        with self._lock:
            self.last_probe_epoch = now
            self.last_probe_ip = ip
            if not ip:
                self.status = "unknown"
            elif expected_ip and ip != expected_ip:
                self.status = "mismatch"
            else:
                self.status = "verified"
                self.last_verified_ip = ip
                self.last_verified_epoch = now
            self._has_new_result = True
            self._in_flight = False

    def consume_snapshot(self) -> dict:
        with self._lock:
            snap = {
                "has_new": self._has_new_result,
                "in_flight": self._in_flight,
                "status": self.status,
                "last_probe_ip": self.last_probe_ip,
                "last_verified_ip": self.last_verified_ip,
                "last_verified_epoch": self.last_verified_epoch,
                "last_probe_epoch": self.last_probe_epoch,
            }
            self._has_new_result = False
            return snap


def get_console_user() -> tuple:
    """读取当前前台桌面控制台用户 (/dev/console)，返回 (username, uid)"""
    try:
        uid = os.stat("/dev/console").st_uid
        return pwd.getpwuid(uid).pw_name, uid
    except Exception:
        return "", -1


def find_network_service_for_nic(nic: str) -> str:
    res = subprocess.run(
        ["/usr/sbin/networksetup", "-listnetworkserviceorder"],
        capture_output=True,
        text=True,
    )
    current_svc = ""
    for line in res.stdout.splitlines():
        line = line.strip()
        m_svc = re.match(r"^\(\d+\)\s+(.+)$", line)
        if m_svc and not line.startswith("(Hardware Port:"):
            current_svc = m_svc.group(1).strip()
        elif "Device:" in line and current_svc:
            if f"Device: {nic})" in line or f"Device: {nic}," in line:
                return current_svc
    return "Wi-Fi"


def parse_networksetup_proxy(getter_flag: str, service: str) -> dict:
    res = subprocess.run(
        ["/usr/sbin/networksetup", getter_flag, service],
        capture_output=True,
        text=True,
    )
    info = {"enabled": False, "server": "", "port": 0}
    for line in res.stdout.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        if k == "Enabled":
            info["enabled"] = v.lower() == "yes"
        elif k == "Server":
            info["server"] = v
        elif k == "Port":
            try:
                info["port"] = int(v)
            except ValueError:
                info["port"] = 0
    return info


def apply_proxy_kind(setter_flag: str, state_flag: str, service: str, cfg_item: dict):
    if cfg_item.get("enabled") and cfg_item.get("server") and cfg_item.get("port"):
        subprocess.run(
            ["/usr/sbin/networksetup", setter_flag, service, cfg_item["server"], str(cfg_item["port"])],
            capture_output=True,
        )
        subprocess.run(["/usr/sbin/networksetup", state_flag, service, "on"], capture_output=True)
    else:
        subprocess.run(["/usr/sbin/networksetup", state_flag, service, "off"], capture_output=True)


def sync_console_sysproxy(isolated_user: str, proxy_port: int, bound_nic: str):
    c_user, c_uid = get_console_user()
    if c_uid < 500 or not c_user:
        return

    svc = find_network_service_for_nic(bound_nic or "en0")

    if c_user == isolated_user:
        if not SAVED_PROXY_FILE.is_file():
            snap = {
                "service": svc,
                "web": parse_networksetup_proxy("-getwebproxy", svc),
                "secure": parse_networksetup_proxy("-getsecurewebproxy", svc),
                "socks": parse_networksetup_proxy("-getsocksfirewallproxy", svc),
            }
            SAVED_PROXY_FILE.write_text(json.dumps(snap, indent=2), encoding="utf-8")
            os.chmod(SAVED_PROXY_FILE, 0o600)
            log(f"🔀 前台已切入隔离账户 ({isolated_user})，已保存主账号系统代理快照并切换 {svc} -> 127.0.0.1:{proxy_port}")

        cur_web = parse_networksetup_proxy("-getwebproxy", svc)
        if (not cur_web["enabled"]) or cur_web["server"] != "127.0.0.1" or cur_web["port"] != proxy_port:
            target = {"enabled": True, "server": "127.0.0.1", "port": proxy_port}
            apply_proxy_kind("-setwebproxy", "-setwebproxystate", svc, target)
            apply_proxy_kind("-setsecurewebproxy", "-setsecurewebproxystate", svc, target)
            apply_proxy_kind("-setsocksfirewallproxy", "-setsocksfirewallproxystate", svc, target)
            subprocess.run(
                ["/usr/sbin/networksetup", "-setproxybypassdomains", svc, "127.0.0.1", "localhost", "*.local"],
                capture_output=True,
            )
    else:
        if SAVED_PROXY_FILE.is_file():
            try:
                snap = json.loads(SAVED_PROXY_FILE.read_text(encoding="utf-8"))
                restore_svc = snap.get("service") or svc
                apply_proxy_kind("-setwebproxy", "-setwebproxystate", restore_svc, snap.get("web", {}))
                apply_proxy_kind("-setsecurewebproxy", "-setsecurewebproxystate", restore_svc, snap.get("secure", {}))
                apply_proxy_kind("-setsocksfirewallproxy", "-setsocksfirewallproxystate", restore_svc, snap.get("socks", {}))
                log(f"🔀 前台已切回主账号 ({c_user})，已还原 {restore_svc} 原系统代理配置")
            except Exception as e:
                log(f"⚠️ 还原系统代理快照异常: {e}")
            finally:
                SAVED_PROXY_FILE.unlink(missing_ok=True)


def write_state(data: dict):
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE_FILE)


def main():
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    ipv6_ctrl = IPv6ControlListener(IPV6_CONTROL_PORT)
    ipv6_ctrl.start()
    prober = ExitIPProber()

    log("🛡️  Claude 隔离监控与异常断网保护守护进程 (v3 非阻塞严格核验版) 已启动")
    lockdown_active = False
    last_ip_dispatch = 0.0
    last_fail_notify = 0.0
    last_fuse_error = ""

    while True:
        cfg = load_env()
        isolated_user = cfg["ISOLATED_USER"]
        proxy_port = int(cfg["PROXY_PORT"])
        controller_port = int(cfg.get("CONTROLLER_PORT", "19090"))
        expected_ip = cfg["EXPECTED_EXIT_IP"].strip()
        local_interval = float(cfg.get("WATCHDOG_LOCAL_INTERVAL", "1.0"))
        ip_interval = float(cfg.get("WATCHDOG_IP_CHECK_INTERVAL", "15"))

        try:
            uid = pwd.getpwnam(isolated_user).pw_uid
        except KeyError:
            time.sleep(3)
            continue

        pf_enabled, anchor_count, pf_mode = check_pf_detailed()
        proxy_up = check_tcp_open("127.0.0.1", proxy_port, socket.AF_INET)
        bound_nic = get_bound_nic()
        nic_alive = has_physical_ipv4(bound_nic)
        sensitive_running = len(find_sensitive_pids(uid)) > 0

        # 0. 快速用户切换系统代理自动同步
        sync_console_sysproxy(isolated_user, proxy_port, bound_nic)

        # 1. 内核 PF 防线自愈与严格复核（绝不在失败后假装已封锁而跳过重试）
        if pf_mode == "degraded":
            ok_load, msg_load, pf_mode = apply_pf_action("load")
            if ok_load:
                log(f"✅ PF 异常已自动自愈恢复正常规则: {msg_load}", fuse=True)
                lockdown_active = False
                last_fuse_error = ""
            else:
                now = time.time()
                should_notify = (now - last_fail_notify) >= 15.0
                res = trigger_fuse(uid, f"内核 PF 异常且重载失败 ({msg_load})", notify=should_notify)
                if should_notify:
                    last_fail_notify = now
                pf_mode = res["pf_mode"]
                # 仅当实际内核状态确认为 lockdown 时才置 True；若封锁同样失败，必须保持 False 以在下轮持续重试！
                lockdown_active = res["pf_locked"]
                last_fuse_error = "" if res["pf_locked"] else res["pf_msg"]
        elif pf_mode == "lockdown":
            lockdown_active = True

        # 2. 物理网卡切换自愈
        if (not nic_alive) and cfg.get("PHYSICAL_NIC", "auto") == "auto":
            new_nic = detect_active_nic()
            if new_nic and new_nic != bound_nic and has_physical_ipv4(new_nic):
                log(f"🔄 检测到物理网卡切换 ({bound_nic} -> {new_nic})，重启链式代理重绑网卡")
                subprocess.run(
                    ["/bin/launchctl", "kickstart", "-k", "system/com.claude.isolation.mihomo"],
                    capture_output=True,
                )
                time.sleep(1.5)
                bound_nic = get_bound_nic()
                nic_alive = has_physical_ipv4(bound_nic)
                proxy_up = check_tcp_open("127.0.0.1", proxy_port, socket.AF_INET)

        # 3. 异步出口 IP 核对（完全不阻塞 1s 本地主循环）
        now = time.time()
        eff_interval = ip_interval if sensitive_running else max(60.0, ip_interval * 4)
        if pf_mode in ("normal", "lockdown") and proxy_up and nic_alive:
            if (now - last_ip_dispatch) >= eff_interval or (lockdown_active and (now - last_ip_dispatch) >= 10.0):
                if prober.trigger_async(proxy_port, expected_ip):
                    last_ip_dispatch = now

        ip_snap = prober.consume_snapshot()
        if ip_snap["has_new"]:
            if ip_snap["status"] == "mismatch":
                res = trigger_fuse(
                    uid,
                    f"出口 IP 漂移！实测={ip_snap['last_probe_ip']} ≠ 锁定目标={expected_ip}",
                    notify=True,
                )
                pf_mode = res["pf_mode"]
                lockdown_active = res["pf_locked"]
                last_fuse_error = "" if res["pf_locked"] else res["pf_msg"]
            elif ip_snap["status"] == "unknown":
                log("⚠️ 后台出口 IP 探活失败，当前出口状态标记为 unknown（不误杀，继续按 PF 规则限制直连）")
            elif ip_snap["status"] == "verified" and lockdown_active:
                ok_restore, msg_restore, pf_mode = apply_pf_action("load")
                if ok_restore:
                    log(
                        f"✅ 出口 IP ({ip_snap['last_verified_ip']}) 核对通过，且正常隔离规则恢复成功: {msg_restore}",
                        fuse=True,
                    )
                    lockdown_active = False
                    last_fuse_error = ""
                else:
                    log(
                        f"❌ 出口 IP 虽已恢复，但恢复正常 PF 规则失败: {msg_restore}（保持封锁/告警状态并在下轮重试）",
                        fuse=True,
                    )
                    last_fuse_error = msg_restore
                    lockdown_active = (pf_mode == "lockdown")

        # 4. 刷新实测控制端口与宿主机状态快照供安检使用
        pf_enabled, anchor_count, pf_mode = check_pf_detailed()
        control_ports = {
            str(controller_port): check_tcp_open("127.0.0.1", controller_port, socket.AF_INET),
            "7890": check_tcp_open("127.0.0.1", 7890, socket.AF_INET),
            "9090": check_tcp_open("127.0.0.1", 9090, socket.AF_INET),
            "53": check_tcp_open("127.0.0.1", 53, socket.AF_INET),
            f"ipv6_{IPV6_CONTROL_PORT}": ipv6_ctrl.running and check_tcp_open("::1", IPV6_CONTROL_PORT, socket.AF_INET6),
        }

        write_state({
            "last_check_epoch": time.time(),
            "pf_enabled": pf_enabled,
            "pf_mode": pf_mode,
            "anchor_rules_count": anchor_count,
            "proxy_up": proxy_up,
            "bound_nic": bound_nic,
            "nic_alive": nic_alive,
            "lockdown_active": lockdown_active,
            "last_fuse_error": last_fuse_error,
            "ip_check_status": ip_snap["status"],
            "last_verified_ip": ip_snap["last_verified_ip"],
            "last_ip_verified_epoch": ip_snap["last_verified_epoch"],
            "last_ip_probe_epoch": ip_snap["last_probe_epoch"],
            "host_has_global_ipv6": check_host_has_global_ipv6(),
            "control_ports": control_ports,
            "sensitive_running": sensitive_running,
        })

        time.sleep(local_interval)


if __name__ == "__main__":
    main()
