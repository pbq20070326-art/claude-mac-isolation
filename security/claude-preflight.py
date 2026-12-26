#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 隔离账户 - 启动前 10 项环境安检引擎 (claude-preflight)

按静态安全审查整改（P0-02）：
  - 严格区分三态结果：「已验证拦截 (verified_blocked)」「连接成功 (connected)」「无法判定 (indeterminate)」；
  - 任何连接阻断校验必须有“有效对照（对照组可达 + PF 规则在位）”，缺少对照或无对应网络路由时
    明确标为「无法判定」且不计入通过，绝不把所有 OSError/Timeout/空端口一律记为“已拦截”。
"""

import argparse
from datetime import timezone
from email.utils import parsedate_to_datetime
import errno
import grp
import json
import os
import plistlib
import pwd
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ETC_DIR = Path("/usr/local/etc/claude-isolation")
CONF_FILE = ETC_DIR / "config.env"
STATE_FILE = Path("/var/run/claude-isolation/state.json")
IPV6_CONTROL_PORT = 19091

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BOLD = "\033[1m"
RESET = "\033[0m"

NO_ROUTE_ERRNOS = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.EADDRNOTAVAIL,
}
REFUSED_ERRNOS = {
    errno.ECONNREFUSED,
    errno.EACCES,
    errno.EPERM,
}


def load_env(path: Path) -> dict:
    cfg = {
        "ISOLATED_USER": "claude",
        "PROXY_PORT": "17890",
        "CONTROLLER_PORT": "19090",
        "EXPECTED_EXIT_IP": "",
        "TARGET_TIMEZONE": "America/Los_Angeles",
        "TARGET_LOCALE": "en_US.UTF-8",
        "FORBIDDEN_COUNTRIES": "CN,HK,MO,RU,BY,KP,IR",
    }
    if not path.is_file():
        return cfg
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def probe_tcp_outcome(host: str, port: int, family=socket.AF_INET, timeout: float = 1.5) -> tuple:
    """
    尝试绕过代理直接建立 TCP 连接，精确返回 (outcome, err_desc)：
      - connected         : 直连成功（未拦截）
      - refused_or_denied : 收到明确拒绝（ECONNREFUSED / EACCES / EPERM）
      - no_route          : 本机无对应路由或网络未达（ENETUNREACH / EHOSTUNREACH 等）
      - timeout           : 超时未响应（TimeoutError / ETIMEDOUT）
      - other_error       : 其它异常
    """
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return "connected", "TCP握手成功"
    except socket.timeout:
        return "timeout", "TimeoutError"
    except OSError as e:
        code = e.errno
        if code == errno.ETIMEDOUT:
            return "timeout", f"ETIMEDOUT({code})"
        if code in REFUSED_ERRNOS:
            return "refused_or_denied", f"{e.strerror or code}"
        if code in NO_ROUTE_ERRNOS:
            return "no_route", f"{e.strerror or code}"
        return "other_error", f"{e.strerror or code or type(e).__name__}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def classify_block_test(direct_outcome: str, control_ok: bool, pf_rule_loaded: bool, err_desc: str = "") -> tuple:
    """
    结合“对照组可达性”与“PF 规则在位状态”给出三态判定：
      返回 (status: 'verified_blocked'|'connected'|'indeterminate', passed: bool, label: str)
    缺少有效对照或无路由时一律返回 indeterminate 且 passed=False（绝不计入通过）。
    """
    if direct_outcome == "connected":
        return "connected", False, "连接成功（未拦截！）"
    if not control_ok:
        return "indeterminate", False, f"无法判定（缺乏有效对照；直连={direct_outcome}:{err_desc}）"
    if not pf_rule_loaded:
        return "indeterminate", False, f"无法判定（PF隔离规则未确认在位；直连={direct_outcome}:{err_desc}）"
    if direct_outcome in ("no_route", "other_error"):
        return "indeterminate", False, f"无法判定（非明确拦截：{direct_outcome}:{err_desc}）"
    if direct_outcome in ("refused_or_denied", "timeout"):
        return "verified_blocked", True, f"已验证拦截（对照可达+PF在位+直连{direct_outcome}:{err_desc}）"
    return "indeterminate", False, f"无法判定（{direct_outcome}:{err_desc}）"


def probe_via_socks5(proxy_port: int, target_ipv4: str, target_port: int, timeout: float = 5.0) -> bool:
    """通过本机专属 SOCKS5 代理做正对照组连通测试（RFC 1928，零外部依赖）"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(("127.0.0.1", proxy_port))
        # Greeting: VER=5, NMETHODS=1, NO AUTH(0)
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        if len(resp) < 2 or resp[0] != 5 or resp[1] != 0:
            return False
        # CONNECT IPv4 target
        req = b"\x05\x01\x00\x01" + socket.inet_aton(target_ipv4) + struct.pack("!H", target_port)
        sock.sendall(req)
        reply = sock.recv(10)
        return len(reply) >= 2 and reply[0] == 5 and reply[1] == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


def fetch_exit_info(proxy_port: int) -> tuple:
    """通过 socks5h 远程解析链路探测真实出口 IP / 国家 / ASN / 时区"""
    cmd = [
        "/usr/bin/curl",
        "-sS",
        "--max-time",
        "10",
        "--proxy",
        f"socks5h://127.0.0.1:{proxy_port}",
        "https://ipinfo.io/json",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip().startswith("{"):
        try:
            return True, json.loads(res.stdout)
        except json.JSONDecodeError:
            pass

    cmd2 = [
        "/usr/bin/curl",
        "-sS",
        "--max-time",
        "8",
        "--proxy",
        f"socks5h://127.0.0.1:{proxy_port}",
        "https://api.ipify.org?format=json",
    ]
    res2 = subprocess.run(cmd2, capture_output=True, text=True)
    if res2.returncode == 0 and res2.stdout.strip().startswith("{"):
        try:
            d = json.loads(res2.stdout)
            return True, {"ip": d.get("ip", ""), "country": "", "org": "", "timezone": ""}
        except json.JSONDecodeError:
            pass
    return False, {"error": res.stderr.strip() or "代理请求超时"}


def derive_locale_tags(target_locale: str) -> tuple:
    locale_base = target_locale.split(".", 1)[0].strip() or "en_US"
    lang_primary = locale_base.replace("_", "-")
    lang_fallback = locale_base.split("_", 1)[0]
    return locale_base, lang_primary, lang_fallback


def parse_http_date_skew(date_header_value: str, local_epoch: float) -> float:
    server_dt = parsedate_to_datetime(date_header_value.strip())
    if server_dt.tzinfo is None:
        server_dt = server_dt.replace(tzinfo=timezone.utc)
    return abs(local_epoch - server_dt.timestamp())


def check_utc_clock_skew(proxy_port: int, max_skew_seconds: float = 5.0) -> tuple:
    for url in ("https://ipinfo.io", "https://api.ipify.org"):
        t_before = time.time()
        res = subprocess.run(
            [
                "/usr/bin/curl",
                "-sSI",
                "--max-time",
                "8",
                "--proxy",
                f"socks5h://127.0.0.1:{proxy_port}",
                url,
            ],
            capture_output=True,
            text=True,
        )
        t_after = time.time()
        if res.returncode != 0:
            continue
        for line in res.stdout.splitlines():
            if line.lower().startswith("date:"):
                raw_date = line.split(":", 1)[1].strip()
                try:
                    skew = parse_http_date_skew(raw_date, (t_before + t_after) / 2.0)
                    ok = skew <= max_skew_seconds
                    return ok, f"偏差={skew:.1f}s (阈值≤{max_skew_seconds:.0f}s)"
                except (TypeError, ValueError):
                    continue
    return False, "未能获取远端 UTC 时间"


def read_macos_global_locale() -> tuple:
    res = subprocess.run(
        ["/usr/bin/defaults", "export", "-g", "-"],
        capture_output=True,
    )
    if res.returncode == 0 and res.stdout:
        try:
            data = plistlib.loads(res.stdout)
            langs = data.get("AppleLanguages") or []
            if isinstance(langs, str):
                langs = [langs]
            locale = str(data.get("AppleLocale", "")).strip()
            return [str(x) for x in langs], locale
        except Exception:
            pass
    return [], ""


def read_chrome_policy(isolated_user: str, user_plist: Path = None) -> tuple:
    managed_path = Path(f"/Library/Managed Preferences/{isolated_user}/com.google.Chrome.plist")
    fallback_path = user_plist or (Path.home() / "Library/Preferences/com.google.Chrome.plist")
    for label, path in (("托管策略", managed_path), ("用户偏好", fallback_path)):
        if path.is_file():
            try:
                with path.open("rb") as f:
                    data = plistlib.load(f)
                if isinstance(data, dict):
                    return label, data
            except Exception:
                continue
    return "", {}


def check_chrome_launcher_flags(
    lang_primary: str,
    launcher: Path = Path("/usr/local/libexec/claude-isolation/launch-chrome.sh"),
) -> tuple:
    flags = {"webrtc": False, "lang": False, "accept_lang": False}
    try:
        text = launcher.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False, flags
    flags["webrtc"] = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in text
    flags["lang"] = "--lang=" in text
    flags["accept_lang"] = "--accept-lang=" in text
    return all(flags.values()), flags


def gui_alert(title: str, message: str):
    safe_title = title.replace('"', '\\"')
    safe_msg = message.replace('"', '\\"').replace("\n", "\\n")
    script = f'display dialog "{safe_msg}" with title "{safe_title}" buttons {{"知道了"}} default button 1 with icon stop'
    subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True)


def run_all_checks(cfg: dict) -> list:
    results = []
    isolated_user = cfg["ISOLATED_USER"]
    proxy_port = int(cfg["PROXY_PORT"])
    controller_port = int(cfg["CONTROLLER_PORT"])
    expected_ip = cfg["EXPECTED_EXIT_IP"].strip()
    target_tz = cfg["TARGET_TIMEZONE"].strip()
    target_locale = cfg["TARGET_LOCALE"].strip()
    forbidden_countries = {c.strip().upper() for c in cfg["FORBIDDEN_COUNTRIES"].split(",") if c.strip()}

    watchdog_state = {}
    state_fresh = False
    if STATE_FILE.is_file():
        try:
            watchdog_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            age = time.time() - float(watchdog_state.get("last_check_epoch", 0))
            state_fresh = age < 8.0
        except Exception:
            watchdog_state = {}

    pf_enabled = bool(watchdog_state.get("pf_enabled"))
    pf_mode = str(watchdog_state.get("pf_mode", "normal" if pf_enabled else "degraded"))
    anchor_count = int(watchdog_state.get("anchor_rules_count", 0))
    pf_rule_loaded = state_fresh and pf_enabled and (pf_mode == "normal") and (anchor_count >= 4)
    control_ports = watchdog_state.get("control_ports") or {}
    host_has_ipv6 = bool(watchdog_state.get("host_has_global_ipv6", False))

    # ------------------------------------------------------------------
    # 安检 01/10：隔离账户身份与最小权限校验
    # ------------------------------------------------------------------
    curr_uid = os.getuid()
    curr_user = pwd.getpwuid(curr_uid).pw_name
    try:
        admin_members = grp.getgrnam("admin").gr_mem
    except KeyError:
        admin_members = []
    is_admin = curr_user in admin_members or curr_uid == 0
    ok1 = (curr_user == isolated_user) and (not is_admin)
    results.append((
        "01/10",
        "隔离账户身份与最小权限",
        ok1,
        f"当前用户={curr_user} (UID={curr_uid}, admin={is_admin})；要求={isolated_user} 且非管理员",
    ))

    # ------------------------------------------------------------------
    # 安检 02/10：内核 pf 防火墙实际模式与守护心跳校验
    # ------------------------------------------------------------------
    lockdown = bool(watchdog_state.get("lockdown_active"))
    fuse_err = str(watchdog_state.get("last_fuse_error", "")).strip()
    ok2 = pf_rule_loaded and (not lockdown) and (not fuse_err)
    if not state_fresh:
        d2 = "守护进程未运行或心跳超时 (>8s)，无法判定 PF 状态"
    elif fuse_err:
        d2 = f"守护存在未清除的 PF 操作错误：{fuse_err}"
    elif lockdown or pf_mode == "lockdown":
        d2 = "当前处于 PF 紧急全封锁状态，等待出口恢复"
    else:
        d2 = f"pf={pf_enabled}, 模式={pf_mode}, 规则数={anchor_count}, 心跳正常"
    results.append(("02/10", "内核 pf 状态与守护心跳", ok2, d2))

    # ------------------------------------------------------------------
    # 安检 03/10：外部直连拦截核验（带正对照组，区分已验证拦截 / 连接成功 / 无法判定）
    # ------------------------------------------------------------------
    v4_ctrl_ok = probe_via_socks5(proxy_port, "1.1.1.1", 443, timeout=5.0)
    v4_out, v4_err = probe_tcp_outcome("1.1.1.1", 443, socket.AF_INET, timeout=1.5)
    v4_status, v4_ok, v4_label = classify_block_test(v4_out, v4_ctrl_ok, pf_rule_loaded, v4_err)

    # IPv6 核验：优先看本机是否有全局 IPv6 路由；若无全局 IPv6，明确标明并用 [::1]:19091 root 对照核验 pf inet6
    v6_ext_out, v6_ext_err = probe_tcp_outcome("2606:4700:4700::1111", 443, socket.AF_INET6, timeout=1.0)
    if v6_ext_out == "connected":
        v6_ok = False
        v6_label = "外部IPv6=连接成功（未拦截！）"
    elif host_has_ipv6:
        # 有全局 IPv6 路由时，必须明确观测到拦截且非 no_route
        _, v6_ok, v6_raw = classify_block_test(v6_ext_out, True, pf_rule_loaded, v6_ext_err)
        v6_label = f"外部IPv6={v6_raw}"
    else:
        # 无全局 IPv6 路由：诚实标注外部无法判定，同时必须通过 [::1]:19091 本地 IPv6 对照核验 pf inet6 拦截
        v6_ctrl_ok = bool(control_ports.get(f"ipv6_{IPV6_CONTROL_PORT}", False))
        v6_lo_out, v6_lo_err = probe_tcp_outcome("::1", IPV6_CONTROL_PORT, socket.AF_INET6, timeout=0.8)
        _, v6_ok, v6_lo_label = classify_block_test(v6_lo_out, v6_ctrl_ok, pf_rule_loaded, v6_lo_err)
        v6_label = f"外部IPv6=无全局路由; 本地inet6对照([::1]:{IPV6_CONTROL_PORT})={v6_lo_label}"

    ok3 = v4_ok and v6_ok
    results.append((
        "03/10",
        "外部直连拦截核验 (带正对照)",
        ok3,
        f"IPv4(1.1.1.1:443)={v4_label} | {v6_label}",
    ))

    # ------------------------------------------------------------------
    # 安检 04/10：主账号代理端口与控制面硬隔离核验（带 root 监听对照）
    # ------------------------------------------------------------------
    ctrl_listening = bool(control_ports.get(str(controller_port), False))
    ctrl_out, ctrl_err = probe_tcp_outcome("127.0.0.1", controller_port, socket.AF_INET, timeout=0.6)
    _, ctrl_ok, ctrl_label = classify_block_test(ctrl_out, ctrl_listening, pf_rule_loaded, ctrl_err)

    port_details = [f"控制面{controller_port}={ctrl_label}"]
    extra_ok = True
    for p_num in (7890, 9090):
        p_listen = bool(control_ports.get(str(p_num), False))
        p_out, p_err = probe_tcp_outcome("127.0.0.1", p_num, socket.AF_INET, timeout=0.6)
        if p_out == "connected":
            extra_ok = False
            port_details.append(f"{p_num}=连接成功（串入主账号！）")
        elif p_listen:
            _, p_ok, p_label = classify_block_test(p_out, True, pf_rule_loaded, p_err)
            extra_ok = extra_ok and p_ok
            port_details.append(f"{p_num}={p_label}")
        else:
            port_details.append(f"{p_num}=本机未监听(无串号源)")

    ok4 = ctrl_ok and extra_ok
    results.append((
        "04/10",
        "回环代理端口硬隔离核验 (带监听对照)",
        ok4,
        " | ".join(port_details),
    ))

    # ------------------------------------------------------------------
    # 安检 05/10：专属链式代理存活与物理网卡绑定校验
    # ------------------------------------------------------------------
    proxy_up = False
    try:
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=1.0):
            proxy_up = True
    except OSError:
        proxy_up = False
    bound_nic = str(watchdog_state.get("bound_nic", ""))
    nic_is_physical = bool(bound_nic) and not bound_nic.startswith(("utun", "lo", "awdl", "bridge"))
    ok5 = proxy_up and nic_is_physical
    results.append((
        "05/10",
        "链式代理端口与物理网卡绑定",
        ok5,
        f"127.0.0.1:{proxy_port}={'在线' if proxy_up else '离线'} | 绑定网卡={bound_nic or '未知'}",
    ))

    # ------------------------------------------------------------------
    # 安检 06/10：静态住宅出口 IP 实时核对
    # ------------------------------------------------------------------
    exit_ok, exit_info = fetch_exit_info(proxy_port) if proxy_up else (False, {"error": "代理离线"})
    actual_ip = str(exit_info.get("ip", "")).strip()
    ok6 = exit_ok and bool(expected_ip) and (actual_ip == expected_ip)
    results.append((
        "06/10",
        "静态住宅出口 IP 精确核对",
        ok6,
        f"实测出口={actual_ip or '获取失败(状态未知)'} | 锁定目标={expected_ip or '未配置'}",
    ))

    # ------------------------------------------------------------------
    # 安检 07/10：出口地区合规与 ASN 展示
    # ------------------------------------------------------------------
    country = str(exit_info.get("country", "")).upper()
    org = str(exit_info.get("org", ""))
    ok7 = exit_ok and (country not in forbidden_countries)
    results.append((
        "07/10",
        "出口国家地区与 ISP 校验",
        ok7,
        f"地区={country or '未知'} | ISP/ASN={org or '未知'}",
    ))

    # ------------------------------------------------------------------
    # 安检 08/10：直连 DNS 拦截核验（带 1.1.1.1:53 代理对照）与远程解析配置
    # ------------------------------------------------------------------
    dns_ctrl_ok = probe_via_socks5(proxy_port, "1.1.1.1", 53, timeout=5.0)
    dns_ext_out, dns_ext_err = probe_tcp_outcome("1.1.1.1", 53, socket.AF_INET, timeout=1.2)
    _, dns_ext_ok, dns_ext_label = classify_block_test(dns_ext_out, dns_ctrl_ok, pf_rule_loaded, dns_ext_err)

    lo53_listen = bool(control_ports.get("53", False))
    lo53_out, lo53_err = probe_tcp_outcome("127.0.0.1", 53, socket.AF_INET, timeout=0.6)
    if lo53_out == "connected":
        lo53_ok = False
        lo53_desc = "本地53=连接成功（未拦截！）"
    elif lo53_listen:
        _, lo53_ok, lo53_lbl = classify_block_test(lo53_out, True, pf_rule_loaded, lo53_err)
        lo53_desc = f"本地53={lo53_lbl}"
    else:
        lo53_ok = True
        lo53_desc = "本地53=本机未监听"

    all_proxy_env = os.environ.get("ALL_PROXY", "") or os.environ.get("all_proxy", "")
    remote_dns_env = ("socks5h://" in all_proxy_env) or (f"127.0.0.1:{proxy_port}" in os.environ.get("HTTPS_PROXY", ""))
    ok8 = dns_ext_ok and lo53_ok and exit_ok and remote_dns_env
    results.append((
        "08/10",
        "直连 DNS 阻断与远程解析配置核验",
        ok8,
        f"外部DNS(1.1.1.1:53)={dns_ext_label} | {lo53_desc} | 代理环境变量={'就绪' if remote_dns_env else '缺失'}",
    ))

    # ------------------------------------------------------------------
    # 安检 09/10：时区 (TZ)、macOS 原生语言区域与 UTC 时钟偏差校验
    # ------------------------------------------------------------------
    locale_base, lang_primary, lang_fallback = derive_locale_tags(target_locale)
    curr_tz = os.environ.get("TZ", "").strip()
    curr_lang = os.environ.get("LANG", "").strip()
    ip_tz = str(exit_info.get("timezone", "")).strip()
    tz_match = (curr_tz == target_tz) and (not ip_tz or curr_tz == ip_tz)
    lang_ok = curr_lang.lower().startswith(locale_base.lower()) or curr_lang.lower().startswith(f"{lang_fallback.lower()}_")

    apple_langs, apple_locale = read_macos_global_locale()
    apple_first = apple_langs[0] if apple_langs else ""
    apple_lang_ok = (
        bool(apple_first)
        and (apple_first.lower() == lang_primary.lower() or apple_first.lower().startswith(f"{lang_fallback.lower()}-"))
        and not apple_first.lower().startswith("zh")
    )
    apple_locale_ok = (apple_locale.lower() == locale_base.lower()) or apple_locale.lower().startswith(f"{lang_fallback.lower()}_")

    skew_ok, skew_msg = check_utc_clock_skew(proxy_port) if proxy_up else (False, "代理离线")

    ok9 = tz_match and lang_ok and apple_lang_ok and apple_locale_ok and skew_ok
    results.append((
        "09/10",
        "时区 (TZ)、语言区域与 UTC 时钟校验",
        ok9,
        (
            f"TZ={curr_tz or '未设'}(目标={target_tz}, IP={ip_tz or '未知'}) | "
            f"LANG={curr_lang or '未设'} | "
            f"AppleLanguages={apple_langs[:2] or '未设'} | "
            f"AppleLocale={apple_locale or '未设'} | "
            f"UTC时钟:{skew_msg}"
        ),
    ))

    # ------------------------------------------------------------------
    # 安检 10/10：Chrome 启动器参数 (WebRTC/语言) 与抓包进程排查
    # ------------------------------------------------------------------
    bad_procs = []
    ps_out = subprocess.run(["/bin/ps", "-u", str(curr_uid), "-o", "comm="], capture_output=True, text=True).stdout
    for suspect in ("Charles", "Proxifier", "mitmproxy", "mitmdump", "Surge", "FlClash"):
        if suspect.lower() in ps_out.lower():
            bad_procs.append(suspect)

    policy_src, policy_data = read_chrome_policy(isolated_user)
    _, launcher_flags = check_chrome_launcher_flags(lang_primary)

    webrtc_ok = launcher_flags.get("webrtc", False) or (
        policy_data.get("WebRtcIPHandling") == "disable_non_proxied_udp"
    )
    app_locale = str(policy_data.get("ApplicationLocaleValue", "")).strip()
    forced_langs = policy_data.get("ForcedLanguages") or []
    if isinstance(forced_langs, str):
        forced_langs = [forced_langs]
    forced_langs = [str(x).strip() for x in forced_langs if str(x).strip()]

    policy_lang_ok = (
        app_locale.lower() == lang_primary.lower()
        and bool(forced_langs)
        and forced_langs[0].lower() == lang_primary.lower()
        and not any(l.lower().startswith("zh") for l in forced_langs)
    )
    lang_locked = launcher_flags.get("lang", False) and launcher_flags.get("accept_lang", False)
    lang_policy_ok = lang_locked or policy_lang_ok

    ok10 = (len(bad_procs) == 0) and webrtc_ok and lang_policy_ok
    results.append((
        "10/10",
        "Chrome 启动器 (WebRTC/语言) 与抓包排查",
        ok10,
        (
            f"异常进程={bad_procs or '无'} | WebRTC锁定={webrtc_ok} | "
            f"启动器参数(--lang/--accept-lang)={'已锁定' if lang_locked else '缺失'} | "
            f"托管策略={policy_src or '无(非MDM机器登录时会被系统清空，属正常)'}"
        ),
    ))

    return results


def main():
    parser = argparse.ArgumentParser(description="Claude 隔离环境启动前 10 项安检")
    parser.add_argument("--gui", action="store_true", help="失败时弹出 macOS 原生警告弹窗")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式")
    args = parser.parse_args()

    cfg = load_env(CONF_FILE)
    results = run_all_checks(cfg)
    passed = all(r[2] for r in results)

    if args.json:
        print(json.dumps({
            "passed": passed,
            "checks": [
                {"id": r[0], "name": r[1], "ok": r[2], "detail": r[3]}
                for r in results
            ],
        }, ensure_ascii=False, indent=2))
        sys.exit(0 if passed else 1)

    print(f"\n{BOLD}{CYAN}================ Claude 隔离环境启动前 10 项安检 ================ {RESET}")
    failed_lines = []
    for cid, name, ok, detail in results:
        icon = f"{GREEN}✅ PASS{RESET}" if ok else f"{RED}❌ FAIL{RESET}"
        print(f" [{cid}] {icon}  {BOLD}{name}{RESET}")
        print(f"           └─ {detail}")
        if not ok:
            failed_lines.append(f"[{cid}] {name}: {detail}")

    print(f"{CYAN}================================================================={RESET}")
    if passed:
        print(f"{GREEN}{BOLD}🛡️  10 项环境安检全部通过！出口与拦截对照核验正常，允许启动。{RESET}\n")
        sys.exit(0)
    else:
        print(f"{RED}{BOLD}🚨 环境安检未通过（{len(failed_lines)} 项异常或无法判定），已阻止启动！{RESET}\n")
        if args.gui:
            gui_alert(
                "Claude 环境安检未通过 — 已拦截启动",
                "以下安检项异常或无法判定，已阻止启动：\n\n" + "\n".join(failed_lines[:5]),
            )
        sys.exit(1)


if __name__ == "__main__":
    main()
