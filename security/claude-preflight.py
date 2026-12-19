#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude 隔离账户 - 启动前 10 项硬核环境安检引擎 (claude-preflight)
用法：
  claude-preflight            # 终端彩色报告模式
  claude-preflight --gui      # GUI 启动器模式（失败时弹出 macOS 原生告警窗阻断启动）
  claude-preflight --json     # JSON 结构化输出
"""

import argparse
from datetime import timezone
from email.utils import parsedate_to_datetime
import grp
import json
import os
import plistlib
import pwd
import socket
import subprocess
import sys
import time
from pathlib import Path

ETC_DIR = Path("/usr/local/etc/claude-isolation")
CONF_FILE = ETC_DIR / "config.env"
STATE_FILE = Path("/var/run/claude-isolation/state.json")

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BOLD = "\033[1m"
RESET = "\033[0m"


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


def test_tcp_blocked(host: str, port: int, family=socket.AF_INET, timeout: float = 1.5) -> tuple:
    """尝试绕过代理直接建立 TCP 连接；返回 (is_blocked, detail)"""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.close()
        return False, f"危险！直连 {host}:{port} 居然成功了"
    except OSError as e:
        return True, f"已拦截 ({e.strerror or e.errno})"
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

    # 兜底节点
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
    """从 TARGET_LOCALE（如 en_US.UTF-8）推导 (en_US, en-US, en)"""
    locale_base = target_locale.split(".", 1)[0].strip() or "en_US"
    lang_primary = locale_base.replace("_", "-")
    lang_fallback = locale_base.split("_", 1)[0]
    return locale_base, lang_primary, lang_fallback


def parse_http_date_skew(date_header_value: str, local_epoch: float) -> float:
    """计算本地 UTC 时间戳与 HTTP Date 响应头的绝对偏差（秒）"""
    server_dt = parsedate_to_datetime(date_header_value.strip())
    if server_dt.tzinfo is None:
        server_dt = server_dt.replace(tzinfo=timezone.utc)
    return abs(local_epoch - server_dt.timestamp())


def check_utc_clock_skew(proxy_port: int, max_skew_seconds: float = 5.0) -> tuple:
    """经隔离代理读取 HTTPS Date 响应头，校验本机 UTC 时钟偏差（无需放行 UDP 123）"""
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
    """读取当前用户实时生效的 macOS AppleLanguages 与 AppleLocale"""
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
    """优先读取 macOS 托管策略 plist，不存在时回退至当前用户 Chrome 偏好 plist"""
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


def gui_alert(title: str, message: str):
    safe_title = title.replace('"', '\\"')
    safe_msg = message.replace('"', '\\"').replace("\n", "\\n")
    script = f'display dialog "{safe_msg}" with title "{safe_title}" buttons {{"知道了"}} default button 1 with icon stop'
    subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True)


def run_all_checks(cfg: dict) -> list:
    results = []
    isolated_user = cfg["ISOLATED_USER"]
    proxy_port = int(cfg["PROXY_PORT"])
    expected_ip = cfg["EXPECTED_EXIT_IP"].strip()
    target_tz = cfg["TARGET_TIMEZONE"].strip()
    target_locale = cfg["TARGET_LOCALE"].strip()
    forbidden_countries = {c.strip().upper() for c in cfg["FORBIDDEN_COUNTRIES"].split(",") if c.strip()}

    # 读取 root Watchdog 发布的实时内核状态快照
    watchdog_state = {}
    state_fresh = False
    if STATE_FILE.is_file():
        try:
            watchdog_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            age = time.time() - float(watchdog_state.get("last_check_epoch", 0))
            state_fresh = age < 8.0
        except Exception:
            watchdog_state = {}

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
    # 安检 02/10：macOS 内核 pf 防火墙启用状态与熔断守护心跳校验
    # ------------------------------------------------------------------
    pf_ok = bool(watchdog_state.get("pf_enabled"))
    anchor_ok = int(watchdog_state.get("anchor_rules_count", 0)) >= 4
    lockdown = bool(watchdog_state.get("lockdown_active"))
    ok2 = state_fresh and pf_ok and anchor_ok and (not lockdown)
    if not state_fresh:
        d2 = "断网熔断守护进程未运行或心跳超时 (>8s)"
    elif lockdown:
        d2 = "当前正处于【紧急断网熔断锁死】状态，等待网络恢复"
    else:
        d2 = f"pf={pf_ok}, 隔离规则数={watchdog_state.get('anchor_rules_count', 0)}, 心跳正常"
    results.append(("02/10", "内核 pf 防火墙与守护心跳", ok2, d2))

    # ------------------------------------------------------------------
    # 安检 03/10：IPv4 / IPv6 外部直连硬阻断穿刺实测
    # ------------------------------------------------------------------
    v4_blk, v4_msg = test_tcp_blocked("1.1.1.1", 443, socket.AF_INET, timeout=1.5)
    v6_blk, v6_msg = test_tcp_blocked("2606:4700:4700::1111", 443, socket.AF_INET6, timeout=1.0)
    ok3 = v4_blk and v6_blk
    results.append((
        "03/10",
        "IPv4/IPv6 外部直连防泄露实测",
        ok3,
        f"IPv4直连:{v4_msg} | IPv6直连:{v6_msg}",
    ))

    # ------------------------------------------------------------------
    # 安检 04/10：主账号 FlClash 控制面隔离与系统代理端口防串号校验
    # ------------------------------------------------------------------
    c9090_blk, _ = test_tcp_blocked("127.0.0.1", 9090, socket.AF_INET, timeout=0.8)
    c19090_blk, _ = test_tcp_blocked("127.0.0.1", int(cfg["CONTROLLER_PORT"]), socket.AF_INET, timeout=0.8)
    # 7890 端口要么不可达，要么已被 pf rdr 内核透明劫持到专属静态住宅代理（出口必须等于 expected_ip）
    c7890_blk, _ = test_tcp_blocked("127.0.0.1", 7890, socket.AF_INET, timeout=0.6)
    if c7890_blk:
        hijack_ok = True
        hijack_desc = "7890已阻断"
    else:
        chk7890 = subprocess.run(
            ["/usr/bin/curl", "-sS", "--max-time", "8", "--proxy", "http://127.0.0.1:7890", "https://api.ipify.org"],
            capture_output=True,
            text=True,
        )
        ip7890 = chk7890.stdout.strip()
        hijack_ok = bool(expected_ip) and (ip7890 == expected_ip)
        hijack_desc = f"7890已由pf透明劫持至静态IP({ip7890 or '失败'})"
    ok4 = hijack_ok and c9090_blk and c19090_blk
    results.append((
        "04/10",
        "主账号 FlClash 防串号与透明劫持",
        ok4,
        f"{hijack_desc}, 9090隔离={c9090_blk}, 控制面{cfg['CONTROLLER_PORT']}隔离={c19090_blk}",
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
    # 安检 06/10：静态住宅落地 IP 严格一致性校验
    # ------------------------------------------------------------------
    exit_ok, exit_info = fetch_exit_info(proxy_port) if proxy_up else (False, {"error": "代理离线"})
    actual_ip = str(exit_info.get("ip", "")).strip()
    ok6 = exit_ok and bool(expected_ip) and (actual_ip == expected_ip)
    results.append((
        "06/10",
        "静态住宅落地 IP 精确锁定",
        ok6,
        f"实测出口={actual_ip or '获取失败'} | 锁定目标={expected_ip or '未配置'}",
    ))

    # ------------------------------------------------------------------
    # 安检 07/10：出口地区合规与 ASN 纯净度校验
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
    # 安检 08/10：本地 DNS 53 端口阻断与远程解析校验
    # ------------------------------------------------------------------
    dns53_blk, dns53_msg = test_tcp_blocked("127.0.0.1", 53, socket.AF_INET, timeout=0.6)
    all_proxy_env = os.environ.get("ALL_PROXY", "") or os.environ.get("all_proxy", "")
    remote_dns_env = ("socks5h://" in all_proxy_env) or (f"127.0.0.1:{proxy_port}" in os.environ.get("HTTPS_PROXY", ""))
    ok8 = dns53_blk and exit_ok and remote_dns_env
    results.append((
        "08/10",
        "远程 DNS 防泄露链路校验",
        ok8,
        f"本地53端口:{dns53_msg} | 远程解析环境变量={'就绪' if remote_dns_env else '缺失(请检查 ~/.zshrc)'}",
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
    # 安检 10/10：Chrome 托管策略 (WebRTC/语言) 与高危抓包进程排查
    # ------------------------------------------------------------------
    bad_procs = []
    ps_out = subprocess.run(["/bin/ps", "-u", str(curr_uid), "-o", "comm="], capture_output=True, text=True).stdout
    for suspect in ("Charles", "Proxifier", "mitmproxy", "mitmdump", "Surge", "FlClash"):
        if suspect.lower() in ps_out.lower():
            bad_procs.append(suspect)

    policy_src, policy_data = read_chrome_policy(isolated_user)
    webrtc_ok = policy_data.get("WebRtcIPHandling") == "disable_non_proxied_udp"
    app_locale = str(policy_data.get("ApplicationLocaleValue", "")).strip()
    forced_langs = policy_data.get("ForcedLanguages") or []
    if isinstance(forced_langs, str):
        forced_langs = [forced_langs]
    forced_langs = [str(x).strip() for x in forced_langs if str(x).strip()]

    ui_locale_ok = app_locale.lower() == lang_primary.lower()
    forced_lang_ok = (
        bool(forced_langs)
        and forced_langs[0].lower() == lang_primary.lower()
        and not any(l.lower().startswith("zh") for l in forced_langs)
    )

    ok10 = (len(bad_procs) == 0) and webrtc_ok and ui_locale_ok and forced_lang_ok
    results.append((
        "10/10",
        "Chrome 托管策略 (WebRTC/语言) 与抓包排查",
        ok10,
        (
            f"异常进程={bad_procs or '无'} | 策略来源={policy_src or '未找到'} | "
            f"WebRTC锁定={webrtc_ok} | "
            f"ApplicationLocaleValue={app_locale or '未设'} | "
            f"ForcedLanguages={forced_langs or '未设'}"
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
        print(f"{GREEN}{BOLD}🛡️  10 项环境安检全部通过！静态住宅 IP 已锁定，允许安全启动。{RESET}\n")
        sys.exit(0)
    else:
        print(f"{RED}{BOLD}🚨 环境安检未通过（{len(failed_lines)} 项异常），已阻止启动以防账号风控！{RESET}\n")
        if args.gui:
            gui_alert(
                "Claude 环境安检未通过 — 已拦截启动",
                "以下安检项异常，为防止 IP/DNS/时区泄露已阻止启动：\n\n" + "\n".join(failed_lines[:5]),
            )
        sys.exit(1)


if __name__ == "__main__":
    main()
