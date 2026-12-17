#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Claude macOS 原生多用户隔离方案 - 交互式链式代理配置向导
特点：
  - 纯 Python 3 标准库实现（零外部依赖）
  - 密码与节点信息全程在本地交互录入并 600 权限落盘，绝不外泄
  - 支持 3 种前置机场中转接入方式：
      1) 自动扫描复用本机 FlClash / Clash Verge 已有配置（最省心）
      2) 粘贴机场 Clash / V2Ray 订阅链接 URL（自动定时更新 + 测速防单点故障）
      3) 粘贴单条或多条机场节点分享链接（ss:// trojan:// vless:// vmess:// hy2://）
  - 支持自动解析常见静态住宅 IP 格式（ip:port:user:pass / socks5://... / http://...）
  - 配置完成后自动拉起临时 Mihomo 实测“物理网卡 -> 机场中转 -> 静态住宅 IP”全链路，
    并自动读取静态住宅 IP 的真实出口 IP、国家代码与官方 IANA 时区写入锁定配置！
"""

import getpass
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
CONFIG_ENV_PATH = PROJECT_DIR / "config.env"
PROXY_DIR = PROJECT_DIR / "proxy"
MIHOMO_YAML_PATH = PROXY_DIR / "mihomo.yaml"
PROVIDER_FILE_PATH = PROXY_DIR / "airport-provider.yaml"
DETECT_NIC_SCRIPT = PROJECT_DIR / "scripts" / "detect-physical-nic.sh"

EXCLUDE_INFO_REGEX = "(?i)(剩余|流量|到期|官网|套餐|重置|群|频道|失联|网址|公告|客服|订阅|住宅出口)"


def find_mihomo_binary():
    candidates = [
        "/usr/local/libexec/claude-isolation/mihomo",
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
        "/opt/homebrew/bin/mihomo",
        "/usr/local/bin/mihomo",
    ]
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which("mihomo")


def scan_local_clash_profiles():
    home = Path.home()
    found = []
    # 优先纳入 FlClash 当前正在运行的完整激活配置 config.yaml
    flclash_active = home / "Library/Application Support/com.follow.clash/config.yaml"
    if flclash_active.is_file():
        found.append(flclash_active)

    search_dirs = [
        home / "Library/Application Support/com.follow.clash/profiles",
        home / "Library/Application Support/FlClash/profiles",
        home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles",
        home / "Library/Application Support/clash-verge/profiles",
        home / ".config/clash/profiles",
        home / ".config/mihomo",
    ]
    for d in search_dirs:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.y*ml"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
                if "proxies:" in text and len(text) > 200:
                    found.append(f)
            except OSError:
                continue
    return found


def parse_residential_proxy(raw_input: str):
    """解析常见静态住宅 IP 粘贴格式，支持：
    - socks5://user:pass@ip:port 或 http://user:pass@ip:port
    - ip:port:user:pass
    - user:pass@ip:port
    - ip:port（无鉴权）
    """
    s = raw_input.strip()
    proto = None
    host = None
    port = None
    username = ""
    password = ""

    if "://" in s:
        u = urllib.parse.urlparse(s)
        scheme = u.scheme.lower()
        if scheme in ("socks5", "socks5h", "socks"):
            proto = "socks5"
        elif scheme in ("http", "https"):
            proto = "http"
        host = u.hostname
        port = u.port
        username = urllib.parse.unquote(u.username or "")
        password = urllib.parse.unquote(u.password or "")
    elif "@" in s:
        auth, hp = s.rsplit("@", 1)
        if ":" in auth:
            username, password = auth.split(":", 1)
        if ":" in hp:
            host, port_s = hp.rsplit(":", 1)
            port = int(port_s)
    else:
        parts = s.split(":")
        if len(parts) == 4:
            host, port_s, username, password = parts
            port = int(port_s)
        elif len(parts) == 2:
            host, port_s = parts
            port = int(port_s)

    return proto, host, port, username, password


def yaml_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def generate_mihomo_yaml(
    proxy_port: int,
    controller_port: int,
    secret: str,
    provider_mode: str,
    provider_url: str,
    provider_path_target: str,
    res_proto: str,
    res_host: str,
    res_port: int,
    res_user: str,
    res_pass: str,
    res_tls: bool,
    relay_filter: str = "",
):
    if provider_mode == "http":
        provider_block = f"""proxy-providers:
  airport_provider:
    type: http
    url: {yaml_quote(provider_url)}
    path: /usr/local/etc/claude-isolation/airport-provider.yaml
    interval: 3600
    exclude-filter: {yaml_quote(EXCLUDE_INFO_REGEX)}
    health-check:
      enable: true
      url: "http://www.gstatic.com/generate_204"
      interval: 30
      timeout: 5000
      lazy: false"""
    else:
        provider_block = f"""proxy-providers:
  airport_provider:
    type: file
    path: {yaml_quote(provider_path_target)}
    exclude-filter: {yaml_quote(EXCLUDE_INFO_REGEX)}
    health-check:
      enable: true
      url: "http://www.gstatic.com/generate_204"
      interval: 30
      timeout: 5000
      lazy: false"""

    if relay_filter:
        provider_block += f"\n    filter: {yaml_quote(relay_filter)}"

    auth_lines = ""
    if res_user:
        auth_lines += f"\n    username: {yaml_quote(res_user)}"
    if res_pass:
        auth_lines += f"\n    password: {yaml_quote(res_pass)}"

    tls_line = "\n    tls: true" if res_tls else ""

    return f"""# ==============================================================================
# Claude 隔离账户专属链式代理配置（Mihomo 多路高可用版）
# 链路：隔离账户应用 -> 127.0.0.1:{proxy_port} -> 绑定物理网卡(__PHYSICAL_NIC__)
#       -> 多路机场跳板优选组(AIRPORT-RELAY-GROUP) -> 静态住宅IP(STATIC-RESIDENTIAL)
# ==============================================================================

mixed-port: {proxy_port}
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
tcp-concurrent: true
unified-delay: true
interface-name: __PHYSICAL_NIC__
external-controller: 127.0.0.1:{controller_port}
secret: {yaml_quote(secret)}

dns:
  enable: true
  ipv6: false
  enhanced-mode: normal
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://1.1.1.1/dns-query#STATIC-RESIDENTIAL
    - https://8.8.8.8/dns-query#STATIC-RESIDENTIAL

{provider_block}

proxies:
  - name: "RESIDENTIAL-VIA-RELAY"
    type: {res_proto}
    server: {yaml_quote(res_host)}
    port: {res_port}{auth_lines}{tls_line}
    udp: false
    dialer-proxy: "AIRPORT-RELAY-GROUP"

  - name: "RESIDENTIAL-DIRECT-BACKUP"
    type: {res_proto}
    server: {yaml_quote(res_host)}
    port: {res_port}{auth_lines}{tls_line}
    udp: false

proxy-groups:
  - name: "AIRPORT-RELAY-GROUP"
    type: url-test
    url: "http://www.gstatic.com/generate_204"
    interval: 30
    timeout: 5000
    tolerance: 60
    lazy: false
    max-failed-times: 2
    use:
      - airport_provider

  - name: "STATIC-RESIDENTIAL"
    type: fallback
    url: "https://api.ipify.org"
    interval: 30
    timeout: 6000
    lazy: false
    max-failed-times: 2
    proxies:
      - "RESIDENTIAL-VIA-RELAY"
      - "RESIDENTIAL-DIRECT-BACKUP"

rules:
  # 严格禁止经由 root 代理回访本机或局域网（防 SSRF 绕过 pf 触碰主账号代理）
  - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
  - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
  - IP-CIDR,169.254.0.0/16,REJECT,no-resolve
  - IP-CIDR6,::1/128,REJECT,no-resolve
  - IP-CIDR6,fc00::/7,REJECT,no-resolve
  - IP-CIDR6,fe80::/10,REJECT,no-resolve
  # 100% 流量强制落地到静态住宅 IP，无 GEOIP 本地解析，彻底杜绝 DNS 泄露
  - MATCH,STATIC-RESIDENTIAL
"""


def wait_port(host: str, port: int, timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def live_test_chain(mihomo_bin: str, yaml_text: str, active_nic: str, test_port: int = 17899):
    """临时拉起绑定物理网卡的 Mihomo，实测链式代理并获取真实出口 IP 与时区"""
    with tempfile.TemporaryDirectory(prefix="claude_proxy_test_") as tmpdir:
        tmp = Path(tmpdir)
        local_provider = tmp / "airport-provider.yaml"
        if PROVIDER_FILE_PATH.exists():
            shutil.copy2(PROVIDER_FILE_PATH, local_provider)

        test_yaml = yaml_text.replace("__PHYSICAL_NIC__", active_nic)
        test_yaml = test_yaml.replace("mixed-port: 17890", f"mixed-port: {test_port}")
        test_yaml = test_yaml.replace("127.0.0.1:19090", "127.0.0.1:19099")
        test_yaml = test_yaml.replace(
            "/usr/local/etc/claude-isolation/airport-provider.yaml",
            str(local_provider),
        )
        cfg_file = tmp / "config.yaml"
        cfg_file.write_text(test_yaml, encoding="utf-8")

        # 1. 语法自检
        chk = subprocess.run(
            [mihomo_bin, "-d", str(tmp), "-t", "-f", str(cfg_file)],
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            print("\n❌ Mihomo 配置校验失败：")
            print(chk.stdout)
            print(chk.stderr)
            return None

        # 2. 启动临时实例进行实测
        print(f"\n🔄 正在绑定物理网卡 [{active_nic}] 测试链路：机场中转 -> 静态住宅 IP ...")
        proc = subprocess.Popen(
            [mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_port("127.0.0.1", test_port, timeout=10.0):
                print("❌ 临时代理端口未能启动。")
                return None

            # 稍等订阅/测速就绪
            time.sleep(2.0)

            curl_cmd = [
                "/usr/bin/curl",
                "-sS",
                "--max-time",
                "15",
                "--proxy",
                f"socks5h://127.0.0.1:{test_port}",
                "https://ipinfo.io/json",
            ]
            res = subprocess.run(curl_cmd, capture_output=True, text=True)
            if res.returncode != 0 or not res.stdout.strip().startswith("{"):
                # 兜底尝试 ip-api 或 api.ipify.org
                res2 = subprocess.run(
                    [
                        "/usr/bin/curl",
                        "-sS",
                        "--max-time",
                        "12",
                        "--proxy",
                        f"socks5h://127.0.0.1:{test_port}",
                        "https://api.ipify.org?format=json",
                    ],
                    capture_output=True,
                    text=True,
                )
                if res2.returncode == 0 and res2.stdout.strip().startswith("{"):
                    data = json.loads(res2.stdout)
                    return {"ip": data.get("ip", ""), "country": "", "timezone": "", "org": ""}
                print(f"❌ 链式代理连通性测试失败：{res.stderr.strip()}")
                return None

            return json.loads(res.stdout)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    print("=" * 68)
    print("  Claude macOS 原生多用户隔离 - 链式代理（机场中转 → 静态住宅 IP）向导")
    print("=" * 68)

    PROXY_DIR.mkdir(parents=True, exist_ok=True)

    # 1. 探测物理网卡
    active_nic = "en0"
    if DETECT_NIC_SCRIPT.exists():
        try:
            active_nic = subprocess.check_output(
                ["/bin/bash", str(DETECT_NIC_SCRIPT)], text=True
            ).strip() or "en0"
        except Exception:
            active_nic = "en0"
    print(f"\n📡 已自动探测当前真实物理网卡：{active_nic}（可绕过主账号 FlClash 虚拟网卡）")

    # 2. 选择前置机场中转来源
    print("\n【步骤 1/3】配置前置机场中转节点（跳板层）")
    local_profiles = scan_local_clash_profiles()
    if local_profiles:
        print(f"  检测到本机已有 {len(local_profiles)} 个 FlClash / Clash 配置文件：")
        for idx, p in enumerate(local_profiles[:5], 1):
            print(f"    [{idx}] {p.name}  ({p.parent.parent.name})")
        print("  [1] 直接复用上述本机 FlClash / Clash 已有节点（推荐，最省事）")
    else:
        print("  [1] 指定本机已有的 Clash YAML 配置文件路径")
    print("  [2] 粘贴机场订阅链接 URL（https://...，自动定时拉取更新）")
    print("  [3] 粘贴单条或多条节点分享链接（ss:// / trojan:// / vless:// / vmess:// / hy2://）")

    choice = input("\n请选择前置中转接入方式 [1/2/3]（默认 1）: ").strip() or "1"

    provider_mode = "file"
    provider_url = ""
    if choice == "1":
        if local_profiles:
            sel = input(f"选择配置文件编号 [1-{min(len(local_profiles), 5)}]（默认 1）: ").strip() or "1"
            src_profile = local_profiles[int(sel) - 1]
        else:
            src_str = input("请输入本地 Clash YAML 配置文件完整路径: ").strip().strip("'\"")
            src_profile = Path(src_str).expanduser()
        if not src_profile.is_file():
            print(f"❌ 找不到文件: {src_profile}")
            sys.exit(1)
        shutil.copy2(src_profile, PROVIDER_FILE_PATH)
        os.chmod(PROVIDER_FILE_PATH, 0o600)
        print(f"  ✅ 已复制节点池至 {PROVIDER_FILE_PATH}")
    elif choice == "2":
        provider_mode = "http"
        provider_url = input("请粘贴机场订阅链接 (https://...): ").strip()
        if not provider_url.startswith(("http://", "https://")):
            print("❌ 订阅链接必须以 http:// 或 https:// 开头")
            sys.exit(1)
    elif choice == "3":
        print("请粘贴一条或多条节点分享链接（每行一条，粘贴完成后直接按两次回车结束）：")
        lines = []
        while True:
            line = input()
            if not line.strip():
                if lines:
                    break
                continue
            lines.append(line.strip())
        PROVIDER_FILE_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(PROVIDER_FILE_PATH, 0o600)
        print(f"  ✅ 已写入 {len(lines)} 条中转节点")
    else:
        print("❌ 无效选项")
        sys.exit(1)

    relay_filter = input(
        "可选：限定中转节点地区关键词（如 HK|SG|JP|US|香港|日本|新加坡，留空不限制）: "
    ).strip()

    # 3. 录入静态住宅 IP（落地层）
    print("\n【步骤 2/3】配置静态住宅 IP（最终落地层）")
    print("  支持直接粘贴常见格式：")
    print("    - socks5://用户名:密码@IP:端口")
    print("    - http://用户名:密码@IP:端口")
    print("    - IP:端口:用户名:密码")
    print("  或直接按回车逐项输入。")

    raw_res = input("\n请粘贴静态住宅 IP 信息（或直接回车逐项输入）: ").strip()
    res_proto, res_host, res_port, res_user, res_pass = (None, None, None, "", "")
    if raw_res:
        res_proto, res_host, res_port, res_user, res_pass = parse_residential_proxy(raw_res)

    if not res_proto:
        p_in = input("静态住宅协议类型 [socks5 / http]（默认 socks5）: ").strip().lower() or "socks5"
        res_proto = "http" if p_in in ("http", "https") else "socks5"
    if not res_host:
        res_host = input("静态住宅主机 IP 或域名: ").strip()
    if not res_port:
        res_port = int(input("静态住宅端口: ").strip())
    if not res_user:
        res_user = input("静态住宅用户名（无密码可直接回车）: ").strip()
    if res_user and not res_pass:
        res_pass = getpass.getpass("静态住宅密码（输入时不回显）: ").strip()

    res_tls = raw_res.lower().startswith("https://")

    # 4. 生成 Mihomo 配置并实测链路
    proxy_port = 17890
    controller_port = 19090
    api_secret = secrets.token_hex(16)

    yaml_text = generate_mihomo_yaml(
        proxy_port=proxy_port,
        controller_port=controller_port,
        secret=api_secret,
        provider_mode=provider_mode,
        provider_url=provider_url,
        provider_path_target="/usr/local/etc/claude-isolation/airport-provider.yaml",
        res_proto=res_proto,
        res_host=res_host,
        res_port=res_port,
        res_user=res_user,
        res_pass=res_pass,
        res_tls=res_tls,
        relay_filter=relay_filter,
    )

    MIHOMO_YAML_PATH.write_text(yaml_text, encoding="utf-8")
    os.chmod(MIHOMO_YAML_PATH, 0o600)

    print("\n【步骤 3/3】链路连通性实测与出口静态 IP / 时区自动锁定")
    expected_ip = ""
    target_tz = "America/Los_Angeles"

    mihomo_bin = find_mihomo_binary()
    if mihomo_bin:
        info = live_test_chain(mihomo_bin, yaml_text, active_nic)
        if info and info.get("ip"):
            print("\n🎉 链式代理全链路实测成功！")
            print(f"  - 真实落地公网 IP : {info.get('ip')}")
            print(f"  - 出口国家/地区   : {info.get('country', '未知')} ({info.get('city', '')}, {info.get('region', '')})")
            print(f"  - 运营商 / ASN    : {info.get('org', '未知')}")
            print(f"  - 出口对应时区    : {info.get('timezone', '未知')}")
            expected_ip = info.get("ip", "")
            if info.get("timezone"):
                target_tz = info["timezone"]
        else:
            print("⚠️  自动实测未获取出口信息（可能节点需要调整或当前网络波动），你仍可手动填写预期锁定 IP。")
    else:
        print("⚠️  未找到本地 Mihomo 可执行文件，跳过自动实测。")

    ip_confirm = input(f"\n请确认锁定的静态住宅公网 IP（直接回车使用 [{expected_ip or res_host}]）: ").strip()
    expected_ip = ip_confirm or expected_ip or res_host

    tz_confirm = input(f"请确认隔离账户对齐时区（直接回车使用 [{target_tz}]）: ").strip()
    target_tz = tz_confirm or target_tz

    isolated_user = input("独立标准账户名（默认 claude）: ").strip() or "claude"

    # 写入 config.env
    env_content = f"""# 由 configure-proxy.py 自动生成，权限 600
ISOLATED_USER="{isolated_user}"
ISOLATED_FULLNAME="Claude Workspace"
PROXY_PORT="{proxy_port}"
CONTROLLER_PORT="{controller_port}"
PHYSICAL_NIC="auto"
EXPECTED_EXIT_IP="{expected_ip}"
TARGET_TIMEZONE="{target_tz}"
TARGET_LOCALE="en_US.UTF-8"
FORBIDDEN_COUNTRIES="CN,HK,MO,RU,BY,KP,IR"
WATCHDOG_LOCAL_INTERVAL="1.0"
WATCHDOG_IP_CHECK_INTERVAL="15"
"""
    CONFIG_ENV_PATH.write_text(env_content, encoding="utf-8")
    os.chmod(CONFIG_ENV_PATH, 0o600)

    print("\n" + "=" * 68)
    print("✅ 配置已全部生成并安全落盘！")
    print(f"  - 主配置文件 : {CONFIG_ENV_PATH}")
    print(f"  - 代理配置   : {MIHOMO_YAML_PATH}")
    print(f"  - 锁定出口 IP: {expected_ip}  |  对齐时区: {target_tz}")
    print("\n下一步：运行一键部署脚本：")
    print(f"  sudo bash {PROJECT_DIR / 'scripts' / 'deploy.sh'}")
    print("=" * 68)


if __name__ == "__main__":
    main()
