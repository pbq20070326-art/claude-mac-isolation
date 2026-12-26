# claude-mac-isolation

**macOS 原生多用户 + XNU 内核 `pf` 按账户限制直连 + 物理网卡绑定链式代理隔离套件**

> 主账号日常 VPN（FlClash / Clash Verge / Surge）、微信、Safari 独立运行；旁建一个独立的 macOS 原生标准账户，专门用于运行 **Claude Desktop、Claude Code CLI 与专属 Google Chrome**。底层通过 macOS XNU 内核 `pf` 防火墙按账户 UID 限制非回环 TCP/UDP 直连，配合绑定物理网卡的多路链式代理（机场多节点中转 → 静态住宅 IP）、启动前 10 项带对照组安检、秒级本地巡检 + 定期出口 IP 核对与图片/视频元数据清理——无需虚拟机，直接利用真机性能。

---

## 与虚拟机方案（如 VM / Claude Cage）的对比

| 对比维度 | 传统虚拟机隔离方案 | `claude-mac-isolation`（原生多用户 + `pf`） |
| :--- | :--- | :--- |
| **硬件性能与内存** | 需划走 4~8GB 独立内存与几十 GB 镜像，渲染走虚拟显卡层 | 无虚拟机开销，直接运行在真机 CPU / GPU 上，Touch ID 快速切换 |
| **系统隔离级别** | 独立内核与独立虚拟硬件，隔离更彻底 | 共享同一台 Mac 的内核与硬件，隔离个人目录、Cookie、浏览器配置与账户网络规则 |
| **主账号 VPN 冲突** | 主账号开启全局 `TUN` 时，虚拟机流量易被宿主机二次路由 | 独立守护进程直接绑定活跃物理网卡（如 `en0`），绕过主账号 `utun` 虚拟网卡 |
| **同屏便利性** | 支持与主账号窗口左右同屏并排 | 需切换 macOS 桌面会话（不能同屏并排） |

---

## 系统架构图

```mermaid
flowchart LR
    subgraph MainUser["主账号 (日常办公娱乐)"]
        M1["微信 / Safari / 国内应用"] --> M2["日常 VPN (FlClash / Clash / 7890)"]
    end

    subgraph IsoUser["独立标准账户 (Claude Workspace, UID 隔离)"]
        C1["Claude Desktop"]
        C2["Claude Code CLI"]
        C3["Chrome Isolated (命令行锁定 --lang / --accept-lang / WebRTC)"]
    end

    subgraph Kernel["macOS XNU 内核 & 系统守护层"]
        PF["pf 防火墙 (com.apple/900.claude_isolation)<br/>1. 按 UID 阻断非 lo0 IPv4/IPv6 TCP/UDP 直连<br/>2. 硬阻断回环主账号代理端口 (7890-7899/9090/19090)"]
        MH["专属 Mihomo 守护 (127.0.0.1:17890)<br/>绑定真实物理网卡 en0 (绕过主账号 utun)"]
        WD["Watchdog 巡检与保护守护<br/>1s 本地 PF 巡检 + 非阻塞后台出口核对 + 前台账户代理跟随"]
    end

    subgraph Egress["多路链式出海"]
        R1["多协议机场跳板池 (url-test 30s 切备)"] --> S1["海外独享静态住宅 IP"]
    end

    C1 & C2 & C3 --> PF --> MH --> R1
    WD -. "1s 本地巡检 / 定期出口核对" .-> PF & MH
```

---

## 六大核心模块

1. **macOS 原生标准账户隔离**：创建无 `sudo` 权限的标准用户（默认 `claude`），开启快速用户切换，分离个人目录、Keychain、浏览器配置、时区环境变量与 `AppleLanguages` / `AppleLocale` 偏好。
2. **零侵入内核 `pf` 按账户限制直连**：
   - 挂载于 `com.apple/900.claude_isolation`，**不修改系统 `/etc/pf.conf`**。
   - 按 `user` 阻断隔离账户在所有非回环网卡（`en0`/`utun*`/`awdl0` 等）上的 IPv4 与 IPv6 TCP/UDP 直连。
   - 硬阻断隔离账户访问回环上的主账号代理端口（`7890:7899`、`9090` 等）、本地 `53` 端口及 Mihomo 控制面 API（`19090`）。
3. **绑定物理网卡的多路链式代理 + 前台账户代理自动跟随**：
   - 自动探测活跃物理网卡（即使主账号开启 `TUN` 也能定位真实物理接口 `en0`）。
   - 支持**多协议跳板池（AnyTLS / Hysteria2 / VMess / Trojan / SS）30s 探活切备 + 直连静态住宅应急 Fallback**，跳板切换不影响最终出口 IP。
   - 守护进程监测 `/dev/console` 前台桌面用户：切入隔离账户时自动将系统代理指向 `127.0.0.1:17890`（供禁用 `--proxy-server` 参数的 Claude Desktop 使用），切回主账号即自动还原原系统代理设置。
4. **启动前 10 项带对照组安检（`claude-preflight`）**：
   - 严格区分 **「已验证拦截」「连接成功」「无法判定」** 三态，缺乏有效对照时记为「无法判定」且不计入通过。
   - 依次核验：非管理员身份、`pf` 实际模式与心跳、IPv4 外部直连拦截（SOCKS5 对照）+ IPv6/本地 `inet6` 对照拦截、回环控制面与主账号端口硬隔离（带 `root` 监听对照）、物理网卡绑定、静态出口 IP 匹配、出口国家/ASN、直连 DNS 阻断（`1.1.1.1:53` 对照）、`TZ`/`LANG`/`AppleLanguages`/`AppleLocale` + UTC 时钟偏差校验、Chrome 启动器参数（`--lang`/`--accept-lang`/WebRTC）与抓包进程排查。
5. **非阻塞本地巡检与异常断网保护（`watchdog.py`）**：
   - 本地 `1.0s` 巡检与后台线程出口 IP 核对（活跃 `15s` / 空闲 `60s`）彻底解耦，外部测 IP 超时不阻塞本地检查。
   - 执行 PF 封锁（`lockdown`）与恢复（`load`）时严格核验退出码和实际内核规则，分别汇报防火墙封锁结果与进程终止结果；任一失败均如实记录告警并在下一轮继续重试。
6. **图片/视频元数据清理（`clean-media` & `Clean Media.app`）**：
   - 支持 `exiftool` / `ffmpeg` 与 macOS 原生 `ImageIO` 兜底，清理 EXIF/GPS/QuickTime 时区标签与 macOS `xattr` 来源属性。

---

## 已知边界与限制（Limitations）

使用前请清楚了解本方案的能力边界，**不要将其视为绝对“零泄露”的唯一断网保障**：

1. **共享硬件与内核**：两个 macOS 账户运行在同一台真机上，共享物理硬件、系统内核与 `/Applications`，不能等同于两台独立硬件设备。
2. **`pf` `user` 规则协议范围**：macOS `pf` 的 `user` 匹配仅作用于 TCP 与 UDP 套接字（不覆盖原始 ICMP 等非 TCP/UDP 协议）；且系统级 DNS 解析守护进程 `mDNSResponder` 以独立系统用户运行，因此应用层仍需依赖代理远程解析参数（如 `socks5h://`、`--host-resolver-rules`）。
3. **定期核对而非逐包审计**：出口 IP 核对默认在活跃时每 `15s`、空闲时每 `60s` 抽检指定代理端口，无法实时覆盖两次抽检之间的瞬时变化；网络查询失败时会明确标记 `ip_check_status = "unknown"`。
4. **已有长连接与睡眠唤醒**：在睡眠唤醒（Sleep/Wake）或突发网络切换场景下，已建立 TCP 连接在规则切换瞬间的行为尚未经过全量抓包实测；如对断网保护有极高要求，建议结合路由器级分流或抓包工具自行复测。
5. **非 MDM 设备的托管偏好限制**：未注册企业 MDM 的个人 Mac 在用户登录时可能由 `ManagedClient` 清空 `/Library/Managed Preferences`，因此 Chrome 的语言与 WebRTC 锁定以 `Chrome Isolated.app` 启动参数为强制层。

---

## 环境要求

- **系统**：macOS 14 (Sonoma) 及以上（推荐 Apple Silicon）
- **代理内核**：本机已安装 `mihomo`（`brew install mihomo`），或已安装 Clash Verge Rev（脚本可自动提取独立内核）
- **可选增强**：`brew install exiftool ffmpeg`（图片清理无依赖时自动调用 macOS 原生 `ImageIO` 兜底；视频清理需 `ffmpeg`）

---

## 三步快速部署

### 1. 克隆仓库并运行交互式代理配置向导
```bash
git clone https://github.com/pbq20070326-art/claude-mac-isolation.git
cd claude-mac-isolation
python3 scripts/configure-proxy.py
```
向导全程在本地运行（敏感配置自动设为 `600` 权限并被 `.gitignore` 忽略），自动实测链路并锁定预期出口 IP 与目标时区。

### 2. 一键部署
```bash
sudo bash scripts/deploy.sh
```
> 若本机装有 **LuLu / Little Snitch** 等防火墙，首次启动提示 `mihomo` 外连时请点击 **Allow（允许）**。

### 3. 全链路验收
```bash
sudo bash scripts/verify-all.sh
```
脚本将逐项校验后台守护进程、内核 `pf` 规则及隔离账户 10 项启动前安检，**任意一项失败均返回非零退出码**。全部 `✅ PASS` 后即可切换至 `Claude Workspace` 账户使用。

---

## 日常使用指南

切入 `Claude Workspace` 隔离账户后，打开 `~/Applications`（建议拖入底部 Dock 栏）：

- **`Chrome Isolated.app`**：先执行 10 项安检，通过后携带 `--proxy-server`、`--host-resolver-rules`、`--force-webrtc-ip-handling-policy`、`--lang` 与 `--accept-lang` 启动 Google Chrome。
- **`Claude Safe.app`**：先执行 10 项安检，通过后启动 Claude Desktop（建议仅将 `Claude.app` 安装到隔离账户的 `~/Applications`）。
- **终端输入 `claude`**：已映射至 `/usr/local/bin/claude-safe`，启动 Claude Code CLI 前自动执行 10 项安检。
- **`Clean Media.app`**：将图片或视频拖到该图标上（或终端执行 `clean-media <路径>`），一键清理元数据与 `xattr`。

---

## 一键卸载

```bash
sudo bash scripts/uninstall.sh
```

## License

[MIT](LICENSE)
