# claude-mac-isolation

**macOS 原生多用户 + XNU 内核 `pf` 防火墙 + 物理网卡绑定链式代理隔离套件**

> 主账号日常 VPN（FlClash / Clash Verge / Surge）、微信、Safari **完全零影响**；旁边开一个独立的 macOS 原生标准账户，专跑 **Claude Desktop、Claude Code CLI 与专属 Google Chrome**。底层依靠 macOS XNU 内核 `pf` 防火墙按账户 UID 断绝一切直连，配合多路跳板自动切备链式代理（机场多节点中转 → 静态住宅 IP）、启动前 10 项硬核安检、IP 漂移毫秒级熔断与图片/视频元数据一键净化——**零虚拟机开销、跑满 Apple Silicon 真机性能与真实物理 GPU 指纹，彻底杜绝真实 IP、DNS、WebRTC 与时区泄露。**

---

## 为什么不用虚拟机方案（如 VM / Claude Cage）？

| 对比维度 | 传统虚拟机隔离方案 | `claude-mac-isolation`（原生多用户 + `pf`） |
| :--- | :--- | :--- |
| **硬件性能与内存** | 需划走 4~8GB 独立内存与几十 GB 镜像，渲染走虚拟显卡层 | **0 虚拟机损耗**，100% 跑满真机 CPU / GPU / 高刷屏，Touch ID 1 秒秒切 |
| **设备硬件指纹** | WebGL 暴露 `Apple Paravirtual device`（虚拟化显卡特征） | **100% 真实 Apple Silicon 物理硬件指纹**，与海外家庭真机完全一致 |
| **主账号 VPN 冲突** | 主账号开启全局 `TUN` 时，虚拟机流量极易被宿主机二次套娃劫持 | 独立守护进程直接绑定底层物理网卡（如 `en0`），绕过一切 `utun` 虚拟网卡 |
| **Claude Desktop 兼容** | 需跑在客户机系统内 | 内核 `pf` 数据包打标（`tag`）+ `rdr` 按用户透明劫持系统代理，无需被禁用的命令行覆写参数 |

---

## 系统架构图

```mermaid
flowchart LR
    subgraph MainUser["主账号 (日常办公娱乐)"]
        M1["微信 / Safari / 国内应用"] --> M2["日常 VPN (FlClash / Clash TUN / 7890)"]
    end

    subgraph IsoUser["独立标准账户 (Claude Workspace, UID 隔离)"]
        C1["Claude Desktop"]
        C2["Claude Code CLI"]
        C3["Chrome Isolated (托管策略锁 WebRTC/DoH/TZ)"]
    end

    subgraph Kernel["macOS XNU 内核 & 系统守护层"]
        PF["pf 防火墙 (com.apple/900.claude_isolation)<br/>1. 阻断一切非 lo0 IPv4/IPv6 直连<br/>2. 按 UID 打标 + rdr 透明劫持系统代理至 17890"]
        MH["专属 Mihomo 守护 (127.0.0.1:17890)<br/>绑定真实物理网卡 en0 (绕过主账号 utun)"]
        WD["Watchdog 分级熔断守护<br/>pf 失效或出口 IP 漂移毫秒级 SIGKILL"]
    end

    subgraph Egress["多路高可用链式出海"]
        R1["多协议机场跳板池 (url-test 30s 秒切)"] --> S1["海外独享静态住宅 IP"]
    end

    C1 & C2 & C3 --> PF --> MH --> R1
    WD -. "秒级巡检" .-> PF & MH
```

---

## 六大核心模块

1. **macOS 原生标准账户隔离**：创建无 `sudo` 权限的标准用户（默认 `claude`），开启快速用户切换（Touch ID 指纹 1 秒切换），文件、Keychain、Cookie、进程环境与主账号完全隔离。
2. **零侵入内核 `pf` 防直连与按用户透明劫持**：
   - 挂载于 `com.apple/900.claude_isolation`，**绝不修改 `/etc/pf.conf`**（系统升级不丢失、一键无痕卸载）。
   - 内核级封死该账户在所有非回环网卡（`en0`/`utun*`/`awdl0` 等）上的全部 IPv4 & IPv6 直连。
   - **独创 `mbuf tag` + `rdr` 按用户端口劫持**：解决新版 Claude Desktop 禁用 `--proxy-server` 参数且强制读取 macOS 全局系统代理的痛点——主账号访问 `7890` 照常走自己的代理，隔离账户访问系统代理端口则在内核层被无感透明扭转至 `127.0.0.1:17890`。
3. **绑定物理网卡的多路高可用链式代理**：
   - 自动探测活跃物理网卡（即使主账号开了 `TUN` 劫持默认路由也能精准识别 `en0`）。
   - 支持**多协议跳板池（AnyTLS / Hysteria2 / VMess / Trojan / SS）30s 主动探活秒切 + 直连应急 Fallback**，单条机场节点挂掉自动无感切换，最终落地的静态住宅 IP 恒定不变。
   - 目标域名强制走远端解析，本地 `53` 端口封死，彻底杜绝 DNS 泄露。
4. **启动前 10 项硬核环境安检（`claude-preflight`）**：
   - 每次启动前自动实测：账户非管理员身份、`pf` 规则与守护心跳、IPv4/IPv6 直连穿刺拦截、主账号代理防串号、物理网卡绑定、**静态住宅出口 IP 100% 精确匹配**、国家/ASN 纯净度、远程 DNS、进程级 `TZ` 时区 + `AppleLanguages` / `AppleLocale` 语言对齐 + **UTC 时钟偏差校验**（不改主账号系统时钟）、Chrome 托管策略（WebRTC + `ApplicationLocaleValue` + `ForcedLanguages`）与抓包软件排查。
5. **智能分级秒杀熔断守护（`watchdog.py`）**：
   - **0 容忍真实泄露风险**：一旦 `pf` 被异常关闭或出口公网 IP 发生漂移，毫秒级 `lockdown` 全断网并 `SIGKILL` 强杀隔离账户下全部 Claude 与浏览器进程。
   - **抗 Wi-Fi 瞬时抖动**：普通几秒钟的 Wi-Fi 漫游波动由内核 `pf` 兜底锁死直连，绝不误杀用户正在登录或工作的窗口。
6. **一键无损清理图片/视频元数据（`clean-media` & `Clean Media.app`）**：
   - 双引擎支持（`exiftool` / `ffmpeg` + **macOS 原生 ImageIO/CoreGraphics 零依赖引擎**），一键抹除截图、照片、录屏中的 GPS 经纬度、设备序列号、QuickTime `+08:00` 中国时区标签以及极易被忽略的 macOS `xattr`（来源网址与 AirDrop 发送者设备名）。

---

## 环境要求

- **系统**：macOS 14 (Sonoma) 及以上（推荐 Apple Silicon M1/M2/M3/M4）
- **代理内核**：本机已安装 `mihomo`（`brew install mihomo`），或已安装 Clash Verge Rev（脚本可自动提取独立内核）
- **可选增强**：`brew install exiftool ffmpeg`（图片清理在无第三方依赖时会自动调用 macOS 原生 ImageIO 兜底；视频无损清理需 `ffmpeg`）

---

## 三步快速部署

### 1. 克隆仓库并运行交互式代理配置向导
```bash
git clone https://github.com/pbq20070326-art/claude-mac-isolation.git
cd claude-mac-isolation
python3 scripts/configure-proxy.py
```
向导全程在本地运行（敏感配置自动设为 `600` 权限并被 `.gitignore` 忽略）：
- 支持自动扫描复用本机 **FlClash / Clash Verge** 现有节点池、粘贴机场订阅 URL 或粘贴单节点分享链接；
- 支持一键解析 `socks5://user:pass@ip:port` 或 `ip:port:user:pass` 格式的静态住宅 IP；
- 自动拉起临时实例实测 `物理网卡 -> 机场跳板 -> 静态住宅 IP` 全链路，并自动读取该静态 IP 对应的真实公网出口与官方 IANA 时区（如 `America/Los_Angeles`）写入锁定配置。

### 2. 一键全量部署
```bash
sudo bash scripts/deploy.sh
```
> 若本机装有 **LuLu / Little Snitch** 等主机防火墙，首次启动弹窗提示 `mihomo` 请求外连时请点击 **Allow（允许）**。

### 3. 全链路 10 项防泄露验收
```bash
sudo bash scripts/verify-all.sh
```
看到 **10 项安检全部 `✅ PASS`** 后，即可通过右上角菜单栏或 Touch ID 秒切进入 `Claude Workspace` 账户！

---

## 日常使用指南

切入 `Claude Workspace` 隔离账户后，打开 `~/Applications`（建议将以下三个图标拖入底部 Dock 栏）：

- **`Chrome Isolated.app`**：首次打开点击「设为默认浏览器」。已通过 macOS 用户级托管策略（`/Library/Managed Preferences/<user>/com.google.Chrome.plist`）强制锁死静态住宅代理、禁用内置 DoH/异步 DNS、锁死 WebRTC 与界面/请求头语言（`ApplicationLocaleValue` + `ForcedLanguages`，确保 `Accept-Language` 与 `navigator.language` 永远对齐目标英文区域，主账号 Chrome 完全不受影响）。
- **`Claude Safe.app`**：先自动执行 10 项安检，通过后启动 Claude Desktop（建议将下载的 `Claude.app` 仅放入隔离账户的 `~/Applications`，主账号不可见、永不误点）。点击 Google OAuth 登录时会无缝唤起隔离 Chrome 完成授权。
- **终端输入 `claude`**：已自动映射至 `/usr/local/bin/claude-safe`，每次运行 Claude Code CLI 前自动 1 秒完成 10 项安检。
- **`Clean Media.app`**：上传任何图片或视频前，将文件拖到该图标上（或终端执行 `clean-media <文件或目录>`），1 秒抹净所有元数据与 `xattr`。

---

## 一键无痕卸载

随时可彻底移除所有后台守护服务、清空内核 `pf` 隔离锚点与托管策略（不触碰 `/etc/pf.conf`，不影响主账号任何网络设置）：

```bash
sudo bash scripts/uninstall.sh
```

---

## 目录结构

```text
claude-mac-isolation/
├── config.env.example                 # 核心环境变量配置模板
├── pf/
│   ├── com.claude.isolation.pf.tpl    # 内核 pf 防直连 + 系统代理按用户透明劫持规则模板
│   └── load-pf.sh                     # pf 锚点加载、状态查看与紧急 lockdown 脚本
├── proxy/
│   ├── airport-provider.yaml.example  # 多协议前置机场跳板池模板
│   ├── mihomo.yaml.example            # 多路高可用链式代理配置模板
│   └── start-mihomo.sh                # 动态探测并绑定活跃物理网卡的守护启动器
├── scripts/
│   ├── configure-proxy.py             # 零依赖交互式配置向导与全链路实测工具
│   ├── detect-physical-nic.sh         # 绕过 utun 虚拟网卡的真实物理接口探测器
│   ├── deploy.sh                      # 幂等一键部署脚本
│   ├── verify-all.sh                  # 部署后 10 项安检自动化验收脚本
│   └── uninstall.sh                   # 一键无痕回滚卸载脚本
├── security/
│   ├── claude-preflight.py            # 启动前 10 项硬核环境安检引擎
│   ├── watchdog.py                    # 智能分级防泄露秒杀熔断守护进程
│   └── launchers/
│       └── build-apps.sh              # 原生 Mach-O 安全启动器构建脚本
└── tools/
    └── clean-media.py                 # 图片/视频 EXIF/GPS/时区/xattr 双引擎净化工具
```

## License

[MIT](LICENSE)
