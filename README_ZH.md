# Mac Agent (`mac-agent` v0.3.0)

[English](README.md) | 简体中文

[![Go](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Go%20Dependencies-Zero%20(stdlib%20only)-brightgreen)](go.mod)
[![MCP](https://img.shields.io/badge/MCP-22%20Tools%20(Stdio)-6E56CF)](#mcp-工具总览22-个)
[![Platform](https://img.shields.io/badge/Bridge-Windows%20%E2%86%92%20macOS%20LAN-blue)](#系统架构)

**`mac-agent`** 是一个零第三方 Go 依赖的局域网 MCP 插件与 macOS 守护进程，让运行在 Windows 上的 AI 编程助手（**Antigravity**、**Claude Code**、**Cursor**、**OpenAI Codex** 或任意 Stdio MCP 客户端）直接接管局域网内的 Mac，完成 **iOS / Xcode / Swift / CocoaPods / Tauri / macOS 编译打包**、**环境自动体检与安装修复**、**iOS 模拟器与 macOS 桌面 GUI 自动化调试**、**MP4 录屏与关键帧提取**、**iPhone/iPad 真机部署调试**、**多 Agent 构建排队与硬件租约调度**，以及**一键远程热更新**。

---

## 核心特性

- **零第三方 Go 依赖（`CGO_ENABLED=0`）**：纯标准库静态编译，Windows 端单文件 `mac-agent-mcp.exe`，Mac 端单文件 `mac-agentd`（同时支持 Apple Silicon `arm64` 与 Intel `amd64`）。
- **22 个全链路 MCP 工具**：覆盖环境自检自愈、来源追踪增量同步、远程编译、iOS 模拟器 UI 自动化（`AXe`）与 `simctl` 调试、解锁状态下的 macOS / Tauri 桌面 GUI 控件树与 `CGEvent` 键鼠操控、iPhone/iPad 真机（`devicectl`）、隔离签名钥匙串、以及硬件互斥租约。
- **原生视觉反馈**：模拟器截屏、Mac 桌面截屏、真机截屏以及 MP4 录屏抽帧（`1..8` 张 PNG 关键帧）均直接以 MCP `image` 块返回给多模态模型查看。
- **多项目 / 多 Agent 并发调度**：内置全局可运行任务按到达顺序（FIFO）调度的构建并发槽位（`max_concurrent_jobs`、`queue_policy`）与滑动 TTL 硬件独占租约（`mac_lease`，覆盖 `desktop`、自动分配/指定 `simulator`、真机 `device`），MCP 客户端正常退出时尽力释放当前会话租约，异常断连则由 TTL 自动到期兜底。
- **一键远程热重启更新**：运行 `.\scripts\upgrade-mac.ps1` 或 `mac-agent-mcp upgrade-mac` 即可将新版 `mac-agentd` 通过 HTTP(S) 推送至 Mac，自动校验 SHA-256、可选代码签名（固定 `com.macagent.daemon` 标识符）、冒烟检测、原子替换、排空 HTTP（重启窗口内变更请求短暂返回 `503`）并 `syscall.Exec` 热重启；Windows 端通过 NTFS 重命名旁路实现占用状态下的无缝替换。
- **纵深安全与精确脱敏**：默认强制 256 位 Bearer Token 常量时间校验（可选自签 ECDSA P-256 TLS 指纹钉扎，或在受信任私网/回环 SSH 隧道中显式启用 `--no-auth`）；默认禁用 `sudo`；Mac/Windows 双向路径隔离；独立签名钥匙串（写操作绝不修改 `login.keychain-db`）；`audit.jsonl` 基于词法/Shell 语法精准脱敏敏感凭据，不误伤 `xcode-select -p` 等常规参数。

---

## 系统架构

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Windows AI 编程助手（Antigravity / Claude Code / Cursor / Codex）        │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Stdio JSON-RPC 2.0（22 个 MCP 工具）
                                    ▼
                     [ mac-agent-mcp.exe (Windows) ]
                     • 来源追踪增量 tar/gzip 工作区同步
                     • Windows 本地产物/截图写路径安全限制
                     • 正常退出时尽力清理本会话硬件租约
                                    │
                                    │ HTTP / TLS 指纹钉扎 HTTPS (:7820)
                                    │ Authorization: Bearer <256-bit>（或 --no-auth）
                                    ▼
                     [ mac-agentd (Mac Aqua LaunchAgent) ]
                     • FIFO 构建并发队列与滑动 TTL 硬件租约
                     • 内嵌按需编译 Swift GUI Helper（AX 控件树 + CGEvent）
                     • 调度 Xcode / Swift / simctl / AXe / ffmpeg / devicectl
                     • 独立构建钥匙串与精准脱敏 audit.jsonl
                     • 校验后 syscall.Exec 热重启自更新
```

- **`mac-agentd`（Mac 端，`v0.3.0`）**：以当前登录用户的 `Aqua` `LaunchAgent`（`~/Library/LaunchAgents/com.macagent.daemon.plist`）运行，默认开启 `caffeinate -s` 防休眠，并自动注入登录 Shell 的 `PATH` 与 UTF-8 环境变量；首次桌面操控时按需在 `~/.local/state/mac-agent/bin/` 编译并缓存内嵌的 Swift GUI 辅助程序（`gui_helper.swift`）。
- **`mac-agent-mcp`（Windows 端，`v0.3.0`）**：内置 Antigravity 插件包（`~/.gemini/config/plugins/mac-agent/`），同时支持通过 `mac-agent-mcp print-config` 一键导出任意 MCP 客户端配置。

---

## MCP 工具总览（22 个）

### 核心构建、同步与环境自愈（8 个）
| 工具名 | 功能说明 |
| :--- | :--- |
| `mac_status` | 快速查看守护进程健康状态、系统架构、基础工具链、剩余磁盘、防休眠状态、并发队列与当前租约。 |
| `mac_env_doctor` | 深度体检 Mac 工具链（`xcode`、`simctl`、`swift`、`cargo`、`rustup_targets`、`node`、`pnpm`、`pod`、`axe`、`ffmpeg`、`pymobiledevice3`）、模拟器运行时、真机、签名状态、锁屏状态、TCC 权限与可自动安装的修复项。 |
| `mac_env_install` | 通过白名单包管理器（`brew`、`rustup`、`xcode`、`pipx`、`simctl`）异步安装缺失依赖（支持 `queue_policy`），成功后自动刷新守护进程 `PATH`。 |
| `mac_host_exec` | 在工作区之外执行受策略管控、禁 `sudo`、记审计日志的宿主机诊断命令（支持 `command` 或 `argv`，默认工作目录 `$HOME`，不占用构建槽位也不排队）。 |
| `mac_sync` | 将 Windows `workspace_path` 增量同步到 Mac，自动保留 Mac 端生成的缓存与锁文件。 |
| `mac_exec` | 自动增量同步并在 Mac 工作区执行命令（支持 `command`/`argv`、`subdir`、`exclusive`、`queue_policy`、`wait_ms`、`timeout_sec`）。 |
| `mac_job_logs` | 查询异步任务状态（`queued`、`running` 及终态），并按字节 `offset` 或 `tail_lines` 增量拉取日志。 |
| `mac_job_cancel` | 取消排队中的任务或终止正在运行的远程任务及其整个进程组。 |

### 产物回传、iOS 模拟器与录屏（9 个）
| 工具名 | 功能说明 |
| :--- | :--- |
| `mac_artifacts` | 按 glob `list` 远程构建产物，或 `pull` 单个文件/Bundle（`.dmg`、`.app`、`.ipa`、`.xcresult`、锁文件等）到受保护的 Windows 本地路径。 |
| `mac_sim_list` | 列出所有可用 Apple 模拟器（含 UDID、设备名、系统版本与运行状态）。 |
| `mac_sim_run` | 后台无头启动模拟器（未指定 `udid` 时自动选择 iPhone）、安装 `.app` 并启动指定 `bundle_id`。 |
| `mac_sim_control` | 显式执行模拟器 `boot`、`shutdown` 或终止指定 App（`terminate`）。 |
| `mac_sim_ui` | 基于 AXe 的模拟器交互式 UI 自动化（`describe_ui`、`tap` 按 `id`/`label`/`value`/`x`+`y`、`swipe`、`type`、`button`）。 |
| `mac_sim_debug` | 原生 `xcrun simctl` 调试动作（`openurl`、`push`、`privacy`、`appearance`、`pbcopy`、`location`）。 |
| `mac_sim_screenshot` | 截取模拟器 PNG 图像并作为 MCP `image` 块直接返回（可选同步保存到 Windows 路径）。 |
| `mac_sim_logs` | 拉取模拟器统一日志（`--last`）与 `DiagnosticReports` 崩溃摘要。 |
| `mac_sim_record` | 后台录制模拟器 MP4 视频（`start`、`stop`、`status`、`frames` 抽取 `1..8` 张关键帧 PNG、`pull` 下载 MP4 到 Windows）。 |

### Mac 桌面 GUI、真机、签名与租约（5 个）
| 工具名 | 功能说明 |
| :--- | :--- |
| `mac_desktop_capture` | 适用于未锁屏的 Mac 桌面（如 Tauri / 原生 macOS 应用）：列窗口（`windows`）、窗口/屏幕截屏（`screenshot`，过期窗口 ID 会返回 `404 window_not_found` 与刷新提示）以及 MP4 录屏与抽帧（`record_start`、`record_stop`、`record_status`、`record_frames`、`record_pull`，通过优雅 `SIGINT` 落盘 MP4）。 |
| `mac_desktop_control` | 读取辅助功能控件树（`ui_tree`）、控制应用生命周期（`launch`、`activate`、`quit`）、发送 `CGEvent` 键鼠输入（`click`、`double_click`、`right_click`、`move`、`drag`、`scroll`、`type`、`hotkey`）。 |
| `mac_device` | 基于 `xcrun devicectl` 调试真机 iPhone/iPad（`list`、`install`、`launch` 支持 `console=true` 日志流、`terminate`、`copy_from`），以及可选的 `pymobiledevice3` 真机截屏。 |
| `mac_signing` | 查询用户钥匙串搜索列表中可见的签名证书与描述文件（`status`），管理独立构建钥匙串（`create_keychain`、`unlock_keychain`、`lock_keychain`）；写操作绝不修改 `login.keychain-db`，也不通过 MCP 传输密码。 |
| `mac_lease` | 申请、续期、释放或列出独占硬件 TTL 租约（`desktop`、自动分配或指定 `simulator`、真机 `device`），协调多 Agent 并发调试。 |

---

## 快速开始

### 1. 在 Windows 上克隆并编译二进制

需要 **Go 1.27+**（无任何第三方依赖）：

```powershell
git clone https://github.com/zcking2026-cpu/mac-agent.git
cd mac-agent

.\scripts\build.ps1
# 若 PowerShell 策略拦截本地脚本（Restricted）：
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

产物位于 `dist/`：
- `dist\mac-agent-mcp-windows-amd64.exe`
- `dist\mac-agentd-darwin-arm64`（Apple Silicon Mac）
- `dist\mac-agentd-darwin-amd64`（Intel Mac）

### 2. 复制并安装到 Mac

将对应架构的 `mac-agentd-darwin-*` 与 `scripts/install-mac.sh` 传到 Mac（如 `scp`、隔空投送或 U 盘），按实际场景**任选其一**作为首次初始化命令执行（可按需在所选模式后附加 `--sign-identity "<证书名>"` 或 `--extra-hosts "<主机列表>"`）：

```bash
chmod +x install-mac.sh

# 模式 1（默认）：HTTP 监听 0.0.0.0:7820 + Bearer Token 鉴权
./install-mac.sh

# 模式 2（推荐）：HTTPS 自签名 TLS + Bearer Token 鉴权
./install-mac.sh --tls
# （可选：配合证书签名以在热更新后保留 macOS TCC 权限）
# ./install-mac.sh --tls --listen 0.0.0.0:7820 --sign-identity "Apple Development: Your Name (TEAMID)"

# 模式 3（仅限受信任私网）：HTTP 监听 0.0.0.0:7820 且关闭 Token 校验
./install-mac.sh --no-auth

# 模式 4（本地回环 SSH 隧道）：HTTP 仅绑定 127.0.0.1:7820 且关闭 Token 校验
./install-mac.sh --no-auth --listen 127.0.0.1:7820
```

`install-mac.sh` 会安装 `~/.local/bin/mac-agentd`、按需对二进制签名（`--sign-identity`），在 `~/.config/mac-agent/daemon.json` **尚不存在时**调用 `mac-agentd init` 初始化配置（权限 `0600`，写入 `--listen`、`--tls`、`--no-auth`、`--extra-hosts` 及 `--codesign-identity`）并打印可直接用于 Windows 端的 `client.json` 配置信息（URL、256 位 Token 以及 `--tls` 指纹），随后加载 `com.macagent.daemon` `LaunchAgent` 并执行 `mac-agentd doctor`。

> **修改已有安装的配置**：再次运行 `install-mac.sh` 会保留现有的 `~/.config/mac-agent/daemon.json`，不会将 `--listen` / `--tls` / `--no-auth` / `--extra-hosts` / `codesign_identity` 重新写入配置（但传入 `--sign-identity` 仍会对安装的二进制执行签名）。如需后续变更配置，可直接编辑 `~/.config/mac-agent/daemon.json`，或执行 `~/.local/bin/mac-agentd init --force ...` 重新生成（注意：`init --force` 会轮换 Bearer Token，需同步更新 Windows 端 `client.json`），然后运行 `~/.local/bin/mac-agentd install-service` 重载服务。

常用 Mac 命令行：
- `mac-agentd version` — 查看版本与架构（`mac-agentd 0.3.0 (darwin/...)`）
- `mac-agentd status` — 检查本地守护进程健康度、防休眠与活跃任务
- `mac-agentd doctor` — 诊断 Xcode、`xcrun simctl`、`swift`、`cargo`、`node`、`pnpm`、`pod`、`pmset` 与 `LaunchAgent`
- `mac-agentd signing import-cert --p12 <file.p12> [--profile <file.mobileprovision>]` — 将证书与描述文件导入独立构建钥匙串
- `mac-agentd install-service` / `mac-agentd uninstall-service` — 安装或卸载 `Aqua` `LaunchAgent`

### 3. Mac 锁屏与防休眠检查清单

macOS **锁屏** 不会影响 `Aqua` `LaunchAgent`、无头 `xcrun simctl` / `axe` 模拟器 UI 与录屏、`mac_device` 和 `mac_signing`；但 **系统睡眠** 或 **合盖休眠** 会中断网络与编译：

- [ ] Mac 接入 **电源适配器**。
- [ ] 关闭接通电源时的系统睡眠（**系统设置 → 能源 / 电池**，或运行 `sudo pmset -c sleep 0`）；关闭显示器睡眠（`pmset -c displaysleep 10`）可安全保留。
- [ ] 保持 `~/.config/mac-agent/daemon.json` 中 `keep_awake: true`，由 `mac-agentd` 自动拉起 `caffeinate -s -w <pid>`。
- [ ] MacBook 请保持开盖（可锁屏），或确认外接电源合盖策略（`pmset -g`）。
- [ ] 已同意 Xcode 许可协议（如提示请执行 `sudo xcodebuild -license accept`；缺失的 iOS Runtime 可直接通过 `mac_env_install` 下载）。

> **桌面 GUI 提示（`mac_desktop_capture` / `mac_desktop_control`）**：macOS 在锁屏状态下会阻止 WindowServer 截屏与 `CGEvent` 键鼠注入（返回 `409 screen_locked`）。调试 macOS / Tauri 桌面窗口时请保持 Mac 解锁。

### 4. 一次性授权 macOS TCC 权限（仅桌面 GUI 调试需要）

无头 iOS 编译、`mac_sim_*`、`mac_device` 和 `mac_signing` **无需** 桌面 TCC 权限。如需使用 `mac_desktop_capture` 与 `mac_desktop_control` 操作 Mac 桌面窗口，请在 Mac 上一次性为 `~/.local/bin/mac-agentd` 授权：

1. **辅助功能（Accessibility）**（用于 `ui_tree`、`click`、`drag`、`scroll`、`type`、`hotkey`）：
   - 打开 **系统设置 → 隐私与安全性 → 辅助功能**（或终端运行 `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'`），点击 **+**，按 `Cmd+Shift+G` 选择 `~/.local/bin/mac-agentd` 并开启。
2. **屏幕录制（Screen Recording）**（用于 `screenshot` 与 `record_start`）：
   - 打开 **系统设置 → 隐私与安全性 → 屏幕录制**（或终端运行 `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'`），添加 `~/.local/bin/mac-agentd` 并开启。
3. **跨热更新保持 TCC 权限（`--sign-identity`）**：
   - 未签名或 ad-hoc 签名的二进制在重新编译后 CDHash 会变化，导致 macOS 自动失效原 TCC 授权。建议在安装/热更新时传入 `--sign-identity "<证书名>"`（如 `Apple Development` 证书或钥匙串访问自建代码签名证书），或在 `~/.config/mac-agent/daemon.json` 中配置 `codesign_identity`，使二进制保持固定标识符 `com.macagent.daemon`。
   - 随时可通过 `mac_env_doctor` 远程核查两项权限状态。

### 5. 独立构建钥匙串配置（iPhone/iPad 真机签名）

真机编译签名（`xcodebuild` + `mac_device`）使用位于 `~/.local/state/mac-agent/keychains/mac-agent-build.keychain-db` 的隔离钥匙串，密码仅保存在 Mac 本地 `~/.config/mac-agent/signing.key`（`0600`）。所有写操作（`create_keychain`、`unlock_keychain`、`lock_keychain`、`signing import-cert`）**绝不修改** `login.keychain-db`，也不通过 MCP 接收密码；`create_keychain` 会保留原有钥匙串搜索列表并追加隔离构建钥匙串，`mac_signing(action="status")` 则会一并列出当前搜索列表中可见的签名证书。

在 Mac 本机终端一次性导入 `.p12` 证书（及可选 `.mobileprovision`）：

```bash
mac-agentd signing import-cert --p12 ~/certs/dev.p12 --profile ~/certs/dev.mobileprovision
```

按提示输入 `.p12` 密码（或在 Mac 终端传入环境变量 `P12_PASSWORD`）后，`mac-agentd` 会自动创建并解锁隔离钥匙串、导入证书并配置 `codesign` 分区 ACL、安装描述文件，同时对错误与审计日志中的密码做脱敏。之后 Windows 端 Agent 即可通过 `mac_signing` 查看状态及按需解锁/锁定该构建钥匙串。

### 6. 在 Windows 上安装并接入任意 MCP 客户端

#### 方式 A：自动安装为 Antigravity 插件

按第 2 步所选的 Mac 安装模式，在 Windows 上执行对应的安装命令（使用 Mac 端 `mac-agentd init` 打印的 URL、Token 和可选 TLS 指纹）：

```powershell
# 对应 Mac 模式 1（默认 HTTP + Bearer Token）：
.\scripts\install-windows.ps1 `
  -MacUrl "http://192.168.1.50:7820" `
  -Token "<64位十六进制Token>"

# 对应 Mac 模式 2（`./install-mac.sh --tls` HTTPS + Bearer Token + TLS 指纹）：
# .\scripts\install-windows.ps1 `
#   -MacUrl "https://192.168.1.50:7820" `
#   -Token "<64位十六进制Token>" `
#   -TlsFingerprint "<sha256指纹>"

# 对应 Mac 模式 3（`./install-mac.sh --no-auth`，独立受信任私网）：
# .\scripts\install-windows.ps1 -MacUrl "http://192.168.1.50:7820" -NoAuth

# 对应 Mac 模式 4（`./install-mac.sh --no-auth --listen 127.0.0.1:7820`，本地 SSH 端口转发隧道）：
# .\scripts\install-windows.ps1 -MacUrl "http://127.0.0.1:7820" -NoAuth

# 绕过 PowerShell 脚本执行策略：
# powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -MacUrl "..." -Token "..."
```

常用参数：
- `-NoAuth`：写入 `"no_auth": true` 到 `client.json`（需 Mac 端启用 `--no-auth` / `"allow_no_auth": true`）。
- `-AllowedOutputDirs @("$env:USERPROFILE\Downloads")`：允许拉取产物/截图/录屏时写入工作区以外的指定白名单目录。
- `-Force`：强制覆盖已有的 `%USERPROFILE%\.config\mac-agent\client.json`（默认保留原配置）。

脚本会自动安装 `%USERPROFILE%\.local\bin\mac-agent-mcp.exe`（使用 NTFS 重命名旁路，IDE 占用时也能替换）、更新 `%USERPROFILE%\.gemini\config\plugins\mac-agent\` 插件目录，并运行 `mac-agent-mcp.exe check` 验证连通性。

#### 方式 B：一键远程热重启更新（`upgrade-mac`）

更新代码后，在 Windows 一条命令同步升级 Windows 端与远端 Mac 端：

```powershell
# 标准更新（有运行中的构建、租约或录屏时会拒绝中断）：
.\scripts\upgrade-mac.ps1

# 标准签名更新（推荐：保持固定标识符，升级后不掉 macOS TCC 权限）：
# .\scripts\upgrade-mac.ps1 -SignIdentity "Apple Development: Your Name (TEAMID)"

# 显式允许中断当前运行中的任务/租约/录屏并强制升级：
# .\scripts\upgrade-mac.ps1 -Force

# 或直接调用 CLI 推送 dist\mac-agentd-darwin-<arch>：
# .\dist\mac-agent-mcp-windows-amd64.exe upgrade-mac [--sign-identity "..."] [--force] [--wait-sec 25]
```

`upgrade-mac.ps1` 会先编译双端二进制、更新 Windows 本地 `mac-agent-mcp.exe` 与 Antigravity 插件，再通过 `mac-agent-mcp upgrade-mac` 上传对应架构的 `mac-agentd`、校验 SHA-256、按配置执行签名（`codesign_identity` 或 `--sign-identity`）、冒烟验证并原子替换 `~/.local/bin/mac-agentd`、排空 HTTP 后通过 `syscall.Exec` 热重启并等待新 `instance_id` 就绪。在短暂的重启切换窗口内，变更类 `POST`/`DELETE` 请求会返回 `503`。默认情况下若有活跃任务、租约或录屏会拒绝升级；传入 `--force`/`-Force` 会跳过忙碌检查并在停机清理时取消正在进行的任务与录屏。

#### 方式 C：导出 Antigravity / Claude Code / Cursor / Codex / 通用 MCP 配置

确保 `%USERPROFILE%\.config\mac-agent\client.json` 已就绪（或通过环境变量 `MAC_AGENT_URL` / `MAC_AGENT_TOKEN` / `MAC_AGENT_NO_AUTH` / `MAC_AGENT_TLS_FINGERPRINT` 指定），使用编译产物（`.\dist\mac-agent-mcp-windows-amd64.exe check`）或安装后的路径（`& "$env:USERPROFILE\.local\bin\mac-agent-mcp.exe" check`）确认连通后，导出对应客户端配置：

```powershell
# Antigravity：
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client antigravity

# Claude Code / Claude Desktop：
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client claude

# Cursor：
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client cursor

# OpenAI Codex（输出 TOML 格式 [mcp_servers.mac-agent]）：
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client codex

# 通用 MCP JSON（可通过 --bin 指定二进制路径）：
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client generic --bin "$env:USERPROFILE\.local\bin\mac-agent-mcp.exe"
```

---

## `.macagentignore` 与增量同步规则

工作区同步按优先级从低到高生效：
1. **内置忽略**：`.git/`（除非传 `include_git: true`）、`node_modules/`、`target/`、`Pods/`、`DerivedData/`、`.build/`、`build/`、`dist/`、`.next/`、`.nuxt/`、`.svelte-kit/`、`.turbo/`、`.venv/`、`__pycache__/`、`.gradle/`、`.DS_Store`、`Thumbs.db`。
2. **`.gitignore`**（根目录及各级子目录中的 `.gitignore`）。
3. **`.macagentignore`**（位于工作区根目录，支持 `!pattern` 强制包含以覆盖 `.gitignore` 与内置忽略）。
4. **单次调用覆盖**：`mac_sync` / `mac_exec` 的 `extra_excludes` 与 `extra_includes` 参数。

`.macagentignore` 示例：

```gitignore
# 强制同步已被 .gitignore 忽略但 Mac 编译必需的本地配置
!.env
!ios/Runner/GoogleService-Info.plist

# 强制包含默认忽略目录中的特定文件（需锚定路径）
!build/signing.xcconfig

# 排除仅 Windows 侧使用的大体积资源
assets/raw-psd/
*.iso
```

由于删除采用 **来源追踪机制（`delete_stale: true`）**，仅存在于 Mac 端而从未由 Windows 上传的文件（如 `Podfile.lock`、`Cargo.lock`、`*.xcworkspace`、`DerivedData/`、`Pods/`、`target/`、`node_modules/`）在每次 `auto_sync` 时都会被安全保留。

---

## 安全策略、多 Agent 调度与路径隔离

- **身份校验**：默认所有 `/v1/*` 接口强制验证 `Authorization: Bearer <256位Token>`（`crypto/subtle` 常量时间比对）。Mac 端 `mac-agentd` 以 `0600` 权限写入 `~/.config/mac-agent/daemon.json` 与 `~/.config/mac-agent/signing.key`；Windows 端 `install-windows.ps1` 写入 `%USERPROFILE%\.config\mac-agent\client.json` 时沿用当前用户目录的 Windows NTFS 继承权限。
- **可选免鉴权模式**：在独立受信任局域网或 `127.0.0.1` SSH 隧道场景下（`./install-mac.sh --no-auth --listen 127.0.0.1:7820`），可在 Mac 端显式关闭校验（`./install-mac.sh --no-auth`、`mac-agentd init --no-auth`、`mac-agentd serve --no-auth` 或 `daemon.json` 中 `"allow_no_auth": true`），并在 Windows 端对应开启 `-NoAuth` / `"no_auth": true` / `MAC_AGENT_NO_AUTH=1`。切勿在公共或不可信网络中以 `0.0.0.0` + `--no-auth` 暴露服务。
- **可选 TLS 指纹钉扎**：`mac-agentd init --tls` 生成带局域网 IP/主机名 SAN 的 ECDSA P-256 证书，`mac-agent-mcp` 会常量时间校验证书 SHA-256 指纹 `tls_fingerprint`。
- **禁 `sudo` 与守护进程策略（`daemon.json`）**：
  - `block_sudo`（默认 `true`）：在 `mac_exec` 与 `mac_host_exec` 中拦截 `sudo`、`su`、`doas`、`with administrator privileges`（返回 `403 sudo_blocked`）。
  - `allow_host_exec`（默认 `true`）与 `allow_env_install`（默认 `true`）：开关宿主机诊断与依赖安装（`mac_env_install` 仅接受白名单动作且不经 Shell 执行）。
  - `allow_self_update`（默认 `true`）与 `codesign_identity`：控制 `POST /v1/daemon/upgrade` 远程自更新及自动签名证书。
  - `max_recording_sec`（默认 `120`，上限 `600`）、`recording_retention_count`（默认 `20`）、`recording_retention_days`（默认 `7`）：限制录屏时长与磁盘保留。
- **审计日志（`~/.local/state/mac-agent/audit.jsonl`）**：
  - 以 JSONL 记录宿主机命令、构建操作、热更新与租约事件；内置基于 Shell/Argv 词法分析的脱敏器（精准脱敏密码、Token、`Authorization: Bearer`、环境变量及 here-doc/子 Shell 凭据，同时保留 `xcode-select -p` 等常规参数可读；租约释放仅记录目标与 owner，不记录原始租约令牌）。
- **多 Agent 构建队列与硬件租约（`daemon.json`）**：
  - **构建队列（可运行任务按到达顺序 FIFO 调度）**：`max_concurrent_jobs`（默认 `2`）、`max_queued_jobs`（默认 `20`）、`max_queue_wait_sec`（默认 `1800`）。仅独占 `mac_exec`（默认 `exclusive: true`）与 `mac_env_install` 占用槽位，支持 `queue_policy`：`"auto"`（全局满槽排队、同工作区冲突快速失败）、`"wait"`（全局与同工作区均排队，同工作区续接编译时请配合 `auto_sync: false`）或 `"fail_fast"`（直接返回 `409 workspace_busy` / `429 concurrency_busy`）。调度器按到达顺序扫描队列，若队首任务所属工作区仍被锁定，会优先启动后续空闲工作区的可运行任务；队列达到 `max_queued_jobs` 上限时，即使使用 `queue_policy="wait"` 也会返回 `429 queue_full`。`mac_host_exec` 与非独占 `mac_exec`（`exclusive: false`）不占槽位也不排队。
  - **滑动 TTL 硬件租约（`mac_lease`）**：`default_lease_ttl_sec`（默认 `180`）、`max_lease_ttl_sec`（默认 `1800`）。支持独占 `desktop`、自动分配或指定 `simulator` 以及真机 `device`，在校验租约的受控接口中携带 `lease_id` 会自动续期（`record_status`、`record_frames`、`record_pull` 等被动只读接口不会自动续期，长时间等待时请显式调用 `mac_lease(action="renew")`）。客户端通过 stdio 正常退出时会在 2 秒清理窗口内尽力释放本会话租约，异常崩溃或断连则由 TTL 自动到期兜底。
- **双向路径隔离**：Mac 端所有同步与工作区路径严格限制在 `~/mac-agent-workspaces/<workspace_id>` 并校验最深存在祖先目录符号链接；Windows 端所有拉取与保存操作均强制校验 `workspace_path` + `allowed_output_dirs`，原子写入且默认 `overwrite: false`。

---

## 常见问题排查

| 现象 | 原因与解决方法 |
| :--- | :--- |
| 热更新 `mac-agentd` 后出现 `403 tcc_permission_denied` | ad-hoc 签名的二进制更新后 CDHash 变化，导致 macOS TCC 权限失效。请在系统设置中重新勾选 `~/.local/bin/mac-agentd` 的 **屏幕录制 / 辅助功能**，并在下次安装或热更新时传入 `--sign-identity` / `-SignIdentity`（或写入 `daemon.json` 的 `codesign_identity`）固定签名身份。 |
| 桌面截屏/操控返回 `409 screen_locked` | macOS 锁屏时会拦截 WindowServer 画面捕获与 `CGEvent` 输入。调试桌面 GUI 时请解锁 Mac 屏幕（无头模拟器 `mac_sim_*` 与编译不受锁屏影响）。 |
| `mac_desktop_capture` 返回 `404 window_not_found` | 目标 `window_id` 对应的窗口已关闭或重建，重新调用 `mac_desktop_capture(action="windows")` 获取最新窗口列表即可。 |
| 返回 `409 workspace_busy` 或 `429 concurrency_busy` | 在 `auto`/`fail_fast` 下同一工作区已有独占构建或全局并发槽位已满。可改用 `queue_policy="wait"`（同工作区排队时配 `auto_sync=false`）；提交成功返回 `status: "queued"` 后再通过 `mac_job_logs` 轮询该 `job_id`。 |
| 返回 `429 queue_full` | 等待队列已达 `max_queued_jobs` 上限（`queue_policy="wait"` 也会触发）。本次提交未入队、没有新 `job_id`，需等待现有任务消耗队列容量（可用 `mac_status` 查看）后重新提交。 |
| PowerShell 提示禁止运行 `.\scripts\*.ps1` | 改用 `powershell -ExecutionPolicy Bypass -File .\scripts\<脚本名>.ps1` 执行。 |
