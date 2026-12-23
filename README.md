# FlowLens 流镜

Windows x64 桌面网络调试工具。基于 Tauri 2、Rust、React 19、TypeScript 与 Vite 构建，界面内嵌在桌面应用中，依赖系统 WebView2 运行，无需启动浏览器或独立开发服务器。

**当前版本 v0.5.0** · [Releases 下载](https://github.com/qianyu296/FlowLens/releases) · [开发交接与迭代计划](docs/DEVELOPER_HANDOFF.md)

## 核心能力

- **多来源同台调试与退出恢复**
  - **本机 Windows**：支持仅开本地监听（默认 `127.0.0.1:8866`）或经确认后临时接管当前用户系统代理；关闭窗口、停止来源或退出程序时自动恢复原代理设置（检测到 PAC 时拒绝覆盖）。
  - **MuMu 模拟器**：自动定位 MuMuManager 与 ADB，支持多实例独立端口与反向映射。已有 Root 授权时自动部署内置透明转发助手，捕获应用绕过系统代理的 TCP HTTP/HTTPS 连接。Root 不可用时自动使用兼容代理，停止和异常断开时自动恢复网络配置。
  - **手机与 POS（局域网）**：支持添加多个受控局域网测试设备 IPv4 来源，支持自定义设备别名、按来源独立暂停记录与视图切换。
- **HTTPS 解析与本机证书**
  - 支持 **加密隧道**、**按域名解析**（精确域名与 `*.example.com` 通配符）以及 **全局解析 + 直通排除列表**（跳过证书固定域名），配置自动持久化。
  - 证书私钥受 Windows DPAPI 保护；可在「设置」中一键安装/移除当前用户受信任根证书，或导出 `.cer` / 在客户端访问 `http://flowlens.local/cert` 下载。
- **长连接实时视图（SSE / WebSocket）**
  - `text/event-stream` (SSE) 与 WebSocket (`ws://` / 解密后的 `wss://`) 在连接建立后立即进入列表，无需等待连接关闭。
  - 详情页实时增量展示事件/消息帧流，支持按 `↓ 接收` / `↑ 发送` 方向筛选、复制与展开长消息。
- **规则、Mock、改写与断点拦截**
  - 支持有序业务判定规则（按域名、路径前缀与 JSON 字段值标记业务失败，同时保留原始 HTTP 状态码）。
  - 支持受控域名响应 Mock、响应改写（可一键对比原始内容与修改后内容）、请求/响应阶段断点拦截（带超时处置，不永久阻塞）与规则一键回滚。
- **排查、对比、重放与分享**
  - 支持虚拟列表、多条件与已保存筛选条件、收藏、正文全文搜索、慢请求阈值筛选、按来源/热点域名统计（**流量统计**弹窗）。
  - 支持两条请求并排对比（展示 Header 差异及 JSON 结构字段的新增/删除/值变化/类型变化）、编辑重放、脱敏 HAR 导入导出与复制脱敏 Bash cURL。
- **大文件落盘、容量保护与内置更新**
  - 大于 `512 KiB` 的响应体支持按需落盘到应用数据目录 `blobs/`，详情页可直接复制路径或调用资源管理器定位文件，并在清理时仅回收不再被引用的孤立临时文件。
  - 设置中可配置实时记录上限、磁盘容量告警阈值与历史快照保留天数；超限或超期时显示明确告警，**手动保存的 SQLite 快照永远不会被自动静默删除**。
  - 内置 GitHub 新版本检查（红点提示）与带下载进度条的原位覆盖更新，保留本机数据与配置。

## 安装与开始使用

1. **安装运行**：从 [Releases](https://github.com/qianyu296/FlowLens/releases) 下载 `FlowLens_0.5.0_x64-setup.exe` 安装（安装包内已内置 `flowlens-cli.exe` 与 MuMu 透明转发助手）。应用数据位于 `%LOCALAPPDATA%\dev.flowlens.desktop\`。
2. **接入流量**：
   - 本机调试：选择「接入设备」→「本机 Windows」，可手动配置代理或确认后接管系统代理；注意软件自身不自动串联已有上游代理或 TUN/VPN，同时开启系统级 TUN 代理软件时请留意端口/路由接管顺序。
   - MuMu 模拟器：启动目标模拟器并开启 ADB 后，在「MuMu 模拟器」页扫描并接入实例。已有 Root 授权的 MuMu 自动捕获 Android 应用新建立的 TCP 80/443 连接，无需单独配置捕获模式或转发端口。
   - 手机 / POS：在「手机与 POS」填写设备局域网 IPv4，并将设备 Wi-Fi 代理指向电脑局域网 IP 与监听端口；测试完成后清除设备端代理。
3. **开启 HTTPS 明文查看**：在「设置」中点击「一键安装信任」安装本机 CA，然后开启「按域名解析」或「全局解析」。MuMu 应用还需要信任 FlowLens CA。透明接入覆盖新建立的 TCP HTTP/HTTPS 连接，已有 TLS 连接、强证书固定（SSL Pinning）、HTTP/3 与非 HTTP 流量存在解析限制。

## CLI 与 MCP Server

桌面端已随安装包内置 `flowlens-cli.exe`。打开桌面端「设置」→「CLI 与 MCP 工具」即可**一键将 `flowlens-cli` 加入当前用户 PATH**，并一键复制 **MCP Server** 配置。

FlowLens 运行时会在 `127.0.0.1` 随机端口启动本地受鉴权控制服务，并将连接信息写入 `%LOCALAPPDATA%\dev.flowlens.desktop\control.json`（退出时自动清理）。

### 常用 CLI 命令

```powershell
# 查看运行状态、活动代理、证书与 HTTPS 配置
flowlens-cli status

# 列出最近 20 条接口请求（自动排除 CONNECT 与静态资源）
flowlens-cli list --api --limit 20

# 查看单条请求详情（默认脱敏，加 --raw 查看原始头与参数）
flowlens-cli show 42

# 实时跟踪流量
flowlens-cli watch --api

# 搜索正文与 URL
flowlens-cli search order --limit 20

# 切换 HTTPS 解析模式 / 添加规则 / 跳过域名
flowlens-cli tls set --mode all
flowlens-cli tls add *.example.com
flowlens-cli tls bypass pinned.example.com

# 管理本机或模拟器代理与记录状态
flowlens-cli device start-local --port 8866 --system
flowlens-cli pause
flowlens-cli resume
```

### MCP Server 配置（stdio）

在支持 MCP 的客户端（Antigravity、Cursor、Claude Desktop 等）中配置（若已加入 PATH，可直接填写 `"command": "flowlens-cli.exe"`）：

```json
{
  "mcpServers": {
    "flowlens": {
      "command": "flowlens-cli.exe",
      "args": ["mcp"]
    }
  }
}
```

提供工具：`flowlens_status`、`flowlens_list_requests`、`flowlens_get_request`、`flowlens_search_requests`、`flowlens_configure_https`、`flowlens_control_capture`、`flowlens_replay_request`、`flowlens_manage_sessions`、`flowlens_manage_device`。

## 本机开发与构建

环境要求：Windows x64、Node.js 22+、Rust stable、对应 Rust 目标（MSVC 或 GNU MinGW-w64）及 WebView2 Runtime。构建支持 MuMu 透明抓包的安装包时需要 Go 1.23 或更新版本，助手由构建脚本交叉编译，安装包使用者不需要 Go。在仓库根目录运行：

```powershell
npm ci
./android-helper/build.ps1
npm run tauri -- dev
```

常用检查与打包命令：

```powershell
# 前端测试与构建检查
npm test
npm run build

# Rust 单元测试
cargo test --manifest-path src-tauri/Cargo.toml --release

# 先构建并暂存内置 CLI，再生成 NSIS 中文安装包
cargo build --manifest-path src-tauri/Cargo.toml --release --bin flowlens-cli
New-Item -ItemType Directory -Force -Path src-tauri/bin | Out-Null
Copy-Item src-tauri/target/release/flowlens-cli.exe src-tauri/bin/flowlens-cli.exe -Force
npm run tauri -- build --bundles nsis
```

GitHub Actions（[build-windows.yml](.github/workflows/build-windows.yml)）会在推送 `main` 或 `v*` tag 时自动构建 `flowlens-cli.exe` 与 Windows NSIS 安装包并发布到 GitHub Releases。
