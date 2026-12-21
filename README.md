# FlowLens 流镜

Windows x64 桌面网络调试工具。使用 Tauri 2、Rust、React、TypeScript 和 Vite，界面打包在应用内，运行依赖 WebView2。无需启动浏览器或开发服务器。

**当前版本 v0.1.0** · [开发交接与迭代计划](docs/DEVELOPER_HANDOFF.md) · [推荐的下一项开发任务](docs/DEVELOPER_HANDOFF.md#下一项任务)

## 开始使用

- 仓库提供源码，构建方法见下文。已有安装包时运行 `FlowLens_0.1.0_x64-setup.exe`。便携版解压整个文件夹，保留 `flowlens.exe` 和 `WebView2Loader.dll` 在同一目录。
- 初次启动不会接管 Windows 网络。选择「接入」→「本机 Windows」后可启动手动代理，默认地址为 127.0.0.1，端口 8866。也可确认后临时启用系统代理。已有代理不会自动串联，不支持 PAC 接管。
- 运行 MuMu 后选择「接入」→「MuMu 模拟器」→「接入实例」。每个实例独立分配端口，需开启可用的 ADB。停止前请保持模拟器在线。若异常退出，重新打开流镜可尝试恢复，离线实例启动后请重试恢复。
- 选择「手机与 POS」，填写测试设备的局域网 IPv4，将该设备的 Wi-Fi 代理指向电脑地址和监听端口。一次只接入一个指定 IP。退出后在设备上清除手动代理。
- 「暂停记录」保留网络转发。「停止并恢复」关闭相应来源。窗口右上角支持切换主题和布局，托盘按钮可以隐藏窗口，退出程序会尝试恢复代理。

## HTTPS 与数据

默认只记录 CONNECT 隧道。仅在有权调试的测试设备上使用。需要正文时从设置导出公钥证书，手动在测试环境信任，填写准确域名并重新连接。私钥由 Windows DPAPI 保护，域名白名单仅本次运行生效。调试后移除不再使用的信任证书。忽略系统代理的应用、证书固定、HTTP/3 和非 HTTP 流量可能无法解析。

当前记录保留约 10 万条，单侧正文预览上限 512 KiB。历史记录手动保存到本机 SQLite，含原始请求头和正文。导出 HAR 或复制 cURL 会遮盖常见敏感字段，分享前请检查预览。重放会真实请求目标服务，注意重复操作。断点、改写、弱网和 WebSocket 消息查看尚未加入。

## 本机开发

准备 Windows x64、Node.js 24、Rust stable、匹配 Rust 目标的 Windows 编译工具和 WebView2。在仓库根目录的 PowerShell 中执行以下命令。

```powershell
npm ci
npm run tauri -- dev
```

运行 `npm run tauri -- build --bundles nsis` 生成安装包。GNU 目标需随 EXE 分发 WebView2Loader.dll。新克隆的仓库不含 `.tools`，请直接使用本机已配置的工具链，跳过仅供原隔离环境使用的 `env.ps1`。
