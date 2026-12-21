# FlowLens 流镜开发交接与迭代计划

**交接基线为 v0.1.0，目标平台为 Windows x64。** 当前版本能将本机、MuMu 和指定局域网设备的 HTTP 代理流量汇总到同一工作台。建议下一版优先解决代理恢复与设备掉线问题，再扩展调试功能。

| 接手时想做什么 | 从哪里开始 |
| --- | --- |
| 从源码启动桌面程序 | [开发环境与构建](#开发环境与构建) |
| 判断一个需求是否已有实现 | [版本边界](#版本边界) |
| 修改界面、设备或代理 | [代码与数据流](#代码与数据流) |
| 排查代理、HTTPS 或数据问题 | [排查与恢复](#排查与恢复) |
| 认领第一项任务 | [下一项任务](#下一项任务) |
| 规划版本 | [建议迭代顺序](#建议迭代顺序) |

## 开发环境与构建

项目使用 Tauri 2、Rust 2021、React 19、TypeScript、Vite 和 CSS Modules。前端随桌面程序分发，Windows 用 WebView2 渲染。发布程序不依赖 Node.js 或开发服务器。

1. 在 Windows x64 准备 Node.js 24、npm、Rust stable、WebView2 Runtime 和与 Rust 目标匹配的编译工具。使用 MSVC 目标时准备 Visual Studio C++ 构建工具及 Windows SDK。首版实际打包用的是 GNU 目标和 MinGW-w64。
2. 克隆后从项目根目录启动。首次构建会下载 npm 和 Cargo 的依赖。请保留两个锁文件。
3. 已运行的 FlowLens 会接收第二次启动请求。调试新构建前，先在旧实例中停止来源并退出，隐藏到托盘仍会保持进程运行。

```powershell
git clone https://github.com/qianyu296/FlowLens.git
Set-Location FlowLens
node --version
rustc -vV
cargo --version
npm ci
npm run tauri -- dev
```

开发模式由 Tauri 启动 Vite，地址配置在 [tauri.conf.json](../src-tauri/tauri.conf.json) 的 `build.devUrl`。如果桌面窗口空白，先检查 5173 端口是否被占用。单独运行 `npm run dev` 只能启动前端，无法直接调用 Tauri 命令。

**原开发机的特殊配置**　[env.ps1](../env.ps1) 仅适用于项目内已安装隔离工具链的电脑。它会重设当前 PowerShell 的 Cargo、Rustup 和链接库路径。Git 仓库不含 `.tools/`，新克隆时跳过这个脚本。若 GNU 链接器报告找不到 `libgcc_eh`，先确认编译器与 Rust 目标匹配，再检查 Rust 工具链的 `lib/rustlib/x86_64-pc-windows-gnu/lib/self-contained` 目录。

### 构建与分发

| 目的 | 命令或文件 |
| --- | --- |
| 类型检查并打包前端 | `npm run build`，输出到 `dist/` |
| 发布桌面程序并生成简体中文安装包 | `npm run tauri -- build --bundles nsis`，输出到 `src-tauri/target/release/bundle/nsis/` |
| 只编译内嵌前端的 EXE | 完成前端构建后运行 `cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol` |
| GNU 便携版 | 从 `src-tauri/target/release/` 一起复制 `flowlens.exe` 和 `WebView2Loader.dll`，将两者放在同一目录再压缩 |
| 修改版本 | 同步 [package.json](../package.json)、[Cargo.toml](../src-tauri/Cargo.toml)、[tauri.conf.json](../src-tauri/tauri.conf.json)、两个锁文件及界面、HAR 中的版本号 |

安装包当前按 Windows 用户安装。仓库不跟踪生成的安装包、便携包、工具链、依赖或实际会话。更改 `identifier` 会影响应用数据目录，升级前要先考虑已有用户的会话与代理恢复文件。

## 版本边界

| 模块 | v0.1.0 已实现 | 限制与容易误解的地方 |
| --- | --- | --- |
| 工作台 | 白色和深色主题，蓝色强调色，左右及上下布局，虚拟列表，域名和设备筛选，收藏、正文搜索、慢请求、异常筛选 | 切换设备仅改变视图。暂停记录作用于所有来源，仍继续转发。停止操作按来源执行 |
| Windows | 本机手动代理，用户确认后临时接管当前用户系统代理，托盘和单实例 | 手动模式默认监听 `127.0.0.1:8866`。检测到 PAC 地址时拒绝接管。上游直连，不会自动继承原代理或 VPN 客户端的转发配置 |
| MuMu | 从注册表定位 MuMuManager 与 ADB，识别实例，独立分配端口，建立反向通道并探测，记录原代理 | 只适配当前 MuMu Windows 安装结构。不启动离线实例。ADB 找不到设备时会尝试重连，缺少持续掉线检测 |
| 手机与 POS | 监听指定端口，按客户端私有 IPv4 地址限制接入 | 当前只有一个 `lan` 来源。手机需自行配置和移除 Wi-Fi 代理。不要与已启用的本机来源复用监听端口。IP 白名单只适合受控测试网络 |
| HTTP 与 HTTPS | HTTP 转发，CONNECT 透明隧道，按准确域名开启 HTTPS 解析，支持 HTTP/2 协商，gzip、br、deflate 预览 | 解析域名按本次进程配置，对所有来源生效。客户端须主动使用代理并信任调试证书。不保证证书固定、忽略代理、HTTP/3、任意 TCP/UDP 或 WebSocket 消息兼容 |
| 规则 | 单条规则按域名、路径前缀、JSON 字段值判断业务失败，保留原 HTTP 状态码 | 仅在写入记录时计算。字段使用点路径，暂不支持完整 JSONPath、批量规则和历史重算 |
| 重放 | 编辑方法、URL、头和正文，CodeMirror 按需加载，原生确认后直接请求，结果单独标记为重放 | 不支持 CONNECT 或已截断请求。重放使用原始请求字段，可能产生真实业务副作用。不会重现模拟器的设备网络环境 |
| 历史与分享 | SQLite 手动保存、加载、删除，HAR 导入、脱敏预览后导出，复制脱敏 Bash cURL | 保存包含所有来源的当前记录，导出只处理筛选结果。打开快照会替换临时会话。导入 HAR 追加记录，来源扩展字段为 `_flowlensSource` |

**业务规则示例**　填写域名 `api.demo.test`、路径前缀 `/v1/orders`、判断字段 `data.success`、失败值 `false`、提示字段 `message`。若状态码为 200，正文为下列 JSON，列表应保留 200，异常筛选应命中该请求，并显示“库存不足”。

```json
{"data":{"success":false},"message":"库存不足"}
```

### 现有证据与待验证范围

- 首版开发期间已经启动 Windows EXE，完成本机合成 POST、查看正文和请求重放。回环服务验证了 HTTPS 隧道、限定域名解析、HTTP/2，以及大响应完整转发。已用单个运行中的 MuMu Android 15 实例通过临时 ADB 映射向本地测试服务发出 HTTP 请求。
- 两个独立来源访问同一路径的验证使用了本地监听器。10 万条记录的验证仅覆盖前端数据筛选。它们都不能代替真实双开设备和持续高流量下的桌面性能测量。
- 尚未完整验证真实业务 APP 的证书信任、手机与 POS 实机接入、系统代理及 MuMu 全局代理在异常退出后的完整恢复。NSIS 安装包已生成，干净机器上的安装、升级、卸载仍需验证。
- 仓库保留 [前端用例](../tests/traffic.test.mjs) 和 [Rust 用例](../src-tauri/src/tests.rs)。需要时运行 `npm test` 与 `cargo test --manifest-path src-tauri/Cargo.toml --release`。MuMu 实机用例默认跳过，需在获授权的本地测试实例上单独运行 `cargo test --manifest-path src-tauri/Cargo.toml --release mumu_probe -- --ignored`，它会临时建立端口映射。

## 代码与数据流

```mermaid
flowchart LR
    A[Windows / MuMu / 局域网设备] --> B[独立监听端口]
    B --> C{协议与域名}
    C -->|普通 HTTP 或授权 HTTPS| D[流式转发与限量预览]
    C -->|其余 CONNECT| E[加密隧道]
    D --> F[目标服务]
    E --> F
    D --> G[业务判定与临时会话]
    E -->|仅连接摘要| G
    G -->|摘要增量和按需详情| H[React 工作台]
    H -->|确认重放| I[独立 HTTP 客户端]
    I --> F
    I --> G
    G -->|手动保存| J[SQLite 快照]
```

| 修改目标 | 首先阅读 | 关键约定 |
| --- | --- | --- |
| 启动、托盘、命令、退出恢复 | [main.rs](../src-tauri/src/main.rs)、[capabilities/default.json](../src-tauri/capabilities/default.json) | `App` 持有共享 Store 和 Devices。阻塞式设备命令放到 `spawn_blocking`，不要在转发线程里阻塞等待 ADB 自测 |
| Windows、MuMu 和局域网接入 | [devices.rs](../src-tauri/src/devices.rs) | 来源键为 `local`、`lan`、`mu{index}`。先绑定再改变代理。实例端口动态读取，不能依赖固定 ADB 端口 |
| HTTP、隧道、正文和重放 | [proxy.rs](../src-tauri/src/proxy.rs) | `listen` 创建监听，`entry` 区分 CONNECT，`forward` 流式转发，`Preview` 限制副本大小，`Capture` 在响应流释放时记录，`replay` 走独立客户端 |
| 本机证书 | [tls.rs](../src-tauri/src/tls.rs) | rcgen 创建本机 CA 和域名证书，Rustls 处理 TLS。CA 私钥由当前 Windows 用户的 DPAPI 保护。界面只导出公钥证书 |
| 数据结构、查询、业务规则 | [store.rs](../src-tauri/src/store.rs)、[traffic.ts](../src/traffic.ts) | Rust 的 `Record` 对应 TypeScript 的 `Entry`，都由 `row`、`request`、`response` 组成。请求头使用键值对数组，保留重复字段 |
| 工作台和编辑器 | [App.tsx](../src/App.tsx)、[Editor.tsx](../src/Editor.tsx)、[theme.css](../src/theme.css)、[App.module.css](../src/App.module.css) | `App.tsx` 当前同时承担轮询、状态和弹窗。优先按设备、列表、详情、历史拆分，保留现有 Tauri 命令边界 |
| 过滤、分享、HAR | [traffic.ts](../src/traffic.ts) | 默认展示与分享共用脱敏逻辑。增加敏感字段时同时核对列表、正文、复制、放大、HAR 预览和 cURL |

### 桌面命令与性能边界

- `device`、`mumu`、`state`、`pause` 控制来源及状态。实际监听与网络转发在 Rust 中进行，界面刷新不控制网络吞吐。
- `rows(after)` 以递增 ID 返回最多 1,000 条摘要。前台轮询间隔约 500 毫秒，隐藏时约 2.5 秒，积压时缩短至 20 毫秒。点击后通过 `detail(id)` 读取正文。`search(q, after, through)` 分段检索正文。清空或加载历史时要同时重置游标与当前选择。
- `sessions` 处理保存、加载、删除、清空和收藏。临时表 `live` 按条数保留约 10 万条，表 `saved` 按会话保存快照。存储中同时有摘要与完整记录的 JSON，改变字段时要兼容旧快照，同步两处数据和前端类型。
- `configure` 设置业务规则和精确域名列表。`replay` 发送真实请求，超时为 45 秒。`load_har`、`import_rows`、`save_file` 对接原生文件对话框和导入导出。
- 单侧正文预览上限为 512 KiB，保留转发流的原始长度。二进制、无法解码和截断内容不能当作完整文本重放。HAR 导入上限为 32 MiB、10 万条，导出按条目累计约 30 MiB 限制。历史快照暂无按磁盘容量自动清理功能。

## 排查与恢复

应用数据目录由 Tauri 的 `app_local_data_dir()` 确定。当前 Windows 默认路径是 `%LOCALAPPDATA%\dev.flowlens.desktop\`。

| 现象 | 先查什么 | 处理方式 |
| --- | --- | --- |
| 没有请求 | 来源是否已启动、是否暂停、设备和域名筛选、客户端是否走代理 | 先重置筛选。手动模式只启动监听，客户端仍需配置代理 |
| 只见 CONNECT | 是否已将目标主机加入本次解析列表，客户端是否信任证书 | 仅在获授权测试环境中手动信任导出的证书，再新建连接。应用拒绝信任时检查自有调试构建配置 |
| MuMu 不显示或接入失败 | MuMu 安装信息、实例状态、ADB 连通性和反向映射 | 启动目标实例，刷新列表。检查该实例是否提供 `nc`。不要清理其他程序创建的映射 |
| Windows 或模拟器停止后仍无法联网 | 应用目录的 `restore-*.json` 与当前代理是否对应 | 保留恢复文件，启动对应实例，重新打开流镜并重试恢复。若代理已由用户改动，应保留新值。不要直接清空所有代理设置 |
| 桌面启动了旧版本 | 托盘内是否还有运行实例 | 停止来源后完全退出，再打开新版本。GNU 便携版还需检查同目录下的加载库 |

**数据保护**　`history.sqlite` 保存的会话可能含原始认证头和正文。DPAPI 保护的是 `debug-ca.dpapi` 中的 CA 材料，不能据此认为历史库也已加密。不要将上述文件、代理快照、真实 HAR、业务日志或私钥提交到仓库。分享前检查实际导出内容。调试结束后从测试设备移除不再使用的 CA 信任。

## 下一项任务

**建议先做 v0.1.1 的设备异常恢复。** 用户最容易遇到的故障是模拟器重启后代理地址仍指向旧通道，工作台却显示已接入。

1. 在 [devices.rs](../src-tauri/src/devices.rs) 为来源区分连接中、已就绪、已断开和待恢复。使用实例编号查找最新 ADB 地址，分别核对监听、反向映射和代理归属。
2. 在 [main.rs](../src-tauri/src/main.rs) 的 `state` 返回各来源的状态、最后检查时间与可读失败原因。耗时探测在后台执行，状态读取只返回最近一次结果。
3. 在 [App.tsx](../src/App.tsx) 的设备面板显示掉线原因、重新接入和重试恢复入口。用户主动更换代理后，重新接入必须再次确认。
4. 完成标准为单实例断开不影响另一实例，网络中断不会继续标成正常，恢复操作重复执行不会覆盖用户新设置。离线实例保留待恢复提示，重新上线后能够完成恢复。

## 建议迭代顺序

以下版本号用于拆分工作，尚未承诺发布日期。每个版本都以可观察的用户结果作为完成条件。

| 建议版本 | 主要工作 | 交付条件 |
| --- | --- | --- |
| **v0.1.1 · 稳定性** | 设备异常恢复、真实双开与手机接入确认、证书状态提示、端口冲突提示、发布版本号统一 | 两台设备访问同一地址时可准确区分。退出、崩溃重启和离线恢复均有明确结果。用户能区分代理连通与目标应用 HTTPS 可读 |
| **v0.2 · 日常排查** | 设备别名、按来源暂停、多局域网来源、保存筛选、并排比较两条请求、显示 JSON 字段差异 | 选择两个环境的同一接口，可区分新增、删除、值变化与类型变化。暂停单一来源时其他来源继续入库 |
| **v0.3 · 规则与模拟** | 将单条业务判定扩展为有顺序的规则集，再引入受控测试域名的响应模拟、断点及改写 | 规则可预览命中范围、启停和回滚。清楚区分原始内容和修改结果。断点具备超时处置，不会永久阻塞请求 |
| **v0.4 · 长连接与容量** | 分阶段支持 SSE、WebSocket 消息视图，增加大响应按需落盘、历史容量上限、保留期限和流量统计 | 长连接不必等到关闭才有记录。大文件可定位，超过容量时有明确提示，手动保存的快照不会被静默删除 |
| **v1.0 · 发布准备** | 确认 Windows 10/11 支持矩阵、签名与升级策略、数据迁移、卸载说明、隐私默认值及性能基线 | 在干净环境可安装、升级和卸载。升级保留可读历史，退出后代理恢复。性能报告同时覆盖 Rust 与 WebView2 子进程 |

**性能取舍**　优先跟踪空闲、持续抓包、10 万条历史和打开大响应四种场景。把 CPU、私有工作集、总工作集、磁盘增量与界面交互延迟分别记录。此前讨论的空闲约 100 MB、正常抓包约 200 MB 是优化目标，尚未成为可承诺的整机占用指标。
