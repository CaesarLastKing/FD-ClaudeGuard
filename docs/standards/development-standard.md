# FD Claude 安全启动器 · 开发阶段标准化规范

> `FD-STD-001` · 所属：[SOP (`G0`/`G1`)](./engineering-lifecycle-sop.md) · 配套：[协作防呆](./engineering-workflow.md)
> 栈：Tauri v2 · Rust 2021 · Win32 · React 19 · TS · Tailwind v4 · HeroUI · Zustand · NSIS · Workers/D1。

## 1. 编码前准入（G0）

1. **防冲突**：查 [`dev-issues-log.md`](../archive/audits/dev-issues-log.md)，禁回退真机优化（Win32 进程树、单飞锁、高 DPI+文本缩放、NSIS `$UpdateMode`、`ISS-009` 非 `ok` 导出等）。
2. **唯一真源**：协议常量/错误码/时序/权重/脱敏 `<REDACTED:2W>` 遵循 [`protocol-constants.md`](./protocol-constants.md)（禁取整擅改）；视觉令牌与唯一蓝色主 CTA 遵循 [`ui-design-system.md`](./ui-design-system.md)。
3. **边界清晰**：按对象隔离（Clash / Windows / Claude 本机目录），单项修复禁越界误伤。
4. **8 态穷举**：编码前确认初始化/加载、空数据、正常通过、失败报错、极值多数据、未激活、已激活、深/浅双主题。

## 2. Rust 与 Windows 原生红线

> 线程隔离（`spawn_blocking`）、软链/大目录、多形态兼容与原子写见 [协作§3](./engineering-workflow.md)。

- **零子进程与无黑窗**（`ISS-012`/`031`）：
  - 250ms Kill-Hold 与 2s 进程雷达用 Win32 `CreateToolhelp32Snapshot`/`Process32FirstW`（`< 0.2ms`），禁 `tasklist.exe`/`powershell.exe`；
  - 所有外部 `Command::new(...)`（`netsh`/`taskkill`/`w32tm`/`schtasks`/`powershell` 等）必加 `.creation_flags(0x0800_0000)`（`CREATE_NO_WINDOW`）；
  - 本机命令遵循 PowerShell 5.1（`; if ($LASTEXITCODE -eq 0)` 非 `&&`）。
- **管道、并发与防抖**（`ISS-005`/`011`/`013`）：
  - `\\.\pipe\verge-mihomo-*` 内置 `ERROR_PIPE_BUSY (231)` 指数退避；单轮轻量 GET 顺序发，`GET /proxies/{name}/delay` 并发经 `tokio::sync::Semaphore` 限流（`≤ 4`）；
  - 全量体检持 `tokio::sync::Mutex` 单飞锁 `preflight_gate` + 短期 TTL 缓存（手动重测传 `force = true`）；
  - 窗口拖拽等高频写盘用 `AtomicU64` + `≥ 400ms` 异步防抖；配置统一 `.tmp` → `rename` 原子替换。
- **诚实探针、哨兵与防误报**（`ISS-006`/`019`/`020`/`034`/`039`/`040`）：
  - 未实测项/节点禁标 `✓`/`ok`；需手动完成且自动 API 失败必返 `requires_manual_step: true` 与引导，前端禁弹绿吐司；
  - 禁区正则禁单字（用 `澳门|澳門|Macau|\bMO\b` 非 `澳`，防杀「澳大利亚」）；限流带上下文（`http/status 429`/`rate_limit_error`），禁裸 `"429"` 误报 PID `14292`；
  - 外部可变态（Clash 在线、TUN、`Claude-Fixed` 节点、日志指纹、进程树）由轻量哨兵（Named Pipe `< 2ms`/文件大小+mtime/Win32 Snapshot）推 `guard://preflight-updated` 与 `guard://snapshot`；
  - 锁定节点、落地 IP 前缀、主号 `orgId` 存基线，外部切偏即预警并支持一键切回。
- **生命周期与极速退出**（`ISS-008`/`029`）：
  - 启动首步建互斥体 `Local\FDClaudeGuard_SingleInstance_v1`，已有实例则激活旧窗静默退出；
  - `--autostart` 仅建悬浮窗 `hud` 不预建主窗 WebView2，常驻 `< 50MB`；
  - 退出感知 `< 500ms`：**0ms 隐全窗与托盘**，禁主线程同步起 `powershell.exe`（`5s+`），后台轻量 `netsh` 仅在有活跃规则时清理，`250ms~500ms` 兜底硬退出。
- **高 DPI + 文本缩放**（`ISS-010`/`018`/`028`）：
  - `hud` 物理尺寸禁仅用 `window.scale_factor()`；须合读 `HKCU\Software\Microsoft\Accessibility\TextScaleFactor`（%/100）与 `window.devicePixelRatio`，取 `effective_scale = max(monitor_dpi, text_scale, dpr)` 算 `PhysicalSize`，配 `ResizeObserver` 保 `100%/125%/150% DPI` 与 `130%` 文本缩放零裁切。
- **日志与脱敏单一通道**（`ISS-007`/`015`）：
  - 按天写 `%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-YYYYMMDD.jsonl`（14 天、`10MB` 轮转、UTF-8 BOM），记探针/修复/熔断/休眠窗/Kill-Hold/IP 漂移/激活失败/前端未捕获错；
  - 唯一脱敏通道 `sanitize_sensitive_text()`，占位 `<REDACTED:2W>`；禁多正则重叠（`Bearer` 仅 `re_bearer` 不与 `re_kv` 重叠）；禁录明文 Token/邮箱/SessionKey/激活码/完整公网 IP。

## 3. React / TypeScript 前端红线

- **状态与异步**（`ISS-016`/`021`/`027`）：① `useEffect` 最小依赖，禁将 `submitting` 放重置错误依赖防报错闪没；② `?qa=1&state=danger&theme=light` 等预览 URL 参数不被异步默认拉取覆写；③ 所有 IPC 耗时按钮绑专属 `busy` + `<Loader2 className="guard-spin" />` 与进行中文案。
- **布局与文案**（`ISS-017`/`037`）：① 可变长列表页主容器 `flex: 1; minHeight: 0; overflowY: auto`，上方操作卡 `flexShrink: 0`；② 颜色统一 `src/styles/theme.css` 变量；统计卡主数 `18px` + 轻单位 `12px`；表格禁折行挤压，术语配 `0ms` 悬停提示；③ 禁「已直连」（用「管道已连接」）、禁内部批注，自动触发/卸载清理附一句说明。
- **授权双层一致**（`ISS-033`）：① 后端唯一信任边界，受控 IPC 入口必调 `licensing::require_licensed()?`；未激活态体检报告在 Rust 侧剥离非免费项真标题/图标/状态/数据/指南，DOM 与抓包零泄密；② 未激活控制台仅显免费项与锁占位，4 副页显门禁锁；激活弹窗 Footer 左空（无 QQ），售后收至顶栏耳机纯图标。

## 4. 商业封包、Secrets 与 NSIS 红线

- **Feature 隔离与断言**（`ISS-026`）：授权代码收于 `src-tauri/src/licensing/`（`#[cfg(feature = "commercial-license")]`），商业/开源双模独立编译且单测全绿；`src-tauri/build.rs` 商业版断言 `license_api_url` 含 `<`/`>`/`placeholder`/`example.invalid` 或缺 `https://` 即 `panic!`；`[profile.release]` 固定 `strip = true`、`lto = "fat"`、`codegen-units = 1`、`panic = "abort"`；`vite.config.ts` 固定 `sourcemap: false`。
- **Cloudflare Secrets**（`ISS-032`）：禁可能带 `\r\n` 的交互管道写入；用 `wrangler secret bulk` 导入无换行 JSON，`license-server/worker.js` 读 Secret 强制 `.trim()`；`.local-private/` 严禁入 Git。
- **NSIS 配置与钩子**（`ISS-030`/`038`）：`tauri.conf.json` `bundle.windows.nsis` 配 `installerIcon`（多帧 `icons/icon.ico`）、`languages: ["SimpChinese"]`、`installerHooks: "./nsis/hooks.nsh"`。`hooks.nsh` 4 红线：
  1. 禁复杂 PowerShell 嵌套转义（NSIS 不支持 `\"` 致卡死），防火墙与计划任务用 `netsh`/`schtasks`；
  2. 安装/卸载前停进程：`nsExec::ExecToLog 'taskkill /F /T /IM fd-claude-guard.exe'`；
  3. 仅 `${If} $UpdateMode <> 1`（非覆盖升级）才删 `%LOCALAPPDATA%\FDClaudeGuard\vault.dat` 与 `inst.id`；
  4. `NSIS_HOOK_POSTINSTALL` 配 `SetAutoClose true` 自动跳完成页。

## 5. G1 提交自检卡

- [ ] 核对 `dev-issues-log.md`，未回退历史真机优化？
- [ ] Windows 子进程 100% `CREATE_NO_WINDOW` 且无高频外部进程？
- [ ] 正则与状态具防误报边界（禁区、429、假成功）？
- [ ] `useEffect` 与异步按钮无报错闪没/连点/假成功？
- [ ] 双 Feature 编译过且 `build.rs` 占位符断言生效？
- [ ] 改图标/窗尺寸/NSIS 时已查 4 处图标、`TextScaleFactor` 与 `$UpdateMode <> 1`？
