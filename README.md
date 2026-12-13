# FD Claude 安全启动器（FD Claude Guard）

Windows 11 免费开源 **Claude Desktop / Claude Code CLI** 安全护航与防封启动器，基于 **Tauri v2（Rust + React 19 + TypeScript + Tailwind CSS v4 + Zustand）**。

## 核心能力
- **12 项必选门禁 + 7 项建议探针**：直连 Clash Verge Rev Mihomo 命名管道（`\\.\pipe\verge-mihomo-*`），实测端口独占、`Claude-Fixed` 策略与规则、出口 IP 纯净度、IPv6 三层防漏、TUN/Fake-IP（`198.18.0.0/15`）、封号残留、跨端单号卫生锁、官方端点防反代及 4/4 隐私降噪（`~/.claude/settings.json`），零伪造绿灯。
- **双层账户审计**：① 本地只读扫描（`~/.claude.json`、白名单 `.credentials.json`、`settings.json`、离线 `.jsonl` 节律与桌面日志 7 类 403 消歧）；② 按需一次性云端只读核验（支持粘贴 `sessionKey` / `Copy as cURL`，明文即焚零落盘，60s 冷却 + `orgId` 防串号）；配套 100 分纯函数评分、防封宝典与实时异常日志流。
- **双 AI 节点评估与隔离**：同步探测 Claude API/CF 盾与 Google Antigravity (AGY) 准入，识别州/市/时区，隔离禁区/不可用节点并支持同区主备切换。
- **4 层熔断 & 三层安全网**：异常触发 Clash `DELETE /connections` + Defender 防火墙封锁 + 强杀进程树 + 清扫 `~/.claude/telemetry/`；配套基线快照、6 项精准撤回（保留后续订阅）与一键网络急救。
- **悬浮雷达窗（`hud`）与签名更新**：独立轻量悬浮窗支持坐标记忆与开机守护；`tauri-plugin-updater` + Ed25519 验签，优先本机代理并自动回退直连升级。

## 常用命令
```powershell
npm test                                                    # 前端 Vitest 单测
npm run build                                               # TS 检查 + Vite 双入口构建
cargo test --manifest-path src-tauri/Cargo.toml --lib       # Rust 单测
cargo clippy --manifest-path src-tauri/Cargo.toml --lib     # Rust Clippy 检查
npm run tauri dev                                           # 双窗口开发模式
npm run tauri build                                         # 构建 Windows NSIS 安装包
```

## 工程文档索引
全站速查见 [`docs/INDEX.md`](./docs/INDEX.md) 与 [`docs/README.md`](./docs/README.md)：
- 规范体系：[`lifecycle-sop`](./docs/standards/engineering-lifecycle-sop.md) · [`development`](./docs/standards/development-standard.md) · [`testing`](./docs/standards/testing-standard.md) · [`acceptance`](./docs/standards/acceptance-checklist.md) · [`ui-design-system`](./docs/standards/ui-design-system.md)
- 待办与历史：[`feature-backlog`](./docs/active/feature-backlog.md) · [`completed-tasks`](./docs/archive/completed-tasks-v021-v040.md) · [`dev-issues-log`](./docs/archive/audits/dev-issues-log.md)

## 开源协议
采用 [**GPL-3.0**](./LICENSE) 协议，按现状（AS IS）提供，仅供本地合规检测与网络排障。
