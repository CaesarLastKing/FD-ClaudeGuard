# 活跃需求与功能待办表（Feature Backlog · 仅保留未完成）

> **更新日期**：2026-11-29（已将随 `v0.4.1 ~ v0.4.4` 正式发版的 `F-01 / F-02 / F-05 / F-07` 迁入 [archive/completed-v041-v044.md](../archive/completed-v041-v044.md)；`F-10 / F-12 / F-20` 已通过 Gate 0~5 全门禁并完成 `v0.4.5` 正式安装包构建）  
> **当前已打包基线**：`v0.4.5`（`FD Claude Guard_0.4.5_x64-setup.exe`）  
> **规则**：本表**只记录未完成/进行中的新功能、产品重构、体验优化、技术调研与生态规划**（Bug 请走 [bug-tracker.md](./bug-tracker.md)）。凡已发布关闭的需求，立即移出归档。

| 编号 | 分类 | 优先级 | 状态 | 需求事项 | 核心范围与目标 | 方案文档 / 待决项 |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `F-12` | **多账户与额度** | **P2** | `已随 v0.4.5 打包` | **Claude 5h/7D 额度三层零风控融合方案 + 双形态同心套环悬浮窗** | 零外网轮询，4 路官方本地源按同号最新时间戳择优 + 跨端活跃联判 + `20s` 轻量 `mtime` 刷新；内置独立无 UAC 桥接器 `fd-quota-bridge.exe` 解决非管理员终端 740 权限拒绝；悬浮窗定稿为「卡片 `276×132` ↔ 圆形 `106×106`」双形态（外环 `7D` 灰 + 内环 `5h` 蓝，仅显示 `5h` 额度与倒计时；Max 无 `5h` 自动切单外环 `7D` 蓝；设置弹窗二选一），已通过全量测试与 Gate 0~5 打包验收 | 详见 [SPEC-F12-safe-quota-fusion.md](../specs/SPEC-F12-safe-quota-fusion.md) |
| `F-10` | **界面精修** | **P2** | `已随 v0.4.5 打包` | **侧边栏间距、安全策略常驻、更新页按钮齐平与全站悬停/选中同色精修** | 完成左下角状态卡间距微调、Clash 未安装直达安装页、Windows 定位探针结构化解析、安全策略 12 项常驻锁定、版本更新 6 按钮 `108×31px` 齐平与全站悬停/展开背景统一为 `#f5f9ff` / `#191a21`，已通过 Gate 0~5 打包验收 | 已落盘 [Sidebar.tsx](../../src/components/Sidebar.tsx)、[SettingsModal.tsx](../../src/components/SettingsModal.tsx)、[theme.css](../../src/styles/theme.css) |
| `F-21` | **控制台与状态提示** | **P2** | `待排期（下版处理）` | **控制台「通过 12/12 后安全启动」右缘对齐与 Anthropic 官方状态异常展示位评估** | ① 控制台右上角 `通过 12/12 后安全启动` 提示略微左移，与下方检查清单卡片右边线精准对齐；② 评估原旧版悬浮窗事件流（`snapshot.hudEvents`）中的 `Anthropic 官方状态异常：部分服务降级` 等官方故障提示在新版主界面/悬浮窗的承接展示位置 | 2026-11-29 用户确认留待 `v0.4.6+` 处理，不纳入 `v0.4.5` |
| `F-04` | **熔断体系** | **P1** | `待排期` | **4 层热熔断机制专项优化（含 `guard://killswitch` 联动）** | 梳理触发精准度、防误杀边界、专用「紧急熔断中」状态卡/详情引导、与 Windows 原生通知去重防打扰、一键恢复解除闭环，以及控制台「运行中防护警示横幅」区分 `Fail` vs `Warn` 触发边界收敛 | 方案见 [02](../plans/backlog-optimization/02-phase2-p1-killswitch-and-console.md) |
| `F-03` | **控制台** | **P1** | `待确认` | **控制台检查项优先级与展示位置调整** | 调整「必须通过（12 项）」与「建议优化（7 项）」的排序策略（未通过置顶 / 已通过折叠 / 分组重排） | 阻塞于 [Q1](./decisions-open.md) · 方案见 [02](../plans/backlog-optimization/02-phase2-p1-killswitch-and-console.md) |
| `F-06` | **账户审计与宝典** | **P1** | `待确认` | **按分类完善账户审计体检项（支付/指纹/使用方式等）** | 围绕支付方式、设备指纹、使用方式等建立清晰分类体系，新增用户自判与环境审计项并重分类 | 阻塞于 [Q2](./decisions-open.md) · 方案见 [03](../plans/backlog-optimization/03-phase3-audit-system-and-playbook.md) |
| `F-09` | **账户审计与宝典** | **P2** | `待排期` | **「防封宝典」按分类体系重构注意事项** | 同步账户审计新分类维度，按分类归档重写防封宝典抽屉注意事项，便于对照查阅 | 与 `F-06` 联动 · 方案见 [03](../plans/backlog-optimization/03-phase3-audit-system-and-playbook.md) |
| `F-20` | **节点与实时流量** | **P2** | `已随 v0.4.5 打包` | **节点 → 实时连接区分「网页端 / 客户端（桌面端 / CLI）」来源** | 后端 `killswitch` 结合进程名、Windows 端口反查与 `processPath` 输出 `clientSurface/clientSurfaceLabel`（`客户端 / CLI / 网页端 / 未识别`）；前端「节点流量 → 实时连接」新增克制中性灰行内微徽标、顶部端来源实时拆解及「客户端 / 网页端」筛选胶囊，已通过全量测试与 Gate 0~5 打包验收 | 已落盘 [killswitch/mod.rs](../../src-tauri/src/killswitch/mod.rs)、[NodesTrafficPage.tsx](../../src/pages/NodesTrafficPage.tsx) |
| `F-11` | **多账户与额度** | **P2** | `部分完成` | **无/有 `sk` 刷新体验边界收口** | 在现有历史档案持久化基础上，复核无 `sk` 切换新号、实时出口联动及有 `sk` 手动重验粒度细节 | 阻塞于 [Q4](./decisions-open.md) · 方案见 [03](../plans/backlog-optimization/03-phase3-audit-system-and-playbook.md) |
| `F-15` | **安全与生态** | **P2** | `待确认` | **AI 检验工具自身安全性（开源安全审计）** | 对源码、联网、脱敏、提权边界、Clash 可逆性与构建产物做系统安全审计 | 阻塞于 [Q7](./decisions-open.md) · RFC 见 [04](../plans/backlog-optimization/04-phase4-exploratory-and-ecosystem-rfcs.md) |
| `F-08` | **账户审计与宝典** | **P2** | `暂缓归档` | **100 分制评分权重体系重构（v2）** | 修复 `LocalOnly` 虚高染绿 `85 分`、严重限制标/KYC 过期扣分过轻且无硬封顶问题 | 已有草案：[design-scoring-model-v2.md](../design-scoring-model-v2.md) |
| `F-18` | **安全与生态** | **P3** | `原型设计中` | **「AI 工具箱」首批真实功能规划与接入** | 为已预留的 `AiToolsPage.tsx` 确定并落地首批模块（工作区已出现交互原型草案 `ui-v3-aitools-rf-arena-preview.html` / `aitools-game-v2-design-plan.md`） | RFC 见 [04](../plans/backlog-optimization/04-phase4-exploratory-and-ecosystem-rfcs.md) |
| `F-17` | **安全与生态** | **P3** | `待确认` | **开源版本广告位设计与落地** | 在不破坏 UI v3.0 极简审美前提下规划轻量广告位/赞助位 | 阻塞于 [Q9](./decisions-open.md) · RFC 见 [04](../plans/backlog-optimization/04-phase4-exploratory-and-ecosystem-rfcs.md) |
| `F-19` | **发版与签名** | **P3** | `远期规划` | **Windows Authenticode 代码签名证书接入** | 消除 Windows SmartScreen 安装拦截蓝窗（原 `B-003` / `O-14`） | RFC 见 [04](../plans/backlog-optimization/04-phase4-exploratory-and-ecosystem-rfcs.md) |
