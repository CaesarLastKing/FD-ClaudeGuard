# 活跃需求与功能待办表（Feature Backlog · 仅保留未完成）

> **更新日期**：2026-12-06（`v0.4.1 ~ v0.4.29` 既有规划需求已全部关闭，详见 `CHANGELOG.md`）  
> **当前主线基线**：`v0.4.29`  
> **规则**：本表**只记录未完成/进行中的新功能、产品重构、体验优化、技术调研与生态规划**（Bug 请走 [bug-tracker.md](./bug-tracker.md)）。

| 编号 | 分类 | 优先级 | 状态 | 需求事项 | 核心范围与目标 | 方案文档 / 待决项 |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `F-17` | **安全与生态** | **P3** | `暂缓保留` | **开源版本广告位设计与落地** | 在不破坏 UI v3.0 极简审美前提下规划轻量广告位/赞助位（本轮明确排除，待核心版本稳定后评估） | 阻塞于 [Q9](./decisions-open.md) · RFC 见 [04](../plans/04-phase4-exploratory-and-ecosystem-rfcs.md) |
| `F-19` | **发版与签名** | **P3** | `远期规划` | **Windows Authenticode 代码签名证书接入** | 消除 Windows SmartScreen 安装拦截蓝窗（本轮明确排除，需外部证书/云 HSM 成本） | RFC 见 [04](../plans/04-phase4-exploratory-and-ecosystem-rfcs.md) |
| `ND-09 / ND-10` | **节点防线** | **P3** | `暂缓观察` | **独立安全浏览器 Profile / 规则库云端热更新** | 当前收益成本比或外连最小化透明原则不匹配，保持观察 | RFC 见 [04](../plans/04-phase4-exploratory-and-ecosystem-rfcs.md) |
