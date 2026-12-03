# FD Claude Guard 剩余待办事项总表（v0.4.13 清零态）

> **更新时间**：2026-12-02  
> **当前线上发布基线**：`v0.4.13`（已推送 `origin/main` 与远端 Tag `v0.4.13`）  
> **发布前 3 遍交叉审查提示词**：[pre-release-3pass-qa-prompt.md](../prompts/pre-release-3pass-qa-prompt.md)  
> **状态总结**：除按要求保留的远期规划 **`F-17`（广告位）**、**`F-19`（代码签名证书）** 及暂缓观察项 **`ND-09 / ND-10`** 外，**全部客户端研发、UI 精修、节点纵深防线、安全审计与缺陷待办已 100% 清零并正式发布**。

---

## 一、本地工作区待收尾项

| 编号 | 优先级 | 状态 | 事项 | 说明 |
| :--- | :---: | :---: | :--- | :--- |
| **`W-01`** | **P2** | `本地未提交` | **官网与下载站 [`website/`](../../website/README.md) 纳入 Git 版本控制** | 本地已新建 Cloudflare + GitHub Releases 官网项目并更新 `.gitignore`，待确认是否 `git commit` 推送入库及部署上线 |

---

## 二、按要求暂缓 / 远期保留项（不计入常规清零范围）

| 编号 | 优先级 | 状态 | 事项 | 说明 |
| :--- | :---: | :---: | :--- | :--- |
| **`F-17`** | **P3** | `暂缓保留` | **开源版本轻量广告位 / 赞助位设计与落地** | 阻塞于 [Q9](./decisions-open.md)，待核心版本稳定分发后再评估 |
| **`F-19`** | **P3** | `远期规划` | **Windows Authenticode 代码签名证书接入** | 消除 SmartScreen 安装蓝窗；可优先评估免费开源签名（SignPath Foundation）或低成本云证书 |
| **`ND-09 / ND-10`** | **P3** | `暂缓观察` | **Mihomo 专属端口独立浏览器 Profile / 规则库云端热更新** | 详见 [node-defense-hardening-review.md](../plans/node-defense-hardening-review.md)，当前收益成本比或外连透明原则不匹配，保持观察 |

---

## 三、近期已 100% 清零发布项（`v0.4.10 ~ v0.4.13`）

| 编号 | 事项 | 落盘与发布摘要 |
| :--- | :--- | :--- |
| `R-01` | 正式打包发布与推 GitHub Tag | 已随 `v0.4.12` 与 `v0.4.13` 完成正式提交、Tag 推送与 GitHub Release 发布 |
| `v0.4.13` | 极简匿名活跃心跳 + 祈愿全有效计票 + 安全白皮书同步 | 已正式发布并同步 `SECURITY-AUDIT.md` 与契约门禁 |
| `v0.4.12` | 上线前严格人机验收收口（HUD 离线态语义、控制台 KV、发布说明） | 已正式发布，详见 [CHANGELOG.md](../../CHANGELOG.md) |
| `R-02` | Rust Clippy 警告全量清零 | 主包 + `quota-bridge` `cargo clippy --all-targets -- -D warnings` 0 警告 |
| `QA-01~09` + `ENG-01~03` | `v0.4.9` 深度验收清单 12 项 | 全部 `[x] 已修` 并归档至 [v049-deep-qa-fix-list.md](../archive/v049-deep-qa-fix-list.md) |
| `F-21` | 控制台对齐、Free 降噪、MSIX 降权与 `Claude官网异常 ↗` 条件微胶囊 | 全部落盘 [ConsolePage.tsx](../../src/pages/ConsolePage.tsx) 与后端 |
| `F-03` | 控制台检查项排序调整 | 已按产品拍板取消关闭 |
| `F-04` | 4 层热熔断后端 5 处加固 | 去抖 + 事务锁互斥、CAS 防重入、解除补广播、60s 通知去重、非管理员降级全部落盘 |
| `ND-01 ~ ND-07` | 节点纵深防线 7 项（后端 + 前端 + 3 遍审查联动加固） | 禁 QUIC + GLOBAL 漂移必检、订阅防偷换防击穿、日志断连探活、全系防火墙去重熔断、自定义域名全路径保留、动态池/IPv6 轻验伤与 UI、Win32 原生关机极速强杀全部落盘 |
| `F-06 / F-08 / F-09` | 账户审计分类重构 + 6 维 100 分硬封顶模型 + 单页白皮书防封宝典 | 支付与卡源隔离、网络与设备指纹、盲区透明标注、防封宝典平滑滚动定位全部落盘 |
| `F-11` | 无/有 `sk` 刷新与多历史档案体验收口 | 多历史档案切换/删除/重验引导全链路闭环关闭 |
| `F-15` | 开源安全审计白皮书 + CI 外连扫描 + 设置页安全透明清单 | [SECURITY-AUDIT.md](../../SECURITY-AUDIT.md) + `check-contracts.mjs` 第 10 维 + [SettingsModal.tsx](../../src/components/SettingsModal.tsx) 全部落盘 |
| `F-18` / `G-01~09` | AI 工具箱（「封号骑士传」+「功能祈愿池」）卡片比例优化、CSP 免疫、跨午夜重置与 D1 上报 | 16:10 精致卡片、0 内联脚本/事件、同源 `postMessage`、线上 D1 上报全部闭环 |
| 侧边栏节点角标 | 「节点流量」Tab 正常态绿色 `OK` + 严密异常红/橙计数 | [Sidebar.tsx](../../src/components/Sidebar.tsx) 落盘并补齐防重复计数回归单测 |
