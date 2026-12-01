# FD Claude Guard 剩余待办事项总表（v0.4.10 清零态）

> **更新时间**：2026-12-01  
> **当前本地打包基线**：`v0.4.11`（[FD Claude Guard_0.4.11_x64-setup.exe](../../src-tauri/target/release/bundle/nsis/FD%20Claude%20Guard_0.4.11_x64-setup.exe)，待你确认后推送 GitHub）  
> **发布前 3 遍交叉审查提示词**：[pre-release-3pass-qa-prompt.md](../prompts/pre-release-3pass-qa-prompt.md)  
> **状态总结**：除按要求保留的远期规划 **`F-17`（广告位）** 与 **`F-19`（代码签名证书）** 外，**全部核心研发、UI 精修、节点纵深防线、安全审计与缺陷待办已 100% 清零**（10 维契约全绿 / 111 前端单测全绿 / 173 Rust 单测全绿 / Clippy 0 警告 / Gate 2 真机双向闭环全过）。

---

## 一、唯一待你拍板执行的发布动作

| 编号 | 优先级 | 状态 | 事项 | 说明 |
| :--- | :---: | :---: | :--- | :--- |
| **`R-01`** | **P0** | `待确认推 GitHub` | **真机安装 `v0.4.10` 目视复核 + 统一 `git commit` & 推 Tag 发版** | 请退出旧版进程后安装 [FD Claude Guard_0.4.10_x64-setup.exe](../../src-tauri/target/release/bundle/nsis/FD%20Claude%20Guard_0.4.10_x64-setup.exe)，并在控制台点击策略组「一键升级分流规则」将本机旧版 `Script.js` 升级至带 QUIC 防线的最新版；确认无误后告知我执行统一 commit 与推 GitHub Tag |

---

## 二、按要求暂缓 / 远期保留项（不计入本轮清零范围）

| 编号 | 优先级 | 状态 | 事项 | 说明 |
| :--- | :---: | :---: | :--- | :--- |
| **`F-17`** | **P3** | `暂缓保留` | **开源版本轻量广告位 / 赞助位设计与落地** | 待核心版本稳定分发后再评估 |
| **`F-19`** | **P3** | `远期规划` | **Windows Authenticode 代码签名证书接入** | 消除 SmartScreen 安装蓝窗，存在 OV/EV 证书或 Azure Trusted Signing 持续外部成本 |

---

## 三、本轮已 100% 清零归档项（均已随 `v0.4.10` 打包验证）

| 编号 | 事项 | 落盘验证摘要 |
| :--- | :--- | :--- |
| `R-02` | Rust Clippy 警告全量清零 | 主包 + `quota-bridge` `cargo clippy --all-targets -- -D warnings` 0 警告 |
| `QA-01~09` + `ENG-01~03` | `v0.4.9` 深度验收清单 12 项 | 全部 `[x] 已修` 并补齐 [v049_deep_qa_fixes.test.tsx](../../src/__tests__/v049_deep_qa_fixes.test.tsx) |
| `F-21` | 控制台对齐、Free 降噪、MSIX 降权与 `Claude官网异常 ↗` 条件微胶囊 | 全部落盘 [ConsolePage.tsx](../../src/pages/ConsolePage.tsx) 与后端 |
| `F-03` | 控制台检查项排序调整 | 已按产品拍板取消关闭 |
| `F-04` | 4 层热熔断后端 5 处加固 | 去抖 + 事务锁互斥、CAS 防重入、解除补广播、60s 通知去重、非管理员降级全部落盘 |
| `ND-01 ~ ND-07` | 节点纵深防线 7 项（后端 + 前端 + 3 遍审查联动加固） | 禁 QUIC + GLOBAL 漂移必检、订阅防偷换防击穿、日志断连探活、全系防火墙去重熔断、自定义域名全路径保留、动态池/IPv6 轻验伤与 UI、Win32 原生关机极速强杀全部落盘 |
| `F-06 / F-08 / F-09` | 账户审计分类重构 + 6 维 100 分硬封顶模型 + 单页白皮书防封宝典 | 支付与卡源隔离、网络与设备指纹、盲区透明标注、防封宝典平滑滚动定位全部落盘 |
| `F-11` | 无/有 `sk` 刷新与多历史档案体验收口 | 多历史档案切换/删除/重验引导全链路闭环关闭 |
| `F-15` | 开源安全审计白皮书 + CI 外连扫描 + 设置页安全透明清单 | [SECURITY-AUDIT.md](../../SECURITY-AUDIT.md) + `check-contracts.mjs` 第 10 维 + [SettingsModal.tsx](../../src/components/SettingsModal.tsx) 全部落盘 |
| `F-18` / `G-01~09` | AI 工具箱（「封号骑士传」+「功能祈愿池」）卡片比例优化、CSP 免疫、跨午夜重置与 D1 上报 | 16:10 精致卡片、0 内联脚本/事件、同源 `postMessage`、线上 D1 上报全部闭环 |
| 侧边栏节点角标 | 「节点流量」Tab 正常态绿色 `OK` + 严密异常红/橙计数 | [Sidebar.tsx](../../src/components/Sidebar.tsx) 落盘并补齐防重复计数回归单测 |
