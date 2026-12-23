# 待优化清单（v0.5.28 系统性收口态）

> **更新日期**：2026-12-23（`v0.5.28`）
> **当前状态**：全维度评分体系重构、4 路线上红队对抗及独立验收全部 5 项 P1 + 2 项 P2（出口证据完整性、稳定性诚实展示、缺字段 Fail-Closed、切点清退残留拦截、切点读回一致性、验签日志时序与 Worker IP 兜底脱敏）均已一次性系统根治并由 **22 维永久静态门禁** 与跨端回归测试护航。

---

## 一、待修复 P0 / P1

当前无未关闭的 P0 / P1（`0` 项）。

## 二、后续中长期纵深架构备忘（P2，不阻塞发版）

1. `win_job.rs` & `config/mod.rs`：后续可评估 `PROC_THREAD_ATTRIBUTE_JOB_LIST` 与 Win32 句柄级相对重命名消除理论微秒级窗口。
2. `scripts/check-contracts.mjs` & `lib.rs`：后续可评估将 HUD 非主窗白名单中的 `run_preflight_checks` / `get_nodes_and_quality` / `audit_account_local` 拆分为纯只读快照 IPC 命令。
3. `lib.rs` / `account_audit/mod.rs` / `preflight/mod.rs`：二期继续按职责子模块拆分后台守护循环、`build_account_audit_report_with_known` 与 `probe_exit_geo` 超长函数。
