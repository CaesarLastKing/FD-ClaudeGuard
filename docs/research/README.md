# FDtools 专题调研索引（Research）

| 编号 | 文档 | 核心主题 | 状态 |
| :-: | :--- | :--- | :---: |
| **01** | [`01-local-config-audit-and-403-disambiguation.md`](./01-local-config-audit-and-403-disambiguation.md) | 本地非侵入配置识别、7 类 403 消歧与 14 项行为风控 | Phase 1 |
| **02** | [`02-single-and-multi-account-roadmap.md`](./02-single-and-multi-account-roadmap.md) | 单/多账户演进、客群分层、Mihomo 多端口与 5 层隔离 | Phase 1→2 |
| **03** | [`03-claude-web-session-probe-findings.md`](./03-claude-web-session-probe-findings.md) | 网页 `sessionKey` 探测、多组织选主、`kyc_status`、403/封号样本 | 协议真源 |
| **04** | [`04-github-ecosystem-and-agent-benchmark.md`](./04-github-ecosystem-and-agent-benchmark.md) | 开源监控/审计与 Agent 多模型对标（`ccusage`/`Zed ACP` 等） | 外部对标 |
| **05** | [`05-2026-12-09-wake-preblock-incident-and-observability.md`](./05-2026-12-09-wake-preblock-incident-and-observability.md) | 2026-12-09 切网预阻断复盘与 v0.4.39 观测补全 | 已落地 |
| **06** | [`06-2026-12-09-startup-crash-and-preflight-concurrency.md`](./06-2026-12-09-startup-crash-and-preflight-concurrency.md) | 2026-12-09 自启 `0xc0000409` 崩溃复盘与 Preflight 并发压至 `4.18s` | 已落地 |

- **已并入主线代码**：本地只读扫描 → [`local_scan.rs`](../../src-tauri/src/account_audit/local_scan.rs)；7 维网页探测 → [`cloud_probe.rs`](../../src-tauri/src/account_audit/cloud_probe.rs)。
- **防返工纪律（01→02 零重写）**：扫描/判定函数禁硬编码 `~/.claude` 或 `%LOCALAPPDATA%\Claude`，统一收参 `ProfileContext { profile_id, cli_config_dir, claude_json_path, desktop_data_dir, bound_proxy_port, expected_geo }`；单号传默认实例，多号外层加 `ProfileManager` 复用。
