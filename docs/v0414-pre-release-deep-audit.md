# FD Claude 安全启动器（v0.4.14 → v0.4.15）深度红队代码审查与实机验收报告

> **最后更新**：2026-12-02  
> **最终结论**：✅ **GO（已通过三轮红队审查、全量 P0/P1/P2 清零、4 项底层重构、Gate 1~5 门禁及宿主机真机实测，已产出可验收安装包 `FD Claude Guard_0.4.15_x64-setup.exe`）**

---

## 一、第一轮 + 第二轮 + 第三轮红队复审总表（全部实锤项 100% 清零）

### 1.1 原 11 项 P0 阻断缺陷（三轮核验均 PASS）

- [x] **P0-01** · `lib.rs` 同线程 `RwLock` 写锁内重入读锁永久自死锁 → **已根治**（改用 `sync_quota_and_logs_into_snapshot` 锁外 `spawn_blocking` 扫盘 + 短持 `snapshot.write()` 局部原地 patch + `merge_killswitch_and_log_triggers` `try_read()` 双保险）
- [x] **P0-02** · NSIS 卸载钩子 `hooks.nsh` 漏删 4 条 CLI / NativeHost 防火墙规则 → **已根治**（全部 7 条 + 历史规则已补齐，且固化为 `scripts/check-contracts.mjs` 契约门禁）
- [x] **P0-03** · `~/.claude/settings.json` 读错 `.ok()` 吞错变 `{}` 空覆写 → **已根治**（新增 Windows 共享只读 `read_text_shared_strict`，读失败直接 `Err` 中止）
- [x] **P0-04** · `open_file_folder` IPC 无受控目录白名单 / UNC / 任意 exe 拉起 → **已根治**（`is_allowed_explorer_target_in` + `canonicalize` + 拒 UNC/非目录父级 + 逗号路径安全处理 + 单测）
- [x] **P0-05** · `mihomo::fetch_configs` 未过滤 `mixed-port: 0` → **已根治**（严格过滤 `p > 0 && p <= u16::MAX`）
- [x] **P0-06** · `cloud_probe.rs` `curl.exe --location` 跨站重定向泄密 + `stdin_cfg` 未清零 → **已根治**（去 `--location` + `zeroize_string` + 只读解析 3xx `Location` 头提示）
- [x] **P0-07** · 脱敏正则 5 处缺口 + `claude-settings.json` 整文件导出 + Worker 祈愿表落明文 IP → **已根治**（收紧脱敏正则并经 `serde_json::from_str` 单测确保紧凑 JSON 语法完好、`claude-settings.json` 最小白名单提取、Worker 改 `maskIpAddress(ip)` + 14 天清理 + 心跳限流）
- [x] **P0-08** · `statusline_bridge` 与 `quota-bridge` UTF-8 字节切片 Panic → **已根治**（改 `.chars().take(8)` 并重编同步 `fd-quota-bridge` release sidecar + 2 项单测）
- [x] **P0-09** · 控制台 `https://status.anthropic.com` 外链未入白名单 → **已根治**（前后端 + 契约白名单三端同步，增精确 `ms-windows-store://pdp/?ProductId=9P6K58THS811` 与无商店精简系统自动降级 `https://claude.ai/download`）
- [x] **P0-10** · `npm run check:contracts` 红灯（`apps.microsoft.com` 未登记） → **已根治**（10 维静态契约门禁全绿）
- [x] **P0-11** · 20s `guard://quota-updated` 锁死账户审计刷新按钮 → **已根治**（新增 `patchAccountQuota` 解耦额度刷新与手动审计按钮状态）

### 1.2 第二轮红队复审抓出的 4 项回归 / 竞态 + 第三轮终审 2 处微调（全部根治）

- [x] **NEW-P0-01** · 脱敏正则在紧凑 JSON 中破坏合法 JSON 语法 / 跨盘符吞噬 → **已修复并补 `serde_json::from_str` 回归单测**（`src-tauri/src/maintenance/mod.rs`）
- [x] **NEW-P0-02** · `process/mod.rs` 传统版 `app-*\claude.exe` 与 MSIX 双压 `"main"` 互删防火墙规则 + 字典序误选 `app-0.9.14` → **已修复**（按数字版本 `Vec<u64>` 选出最高 `app-*\claude.exe`，仅传统版替换 stub）
- [x] **NEW-P1-01** · `account_audit/mod.rs` 缓存读写锁分裂导致 RMW Lost Update → **已修复**（全部写路径含 `invalidate_profile_cloud_cache` 统一收敛至单锁事务 `mutate_audit_cache_store`）
- [x] **NEW-P1-02** · `lib.rs` 锁外克隆整份 `GuardSnapshot` 覆写回退实时状态 → **已修复**（改 `sync_quota_and_logs_into_snapshot` 仅局部 patch）
- [x] **NEW-P1-03** · 产物目录已有 `0.4.14` 旧包 → **全仓 11 处版本真源递增至 `v0.4.15`**，绝不覆盖旧包
- [x] **R3-NOTE-01/02** · 第三轮终审两处非阻塞备忘：`invalidate_profile_cloud_cache` 接入 `mutate_audit_cache_store`、`cloud_probe.rs:703` 3xx 优先透出 `orgs_resp.error_message` → **已收口并复测全绿**

---

## 二、P1 缺陷修复总表（24/24 全部完成，含 4 项系统底层重构）

- [x] `P1-01` `sys_ipv6` 探针统一 `-Physical` 物理网卡口径（已真机实测通过）
- [x] `P1-02` `node_group` `global` 模式补齐 `Script.js` 漂移检测与修复
- [x] `P1-03` 传统版防火墙精准锁定最高 `app-*\claude.exe` + 版本号提取修复 + MSIX 查询排除自身
- [x] `P1-04`（底层重构）`opt_fw` 非管理员态诚实标记 `requires_manual_step = true` 并给出提权操作闭环
- [x] `P1-05`（底层重构）`mihomo/mod.rs` 命名管道升级为原生异步 IOCP `tokio::net::windows::named_pipe::ClientOptions`，彻底消除超时阻塞线程泄漏（真机实测 `0.01s` 拉取 50 条连接）
- [x] `P1-06` `rollback/mod.rs` 拆分 `orig_tun`/`orig_sysproxy`、写盘失败不清空基线、剥离 UTF-8 BOM
- [x] `P1-07` `audit_windows_startup_items` 移入 `spawn_blocking`、`audit_account_local` 扫盘移出写锁
- [x] `P1-08`（底层重构）`startup_audit/mod.rs` + `killswitch/mod.rs` 新增 Win32 `MultiByteToWideChar(CP_ACP)` 解码器 `decode_windows_cmd_output`，消除中文 Windows 下 `schtasks`/`netsh` GBK 乱码
- [x] `P1-09` `account-audit-cache.json` 单锁事务 `mutate_audit_cache_store` + 损坏保留 `.corrupt` 备份 + 失败清理 `.tmp`
- [x] `P1-10` `cloud_probe` 仅非网络错误/非 CF 弹盾的 `400/403` 判对话域受限
- [x] `P1-11` KYC 阻塞枚举 4 处统一收敛为 `disambiguate::is_kyc_blocked_status`
- [x] `P1-12` 时钟回拨 `i64 -> u64` 加 `.max(0)` 防 `u64::MAX` 溢出
- [x] `P1-13`（含底层重构）`verify_count` 加 `if cloud_verified` 守卫 + `local_scan.rs` `scan_desktop_plan_usage_for_org` 含 `org` 样本文件中旧无标签样本绝不跨号串账
- [x] `P1-14` `telemetry/mod.rs` 接入统一原子写 + `FD_TELEMETRY_API_URL` 限 `https://`/回环 + 纳入 `check-contracts.mjs`
- [x] `P1-15` `updater/mod.rs` 代理失败回退直连遇 `None` 不假报已是最新、签名失败不静默重试
- [x] `P1-16` `tauri.conf.json` 移除 `script-src 'unsafe-inline'`（全仓 0 内联脚本/事件）
- [x] `P1-17` 浅/暗双主题 `.guard-btn-flat:disabled` 彻底去突兀灰底（`background: transparent` + 柔和清晰外边框 + 摆脱 `:root` 暗色污染）；Claude 左侧芯片改为 `已就绪`/`已运行` 与右侧禁用 `✓ 已安装` 零重复
- [x] `P1-18` `HudCard` 拖拽后首次点 Pin/X 不失灵（已补单测）
- [x] `P1-19` `SettingsModal` 撤回后同步消除侧边栏「需急救」红点（已补单测）
- [x] `P1-20` 版本更新页未查/检查中不假绿报「已是最新」（已补单测）
- [x] `P1-21` 自动上传诊断日志开关 Toast 不再重复拼接（已补单测）
- [x] `P1-22` `guardStore` `setPreflightFromEvent` 复用 `refreshNodes`、回滚不覆写整快照、启停补防重入锁
- [x] `P1-23` 账户审计「全部标为已读」`await` 防假成功 + 顶部 KYC 兼容 `"approved"`
- [x] `P1-24` `ClaudeConn.acked` 前后端打通、「未收录新域」清空自动回退 `"all"`、`RiskModal` 强切显 loading、多层 `Esc` 防穿透、`config` 导航统一

---

## 三、P2 缺陷清理总表（15/15 全部清零）

- [x] `P2-01` `lib.rs` Clippy `manual_contains` 等警告归零（`cargo clippy --all-targets -- -D warnings` 0 警告）
- [x] `P2-02` 修复 `lib.rs` 拼错 `--statusline-quota-bridge` 死代码 + 防递归漏判 `fd-quota-bridge` + 链式子进程 4s 超时保护
- [x] `P2-03` `killswitch/mod.rs` IPv6 字面量不再误报未收录新域 + `build_local_port_process_map` 3 次 `ERROR_INSUFFICIENT_BUFFER` 扩容重试
- [x] `P2-04` 修复 `execute_one_click_fix_all` 中文子串失配 + `opt_ntp` 复用 `run_ps_elevated_checked`
- [x] `P2-05` `strip_js_comments_preserving_strings` 按 UTF-8 字符步进防中文乱码
- [x] `P2-06` `config/mod.rs` 统一 `atomic_write_text_safe`（Win32 `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`），统一接入 `config`/`account_audit`/`mihomo`/`telemetry`/`updater` 五大模块
- [x] `P2-07` 诊断包消除重复扫盘 + `watchdog` 遥测预览改 `.take(1200)` 限量读取
- [x] `P2-08` 拆分 `capabilities/default.json`（仅 `main`）与 `capabilities/hud.json`（仅 `hud`，剥离 `updater`/`autostart`）；`FD_TELEMETRY_API_URL` 限 `https://`/回环；Worker `/api/v1/heartbeat` 加限流
- [x] `P2-09` 收窄 `AppConfigPatch` 为 21 个合法配置字段
- [x] `P2-10` 前端 4 处 `openFileFolder` 补 `.catch()` Toast、`App.tsx` 消除冷启动双调 `getCachedAppUpdate`、`SettingsModal` 补 `loadRecoveryData` 代际号与基线失败「重试」按钮
- [x] `P2-11` 同步 `FALLBACK_PREFLIGHT.stage`、`ipc.ts` 封顶 76、`12 项必须 + 7 项建议` 文案、`canRollback` 禁用态
- [x] `P2-12` AI 工具箱 `+8` 裁切修复（浏览器实测留白 `7.99px`）、清除 `theme.css` 45 行零引用死 CSS（`.lic-input`/`.qq-card`/`.qq-num`）、`NodesTrafficPage` 72h 文案统一
- [x] `P2-13` `src/test/setup.ts` 补全局 `afterEach(cleanup)` + 新增 `src/__tests__/v0415_pre_release_hardening.test.tsx`
- [x] `P2-14` `quota-bridge` 补齐 2 项单元测试并重编 release sidecar 同步覆盖
- [x] `P2-15` 全仓 11 处版本真源统一递增至 `v0.4.15`

---

## 四、最终上线 Gate 1 ~ Gate 5 实测验收总表

| 门禁 | 实测项目 | 实测结果 |
| --- | --- | --- |
| **Gate 1 · 静态与契约** | `npm run check:contracts` | ✅ PASS（10 维门禁全绿：77 commands, 13 events, 126 CSS vars, v0.4.15, GPL-3.0） |
| **Gate 1 · TypeScript** | `npx tsc --noEmit` + `npm run build` | ✅ PASS（0 错误、0 警告，3.60s 构建完成） |
| **Gate 1 · Rust Lint** | `cargo clippy --all-targets -- -D warnings` | ✅ PASS（0 警告、0 错误） |
| **Gate 2 · 自动化单测** | `npm test` + `cargo test` + `quota-bridge` | ✅ PASS（前端 25/25 文件 122/122；Rust 180/180；quota-bridge 2/2） |
| **Gate 2 · 宿主机真机实测** | 6 项 `live_*` 真机只读/副本探针 | ✅ PASS（异步 IOCP Mihomo 管道 0.01s 拉 50 条连接；19 项体检 12/12 必须全绿、6/7 建议通过；MSIX `v6.28899.6` & AUMID 精准识别；真机日志扫描 + 多号归档闭环全绿） |
| **Gate 3 · 独立红队终审** | 第三轮独立只读红队终审官 | ✅ **GO**（零 P0、零阻塞 P1；2 处非阻塞微调已同步收口复测） |
| **Gate 4 · 浏览器双主题渲染** | `vite preview` 1280×800 暗/浅双主题目视与几何实测 | ✅ PASS（`ConsoleErrors = 0`；版本徽章 `v0.4.15`；暗/浅色 `✓ 已安装` 禁用按钮透明底配清晰柔和外边框、`width=107.99px` 严格列对齐；Claude 左侧 `已就绪` 零重复；AI 工具箱 `+8` 间距 `7.99px` 无裁切） |
| **Gate 5 · 产物安全清单** | NSIS 安装包 + 主程序 + Sidecar + 旧包保全 | ✅ PASS（`EmbeddedManifest_RequireAdministrator=True`；工作区敏感密钥文件数 `0`；`0.4.14` 历史包完整保留未覆盖） |

---

## 五、v0.4.15 最终交付产物与 SHA-256 指纹

| 产物 | 相对路径 | 体积 | SHA-256 |
| --- | --- | --- | --- |
| **最新 NSIS 安装包** | `src-tauri/target/release/bundle/nsis/FD Claude Guard_0.4.15_x64-setup.exe` | 11,192,914 B (10.67 MiB) | `5999EA0D96A0DBDBED0434E4009B1CDEC0379BEB9E600A3A086991F90C245FAB` |
| **主程序二进制** | `src-tauri/target/release/fd-claude-guard.exe` | 22,301,696 B (21.27 MiB) | `7EDA82DA9DE4FEDD78B16B5D937EFA8D867AFDB0B0945F682BF7D945F202DF5B` |
| **额度桥接 Sidecar** | `src-tauri/binaries/fd-quota-bridge-x86_64-pc-windows-msvc.exe` | 329,216 B (0.31 MiB) | `540707B401D86278A23225E27C81B0ABF911D7C934E096D2AB26505B8F0D0EBC` |
| **历史旧包（完好未覆盖）** | `src-tauri/target/release/bundle/nsis/FD Claude Guard_0.4.14_x64-setup.exe` | 11,169,716 B (10.65 MiB) | `DB1A2AFCD1DF5B538624CAF3938414A4B252F529CB0466BD1A9A6C56C217C9F3` |

> **说明**：本地未设置 `TAURI_SIGNING_PRIVATE_KEY` 环境变量，因此本次打包完整产出了可直接实机安装验收的 NSIS 安装包 `FD Claude Guard_0.4.15_x64-setup.exe`；正式公开发版的 Ed25519 在线热更新 `.sig` 与 `latest.json` 将在推送 `v0.4.15` Git Tag 后由 `.github/workflows/release.yml` 流水线使用 Secrets 私钥自动签署发布（仓库内 `tauri.conf.json` 的 `createUpdaterArtifacts: true` 配置保持完好未改动）。
