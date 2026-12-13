# FD Claude 安全启动器 · 验收手册与发版签收表

> `FD-STD-003` · 所属：[SOP (`G3`–`G6`)](./engineering-lifecycle-sop.md) · 关联：[测试规范](./testing-standard.md) · [UI 门禁](./ui-design-system.md)
> **铁律**：关卡 A（浏览器预览）绝不可替代关卡 B–D（真机 EXE）！须按 **`A → B → C → D`** 全勾并留证（截图/耗时/内存/状态码）方可发版。

## 1. 关卡 A · Web 1:1 视觉与交互（G3）

> 前置：`npm run build` → `npx vite preview --port 4173 --strictPort`；视口 `1120×710` / `1440×900` / `420×340`（HUD）实拍 1:1 特写审图，完毕关 preview。

| 项 | 核验动作与通过标准 | 防复发 | 勾 |
| :-: | :--- | :-: | :-: |
| A-01 | 顶栏图标 + `FD Claude 安全启动器` + `Fuck Dario！！！`；右纯图标（耳机/悬浮窗/铃铛/主题）`32×28px`、无字、无压线点、1px 竖线对称 | `ISS-031` | [ ] |
| A-02 | 主控制台 11 必须 + 6 建议清晰；一屏唯一蓝主 CTA（建议项右侧白次主按钮）；零内部批注 | `ISS-036` | [ ] |
| A-03 | 全弹窗/抽屉 1:1 审图：激活弹窗（**Footer 左空无 QQ**）、售后弹窗（QQ `2568515327`+复制）、同区/跨洲切节点、单号二选一、安全退出、8 大安全守则抽屉 | `ISS-009`/`025` | [ ] |
| A-04 | 极值数据（`≥ 12` 备份/长节点名/长日志）：维护页上卡不挤、列表流畅滚；节点表零折行、`0ms` 气泡不超视口 | `ISS-017`/`037` | [ ] |
| A-05 | 日志/节点顶 4 卡 `18px` 主数 + `12px` 轻单位；日志卡点击筛选有效；遥测面板可展开看脱敏详情 | `ISS-022` | [ ] |
| A-06 | `[data-theme="light"]` 查控制台、未激活毛玻璃斜纹马赛克、节点表、弹窗、悬浮窗对比度与阴影 | UI 规范 | [ ] |
| A-07 | HUD 固定↔贴边↔恢复 `Δx,Δy ≤ 1px`；收起右缘 `300/150/50/28px` 0 误触，`≤ 20px` 耳标滑出；Kill-Hold `盯防 Xs` 无裁切 | `ISS-010`/`016` | [ ] |
| A-08 | 全程 `console.error === 0` 且 `pageerror === 0` | `G3` | [ ] |

## 2. 关卡 B · Windows 真机运行态与扰动（G4）

> 前置：真实 Win11 + Clash Verge Rev + Claude 环境运行已安装 Release EXE（`fd-claude-guard.exe`）。

| 项 | 核验动作与通过标准 | 防复发 | 勾 |
| :-: | :--- | :-: | :-: |
| B-00 | **管理员发版必跑**：管理员 PS 跑 `npm run check:realmachine`（`--ignored --exact`）：6 项全 `passed`，含 `live_firewall_rule_detect_and_cleanup_e2e`（建 `FDClaudeGuard_KillSwitch_*` → `has_active_guard_firewall_rules()` `true` → 删后 `false` 零残留） | 解码/防火墙 | [ ] |
| B-01 | 4 处图标一致：桌面快捷方式&任务栏、托盘、主窗左上、HUD 左侧均为最新图标（非蓝箭头） | `ISS-031` | [ ] |
| B-02 | `设置→辅助功能→文本大小` **130%**（及 DPI `125%/150%`）：HUD 右 5 钮与底 3 微卡/行动栏零裁切、双击顶栏展开/收起 | `ISS-018`/`028` | [ ] |
| B-03 | 零闪黑窗：点重新实测、IPv6、NTP、定位、防火墙探针、强杀全程无 cmd/PS 黑窗 | `ISS-031` | [ ] |
| B-04 | 17 项诚实度：11+6 均真测证据、失败无绿字；手动关一项（如定位/隐私）后点击修复变绿 | `ISS-009`/`035`/`036` | [ ] |
| B-05 | 失败禁假成功：停 Clash / 阻自动开 TUN 后点修复，拉起引导并提示手动完成，**禁绿吐司** | `ISS-039` | [ ] |
| B-06 | 外部 2s 哨兵：外部关/开 TUN 或切 `Claude-Fixed` 偏节点，**2~4s 内**自动刷新，切偏标黄且「一键切回原锁定节点」变绿 | `ISS-039`/`040` | [ ] |
| B-07 | 节点真测：刷新全量测完、**0 假绿标、0 永久待测**；Claude+AGY 及纯净度/延迟/断连/稳定性全显 | `ISS-034`/`037` | [ ] |
| B-08 | 运行态/Kill-Hold/日志：启 Claude 主 CTA 变「安全退出 Claude（N 进程运行中）」；点退出进蓝态 `盯防 45s`，强拉被 250ms 拦并 `+15s`；写封号日志自动告警 | `ISS-020`/`021`/`023` | [ ] |
| B-09 | 单实例：后台运行时再双击图标唤已有主窗，任务管理器仅 **1 个** `fd-claude-guard.exe` | `ISS-029` | [ ] |
| B-10 | 内存与极速退出：`--autostart` 常驻 `< 50MB`；托盘退出 **0ms 隐窗/托盘、`< 1s` 进程归零无僵尸无防火墙自锁** | `ISS-008`/`029` | [ ] |
| B-11 | 日志与脱敏包：`%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-YYYYMMDD.jsonl` 无乱码；导出 ZIP 抽查 `manifest.json`/`ai-review-prompt.md`/7 天 JSONL 无明文邮箱/Token/完整公网 IP | `ISS-007`/`015` | [ ] |

## 3. 关卡 C · 商业授权与云端真码（G4/G5）

> L3 反明文脚本与 L5 云端 6 步命令见 [测试规范](./testing-standard.md)。

| 项 | 核验动作与通过标准 | 防复发 | 勾 |
| :-: | :--- | :-: | :-: |
| C-01 | 清 `vault.dat` 启商业版：仅公开 3 免费项，隐藏项前后端隐真标题/图标/状态/数据；右纯毛玻璃马赛克无导出链；4 副页门禁锁且侧栏隐红点 | `ISS-033` | [ ] |
| C-02 | 输错码/已用码提交：红色报错框**持续停留**不闪没，运行日志同步记因 | `ISS-027` | [ ] |
| C-03 | 有效测试码「立即核销并解锁」：`< 2s` 解锁 17 项与 4 副页，云端 D1 即变 `used` | `ISS-026`/`032` | [ ] |
| C-04 | 断网重启仍「已激活」全功能可用；换实例或同码重放被服务端 `409` 拒 | `ISS-032` | [ ] |
| C-05 | Release EXE 无 `claude-verge-override.js` 明文、无占位域名、前端无 `.map` | `ISS-025`/`026` | [ ] |

## 4. 关卡 D · NSIS 安装 / 覆盖升级 / 卸载（G5）

> **铁律**：改 `tauri.conf.json`、`hooks.nsh`、图标、依赖或发版前必真机跑完，禁仅看 `makensis` 通过。

| 项 | 核验动作与通过标准 | 防复发 | 勾 |
| :-: | :--- | :-: | :-: |
| D-01 | `FD Claude Guard_*_x64-setup.exe` 为最新图标（非蓝箭头）；向导全中文 | `ISS-038` | [ ] |
| D-02 | 进度 100% 自动跳「安装完成」页（无需多点 `Next`），完成后可直启 | `ISS-038` | [ ] |
| D-03 | **覆盖升级保凭证（极高危）**：已激活运行中双击安装包覆盖升级，自动停旧进程，升级后 `%LOCALAPPDATA%\FDClaudeGuard\vault.dat` 与 `inst.id` 完好保持「已激活」 | `ISS-030` | [ ] |
| D-04 | 经 `设置→应用→已安装的应用→FD Claude 安全启动器→卸载`：① 弹销毁凭证提示；② **3 秒内顺滑完成**；③ `FDClaudeGuard_KillSwitch_*` 规则=0、`FDClaudeGuard_FirewallHelper` 任务已删、`vault.dat`/`inst.id` 销毁、无残留进程 | `ISS-030` | [ ] |

## 5. 发版验收签收单模板（G6）

发版复制到发版说明或 [`dev-issues-log.md`](../archive/audits/dev-issues-log.md) 底部归档：

```markdown
### 发版验收签收单（vX.Y.Z · YYYY-MM-DD）
- **产物**：`src-tauri/target/release/bundle/nsis/FD Claude Guard_X.Y.Z_x64-setup.exe`（___ MiB）
- **模式**：`commercial-license`（LTO=fat, strip=true, sourcemap=false, 明文扫描=False）
- **G2 自动化**：
  - Rust 商业 `cargo test --lib`：___/___（0 警）｜开源 `--no-default-features`：___/___（0 警）
  - 前端 `npm test`：___/___｜守卫 `check:contracts` + `check:docs`：通过
  - 管理员真机 `npm run check:realmachine`：___/___（含防火墙 E2E）｜节点真测：___ 节点 0 待测
- **G3 关卡 A**：✅（`console.error = 0`）｜**G4 关卡 B**：✅（130% 缩放/退出 <1s/常驻 ___ MB）
- **G4/G5 关卡 C**：✅（脱敏/报错持久/真码/离线）｜**G5 关卡 D**：✅（图标/自动跳/升级保凭证/卸载清零）
- **遗留问题**：无 / `ISS-___`｜**签收人 / 日期**：__________ / YYYY-MM-DD
```
