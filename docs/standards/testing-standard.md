# FD Claude 安全启动器 · 测试阶段标准化规范

> `FD-STD-002` · 所属：[SOP (`G2`/`G4`/`G5`)](./engineering-lifecycle-sop.md) · 关联：[协议常量](./protocol-constants.md) · [验收手册](./acceptance-checklist.md)
> 原则：证明**失败清晰报错、边界零误报、扰动可自愈、打包无泄密**；L1–L5 自下而上禁跳层。

## 1. 五层测试金字塔

| 层 | 范围 | 触发时机 | 门槛 |
| :-: | :--- | :--- | :--- |
| **L1** | Rust 双模单测 | 收敛/发版（日常定向） | 商业+开源 0 败 0 警 |
| **L2** | 前端 Vitest 回归 | 收敛/发版（日常定向） | 100% 通过 |
| **L3** | 产物静态安全扫描 | 合并/打包前 | 0 `.map`/0 追踪机密/0 明文脚本 |
| **L4** | 真机探针与扰动 E2E | 涉系统/防火墙/管道/外网/外部交互 | 17 项/全节点真测/切偏/热熔断 |
| **L5** | 云端 Workers+D1 真码 | 改授权/服务端/机密或商用发版 | 6 步核销+离线+409 重放全过 |

## 2. 分层命令与强制用例

### L1 · Rust 双模单元测试
```powershell
Set-Location src-tauri
cargo test --lib
if ($LASTEXITCODE -eq 0) { cargo test --lib --no-default-features }
```
**6 类必测**：
1. **协议常量**：精确断言错误码、魔数 `0x12708F87`、`<REDACTED:2W>`、时序 `60489 / 29121 / 904543`、权重 `0.37 / 0.25 / 0.24 / 0.14`。
2. **反例防误报（强制）**：
   - 禁区放行 `🇦🇺澳大利亚|原生`、`US-LA-Static-01`；
   - 日志不误报 PID `14292`（429）、`custom3p-setup.log` 未登录 503、`ERR_NETWORK_IO_SUSPENDED`、`sessiondata.vhdx`、`chrome-native-host` 未运行；
   - 日志分层：确认封禁（`account_banned`/`len=130`）、Portal 受限（`portal.anthropic.com/verify`）、KYC/权限暂限（`len=164`/`len=156`）、带 Cookie 脱敏 403（`withheld, 182 chars`）vs `credential: none`；
   - 账号正则覆 `orgId=xxx` 及 JSON `"orgId"`/`"accountId"`；
   - 进程树不误杀普通 `chrome.exe` 下 `chrome-native-host.exe`；
   - 热熔断：`bg_claude_procs > 0` 遇 Clash 离线/关 TUN/切 `direct`/禁区必触发；`== 0` 或核验态不误触。
3. **脱敏引擎**：覆邮箱、`Bearer`、`sk-ant-*`、`sessionKey`、Win 用户名路径、公网 IPv4/IPv6 与白名单 `HH:MM:SS`/`198.18.x.x`，零泄露无二次破坏。
4. **Kill-Hold 与事务锁**：45s → 复活顺延 `+15s` → 锁期永不过期 → 释锁衔接倒计时 → 安全启动前清零。
5. **商业授权**：Ed25519 签验（篡改/换指纹/换 `inst.id` 拒）+ AES-256-GCM 错密钥败 + DPAPI `CryptProtectData/UnprotectData` 往返 + `sanitize_preflight_report` 剥离隐藏项明文。
6. **原子备份还原（含 MSIX）**：唯一时间戳、秒级降序、还原前建安全点、坏 ZIP 拒覆原目录、MSIX `LocalCache\{Roaming,Local}\Claude` 分桶闭环且兼容无 `msix/` 旧 ZIP。

### L2 · 前端 Vitest 回归（`npm test` 100% 通过）
1. **失败态**（`ISS-027`/`039`）：`ipc.activateLicense` 抛错且 `submitting` 回 `false` 后报错持久可见；`ipc.fixPreflightItem` 返 `requiresManualStep: true` 或 `success: false` 禁弹绿吐司。
2. **授权双态**（`ISS-009`/`033`）：未激活仅免费项、隐藏项零泄密、4 副页门禁、隐导出链、激活弹窗 Footer 左无 QQ；已激活显指南，凡 `status !== "ok"`（含 `fixLabel === null`）留「导出脱敏问题包给 AI 分析」，顶栏耳机弹窗显 QQ `2568515327`。
3. **运行与加载态**（`ISS-021`）：`bgClaudeProcs > 0` 主 CTA 切「安全退出 Claude（N 进程运行中）」；Kill-Hold 时侧栏与 `HudCard` 同步显蓝态 `盯防 Xs` 与解除按钮。
4. **表格与筛选**（`ISS-022`/`037`）：节点表列数/徽标/「管道已连接」（禁「已直连」）/禁用态；日志 4 卡点击筛选、模拟徽章与遥测预览开关。
5. **核心防回归**：副标题固定 `Fuck Dario！！！`、顶栏纯图标开关双向同步、同区热备 vs 跨洲判定（`JP -> US` 禁判同区）。

### L3 · 构建产物静态安全扫描（任一失败回 G1）
```powershell
npm run build
$maps = Get-ChildItem -Path dist -Recurse -Filter "*.map"
if ($maps.Count -gt 0) { throw "发现生产 sourcemap 泄露: $($maps.FullName)" }
$trackedSecrets = git ls-files .local-private
if ($trackedSecrets) { throw "严重安全错误：.local-private 已被 Git 追踪！" }
$bytes = [System.IO.File]::ReadAllBytes("src-tauri\target\release\fd-claude-guard.exe")
if ([System.Text.Encoding]::ASCII.GetString($bytes).Contains("function main(config)")) { throw "严重安全错误：Release 二进制包含明文 Script.js！" }
```

### L4 · 本机真机探针与外部扰动 E2E
> 管理员安全子集（含防火墙 E2E）另见 [验收 B-00](./acceptance-checklist.md) `npm run check:realmachine`。
```powershell
Set-Location src-tauri
cargo test --lib live_machine_preflight_audit -- --ignored --nocapture
cargo test --lib live_e2e_edge_cases_audit -- --ignored --nocapture
```
**标准**：① 11 必须 + 6 建议全真测（无 `Initializing`/假绿灯）；② 全节点「待测」为 `0`（超时标 `超时`），16 节点 `< 15s`；③ 外部切偏 2s 内预警、一键切回变绿；④ 热熔断：Claude 运行中退 Clash/切 `direct`/关 TUN，2.5s 内写防火墙并清进程归 `0`（`main.log` 无 `onQuitCleanup` 带 Cookie 403），`0` 进程不误触，解除后 `netsh` 规则归 `0`。

### L5 · 云端 Workers + D1 真码闭环
触发：改 `license-server/`、`src-tauri/src/licensing/`、`src-tauri/build.rs`、`.local-private/build-secrets.json` 或商用发版前跑 6 步：
1. `GET /api/v1/health` → `200 {"ok":true}`；
2. 伪造密钥 `POST /api/v1/activate` → `409`；
3. 测试真码核销 → `200` 返合法 `cert_b64` + `payload_key_hex`；
4. Ed25519 验签 + AES-256-GCM 解密脚本/指南 + DPAPI 落盘 `vault.dat`；
5. 离线重启（或新 `LicenseManager` 零请求）→ `is_licensed() == true`；
6. 同码重放 `/api/v1/activate` → `409` 且 D1 `status = 'used'`。

## 3. 测试纪律

1. **一缺陷一回归**：可自动化 `ISS-XXX` 必同步补 Rust/Vitest 单测并标号 `ISS-XXX`。
2. **禁跳测放宽**：禁删/注释断言或加 `skip`；需求变更先改设计文档再改断言。
3. **环境复原**：真机 E2E（含失败分支）结束必自动复原用户节点/日志/临时目录。
