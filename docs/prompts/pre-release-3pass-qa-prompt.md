# FD Claude Guard 全自动「红队收敛 → 6 道硬门禁 → 打包 → 真机验收」标准流程

> **适用场景**：新开干净会话，一键触发**无人值守全自动收敛闭环**——直到全新零记忆红队终审实证 **`0 P0 + 0 P1`**、全量门禁 0 警告、本地打包完成且零干涉真机验收全绿才停止交付。  
> **核心铁律**：**绝不修完一轮就停下来汇报，绝不拿“修前报告”背书“修后代码”，绝不靠用户当人肉监工。**

---

## 一、全自动闭环流程图

```text
[阶段 0：对齐基线]
  读取 AGENTS.md / docs/LESSONS.md / release-qa-gates SKILL.md / git log
        │
        ▼
[阶段 1：全新零记忆多路红队审查]  ◄─────────────────────────────────────────┐
  派 2~3 路全新零记忆子代理，按 3 遍视角审查当前 HEAD + 真实生成产物（含 installer.nsi）：  │
   · Pass 1：本次增量改动（Rust / NSIS / 前端 / Worker / CI / 脚本）              │
   · Pass 2：现有核心链路回归（预检/修复/撤回/熔断/审计/额度/HUD/状态机）           │
   · Pass 3：跨端交叉耦合（IPC 契约、规则归一化对称性、真实编译产物展开）            │
        │                                                                 │
        ▼                                                                 │
  主会话逐条亲自源码核实（子代理零信任）                                       │
        │                                                                 │
        ├── 检出 ≥1 项实锤 P0 或 P1 ──► [阶段 2：系统性根治，禁点状补丁]         │
        │                                 · 抽单一原语 + 查全链路上下游           │
        │                                 · 补负例回归单测 + 升静态契约门禁       │
        │                                 · 过 4 条防手滑前检（git diff / 负例证伪 │
        │                                   / 读真实 installer.nsi）             │
        │                                 · 跑通全量 0 警告自动化门禁             │
        │                                 · 提交并同步 main ──────────────────────┘
        │                                 （严禁中途停下问用户；仅连续 3 轮无进展熔断
        │                                   或需产品策略拍板时才暂停）
        ▼
  实锤 0 P0 且 0 P1（真 GO）
        │
        ▼
[阶段 3：Gate 5 升版打包 + 产物校验 + 零干涉真机验收]
  1. 查产物目录最高包版本，若已存在则先递增版本号并同步 7 处版本真源 + CHANGELOG
  2. 重建非 UAC fd-quota-bridge sidecar，打包本地 NSIS 安装包
  3. 产物安全清单：SHA-256、主程序 requireAdministrator=True / Sidecar=False、
     真实 installer.nsi 钩子展开核对、dist/ 零密钥泄露、extract-release-notes 正负例
  4. 零干涉宿主真机验收：全量只读探针 / 激活订阅链 / Mihomo 连接 / NTFS Junction /
     MSIX 识别 / 真实日志归因 / Sidecar 引号透传（严禁硬杀 clash-verge 或篡改宿主网络）
  5. 若打包/真机阶段再发现任何 P0/P1 → 回到阶段 1 继续闭环；全绿则一次性交付报告
     并等待用户明确授权后再执行 git push / git tag / wrangler deploy
```

---

## 二、新开会话一键启动提示词（直接复制发送）

```markdown
请以「全自动收敛闭环」模式对 FD Claude Guard 执行发版前严格审查、修复、打包与真机验收，严格遵守以下执行纪律：

1. **先读规范**：先读取 `AGENTS.md`、`docs/LESSONS.md` 与 `release-qa-gates` skill，明确仓库边界、不干涉本机运行态红线与 6 道硬门禁（Gate 0 ~ Gate 5）。
2. **绝不中途停下来**：
   - 自动派出全新零记忆红队子代理审查当前 `main` HEAD 的全部近期改动、现有核心功能、跨端耦合以及真实编译产物（特别是 `src-tauri/target/release/nsis/x64/installer.nsi` 展开 `hooks.nsh` 后的每一行变量/寄存器/路径与升级逻辑、`scripts/check-contracts.mjs` 词法扫描、Rust 核心、前端状态机、Worker 与 CI）。
   - 主会话必须亲自核实每一条子代理发现（零信任）。
   - **只要存在 ≥1 项实锤 P0 或 P1，严禁停下来汇报我！** 立即按「单一原语 + 全链路语义闭环 + 补负例单测 + 升静态门禁」原地修完，执行 4 条防手滑前检（`git diff` 核锚点、负例证伪守卫、核对真实 `installer.nsi`、跑通全量 0 警告门禁），提交同步 `main` 后**再派新一轮全新零记忆红队子代理复审**。
   - **持续循环，直到连续 1 轮全新零记忆终审实证 `0 P0 + 0 P1`（真 GO）**（若连续 3 轮修不动触发熔断，或遇必须我拍板的产品取舍时才允许暂停）。
3. **全量 Gate 1 零警告门禁**：
   - `cargo test --manifest-path src-tauri/Cargo.toml` & `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`
   - `cargo test --manifest-path src-tauri/quota-bridge/Cargo.toml` & `cargo clippy --manifest-path src-tauri/quota-bridge/Cargo.toml --all-targets -- -D warnings`
   - `npm run build` & `npm test`
   - `node --test tests/dashboard-auto-sync/*.test.mjs`
   - `npm run check:contracts` & `npm run check:docs` & `node --check diag-worker/src/index.js`
4. **打包与真机验收（Gate 5 + 零干涉真机实测）**：
   - 检查 `src-tauri/target/release/bundle/nsis/` 已有最高版本号：若本轮相对已有同版本包有新代码提交，先递增版本号并同步全部 7 处版本真源与 `CHANGELOG.md`；若 `0 P0 / 0 P1` 零新增代码改动且目标包已为最新提交产物，直接校验包体。
   - 重建 `fd-quota-bridge` release sidecar 并构建 NSIS 安装包，核验 SHA-256、`requireAdministrator` 隔离、真实 `installer.nsi` 展开、`dist/` 零密钥泄露。
   - 运行全部零干涉宿主安全真机验收测试（绝不硬杀 `clash-verge.exe`，绝不擅自改写我本机正在运行的 Clash/防火墙/系统配置）。
   - 若打包或真机阶段发现任何新问题，继续自动修复并重走零记忆复审闭环，不要停下来。
5. **最终交付**：仅当全新零记忆终审实证 `0 P0 + 0 P1` 且 Gate 0–5 全绿时，一次性输出简洁验收报告（收敛轮次、修复摘要、Gate 0–5 实证表、安装包路径与 SHA-256）。**严禁擅自执行 `git push`、`git tag` 或 `wrangler deploy`**，等我验包确认后授权。
```
