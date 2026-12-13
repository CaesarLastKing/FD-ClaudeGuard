# FD Claude 安全启动器 · 全生命周期标准流程（SOP）

> `FD-STD-000` · `v2.0`（沉淀自 `ISS-001~040`） · 适用：开发 / QA / AI
> **分册**：[协作流](./engineering-workflow.md) · [开发 G0/G1](./development-standard.md) · [测试 G2/G4/G5](./testing-standard.md) · [验收 G3–G6](./acceptance-checklist.md) · [UI 门禁](./ui-design-system.md) · [协议常量](./protocol-constants.md) · [缺陷台账](../archive/audits/dev-issues-log.md)

## 1. 七道强制门禁（G0 → G6）

流向：`G0 → G1 → G2(败回G1) → G3(瑕回G1) → G4(缺回G1) → G5(败回G1) → G6`

| 门禁 | 阶段 | 角色 | 强制动作（详规见分册） | 硬性准出标准（缺一退回） |
| :---: | :--- | :--- | :--- | :--- |
| **`G0`** | 需求防冲突 | 设计/主程 | 查 [协议常量](./protocol-constants.md) 与 [台账](../archive/audits/dev-issues-log.md)；按 [开发§1](./development-standard.md) 定边界与 8 态 | 边界清晰、零破历史 `ISS-*`、文案无歧义 |
| **`G1`** | 标准开发 | 开发(Rust/TS) | 按 [开发规范](./development-standard.md) 与 [协作§4](./engineering-workflow.md) 编码并过 G1 出口卡 | 双 Feature `cargo check`/`tsc --noEmit` 0 错 0 警；`build.rs` 占位符断言过 |
| **`G2`** | 自动化测试 | 开发/测试 | 跑 [测试规范](./testing-standard.md) L1–L3；补正向+失败态+反例回归单测 | `cargo test` 双模/`npm test` 全绿、`vite build` 0 sourcemap、明文扫描 `False` |
| **`G3`** | Web 视觉 | QA/前端 | `vite preview` 按 [UI 规范](./ui-design-system.md) 与 [关卡 A](./acceptance-checklist.md) 1:1 审图 | 深浅双主题零瑕、无折行挤压、HUD 零偏移、`console.error === 0` |
| **`G4`** | 真机与扰动 | QA/开发 | 跑 Release EXE 按 [关卡 B/C](./acceptance-checklist.md) 与 [L4](./testing-standard.md) 实测 | 17 项全真测无假绿标、130% 文本缩放零裁切、退出 `< 1s` 零残留、内存 `< 50MB` |
| **`G5`** | 安装与云端 | 发布/QA | 按 [关卡 D](./acceptance-checklist.md) 与 [L5](./testing-standard.md) 验 NSIS 与真码闭环 | 安装/覆盖升级保凭证/卸载清零 0 报错、真码与 409 重放通过、无脏 Secret |
| **`G6`** | 签收反哺 | 主程/用户 | 更新 [台账](../archive/audits/dev-issues-log.md)、填 [签收表](./acceptance-checklist.md)、反哺规范 | 签收全勾、安装包路径与校验结果归档 |

## 2. 一票否决红线（Blocker Rules）

任一触发即禁合并/发版：
1. **诚实性**：伪造绿灯（未测标 `✓`）、修复失败弹成功提示、篡改/删除用户 Claude 原日志或系统启动项。
2. **安全隐私**：日志/诊断包泄明文邮箱/Token/SessionKey/完整公网 IP；商业版 EXE 含明文脚本或指南；`.local-private/` 入 Git；未激活泄隐藏项真名或副页数据。
3. **可用性**：NSIS 卸载卡死或残留防火墙自锁；覆盖升级毁 `vault.dat`/`inst.id`；退出 `> 2s` 或双开残留；生产包指占位符 API 域名。
4. **视觉几何**：高 DPI 或 130% 文本缩放裁切关键按钮；存在 `console.error`/`pageerror`；残留开发内部批注（如“已按要求优化”“同步自文档”）。
5. **回归退化**：`ISS-001 ~ ISS-040` 任一历史问题复发。

## 3. 缺陷闭环 4 步铁律

1. **登记**：[`dev-issues-log.md`](../archive/audits/dev-issues-log.md) 追加 `ISS-XXX`（发现阶段、复现与现象、根因、修复、实测证据）。
2. **根治**：禁表面补丁（禁只隐现象不修状态机、只改前端不改后端门禁）。
3. **回归单测**：可自动化项必补 Rust/Vitest 断言（如 `ISS-006`/`019`/`027`）。
4. **反哺清单**：流程/验收盲区（如 `ISS-028`/`030`/`032`）同步补入 `docs/standards/`。

## 4. 五大盲区与 ISS-001 ~ ISS-040 门禁映射

> 5 大历史盲区：① 漏失败态与反例 ② 漏真机 EXE/OS 行为 ③ 漏安装升级卸载 ④ 漏云端真配置/外部扰动 ⑤ 漏极值与商业双态。

| 类别 | 典型案例 | 盲区 | 固化门禁 |
| :--- | :--- | :--- | :--- |
| **配置/密钥** | `ISS-026` 占位域名、`ISS-032` Secret 换行致 409 | 缺断言/真码测 | `G1` `build.rs` `assert!` + `G5` 云端真码 |
| **失败/假成功** | `ISS-009` 误绿、`ISS-027` 报错闪没、`ISS-039` 假成功 | 仅测快乐路径 | `G2` 失败单测 + `G4` 失败手测 |
| **正则误报** | `ISS-006` 误杀澳大利亚、`ISS-007` 重复脱敏、`ISS-019` PID `14292` | 缺反例集 | `G2` 反例/边界单测 |
| **Win 原生坑** | `ISS-005` 管道 `231`、`ISS-012` `tasklist`、`ISS-029` 退卡 6~11s/双开、`ISS-031` 黑窗 | 仅验 Web | `G1` Win32 红线 + `G4` 运行/退出压测 |
| **高 DPI/缩放** | `ISS-010` 底留白、`ISS-018` 高 DPI、`ISS-028` 130% 文本缩放裁切 | 漏 `TextScaleFactor` | `G1` 双因子公式 + `G4` 130% 必测 |
| **外部漂移** | `ISS-020` 封号未刷、`ISS-039`/`040` 关 TUN/切偏无感 | 仅测内点击 | `G4` `live_e2e_edge_cases_audit` |
| **NSIS 周期** | `ISS-030` 卸载卡/升级删凭证、`ISS-038` 图标/不自动跳 | 仅验编译 | `G5` 安装→覆盖升级→彻底卸载 |
| **授权隐私** | `ISS-033` 未激活泄密、`ISS-034` 未测假绿标 | 仅前端隐藏 | `G2` 双态/明文扫 + `G4` 未激活逐页审 |
| **极值视觉** | `ISS-017` 多备份挤压、`ISS-021` 缺加载/CTA、`ISS-037` 表挤 | 样本少/未特写 | `G3` 极值数据 + 全弹窗 1:1 审图 |
