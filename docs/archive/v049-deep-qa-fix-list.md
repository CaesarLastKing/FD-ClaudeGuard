# v0.4.9 深度实体验收待修复清单

- **基线版本**：`v0.4.9`（本地安装包 `FD Claude Guard_0.4.9_x64-setup.exe`）
- **验收日期**：`2026-12-01`
- **验收结论**：核心功能、严格 Tauri 2 CSP、真机 1.5h 连续运行、祈愿池单选与线上 D1 上报均 0 报错通过；本清单记录深度全路径验收中发现的 **5 项 P1 体验/交互 Bug + 4 项 P2 UI 排版/对比度细节 + 2 项工程轻瑕疵**，按优先级与修复难度排序，供下一版本（`v0.4.10` / `v0.5.0`）逐项销项。

---

## 一、P1 · 优先修复（真实体验与交互缺陷）

| 编号 | 状态 | 模块 | 问题描述与复现路径 | 难度 | 拟改文件与修复方向 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **QA-01** | `[x] 已修` | 系统设置弹窗 | **跨 Tab 切换未重置 `scrollTop`**：在「安全策略」向下滚动后切到「清理恢复」，右侧滚动容器保留原滚动位置，导致「一键网络急救」卡片顶部被吸顶页头裁切遮挡。 | 低 | `src/components/SettingsModal.tsx`、`src/components/ThinScrollArea.tsx`：切换 `tab` 时自动将右侧滚动容器 `scrollTop` 归零（按 `focusSection` 跳转时除外）。 | 在「安全策略」滚到底部再切「清理恢复」，卡片完整顶显无裁切。 |
| **QA-02** | `[x] 已修` | 系统设置 · 清理恢复 | **历史备份快照文件名列严重截断**：「备份文件」列宽仅约 `204px`，将 `claude-backup-clean-20261130-223849.zip` 截断为 `...0261130-2...`，而右侧「类型 / 创建时间 / 体积」列留有大块空白。 | 低 | `src/components/SettingsModal.tsx`：重新分配表格列宽比例（优先放宽「备份文件」列至 `minmax(280px, 1.8fr)`，收紧「类型 / 体积」固定列宽），并补齐悬停 `title` 完整路径提示。 | 常见完整备份文件名可完整阅读，无 `...0261130-2...` 残缺截断。 |
| **QA-03** | `[x] 已修` | AI 工具箱 · 功能祈愿池 | **今日自定义次数 `0/3` 耗尽后输入框未禁用/无就地提示**：次数归零后输入框仍可打满 10 字且占位提示仍写「每日 3 次」，打完后仅见「提交祈愿」按钮灰显无反馈。 | 低 | `docs/mockups/ui-v3-aitools-rf-arena-preview.html` + 重跑 `scripts/build-aitools-game.mjs`：当 `wishCustomQuotaUsed >= 3` 时将 `#hub-custom-wish-input` 设为 `disabled`，占位文案切换为「今日自定义名额已满（3/3），可直接选择上方预设项」。 | `0/3` 态下输入框置灰禁输并清晰告知原因，同时点选上方 10 个预设项仍可正常启用「提交祈愿」。 |
| **QA-04** | `[x] 已修` | AI 工具箱 · 封号骑士传 | **阵亡结算弹窗并发 Bug**：骑士阵亡弹出结算窗后，点击顶栏 `?` 聚光灯导览仍会与结算窗叠层共存且高亮空区；顶栏 `⏸ 暂停` 未禁用，点击静默无响应。 | 低 | `docs/mockups/ui-v3-aitools-rf-arena-preview.html` + `scripts/build-aitools-game.mjs`：`g.over` 或结算弹窗展示期间，禁用顶栏 `btn-pause` 与 `btn-help-guide`，且 `startFullSpotlightTour()` / `togglePause()` 入口直接早退拦截。 | 结算弹窗出现时，`?` 与 `⏸ 暂停` 处于不可点态，无弹窗叠层冲突。 |
| **QA-05** | `[x] 已修` | 桌面悬浮窗（`hud.html`） | **`high` 高额度警示态配色语义不一致**：`5h` 进度圆环与状态点已转为橙色高额度警示，但 `5h` 标签文字仍维持蓝色。 | 低 | `src/components/HudCard.tsx`：统一卡片态 `5h` 图例标签在 `>=80%` / `>=90%` 时与圆环同色（橙色警示 / 红色危急），与圆形球逻辑对齐。 | `hud.html?state=high&theme=light` 下圆环、状态点与 `5h` 文字警示色完全一致。 |

---

## 二、P2 · UI 排版与对比度打磨

| 编号 | 状态 | 模块 | 问题描述与实测现象 | 难度 | 拟改文件与修复方向 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **QA-06** | `[x] 已修` | AI 工具箱 · 功能祈愿池 | **弹窗副标题末字孤字折行**：「单选一项希望优先接入的 AI 生态服务，或在下方输入新心愿，点击「提交祈愿」生效」在第二行仅落单一个「效」字（浅/暗主题均复现）。 | 极低 | `docs/mockups/ui-v3-aitools-rf-arena-preview.html` + `scripts/build-aitools-game.mjs`：精简文案为单行清晰表达（如「单选一项 AI 生态服务或在下方输入新心愿，点「提交祈愿」生效」）。 | 弹窗默认宽度下副标题完整单行显示，无孤字折行。 |
| **QA-07** | `[x] 已修` | 控制台右栏 | **长标题截断 & KV 长值 3 行右对齐偏挤**：详情卡顶部 `h2` 截断长标题（如「开机启动项顺序风险检查…」）；「通信管道」长值 `命名管道 \\.\pipe\verge-mihomo-*` 在窄右列折成 3 行右对齐。 | 低 | `src/pages/ConsolePage.tsx`：详情卡标题允许最多 2 行自然折行（`line-clamp: 2`）；长路径/管道类 KV 值采用左对齐等宽小字或上下两行展示，消除右挤感。 | 长检测项标题可读完整，长管道值排版舒展不挤。 |
| **QA-08** | `[x] 已修` | 系统设置弹窗 | **「常规开关」描述截断 & 「版本更新」按钮 1px 微错位**：「桌面悬浮窗样式」描述截断为 `...并支持屏幕左右边缘自动...`；「版本更新」3 张卡右侧按钮组水平错位 `1~1.4px`。 | 低 | `src/components/SettingsModal.tsx`：精简「桌面悬浮窗样式」副文案防止省略截断；统一「版本更新」3 张卡内边距与右列宽度对齐。 | 常规开关描述完整无省略，版本更新 3 张卡按钮右边界 `0px` 对齐。 |
| **QA-09** | `[x] 已修` | 账户审计 / 节点流量 / 悬浮窗 | **微对比度与展开微跳动**：账户审计手风琴展开行头横向内缩 `6px`；节点流量暗色态禁用按钮「重测可用节点」对比度偏低；暗色悬浮窗底部 `2h17m / 7D` 灰字偏暗且圆形球中线微偏 `2~3px`。 | 低~中 | `src/styles/account-audit.css`、`src/styles/theme.css`、`src/components/HudCard.tsx`：消除展开态 `margin: 5px 6px` 导致的左右跳动；提升暗色禁用按钮与悬浮窗副文对比度；校准圆形球 `.orb-sep` 几何居中。 | 展开无水平位移跳动，暗色禁用态与悬浮窗图例清晰可读，圆形球视觉居中。 |

---

## 三、P3 · 顺手清理的工程轻瑕疵（不影响功能运行）

| 编号 | 状态 | 模块 | 问题描述 | 难度 | 拟改文件与修复方向 |
| --- | --- | --- | --- | --- | --- |
| **ENG-01** | `[x] 已修` | Rust 后端 | [lib.rs](file:///c:/Users/xujun/Documents/ProgramProject/FDtools/src-tauri/src/lib.rs#L3059) `submit_wishlist_vote` 中 `let mut direct_err = String::new();` 触发 `unused_assignments` 编译警告。 | 极低 | 改为 `let direct_err = match direct_res { ... };` 表达式赋值，消除编译警告。 |
| **ENG-02** | `[x] 已修` | Rust 真机测试 | [preflight/mod.rs](file:///c:/Users/xujun/Documents/ProgramProject/FDtools/src-tauri/src/preflight/mod.rs#L8343) `live_v035_bidirectional_clash_hardening_and_rollback_audit` 假定宿主机原态 `Script.js` 为旧版，当本机已升级至 `v3` 无漂移态时前置断言失败。 | 低 | 测试步骤 1A 改为先备份本机 `Script.js` 并主动写入一份 `v2` 旧样本后再断言漂移检出，测试末尾无条件还原。 |
| **ENG-03** | `[x] 已修` | AI 工具箱无障碍语义 | 音效按钮缺 `aria-pressed`；关闭状态的弹窗保留 `[role="dialog"]` 在可访问树中；大厅卡片外层 `role="button"` 嵌套了内层 `<button>`。 | 低 | 同步补齐 `aria-pressed`、关闭态 `aria-hidden="true"` 与卡片语义解耦。 |

---

## 四、关联文档
- 全局长期剩余待办总表：[remaining-backlog-ranked.md](file:///c:/Users/xujun/Documents/ProgramProject/FDtools/docs/active/remaining-backlog-ranked.md)
- 版本更新日志：[CHANGELOG.md](file:///c:/Users/xujun/Documents/ProgramProject/FDtools/CHANGELOG.md)
