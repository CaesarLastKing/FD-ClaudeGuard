# 封号骑士传 · 游戏优化最新进度与待办事项

> **盘点时间**：2026-11-30  
> **当前阶段**：原型 `v4` 全面升级后期 + 主角 60FPS 骨骼动作专项攻关（尚未迁入 React 生产页面）  
> **核心真源**：  
> - 主交互原型：[`ui-v3-aitools-rf-arena-preview.html`](./ui-v3-aitools-rf-arena-preview.html)（最近更新 `2026/11/30 01:27`）  
> - 骨骼动作实测台：[`hero-motion-preview.html`](./hero-motion-preview.html)（最近更新 `2026/11/30 02:12`）  
> - 上游总规划：[`game-v4-master-upgrade-plan.md`](./game-v4-master-upgrade-plan.md) / [`game-redesign-and-tips-plan.md`](./game-redesign-and-tips-plan.md)  
> - 生产接入目标：[`src/pages/AiToolsPage.tsx`](../../src/pages/AiToolsPage.tsx)（当前仍为旧占位页）

---

## 一、已完成进度汇总

| 模块 | 当前状态 | 关键成果与落盘文件 |
| :--- | :---: | :--- |
| **全 3 章核心玩法与累世规则闭环** | ✅ 已完成（原型） | 1~3 章机制、4 项互斥累世统计（存活/解封/未KYC/坟墓）、无中途放弃（暂离自动挂起）、三段式缓慢结算过渡均已落地 |
| **v4 大厅与战场整页布局重构** | ✅ 已完成（原型） | 沉浸渐隐双入口卡、顶栏三分拆分（`手记 / 封号记录 / 图鉴`）、单行战术提示条、Boss 细血条与底部单轴装备台 |
| **App 式聚光灯新手引导（Spotlight）** | ✅ 已完成（原型） | 压暗抠洞高亮局部 + 气泡指引，支持首次触发与顶栏 `?` 重看 |
| **渐进解锁图鉴（Codex）** | ✅ 已完成（原型） | 3 大页签（骑士与装备 / 影怪与塔 / 魔王触手与圣坛）、遭遇解锁微点提示、通关解锁全图鉴 |
| **海报级沉浸卷轴结算体系** | ✅ 已完成（原型） | `is-poster` 全套样式与深浅双主题适配（通关、章间、死亡、申诉圣殿） |
| **术语统一与场景/Boss 美术升级** | ✅ 已完成（原型） | 术语统一为 `FD 加护剑盾 / 龙息探测球`；落地 3 张沉浸章节背景 `bg_act1~3`、精修版 Dario 三形态 / Claude 公主 / 4 阶主角立绘 |
| **主角 60FPS 双节骨骼专项验证** | 🔄 进行中（待拍板） | 已拆分 12 件手绘 Spine 透明部件（`sprites/hero_parts/*.png`），并搭建 `hero-motion-preview.html` 对比「60FPS 双节骨骼（三段斩+连续举盾+物理披风）」vs「2×4 手绘序列帧」 |

---

## 二、当前待办事项（按优先级排序）

| 编号 | 优先级 | 状态 | 待办事项 | 具体内容与验收标准 |
| :--- | :---: | :---: | :--- | :--- |
| **G-01** | **P0** | `✅ 已完成` | **拍板主角动画方案（骨骼 vs 序列帧）** | 已定稿 **纯方案 B（4 阶手绘序列帧）**：全 4 阶纯净透明对齐精灵表（`hero_b_stage0/1/2/3_2x4.png`，无刀光/无切边/无腋下白洞）与 4 张图鉴立绘（`hero_b_codex_0~3.png`）已落盘，预览台 [`hero-motion-preview.html`](./hero-motion-preview.html) 已完成待机/举盾姿态区分 |
| **G-02** | **P0** | `✅ 已完成` | **将定稿主角方案 B 引擎合入主原型** | 已正式合入 [`ui-v3-aitools-rf-arena-preview.html`](./ui-v3-aitools-rf-arena-preview.html) 的 `drawHero`（净减 607 行旧手画代码）与图鉴 `CODEX_ITEMS`：完整支持 0~3 阶形态切换、4 相流畅跑步、3 帧挥剑、举盾顶前、待机放松呼吸、掉甲保留披风及全部光环/刀光/弹反反馈 |
| **G-03** | **P1** | `✅ 已完成` | **主原型 v4 双主题全链路挑刺自检** | 已随 `v0.4.9 / v0.4.10` 完成双主题对比度修复（含浅色右卡角标、结算态禁用顶栏冲突按钮 `QA-04`、16:10 卡片比例精修与 0 内联脚本/事件 CSP 免疫） |
| **G-04** | **P1** | `✅ 已完成` | **回归核验实机体验项与旧 Bug 闭环** | 已完成 403 处决红圈、掉盾死亡、墓碑防糊屏、祈愿池严格单选与跨午夜额度重置、同源 `postMessage` 源校验全项回归 |
| **G-05** | **P1** | `✅ 已完成` | **清理 `sprites/` 废弃与临时美术资源** | 已清理 25 个废弃素材（`hero_parts/`、旧 `knight_stage*`、`hero_arm*` 等），并将 3 张大海报转为高画质 JPG，42 张精选素材落盘 `public/aitools-game/sprites/`（总计 `5.78 MB`） |
| **G-06** | **P1** | `✅ 已完成` | **迁入 React/Tauri 生产页面（`AiToolsPage.tsx`）** | 通过 [`scripts/build-aitools-game.mjs`](../../scripts/build-aitools-game.mjs) 生成干净嵌入式 `public/aitools-game/index.html` 并无缝合入 [`src/pages/AiToolsPage.tsx`](../../src/pages/AiToolsPage.tsx)，联动主应用深/浅主题、切页自动挂起暂停 |
| **G-07** | **P2** | `✅ 已完成` | **本地持久化与祈愿池后台统计对接** | 已接入 `localStorage` 本地存档（累世统计/图鉴/引导/祈愿已选），并在 `diag-worker` 新增 `wishlist_submissions` D1 表与 `POST /api/v1/wishlist` + `GET /api/v1/admin/ticket?kind=wishlist` 接口，客户端经 Rust `submit_wishlist_vote` 自动上报设备标识、来源 IP 与提交内容 |
| **G-08** | **P2** | `✅ 已完成` | **明确大厅右侧「功能祈愿池」卡片落地形态** | 已定稿柔和暮蓝灰多服务水晶图标背景图、严格单选提交机制与线上 D1 真实投票上报（`v0.4.9` 真机 0 报错验证入库） |
| **G-09** | **P2** | `✅ 已完成` | **全流程验收并纳入下版正式发布** | 已完成前端构建、契约与双主题回归验收，并随 `v0.4.10` 按 Gate 0~5 门禁正式打包落盘 |

---

## 三、建议下一步动作

1. **先完成 `G-01`**：打开 [`hero-motion-preview.html`](./hero-motion-preview.html) 确认主角 60FPS 双节骨骼方案是否满意（或需要微调部件比例/连招手感）。
2. **随后推进 `G-02 → G-03`**：将主角骨骼正式合入主原型并做一轮双主题全链路挑刺自检，原型 100% 定稿后再一次性迁入生产代码 `AiToolsPage.tsx`（`G-06`）。
