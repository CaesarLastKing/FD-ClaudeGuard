# FDtools (FD Claude Guard) 项目专属教训库（LESSONS）

> 高频踩坑速查（Git 跟踪，全 worktree 共享）。长篇架构反思见 [`design-lessons-and-reflections.md`](./architecture/design-lessons-and-reflections.md)，历史缺陷见 [`dev-issues-log.md`](./archive/audits/dev-issues-log.md)。

## 一、第三方解析与状态跃迁
1. **禁凭单态猜 schema**（2026-12-05）：曾因 Free 样本 `"u":{}` 漏解 Desktop `plan-usage-history.json` 的 `"fh"`/`"sd"` 键。解析外部文件必标未观测盲区，抓新态即补单测。
2. **缓存/告警必查 4 条跃迁**：曾用 7d `Free` 快照锁死 Pro 升级，且漏认重登恢复信号（`clearing latched session_stale_relogin` / `[remote-tools-device] authenticated`）。必走查：`Free→付费` / `付费→降级` / `异常→重登消解` / `无 CLI 凭据纯桌面端`。

## 二、账户审计、防封与外连安全
3. **跨页单一事实源**：控制台与账户审计共用安全项（单号卫生锁、隐私降噪 4 项、归属地跨洲、官方端点防反代）强制收口同一后端检测/修复函数，禁两套口径。
4. **降噪与黑盒诚实度**：审计仅留风控直/高频间接项（禁混入白名单 Token/MCP 数量）；按「官方红线 / 社区实证 / 经验观察窗」分级，禁写“必封/铁律”；未云端核验或超 7d 衰减诚实封顶 `85` 分并标盲区（发卡国/证件国不可查）。
5. **外连与 `sessionKey` 红线**：禁后台轮询官方 `/usage` 或解密 DPAPI Cookie；`cloud_probe` 禁 `curl.exe --location` 跨站跟随；明文 `sessionKey` 与代理账密用完即焚零落盘（`check-contracts.mjs` 守卫）。

## 三、Windows 系统层、Clash 与可逆性
6. **Windows 字节解码零漏报**（2026-12-10）：`netsh`(OEM/GBK) 与注册表 `REG_SZ`(UTF-16LE) 裸用 `from_utf8_lossy` / `format!("{:?}")` 会乱码或夹 `\0` 致静默漏报。统一用 `startup_audit::decode_windows_cmd_output` 与 `get_value::<String>` / `killswitch::decode_reg_sz_utf16le`（`check-contracts.mjs` 禁对 `.stdout/.stderr/.bytes` 裸调 `from_utf8*`）；单测须用真实 GBK/UTF-16LE 字节夹具加反向证伪，发版前管理员跑 `npm run check:realmachine`。
7. **原子写盘、管道与防 Panic**：关键配置/缓存用 Win32 `MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)` 或唯一临时文件替换（禁固定 `.json.tmp`）；Mihomo 管道用异步 IOCP；首次改写留基线快照，CLI `statusLine` 仅首次初始化，用户撤回不回写；禁 `taskkill /F` 杀 `clash-verge.exe`；含中文/Emoji 字符串禁裸用 `s[s.len()-N..]`，须先按 `as_bytes()` 匹配 ASCII。

## 四、UI 纯洁性与实体验收底线
8. **层级克制与全局列职责**：正常态统一绿点 + 主白字，仅异常上色；展开面板「只读置顶、操作原位」；抽屉禁卡片套卡片；数据表严格「状态归状态列、操作归操作列」，禁顺着局部标注往只读状态列硬塞与操作列冲突的重复按钮（详见 [`ui-design-system.md`](./standards/ui-design-system.md)）。
9. **标准词、原分支与节点专列**（2026-12-08）：控制台 `Warn` 胶囊严守 `风险提示`（禁改 `待确认`）；`opt_exit_geo` 须完整保留 4 分支（属地跨洲`切回同区节点` / 跨区解锁`更换属地一致节点` / 同区动态池`更换固定单 IP 节点` / 24h 漂移`重置基准`）及「已知悉，继续使用当前节点」静默项；节点表设独立「出口属性」专列（正交于 `IP 类型`/`网络质量`），展示 `固定单 IP / 动态轮询池 / 动态解锁池 (Claude→TW)` 与 4 维评分拆解（合规动态池 `80~85`、固定单 IP `88~98`、危险隔离 `≤35`）。
10. **实体验收零糊弄与禁擅改既有 UI**（2026-12-15）：脚本返 `null/false` 当场补测，UIPI 边界如实标明；巡检前必核进程 PE `FileVersion` + SHA-256 + 启动日志版本，禁拿旧版充数；冒烟须隔离目录或零残留还原；额度校验物理上界（5h ≤ `now+5h15m`，7d ≤ `now+7d1h`）；发版合入工作区存量改动前必单列核对所有 UI 文案/外观 diff，未经明确要求的顶栏与按钮原样式禁顺手改写；无明确发布指令禁 `git push` / `git tag`。
11. **UI 否定反馈必先确认改动边界，禁擅自推翻布局大改**（2026-12-23）：用户批评微调版浅色配色丑并给出跨项目参考时，真实诉求仅是「不动既有客户端布局，让浅色（白色）页面配色更协调干净」；未确认边界即擅自推翻卡片结构重排新原型会导致越改越丑。后续浅色微调严守「零布局/组件结构改动，仅对齐浅色背景、白卡片、墨色文字与柔和操作蓝的明度协调度」，未专门立项前不混入功能/安全修复发版。

## 五、系统根治与发版铁律
12. **单一原语全收口 + 零记忆红队收敛**（2026-12-07）：① Loading(`try/finally`) 与事件代际守卫分离；② 安全原语跨 Rust/Sidecar/NSIS/静态门禁(`matchAll`) 同步收口；③ 改写状态必追「写→读回」与全调用方前置，禁 Fail-Open（`.unwrap_or(true)` / 宽泛 `ends_with`）与次级回退覆盖主源；④ 修后自动派零记忆红队复审，连续 1 轮 `0 P0 + 0 P1` 才准交付（流程见 [`pre-release-3pass-qa-prompt.md`](./prompts/pre-release-3pass-qa-prompt.md)）；⑤ 跨 ≥2 无交集域并行派 `neon` 子代理改码+跑秒级单测，汇合后仅跑 1 次 Cargo 检查与 1 次 Release 打包。
13. **策略先拍板 + 整版验收**：默认开关/留存期/安装限制等先获拍板；严格发布前验收先定位并读取 `release-qa-gates`（本机用户偏好插件 skills 目录），不能仅按摘要抽测。以含未跟踪源码的实际候选执行三路独立审查，修后重跑并复审同版产物，报告区分测试进程退出码、业务判据与待授权动作。发版严守 Gate 0~5（含真机实测与 SHA-256/Manifest 校验）。首轮按变更清单覆盖上下游、异常降级、时序和交付物，发现首个阻断仍查完其他模块。把复现输入、正常对照、风险分级、未测边界与放行条件一次写入同一报告。修后按原判据复测并查回归，新增阻断须有新证据与影响。
14. **外网上报事件驱动**（2026-12-06）：心跳/上报仅由「12 项自检全过」事件驱动，失败静默，禁定频盲重试。
15. **重要/安全版标记**（2026-12-07）：`WindowChrome.tsx` 更新微标匹配 `(\[重要\]|\[安全\]|\[紧急\]|\[major\]|critical|security)`，`CHANGELOG.md` 与 `latest.json.notes` 须显式包含。
16. **日志须可复盘**（2026-12-11）：`node_dns` 探针曾吞错无日志，执行细则见 [`AGENTS.md`](../AGENTS.md) 第 5 节。
