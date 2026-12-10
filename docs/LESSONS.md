# FDtools (FD Claude Guard) 项目专属教训库（LESSONS）

> **定位**：沉淀本项目在 Tauri + Rust + Clash Verge Rev + Claude Desktop/CLI 护航开发中的真实踩坑与架构底线（Git 跟踪，任意 worktree 可直接读取）。
> **原件保留**：完整设计反思长文见 [`design-lessons-and-reflections.md`](./architecture/design-lessons-and-reflections.md)，历史缺陷台账见 [`dev-issues-log.md`](./archive/audits/dev-issues-log.md)。

---

## 一、第三方客户端解析与状态跃迁
1. **禁止对着单态样本猜 schema**（2026-12-05）：
   - **踩坑**：曾仅凭 Free 号样本（`"u": {}`）猜测 Claude Desktop `plan-usage-history.json` 键名（`five_hour` / `5h`），漏掉真实 v2 压缩键名 `"fh"` / `"sd"`，导致纯桌面端 Pro 账号无 `sk` 时额度不更新。
   - **铁律**：解析第三方文件/日志必须标注实测样本态与未观测盲区；首次抓到新状态（如 Free→Pro、过期→重登）立即用真实字段校准解析器与单测。
2. **缓存与告警必须走查状态跃迁**：
   - **踩坑**：曾将 7 天内云端 `Free` 快照当成静态真源，同号在桌面端升级 Pro 后被旧 `Free` 缓存锁死且漏报 24h 支付敏感期；日志分析未识别后续重登恢复信号（`clearing latched session_stale_relogin` / `[remote-tools-device] authenticated`），导致历史告警持续误报。
   - **铁律**：凡涉缓存与日志告警，强制走查「`Free → 付费`（新证据戳覆盖旧快照并识别 `u:{} → fh/sd` 跃迁点亮 24h 敏窗）/ `付费 → 降级` / `异常 → 重登恢复`（自动消解旧告警）/ `纯桌面端无 CLI 凭据`」四条链路。

## 二、账户审计、防封与多端同源
3. **单一事实源（控制台与账户审计 100% 同源）**：
   - 凡在控制台与账户审计共同呈现的安全项（单号卫生锁、隐私降噪 4 项、归属地跨洲、官方端点防反代），后端强制收口到唯一共享检测与修复函数，严禁两套扫描口径。
4. **防封决策降噪与黑盒诚实度**：
   - 审计页只放直接/高频间接影响风控的指标，不把白名单 Token、MCP 数量混入制造焦虑；
   - 经验规则严禁写“必封/铁律”，按「官方红线 / 社区实证 / 经验观察窗」分级表述；未云端核验或超 7 天衰减时诚实封顶 `85` 分并标明盲区（发卡国/证件国不可查）。
5. **外连查分与 `sessionKey` 安全底线**：
   - 严禁后台定时轮询官方 `/usage` 或解密 DPAPI Cookie；`cloud_probe` 禁止 `curl.exe --location` 跟随跨站重定向，明文 `sessionKey` 与代理账密用完即焚零落盘（由 `scripts/check-contracts.mjs` 守卫）。

## 三、Windows 系统层、Clash 与可逆性
6. **Windows 文本解码（OEM/UTF-16LE 零漏报）**（2026-12-10）：
   - `netsh`（OEM/GBK）与注册表 `REG_SZ`（UTF-16LE）裸用 `from_utf8_lossy` 或 `format!("{:?}")` 会乱码/夹 `\0` 致静默漏报；单测直喂 `&str` 会绕过解码层。
   - 命令输出统一用 `startup_audit::decode_windows_cmd_output`，注册表优先 `get_value::<String>` 或 `killswitch::decode_reg_sz_utf16le`（由 `check-contracts.mjs` 禁止对 `.stdout/.stderr/.bytes` 裸调 `from_utf8*`）。
   - 解码单测必须用真实 GBK/UTF-16LE 字节夹具加反向证伪；发版前在管理员 PowerShell 实跑 `npm run check:realmachine`。
7. **原子落盘、异步管道与可逆性**：
   - 关键配置/缓存用 Win32 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 或唯一临时文件原子替换（禁固定 `.json.tmp`）；Mihomo 管道用异步 IOCP；
   - 首次改写前留基线快照，CLI `statusLine` 仅首次初始化，用户撤回后绝不回写；禁对 `clash-verge.exe` 执行 `taskkill /F`；
   - **UTF-8 切片防 Panic**：含中文/Emoji 规则后缀严禁裸用 `s[s.len() - N..]`，须对 `s.as_bytes()` 匹配 ASCII 后再切片。

## 四、UI 视觉、文案纯洁性与实体验收底线
8. **注意力与层级克制**：正常态统一绿点 + 主白字，仅异常项上色，禁止满屏彩框；展开面板「只读置顶、操作固定原位」；抽屉禁卡片套卡片。
9. **系统性属性归位、保留原状态分支与风险真实分级**（2026-12-08）：
   - **禁改标准状态词与吃分支**：控制台 `Warn` 胶囊严守现网标准词 `风险提示`（禁篡改为 `待确认`）；`opt_exit_geo` 必须完整保留属地跨洲（`切回同区节点`）、跨区解锁分流（`更换属地一致节点`）、同区动态池（`更换固定单 IP 节点`）、24h 漂移（`重置基准`）等独立文案分支，禁一刀切吞并；同时提供「已知悉，继续使用当前节点」自主静默选项；
   - **独立专列系统展示，禁乱塞或删说明暗扣分**：节点表新增「出口属性」独立专列（与 `IP 类型`、`网络质量` 正交分离），清晰展示 `固定单 IP / 动态轮询池 / 动态解锁池 (Claude→TW)` 及悬停 4 维评分拆解；合规动态池无本机泄露，得分保持 `80~85` 分合理区间（固定单 IP `88~98` 分，危险隔离 `≤35` 分）。
10. **实体验收零糊弄底线**：
    - 自动化脚本返回 `null/false` 必当场补测，UIPI 边界如实标明；
    - **运行态版本门禁**：巡检前必核进程 PE `FileVersion`、SHA-256 与启动日志版本号，未升级目标版本即停手等待，禁拿旧版进程充数；
    - **禁污染生产目录 + 额度上界**：冒烟测试须隔离目录或测后零残留还原；额度解析必校物理上界（5h ≤ `now+5h15m`，7d ≤ `now+7d1h`）并标明本地来源；
    - **禁擅自推远端发版**：无用户明确“发布/上线”指令时仅做本地门禁与打包，严禁擅自 `git push` / `git tag`。

## 五、系统性根治与全自动红队收敛铁律
11. **严禁点状补丁，强制「单一原语全执行面收口 + 写读双向闭环 + 零记忆收敛至 `0 P0 + 0 P1`」**（2026-12-07）：
    - **铁律**：① Loading 与事件代际分离（`in-flight` 仅归 `try/finally`，全量状态写入统一受事件代际守卫）；② 凡抽安全原语必须全执行面同步收口（Rust + Sidecar + NSIS 钩子 + 静态门禁全量 `matchAll`，绝不留半截）；③ 凡改状态写入/新增参数强制追溯「写→读回」与所有调用方前置条件，安全校验严禁 Fail-Open（`.unwrap_or(true)` / 宽泛 `ends_with`）与次级回退反向覆盖主源；④ 过 4 条防手滑前检，每次修复后自动派全新零记忆红队复审，有 ≥1 项 P0/P1 就静默继续修，直到连续 1 轮实证 `0 P0 + 0 P1` 才准停手交付（流程见 [`pre-release-3pass-qa-prompt.md`](./prompts/pre-release-3pass-qa-prompt.md)）；⑤ 收尾避免多套 Cargo profile 重复串行重编（`clippy`+`test` 一次跑完再起单次 Release LTO 打包，如实预估 LTO 耗时 ~2m，禁虚报“20s 马上好”）。
12. **产品策略必先拍板，发版必过全 6 道硬门禁**（2026-12-06）：
    - 涉及默认开关、留存期、安装限制等策略必须先获用户拍板；发版严格执行 `release-qa-gates` Gate 0 ~ Gate 5（含零干涉真机实测与产物 SHA-256/Manifest 校验）。
13. **外网心跳/上报事件驱动，禁短周期盲重试**（2026-12-06）：
    - 仅由「12 项自检全部通过」唯一事件驱动触发，失败即静默等下次通过，严禁固定间隔定时死循环重试。
14. **重要/安全修订版发版必带 `[重要]` 或 `[安全]` 标题标记**（2026-12-07）：
    - `WindowChrome.tsx` 顶栏 `✨ 新版本发布！！` 微标在同次版本号升级（如 `0.4.x -> 0.4.y`）时严格匹配 `notes` 中的 `(\[重要\]|\[安全\]|\[紧急\]|\[major\]|critical|security)`；凡用户要求发「重要更新」，`CHANGELOG.md` 标题与线上 `latest.json.notes` 必须显式包含 `[重要]`/`[安全]`，发版后实测线上 `latest.json` 命中正则为 `true` 才算交付完成。
