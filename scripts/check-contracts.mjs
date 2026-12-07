#!/usr/bin/env node
/**
 * FD Claude Guard 1 秒跨界静态契约防错检查脚本（替代低效高频全量单测，专杀跨端漂移与低级隐患）
 * 校验 14 大维度：
 * 1. Rust #[tauri::command] & 参数 <-> src/lib/ipc.ts invoke 1:1 对齐
 * 2. Rust app.emit(...) <-> 前端 listen(...) 双向对齐
 * 3. diag-worker/src/index.js SQL 列名 <-> diag-worker/schema.sql 表定义一致
 * 4. 全站 CSS var(--*) 变量均在 src/styles/theme.css 或组件内定义
 * 5. 版本真源多端一致 & 协议统一 GPL-3.0
 * 6. 活跃 UI/Rust 用户文案不含已废弃页面称谓，严禁死页面遗留或引用 archive/
 * 7. sk 云端核验防裸连红线（非本机回环地址禁止无代理发送 sessionKey）
 * 8. Gate 0 防错红线（非测试代码严禁对 clash-verge 执行 taskkill 强杀）
 * 9. 关键配置原子写盘（禁止固定 .json.tmp 或裸写 settings_path）与 PowerShell UTF-8 编码头
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];

function walk(dir, exts, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (["node_modules", "target", "dist", ".git"].includes(ent.name)) continue;
      walk(p, exts, out);
    } else if (exts.some((e) => ent.name.endsWith(e))) {
      out.push(p);
    }
  }
  return out;
}

const toCamel = (s) => s.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
const normPath = (p) => String(p).replace(/\\/g, "/");
const isTestTsFile = (p) => {
  const n = normPath(p);
  return n.includes("/__tests__/") || n.includes("/src/test/");
};
const rsFiles = [
  ...walk(path.join(ROOT, "src-tauri/src"), [".rs"]),
  ...(fs.existsSync(path.join(ROOT, "src-tauri/quota-bridge/src"))
    ? walk(path.join(ROOT, "src-tauri/quota-bridge/src"), [".rs"])
    : []),
];
const tsFiles = walk(path.join(ROOT, "src"), [".ts", ".tsx", ".css"]);

// 1. Command & 参数检查
const libRs = fs.readFileSync(path.join(ROOT, "src-tauri/src/lib.rs"), "utf8");
const ghMatch = libRs.match(/tauri::generate_handler!\s*\[([\s\S]*?)\]/);
const registeredCmds = ghMatch
  ? ghMatch[1]
      .split(",")
      .map((s) => s.replace(/\/\/.*$/gm, "").trim())
      .filter(Boolean)
  : [];

const cmdDefs = new Map();
const cmdRegex =
  /#\[tauri::command(?:\(([^)]*)\))?\]\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(([\s\S]*?)\)\s*(?:->|\{)/g;
for (const f of rsFiles) {
  const txt = fs.readFileSync(f, "utf8");
  let m;
  while ((m = cmdRegex.exec(txt))) {
    const renameAllSnake = /rename_all\s*=\s*"snake_case"/.test(m[1] || "");
    const params = [];
    let cur = "";
    let depth = 0;
    for (const ch of m[3]) {
      if (ch === "<" || ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ">" || ch === ")" || ch === "]" || ch === "}") depth--;
      if (ch === "," && depth === 0) {
        if (cur.trim()) params.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) params.push(cur.trim());

    const expectedKeys = [];
    const optionalKeys = new Set();
    for (const p of params) {
      const pm = p.match(/^(?:mut\s+)?([A-Za-z0-9_]+)\s*:\s*([\s\S]+)$/);
      if (!pm) continue;
      if (/^(State<|AppHandle|tauri::AppHandle|Window|WebviewWindow|tauri::)/.test(pm[2].trim())) {
        continue;
      }
      const wire = renameAllSnake ? pm[1] : toCamel(pm[1]);
      expectedKeys.push(wire);
      if (/^Option</.test(pm[2].trim())) optionalKeys.add(wire);
    }
    cmdDefs.set(m[2], { expectedKeys, optionalKeys });
  }
}

const ipcTs = fs.readFileSync(path.join(ROOT, "src/lib/ipc.ts"), "utf8");
const invRegex = /invoke(?:<[^>]*>)?\(\s*"([A-Za-z0-9_]+)"\s*(?:,\s*\{([\s\S]*?)\}\s*)?\)/g;
let im;
const invokedCmds = new Set();
while ((im = invRegex.exec(ipcTs))) {
  const cmd = im[1];
  invokedCmds.add(cmd);
  if (!registeredCmds.includes(cmd)) {
    errors.push(`[Command] ipc.ts 调用了未注册的后端命令: ${cmd}`);
    continue;
  }
  const def = cmdDefs.get(cmd);
  if (!def) continue;
  const passedKeys = (im[2] || "")
    .split(",")
    .map((x) => x.trim().match(/^([A-Za-z0-9_]+)\s*(?::|$)/)?.[1])
    .filter(Boolean);
  for (const pk of passedKeys) {
    if (!def.expectedKeys.includes(pk)) {
      errors.push(`[Command] ${cmd} 传入了后端不存在的参数键 "${pk}" (期望: ${def.expectedKeys.join(", ")})`);
    }
  }
  for (const ek of def.expectedKeys) {
    if (!def.optionalKeys.has(ek) && !passedKeys.includes(ek)) {
      errors.push(`[Command] ${cmd} 缺少必填参数键 "${ek}"`);
    }
  }
}
for (const rc of registeredCmds) {
  if (!invokedCmds.has(rc)) errors.push(`[Command] 后端注册了前端未调用的孤儿命令: ${rc}`);
}

// 2. Event 双向对齐
const emitted = new Set();
const listened = new Set();
for (const f of rsFiles) {
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/\.emit(?:_to)?\(\s*(?:[^,]+,\s*)?"(guard:\/\/[^"]+)"/g)) {
    emitted.add(m[1]);
  }
}
for (const f of tsFiles) {
  if (isTestTsFile(f)) continue;
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/listen(?:<[^>]*>)?\(\s*"(guard:\/\/[^"]+)"/g)) {
    listened.add(m[1]);
  }
}
for (const ev of emitted) {
  if (!listened.has(ev)) errors.push(`[Event] 后端发送了前端未监听的事件: ${ev}`);
}
for (const ev of listened) {
  if (!emitted.has(ev)) errors.push(`[Event] 前端监听了后端未发送的事件: ${ev}`);
}

// 3. diag-worker D1 SQL 列名 vs schema.sql
const schemaSql = fs.readFileSync(path.join(ROOT, "diag-worker/schema.sql"), "utf8");
const tableCols = new Map();
for (const tm of schemaSql.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)\s*\(([\s\S]*?)\);/gi)) {
  const cols = tm[2]
    .split("\n")
    .map((l) => l.trim().replace(/--.*$/, ""))
    .filter((l) => l && !/^(PRIMARY|UNIQUE|CHECK|FOREIGN)/i.test(l))
    .map((l) => l.split(/\s+/)[0]);
  tableCols.set(tm[1], new Set(cols));
}
const SQL_FN_KEYWORDS = new Set([
  "COUNT",
  "DISTINCT",
  "SUM",
  "AVG",
  "ROUND",
  "MIN",
  "MAX",
  "COALESCE",
  "CASE",
  "WHEN",
  "THEN",
  "ELSE",
  "END",
  "AS",
]);

function splitTopLevelSqlItems(selectClause) {
  const items = [];
  let depth = 0;
  let cur = "";
  for (const ch of selectClause) {
    if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      items.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

function extractSqlColumnRefs(expr) {
  const withoutAlias = expr.replace(/\s+AS\s+[a-z_][a-z0-9_]*\s*$/i, "").trim();
  if (/^[a-z_][a-z0-9_]*$/i.test(withoutAlias)) {
    return [withoutAlias];
  }
  const refs = [];
  for (const m of withoutAlias.matchAll(/\b([a-z_][a-z0-9_]*)\b/gi)) {
    const token = m[1];
    if (!SQL_FN_KEYWORDS.has(token.toUpperCase())) {
      refs.push(token);
    }
  }
  return refs;
}

const workerJs = fs.readFileSync(path.join(ROOT, "diag-worker/src/index.js"), "utf8");
for (const qm of workerJs.matchAll(/SELECT\s+([\s\S]+?)\s+FROM\s+([a-z_]+)/gi)) {
  const cols = tableCols.get(qm[2]);
  if (!cols) {
    errors.push(`[Worker SQL] 引用了 schema.sql 不存在的表: ${qm[2]}`);
    continue;
  }
  for (const item of splitTopLevelSqlItems(qm[1])) {
    for (const selCol of extractSqlColumnRefs(item)) {
      if (!cols.has(selCol)) {
        errors.push(`[Worker SQL] 表 ${qm[2]} 中不存在列 "${selCol}"`);
      }
    }
  }
}
// P2-7 + P1-13：补齐 Worker INSERT INTO / ON CONFLICT DO UPDATE / 独立 UPDATE 表名与列名全量校验（真正覆盖 UPSERT）
for (const im of workerJs.matchAll(
  /INSERT\s+(?:OR\s+\w+\s+)?INTO\s+([a-z_]+)\s*\(([^)]+)\)([\s\S]*?)(?:`|"|;)/gi
)) {
  const tbl = im[1];
  const cols = tableCols.get(tbl);
  if (!cols) {
    errors.push(`[Worker SQL] INSERT 引用了 schema.sql 不存在的表: ${tbl}`);
    continue;
  }
  for (const rawCol of im[2].split(",")) {
    const c = rawCol.trim();
    if (c && !cols.has(c)) {
      errors.push(`[Worker SQL] INSERT 表 ${tbl} 中不存在列 "${c}"`);
    }
  }
  // 校验同一条语句内的 ON CONFLICT(...) DO UPDATE SET 列名
  const upsertMatch = im[3].match(/ON\s+CONFLICT\s*\(([^)]+)\)\s*DO\s+UPDATE\s+SET\s+([\s\S]+?)(?:\s+WHERE\b|\s+RETURNING\b|$)/i);
  if (upsertMatch) {
    for (const conflictCol of upsertMatch[1].split(",")) {
      const cc = conflictCol.trim();
      if (cc && !cols.has(cc)) {
        errors.push(`[Worker SQL] ON CONFLICT 表 ${tbl} 中不存在列 "${cc}"`);
      }
    }
    for (const assign of splitTopLevelSqlItems(upsertMatch[2])) {
      const lhs = assign.split("=")[0]?.trim();
      if (lhs && /^[a-z_][a-z0-9_]*$/i.test(lhs) && !cols.has(lhs)) {
        errors.push(`[Worker SQL] UPSERT 表 ${tbl} 中不存在列 "${lhs}"`);
      }
    }
  }
}
for (const um of workerJs.matchAll(/\bUPDATE\s+([a-z_]+)\s+SET\s+([\s\S]+?)(?:\s+WHERE\b|\s+RETURNING\b|`|")/gi)) {
  const tbl = um[1];
  if (tbl.toUpperCase() === "SET") continue;
  const cols = tableCols.get(tbl);
  if (!cols) {
    errors.push(`[Worker SQL] UPDATE 引用了 schema.sql 不存在的表: ${tbl}`);
    continue;
  }
  for (const assign of splitTopLevelSqlItems(um[2])) {
    const lhs = assign.split("=")[0]?.trim();
    if (lhs && /^[a-z_][a-z0-9_]*$/i.test(lhs) && !cols.has(lhs)) {
      errors.push(`[Worker SQL] UPDATE 表 ${tbl} 中不存在列 "${lhs}"`);
    }
  }
}

// 4. CSS 变量完整性
const definedVars = new Set();
const usedVars = [];
for (const f of tsFiles) {
  if (isTestTsFile(f)) continue;
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/(--[A-Za-z0-9_-]+)\s*:/g)) definedVars.add(m[1]);
  for (const m of txt.matchAll(/var\(\s*(--[A-Za-z0-9_-]+)\s*(?:,|\))/g)) {
    usedVars.push({ v: m[1], file: path.relative(ROOT, f) });
  }
}
for (const u of usedVars) {
  if (!definedVars.has(u.v)) errors.push(`[CSS] ${u.file} 使用了未定义的变量 ${u.v}`);
}

// 5. 版本真源 & GPL-3.0 协议一致性
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const tauriConf = JSON.parse(fs.readFileSync(path.join(ROOT, "src-tauri/tauri.conf.json"), "utf8"));
const cargoToml = fs.readFileSync(path.join(ROOT, "src-tauri/Cargo.toml"), "utf8");
const cargoVer = cargoToml.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
const cargoLic = cargoToml.match(/^license\s*=\s*"([^"]+)"/m)?.[1];
const bridgeToml = fs.readFileSync(path.join(ROOT, "src-tauri/quota-bridge/Cargo.toml"), "utf8");
const bridgeVer = bridgeToml.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (pkg.version !== tauriConf.version || pkg.version !== cargoVer || pkg.version !== bridgeVer) {
  errors.push(
    `[Version] 版本不一致: package=${pkg.version}, tauri=${tauriConf.version}, Cargo=${cargoVer}, quota-bridge=${bridgeVer}`
  );
}
if (pkg.license !== "GPL-3.0" || cargoLic !== "GPL-3.0") {
  errors.push(`[License] 协议非 GPL-3.0: package=${pkg.license}, Cargo=${cargoLic}`);
}
const settingsTsx = fs.readFileSync(path.join(ROOT, "src/components/SettingsModal.tsx"), "utf8");
if (settingsTsx.includes("MIT 开源") || !settingsTsx.includes("GPL-3.0 开源")) {
  errors.push(`[License] SettingsModal.tsx 开源标签未统一为 "GPL-3.0 开源"`);
}

// 6. 活跃 UI/后端文案废弃页面称谓、archive 引用与死页面检查
const activeTsSrcs = tsFiles.filter((f) => {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  return !rel.includes("__tests__") && !rel.startsWith("src/test/");
});
for (const f of [...rsFiles, ...activeTsSrcs]) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const raw = fs.readFileSync(f, "utf8");
  if (raw.includes("archive/")) {
    errors.push(`[ArchiveLeak] ${rel} 不应引用已归档目录 archive/`);
  }
  const lines = raw.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (/^\s*(\/\/|\/\*|\*|\/\/!|\/\/\/)/.test(ln)) continue;
    if (rel === "src/components/CleanConfirmModal.tsx" && ln.includes("清理恢复")) continue;
    if (/环境维护|日志分析|守卫配置/.test(ln)) {
      errors.push(`[StaleCopy] ${rel}:${i + 1} 仍包含已废弃页面称谓: ${ln.trim().slice(0, 80)}`);
    }
  }
}
const pageDir = path.join(ROOT, "src/pages");
for (const ent of fs.readdirSync(pageDir, { withFileTypes: true })) {
  if (!ent.isFile() || !ent.name.endsWith(".tsx")) continue;
  const pageName = ent.name.replace(/\.tsx$/, "");
  const pageRel = `src/pages/${ent.name}`;
  const usedElsewhere = activeTsSrcs.some((f) => {
    const rel = path.relative(ROOT, f).replace(/\\/g, "/");
    if (rel === pageRel) return false;
    return fs.readFileSync(f, "utf8").includes(pageName);
  });
  if (!usedElsewhere) {
    errors.push(`[DeadPage] ${pageRel} 未在任何活跃前端源码中被引用，请清理或归档`);
  }
}

// Helper: 仅截取 Rust 文件测试模块（#[cfg(test)] mod ...）之前的生产代码段，
// 避免文件头部项级 `#[cfg(test)] use ...;` 误截断后续全部生产代码导致静态扫描盲区。
const stripRustTests = (txt) =>
  txt.split(/#\[\s*cfg\s*\(\s*test\s*\)\s*\](?:\s*#\[[^\]]*\])*\s*(?:pub\s+)?mod\s+/)[0];

// 7. sk 云端核验防裸连红线
const cloudProbeRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/account_audit/cloud_probe.rs"), "utf8")
);
const accountAuditRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/account_audit/mod.rs"), "utf8")
);
if (!cloudProbeRs.includes("is_loopback_base_url") || !cloudProbeRs.includes("validated_proxy.is_none()")) {
  errors.push(`[AntiNakedSk] cloud_probe.rs 缺失 is_loopback_base_url 或 validated_proxy.is_none() 裸连拦截`);
}
if (!/run_desktop_cloud_verify[\s\S]*?if\s+proxy_url\.is_none\(\)/.test(accountAuditRs)) {
  errors.push(`[AntiNakedSk] account_audit/mod.rs 的 run_desktop_cloud_verify 缺失 proxy_url.is_none() 拦截`);
}

// 8. Gate 0 红线：非测试源码严禁强杀 clash-verge
for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const lines = stripRustTests(fs.readFileSync(f, "utf8")).split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!/taskkill/i.test(lines[i])) continue;
    const win = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join("\n");
    if (/clash-verge/i.test(win)) {
      errors.push(`[NoTaskkillClash] ${rel}:${i + 1} 违规出现强杀 clash-verge 的 taskkill 调用`);
    }
  }
}

// 9. 关键配置原子写与 PowerShell UTF-8 编码防回潮
const atomicCheckedFiles = [
  "src-tauri/src/account_audit/mod.rs",
  "src-tauri/src/maintenance/mod.rs",
  "src-tauri/src/updater/mod.rs",
  "src-tauri/src/mihomo/mod.rs",
  "src-tauri/src/config/mod.rs",
  "src-tauri/src/telemetry/mod.rs",
];
for (const rel of atomicCheckedFiles) {
  const prod = stripRustTests(fs.readFileSync(path.join(ROOT, rel), "utf8"));
  if (/\.with_extension\(\s*"json\.tmp"\s*\)/.test(prod)) {
    errors.push(`[AtomicWrite] ${rel} 仍使用固定 .with_extension("json.tmp")，请改为带 pid/seq 唯一临时文件`);
  }
  if (/fs::write\(\s*&settings_path\s*,/.test(prod)) {
    errors.push(`[AtomicWrite] ${rel} 对 settings_path 使用了裸 fs::write，请改用原子替换`);
  }
}
const rollbackRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/rollback/mod.rs"), "utf8")
);
for (const fnName of [
  "run_ps_elevated_checked",
  "detect_loopback_dns_physical_adapters",
  "capture_ipv6_baseline_if_needed",
]) {
  const m = rollbackRs.match(new RegExp(`pub\\s+fn\\s+${fnName}[\\s\\S]{0,1200}?OutputEncoding\\s*=\\s*\\[System\\.Text\\.Encoding\\]::UTF8`));
  if (!m) {
    errors.push(`[WinUtf8] rollback/mod.rs 中的 ${fnName} 缺失 PowerShell UTF-8 输出编码头`);
  }
}

// 10. 开源安全透明契约：Rust 生产源码外连 URL/域名白名单静态扫描断言
const ALLOWED_RUST_OUTBOUND_HOSTS = new Set([
  // 本机回环（Clash 代理 / 控制端口 / 本地单测回环）
  "127.0.0.1",
  "localhost",
  // Anthropic / Claude 官方接口与状态页
  "claude.ai",
  "api.anthropic.com",
  "status.anthropic.com",
  // 出口 IP 与纯净度探针（经本机代理只读）
  "api.ipapi.is",
  "ipinfo.io",
  "ip-api.com",
  "api.country.is",
  // Cloudflare 连通性探测、单节点多 IP/IPv6 轻验伤与 DoH 上游配置
  "cloudflare.com",
  "cp.cloudflare.com",
  "1.1.1.1",
  "8.8.8.8",
  // 节点双平台（Gemini / Google）只读连通性探测
  "www.google.com",
  "generativelanguage.googleapis.com",
  "daily-cloudcode-pa.sandbox.googleapis.com",
  // 网络急救宿主连通性复核
  "www.baidu.com",
  "connect.rom.miui.com",
  // 官方开源仓库、签名更新、微软商店 Claude 下载页与作者公开主页
  "github.com",
  "api.github.com",
  "x.com",
  "apps.microsoft.com",
  // 官方开源脱敏诊断排障服务（受开关与环境变量 FD_TELEMETRY_API_URL=off 约束）
  "diag.rookiebird.org",
]);

// 10b. NSIS 卸载钩子与 killswitch 防火墙阻断规则全量同步断言 + 单引号词法分裂守卫（防卸载后永久断网自锁）
const killswitchRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/killswitch/mod.rs"), "utf8")
);
const nsisHooks = fs.readFileSync(path.join(ROOT, "src-tauri/nsis/hooks.nsh"), "utf8");
for (const m of killswitchRs.matchAll(/pub const FIREWALL_(?:WAKE_|PROBE_)?RULE(?:_[A-Z0-9]+)*_NAME\s*:\s*&str\s*=\s*"([^"]+)"/g)) {
  const ruleName = m[1];
  if (!nsisHooks.includes(`name="${ruleName}"`)) {
    errors.push(`[NsisUninstallFirewall] src-tauri/nsis/hooks.nsh 卸载钩子缺失防火墙规则清理: ${ruleName}`);
  }
}
for (const [idx, line] of nsisHooks.split(/\r?\n/).entries()) {
  if (/nsExec::ExecToStack\s+'[^']*''/.test(line)) {
    errors.push(
      `[NsisLexicalSplit] src-tauri/nsis/hooks.nsh:${idx + 1} 在 NSIS 单引号参数内使用 '' 会触发参数分裂与栈失衡，请改用反引号包裹命令`
    );
  }
}

// 11. 全量 Tauri IPC 反白名单主窗口隔离守卫（Deny-by-default）：
//     凡注册在 generate_handler! 中的命令，除显式登记的只读查询与 HUD 自身窗控命令外，100% 强制校验 ensure_main_window_caller，永久杜绝新增写/外连命令漏防！
const NON_MAIN_ALLOWED_CMDS = new Set([
  // HUD 自身只读/窗控所需命令
  "get_config",
  "get_snapshot",
  "resize_hud_height",
  "set_hud_edge_docked",
  "set_hud_dock_hover",
  "set_hud_pinned",
  "set_hud_folded",
  "show_main_window",
  "hide_main_window",
  "toggle_hud_window",
  // 纯只读检测/列表/状态查询与前端日志落盘命令（无宿主系统改写与破坏性外连）
  "run_preflight_checks",
  "get_nodes_and_quality",
  "get_deep_audit_status",
  "get_live_connections",
  "get_log_analysis",
  "inspect_telemetry_data",
  "preview_anonymous_feedback_payload",
  "list_backups",
  "inspect_claude_data_roots",
  "inspect_claude_desktop_install_cmd",
  "preview_claude_cleanup_plan_cmd",
  "audit_startup_items",
  "log_frontend_event",
  "get_recent_guard_logs",
  "inspect_rollback_status_cmd",
  "audit_account_local",
  "get_account_audit_history_report",
  "get_cached_app_update",
  "check_app_update",
]);
const libRsProd = stripRustTests(fs.readFileSync(path.join(ROOT, "src-tauri/src/lib.rs"), "utf8"));
// P1-B1：词法感知剥离 Rust 注释与提取函数体——准确跳过普通字符串、原始字符串 r#"..."# / br#"..."#、字符字面量、行注释与嵌套块注释，
// 彻底杜绝 "guard://..." 等含 `//` 字符串被误截导致引号极性翻转与跨函数体吞噬。
const stripRustCommentsLexical = (src) => {
  let out = "";
  const n = src.length;
  let i = 0;
  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          if (src[i] === "\n") out += "\n";
          i++;
        }
      }
      out += " ";
      continue;
    }
    if (
      (ch === "r" || (ch === "b" && next === "r")) &&
      (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]))
    ) {
      let j = ch === "b" ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && src[j] === "#") {
        hashes++;
        j++;
      }
      if (j < n && src[j] === '"') {
        const start = i;
        j++;
        while (j < n) {
          if (src[j] === '"') {
            let h = 0;
            while (h < hashes && j + 1 + h < n && src[j + 1 + h] === "#") h++;
            if (h === hashes) {
              j = j + 1 + hashes;
              break;
            }
          }
          j++;
        }
        out += src.slice(start, j);
        i = j;
        continue;
      }
    }
    if (ch === '"') {
      const start = i++;
      while (i < n) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      out += src.slice(start, i);
      continue;
    }
    if (ch === "'" && i + 1 < n) {
      if (src[i + 1] === "\\") {
        const start = i;
        i += 2;
        while (i < n && src[i] !== "'" && src[i] !== "\n") i++;
        if (i < n && src[i] === "'") i++;
        out += src.slice(start, i);
        continue;
      } else if (i + 2 < n && src[i + 2] === "'") {
        out += src.slice(i, i + 3);
        i += 3;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out;
};
const extractRustFnBody = (src, openBraceIdx) => {
  const n = src.length;
  let depth = 0;
  let i = openBraceIdx;
  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";
    if (
      (ch === "r" || (ch === "b" && next === "r")) &&
      (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]))
    ) {
      let j = ch === "b" ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && src[j] === "#") {
        hashes++;
        j++;
      }
      if (j < n && src[j] === '"') {
        j++;
        while (j < n) {
          if (src[j] === '"') {
            let h = 0;
            while (h < hashes && j + 1 + h < n && src[j + 1 + h] === "#") h++;
            if (h === hashes) {
              j = j + 1 + hashes;
              break;
            }
          }
          j++;
        }
        i = j;
        continue;
      }
    }
    if (ch === '"') {
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "'" && i + 1 < n) {
      if (src[i + 1] === "\\") {
        i += 2;
        while (i < n && src[i] !== "'" && src[i] !== "\n") i++;
        if (i < n && src[i] === "'") i++;
        continue;
      } else if (i + 2 < n && src[i + 2] === "'") {
        i += 3;
        continue;
      }
    }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return src.slice(openBraceIdx + 1, i);
    }
    i++;
  }
  return src.slice(openBraceIdx + 1);
};
const libRsNoComments = stripRustCommentsLexical(libRsProd);
let guardedCmdCount = 0;
for (const cmd of registeredCmds) {
  if (NON_MAIN_ALLOWED_CMDS.has(cmd)) continue;
  guardedCmdCount++;
  const re = new RegExp(`#\\[tauri::command(?:\\([^)]*\\))?\\][\\s\\S]{0,200}?fn\\s+${cmd}\\s*\\([\\s\\S]{0,600}?\\{`);
  const m = libRsNoComments.match(re);
  if (!m || m.index === undefined) {
    errors.push(`[IpcWindowGuard] 未在 src-tauri/src/lib.rs 找到预期受控命令 ${cmd}`);
  } else {
    const openBraceIdx = m.index + m[0].length - 1;
    const fnBody = extractRustFnBody(libRsNoComments, openBraceIdx);
    if (!/ensure_main_window_caller\s*\(|window\.label\(\)\s*!=\s*"main"/.test(fnBody)) {
      errors.push(`[IpcWindowGuard] 受控命令 ${cmd} 缺失主窗口权限隔离守卫 (ensure_main_window_caller)`);
    }
  }
}

// 12. PowerShell 5.1 提权无引号注入守卫 + 全仓生产代码禁裸 fs::write 守卫（除 config/mod.rs 唯一原语内部写临时文件外 0 豁免）
if (/Set-ItemProperty[\s\S]{0,220}?\.replace\('\\''\s*,\s*"''"\)/.test(rollbackRs)) {
  errors.push(`[Ps51QuoteInjection] src-tauri/src/rollback/mod.rs 禁止用单引号替换向 Set-ItemProperty 拼接用户可控值（PS 5.1 弯引号可闭合注入），请改用原生 winreg 或 Base64 解码表达式`);
}
for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const prod = stripRustTests(fs.readFileSync(f, "utf8"));
  const lines = prod.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (/^\s*\/\//.test(ln)) continue;
    if (!/\bfs::write\s*\(/.test(ln)) continue;
    // 唯一合法豁免：两个独立 crate 的原子写原语内部写唯一临时文件
    if (rel === "src-tauri/src/config/mod.rs" && ln.includes("&tmp_path")) continue;
    if (rel === "src-tauri/quota-bridge/src/main.rs" && ln.includes("&tmp")) continue;
    errors.push(`[AtomicWrite] ${rel}:${i + 1} 生产代码禁止裸用 fs::write，请统一收口至 crate::config::atomic_write_text_safe`);
  }
}

// 13. 全仓前端兜底版本号强制同步守卫（杜绝 Sidebar.tsx / SettingsModal.tsx / ipc.ts 漏同步）
for (const rel of [
  "src/components/Sidebar.tsx",
  "src/components/SettingsModal.tsx",
  "src/lib/ipc.ts",
]) {
  const content = fs.readFileSync(path.join(ROOT, rel), "utf8");
  const expectedTag = `v${pkg.version}`;
  if (rel.endsWith("ipc.ts")) {
    const stageMatch = content.match(/stage:\s*"(v\d+\.\d+\.\d+)"/);
    if (!stageMatch || stageMatch[1] !== expectedTag) {
      errors.push(`[VersionFallbackSync] ${rel} 的 FALLBACK_PREFLIGHT.stage (${stageMatch?.[1] ?? "missing"}) 与 package.json (${expectedTag}) 不一致`);
    }
  } else {
    const verMatch = content.match(/__APP_VERSION__[\s\S]{0,120}?:\s*"(v\d+\.\d+\.\d+)"/);
    if (!verMatch || verMatch[1] !== expectedTag) {
      errors.push(`[VersionFallbackSync] ${rel} 的兜底版本号 (${verMatch?.[1] ?? "missing"}) 与 package.json (${expectedTag}) 不一致`);
    }
  }
}

// 14. Tauri 生产 CSP 与同源嵌入式 AI 工具箱 iframe 合规守卫（防 frame-ancestors 'none' 拦截同源 iframe 导致整页白屏）
const cspStr = String(tauriConf?.app?.security?.csp || "");
if (!cspStr.includes("script-src 'self'") || !cspStr.includes("object-src 'none'") || !cspStr.includes("base-uri 'none'")) {
  errors.push(`[ProdCsp] src-tauri/tauri.conf.json 缺少核心 CSP 强化指令（script-src 'self' / object-src 'none' / base-uri 'none'）`);
}
if (/frame-ancestors\s+'none'/i.test(cspStr)) {
  errors.push(`[ProdCsp] src-tauri/tauri.conf.json 禁止设置 frame-ancestors 'none'（Tauri v2 HTTP 响应头会直接阻断同源 AI 工具箱 iframe），请使用 frame-ancestors 'self'`);
}
if (!/frame-ancestors\s+'self'/i.test(cspStr)) {
  errors.push(`[ProdCsp] src-tauri/tauri.conf.json 缺少 frame-ancestors 'self' 点击劫持防护`);
}
const aiGameHtmlPath = path.join(ROOT, "public/aitools-game/index.html");
if (fs.existsSync(aiGameHtmlPath)) {
  const aiGameHtml = fs.readFileSync(aiGameHtmlPath, "utf8");
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(aiGameHtml)) {
    errors.push(`[ProdCsp] public/aitools-game/index.html 存在内联 <script>（生产 CSP script-src 'self' 下将被拦截）`);
  }
  if (/\son[a-z]+\s*=/i.test(aiGameHtml)) {
    errors.push(`[ProdCsp] public/aitools-game/index.html 存在内联 on*= 事件处理器（生产 CSP 下将被拦截）`);
  }
}

for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const lines = stripRustTests(fs.readFileSync(f, "utf8")).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    // 跳过纯注释行（文档说明中的示例 URL 如 https://xxx / http://user:pass@...）
    if (trimmed.startsWith("//")) continue;
    // 跳过静态 XML 命名空间声明（xmlns="http://schemas.microsoft.com/..." 不会发出任何网络请求）
    if (trimmed.includes('xmlns="http://schemas.microsoft.com/')) continue;
    // 仅扫描代码部分（去除行尾 // 注释）
    const codePart = lines[i].replace(/(?<!:)\/\/.*$/, "");
    const urlMatches = codePart.matchAll(/https?:\/\/([a-zA-Z0-9._-]+(?::\d+)?)/g);
    for (const m of urlMatches) {
      const host = m[1].toLowerCase().replace(/:\d+$/, "");
      if (!ALLOWED_RUST_OUTBOUND_HOSTS.has(host)) {
        errors.push(
          `[OutboundDomainAllowlist] ${rel}:${i + 1} 出现未登记在安全白名单的外连域名 "${host}"（如需新增，请同步更新 SECURITY-AUDIT.md 与 ALLOWED_RUST_OUTBOUND_HOSTS）`
        );
      }
    }
  }
}

if (errors.length > 0) {
  console.error("❌ 跨界静态契约检查未通过:\n" + errors.map((e) => `  - ${e}`).join("\n"));
  process.exit(1);
}

console.log(
  `✅ 静态契约检查通过 (14 维门禁全绿 | ${registeredCmds.length} commands (${guardedCmdCount} 主窗强隔离), ${emitted.size} events, ${definedVars.size} CSS vars, v${pkg.version}, ${pkg.license})`
);
