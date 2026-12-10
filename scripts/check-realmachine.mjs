#!/usr/bin/env node
/**
 * FD Claude Guard 本机发版前真机验证脚本（仅在本机 Windows 管理员 PowerShell 中手动运行，不进 CI）。
 *
 * 用法：
 *   npm run check:realmachine                 # 运行完整发版前真机核心子集（管理员 + 只读探针 + Clash 只读）
 *   npm run check:realmachine -- --admin-only # 离线/无 Clash 场景：仅运行管理员防火墙 E2E 与本机只读子集
 *   npm run check:realmachine -- --list       # 仅列出本脚本涵盖的真机测试清单
 *
 * 特点：
 * - 启动前强制校验 Windows 管理员权限，非管理员立即阻断并给出明确提示（绝不静默跳过防火墙 E2E）；
 * - 全部入选测试均为「零破坏」或「RAII Drop 无条件清理」测试，不强杀 Claude 进程、不篡改 Clash 配置；
 * - 串行执行（--test-threads=1）并严格校验实际通过数 === 预期测试数，杜绝过滤词失配假绿。
 */
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CARGO_MANIFEST = path.join(ROOT, "src-tauri", "Cargo.toml");

const REALMACHINE_TESTS = [
  {
    name: "killswitch::tests::live_firewall_rule_detect_and_cleanup_e2e",
    category: "需要管理员",
    summary: "新建无害 FDClaudeGuard_KillSwitch_ 测试规则 → has_active_guard_firewall_rules()==true → 删除后==false（RAII 必清理）",
    requiresClashOrNet: false,
  },
  {
    name: "process::tests::live_resolve_claude_msix_launch_target",
    category: "仅需本机环境",
    summary: "PowerShell MSIX AUMID 真实输出解码与 explorer 外壳校验",
    requiresClashOrNet: false,
  },
  {
    name: "process::tests::live_inspect_claude_desktop_install",
    category: "仅需本机环境",
    summary: "本机 Claude Desktop 安装形态与版本识别",
    requiresClashOrNet: false,
  },
  {
    name: "watchdog::tests::live_v027_real_machine_log_audit",
    category: "仅需本机环境",
    summary: "本机 Claude 日志只读扫描与归因快照",
    requiresClashOrNet: false,
  },
  {
    name: "killswitch::tests::live_v035_real_mihomo_connections_purpose_audit",
    category: "需要 Clash",
    summary: "直连本机 Mihomo 命名管道 /connections 与域名用途分类（只读）",
    requiresClashOrNet: true,
  },
  {
    name: "preflight::tests::live_machine_preflight_audit",
    category: "需要 Clash + 网络",
    summary: "19 项真机只读探针全检（含 Teredo/IPv6/网卡/Clash/外网）",
    requiresClashOrNet: true,
  },
];

const args = new Set(process.argv.slice(2));
const adminOnly = args.has("--admin-only");
const listOnly = args.has("--list");

const selected = adminOnly
  ? REALMACHINE_TESTS.filter((t) => !t.requiresClashOrNet)
  : REALMACHINE_TESTS;

if (listOnly) {
  console.log(`真机发版前验证子集（共 ${selected.length} 项，mode=${adminOnly ? "admin-only" : "full"}）：`);
  for (const t of selected) {
    console.log(`  - [${t.category}] ${t.name}\n      ${t.summary}`);
  }
  process.exit(0);
}

if (process.platform !== "win32") {
  console.error("❌ check:realmachine 仅支持在 Windows 真机运行。");
  process.exit(1);
}

function isWindowsAdmin() {
  const psExe = path.join(
    process.env.SystemRoot || "C:\\Windows",
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe"
  );
  const res = spawnSync(
    psExe,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "[bool]([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    ],
    { encoding: "utf8" }
  );
  return res.status === 0 && res.stdout.trim().toLowerCase() === "true";
}

if (!isWindowsAdmin()) {
  console.error(
    "❌ 当前终端不具备 Windows 管理员权限！\n" +
      "   防火墙端到端规则创建/检测/清理测试必须以管理员身份运行。\n" +
      "   请右键打开「管理员 PowerShell」后重新执行：\n" +
      "     npm run check:realmachine"
  );
  process.exit(1);
}

console.log(
  `🛡️  开始执行 Windows 管理员真机检查（共 ${selected.length} 项，mode=${adminOnly ? "admin-only" : "full"}）...`
);
for (const t of selected) {
  console.log(`  • [${t.category}] ${t.name}`);
}

const cargoArgs = [
  "test",
  "--manifest-path",
  CARGO_MANIFEST,
  "--lib",
  "--",
  "--ignored",
  "--exact",
  "--test-threads=1",
  "--nocapture",
  ...selected.map((t) => t.name),
];

const t0 = Date.now();
const run = spawnSync("cargo", cargoArgs, {
  cwd: ROOT,
  encoding: "utf8",
  stdio: ["inherit", "pipe", "pipe"],
});

if (run.stdout) process.stdout.write(run.stdout);
if (run.stderr) process.stderr.write(run.stderr);

const combined = `${run.stdout || ""}\n${run.stderr || ""}`;
const resultMatch = combined.match(/test result:\s*(\w+)\.\s*(\d+)\s*passed;\s*(\d+)\s*failed;/);
const passedCount = resultMatch ? Number(resultMatch[2]) : 0;
const failedCount = resultMatch ? Number(resultMatch[3]) : -1;
const elapsedSec = ((Date.now() - t0) / 1000).toFixed(1);

if (run.status !== 0 || failedCount !== 0 || passedCount !== selected.length) {
  console.error(
    `\n❌ 真机检查未通过（耗时 ${elapsedSec}s | 预期 ${selected.length} 项通过，实际 passed=${passedCount}, failed=${failedCount}, exit=${run.status}）`
  );
  process.exit(run.status || 1);
}

console.log(
  `\n✅ 真机检查全部通过（${passedCount}/${selected.length} passed | 耗时 ${elapsedSec}s）`
);
