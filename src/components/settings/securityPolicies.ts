/**
 * 系统设置 → 安全策略（全链路 4 层纵深防护）结构化配置真源
 * 独立拆出以保持 SettingsModal 体积收敛，并与后端 v0.5.4 实际防护机制一一对应。
 */

import type { AppConfig, KillSwitchState, ToastMessage } from "@/types/guard";

export interface KillSwitchUiCopy {
  settingsChipLabel: string;
  settingsRowDesc: string;
  consolePillLabel: string;
  consolePillTitle: string;
  releaseModalCurrentProtection: string;
}

/**
 * M-01：统一 SettingsModal / ConsolePage 的紧急熔断三态展示映射
 * - active && firewallApplied === true：完整 4 层封锁
 * - active && firewallApplied === false：降级保护（强杀与盯防已生效，防火墙未写入）
 * - active && firewallApplied == null：中性「熔断中」（如冷启动残留恢复，不声称全部封锁也不声称降级）
 * - !active：待命
 */
export function resolveKillSwitchUiCopy(
  active: boolean,
  firewallApplied?: boolean | null
): KillSwitchUiCopy {
  if (!active) {
    return {
      settingsChipLabel: "自动守护待命",
      settingsRowDesc: "一键强制掐断全部 Claude 连接、防火墙封死出站并启动防复活盯防",
      consolePillLabel: "守护正常",
      consolePillTitle: "",
      releaseModalCurrentProtection: "当前未处于熔断状态",
    };
  }
  if (firewallApplied === true) {
    return {
      settingsChipLabel: "熔断封锁中",
      settingsRowDesc: "已激活 4 层紧急熔断：防火墙已封锁出站并锁定防复活，确认网络恢复后可解除",
      consolePillLabel: "已自动熔断",
      consolePillTitle: "已激活 4 层紧急熔断：防火墙已封锁出站流量，点击前往「安全策略」解除或处理",
      releaseModalCurrentProtection: "防火墙已封锁全部出站流量（进程防复活盯防联动锁定中）",
    };
  }
  if (firewallApplied === false) {
    return {
      settingsChipLabel: "紧急熔断降级生效",
      settingsRowDesc:
        "紧急熔断降级生效（防火墙未写入）：已执行强杀与防复活盯防，请检查管理员权限或 Windows Defender 防火墙服务",
      consolePillLabel: "紧急熔断降级生效",
      consolePillTitle:
        "紧急熔断降级生效（防火墙未写入）：请检查管理员权限或防火墙服务，点击前往「安全策略」处理",
      releaseModalCurrentProtection:
        "紧急熔断降级生效（防火墙未写入，请检查管理员权限或防火墙服务；进程防复活盯防锁定中）",
    };
  }
  return {
    settingsChipLabel: "熔断中",
    settingsRowDesc: "紧急熔断保护生效中，确认网络恢复后可解除",
    consolePillLabel: "熔断中",
    consolePillTitle: "紧急熔断保护生效中，点击前往「安全策略」解除或处理",
    releaseModalCurrentProtection: "紧急熔断保护生效中（进程防复活盯防联动锁定中）",
  };
}

/**
 * M-01：统一手动触发与全局 guard://killswitch 事件的 Toast 文案
 */
export function resolveKillSwitchToastCopy(
  ks: KillSwitchState,
  source: "manual" | "event"
): { title: string; body: string; type: ToastMessage["type"] } | null {
  if (!ks.active) {
    if (source === "manual") {
      return {
        title: "熔断执行中，请稍候",
        body: "紧急熔断正在执行中，请稍候查看最新状态。",
        type: "info",
      };
    }
    return null;
  }
  if (ks.firewallEvidenceKnown === false || ks.firewallApplied == null) {
    return {
      title: "紧急熔断保护已生效",
      body:
        ks.reason ||
        `紧急熔断保护已生效（已掐断 ${ks.claudeConnectionsClosed} 条连接、强杀 ${ks.killedProcesses} 个进程）。`,
      type: "danger",
    };
  }
  if (ks.firewallApplied === true) {
    return source === "manual"
      ? {
          title: "已激活 4 层紧急防回传熔断",
          body: `防火墙已封锁出站，已掐断 ${ks.claudeConnectionsClosed} 条连接、强杀 ${ks.killedProcesses} 个进程并清扫 ${ks.telemetryClearedBytes} B 遥测缓存。`,
          type: "danger",
        }
      : {
          title: "已触发 4 层紧急热熔断",
          body:
            ks.reason ||
            `防火墙已封锁出站并强制掐断 ${ks.claudeConnectionsClosed} 条连接`,
          type: "danger",
        };
  }
  return {
    title: "紧急熔断降级生效（防火墙未写入）",
    body:
      source === "manual"
        ? `已掐断 ${ks.claudeConnectionsClosed} 条连接、强杀 ${ks.killedProcesses} 个进程并开启防复活盯防，但防火墙未写入，请检查管理员权限或 Windows Defender 防火墙服务。`
        : `紧急强杀与盯防已生效（防火墙未写入，掐断 ${ks.claudeConnectionsClosed} 条连接），请检查管理员权限或防火墙服务。`,
    type: "danger",
  };
}

export interface SecurityFlowStep {
  num: number;
  title: string;
  desc: string;
  accent?: boolean;
}

export interface BuiltinPolicyItem {
  kind: "builtin";
  title: string;
  desc: string;
  fullDesc: string;
}

export interface SwitchPolicyItem {
  kind: "switch";
  configKey: "calm24h" | "allowTunRouteExclude";
  title: string;
  desc: string;
  fullDesc: string;
  badgeText: string;
  getChecked: (config: AppConfig) => boolean;
}

export interface KillHoldPolicyItem {
  kind: "killHold";
  title: string;
  desc: string;
  fullDesc: string;
}

export type SecurityPolicyItem =
  | BuiltinPolicyItem
  | SwitchPolicyItem
  | KillHoldPolicyItem;

export interface SecurityPolicyLayer {
  layer: "L1" | "L2" | "L3" | "L4";
  title: string;
  note: string;
  items: SecurityPolicyItem[];
}

export const SECURITY_POLICY_OVERVIEW_TITLE =
  "核心特色 · 4 层纵深防护与毫秒级热熔断闭环";

export const SECURITY_FLOW_STEPS: SecurityFlowStep[] = [
  {
    num: 1,
    title: "启动前拦裸奔",
    desc: "必须项未全绿禁止直连",
  },
  {
    num: 2,
    title: "运行中锁链路",
    desc: "锁域/禁旁路/防节点漂移",
  },
  {
    num: 3,
    title: "异常毫秒热熔断",
    desc: "事件秒检 + 4 层断源封站",
    accent: true,
  },
  {
    num: 4,
    title: "强杀后防回传",
    desc: "清遥测 + 250ms 盯防",
  },
];

export const SECURITY_POLICY_LAYERS: SecurityPolicyLayer[] = [
  {
    layer: "L1",
    title: "入口防线 · 启动前门禁、防裸奔与切网预阻断",
    note: "先检门禁 → 再拦偷跑 → 再护休眠切网",
    items: [
      {
        kind: "builtin",
        title: "启动前必须项硬门禁",
        desc: "未通过代理、TUN、Fake-IP、IPv6、出口合规、反代与卫生体检前锁定安全启动",
        fullDesc:
          "系统内置强门禁（不可关闭）：涵盖代理端口、Claude-Fixed 策略组、TUN 虚拟网卡、Fake-IP 防 DNS 泄漏、IPv6 禁用、出口合规、官方 API 反代校验与封号污染排查，全部通过后才放行「安全启动 Claude」。",
      },
      {
        kind: "builtin",
        title: "防裸奔自动接管",
        desc: "代理离线、禁区直连、多号混登等致命红灯时 500ms 拦截；普通待确认黄灯仅提醒不误杀",
        fullDesc:
          "系统内置入口防护（不可关闭）：基于 500ms 直读内核实时进程快照雷达，检测到代理离线、禁区/直连、多账号混登或封号污染等致命红灯风险下启动 Claude 时，立即写入防火墙拦截并唤起控制台；若仅存在单号待确认、脚本建议升级等软性黄灯提醒，则仅温和提示绝不误杀你的正常 Claude 会话。",
      },
      {
        kind: "builtin",
        title: "休眠唤醒 / 切网 15 秒预阻断",
        desc: "睡前抢锁、唤醒与切网先挂临时护盾，实测 Fake-IP 与 204 稳定后自动放行",
        fullDesc:
          "系统内置切网防护（不可关闭）：监听休眠前广播（PBT_APMSUSPEND）抢先挂墙，并在合盖唤醒或切换 Wi-Fi / 热点瞬间维持最长 15 秒临时出站保护；经 2 秒网卡沉降、Mihomo 控制面校验、绕过系统 DNS 缓存实测 Fake-IP（兼容 Mihomo v1.19+）及 204 数据面探活通过后自动放行；真休眠超时升级熔断，纯网卡抖动且控制面健康仅 204 偏慢时安全释放并提醒，杜绝误杀。",
      },
    ],
  },
  {
    layer: "L2",
    title: "链路防线 · 流量同源锁、协议防旁路与节点锁定",
    note: "同源锁组 → 禁旁路拦遥测 → 锁定防漂移 → 敏感期风控",
    items: [
      {
        kind: "builtin",
        title: "业务域、人机盾支付与全套进程锁入 Claude-Fixed",
        desc: "同步锁定 Claude 全家桶、KYC、人机盾、Stripe 支付、OAuth/SSO 与全部关联进程",
        fullDesc:
          "系统内置规则引擎（不可关闭）：无损增量更新 Clash 覆写脚本 Script.js（保留你自定义的 AGY/Google 等规则），将 claude.ai、api.anthropic.com、anthropic.org、clau.de、withpersona.com、Cloudflare/hCaptcha 人机盾、Stripe/Link 支付、Google/Apple OAuth、WorkOS/AuthKit 企业 SSO，以及 Claude.exe、claude.exe、chrome-native-host.exe、cowork-svc.exe 全部锁死在同一手动策略组 Claude-Fixed，杜绝跨节点双 IP 串线。",
      },
      {
        kind: "builtin",
        title: "协议层防旁路与进程级遥测拦截",
        desc: "禁 QUIC (UDP 443)、锁 WebRTC STUN、官方 CIDR 兜底，并按进程拦截 14 条遥测域",
        fullDesc:
          "系统内置防逃逸与防回传规则（不可关闭）：① 精准禁用业务/认证/支付域及 Claude 进程的 QUIC (UDP 443) 防止绕过规则与嗅探；② 将公共 WebRTC STUN 端口（UDP 3478/5349/19302）强制锁入 Claude-Fixed 防漏本地真实 IP；③ 对 Anthropic 官方直属 ASN IP 段（160.79.104.0/23、2607:6bc0::/48）规则兜底，反制浏览器 DoH + TLS ECH 穿透；④ 按进程精准 REJECT 14 条第三方纯遥测域（仅拦 Claude 关联进程，绝不误伤浏览器）。",
      },
      {
        kind: "builtin",
        title: "锁定节点权威真源与自动防漂移切回",
        desc: "Clash 重启、订阅刷新或外部误切节点时，实测锁定节点健康后自动切回",
        fullDesc:
          "系统内置节点对账引擎（不可关闭）：你在 FD 内锁定的节点作为 Claude-Fixed 唯一权威真源；当 Clash 重启、订阅刷新或外部误操作导致节点漂移时，先经 Mihomo 实测原锁定节点连通性——健康即自动切回（10 分钟冷却防刷屏），若节点已失效则告警提醒你重新选择，绝不盲目强切；全程与熔断、Kill-Hold 及 15 秒唤醒安全窗互斥。",
      },
      {
        kind: "switch",
        configKey: "calm24h",
        title: "新号 / 刚付费 24h 冷静保护",
        desc: "新号或刚付费前 24 小时禁切节点、加强 401/403 监控",
        fullDesc:
          "用于新注册账号或刚升级付费后的前 24 小时审核敏感期：开启后切换节点将弹出高危拦截确认，并提高 401/403 与高并发监控级别，助你平稳度过异步风控审核。",
        badgeText: "按需开启",
        getChecked: (config) => config.calm24h,
      },
      {
        kind: "switch",
        configKey: "allowTunRouteExclude",
        title: "企业双 VPN 兼容（放行 TUN 排除网段）",
        desc: "默认关闭防公网 CIDR 旁路泄漏；仅企业内网双 VPN 共存时开启",
        fullDesc:
          "默认关闭（最安全）：强制锁定 tun.strict-route: true、any:53 DNS 劫持并剥离非私网 route-exclude-address，防止真实公网 IP 从排除路由旁路逃逸。仅当办公机同时运行企业内网 VPN 且必须保留自定义 TUN 排除网段时按需开启。",
        badgeText: "兼容选项",
        getChecked: (config) => Boolean(config.allowTunRouteExclude),
      },
    ],
  },
  {
    layer: "L3",
    title: "监测与断流防线 · 实时哨兵与毫秒级热熔断",
    note: "全链路哨兵发现 → 毫秒级 4 层断源封出站",
    items: [
      {
        kind: "builtin",
        title: "事件哨兵 + 300ms 代理监听 + 15 分钟全量巡检",
        desc: "内核退出/网卡变动毫秒唤醒、运行期 300ms 管道哨兵，后台每 15 分钟复测外网与官方状态",
        fullDesc:
          "系统内置多层调度引擎（不可关闭）：Win32 内核句柄监听 Clash 进程退出（<1ms 唤醒）、NotifyIpInterfaceChange 监听 Wintun 网卡变更（<10ms 唤醒）、日志 15 秒突发 ≥2 次断连即时探活；Claude 运行期间启用 300ms Keep-Alive 管道哨兵（空闲降频至 1000ms）；后台每 15 分钟静默复测外网出口、DNS 与 Anthropic 官方状态，并防休眠唤醒巡检风暴。",
      },
      {
        kind: "builtin",
        title: "实时连接脱组监测与 90 秒落地 IP 漂移审计",
        desc: "1 秒扫描实时连接抓脱组直连与未收录新域，每 90 秒复核落地 IP 防静默换区",
        fullDesc:
          "系统内置实时雷达（不可关闭）：每秒扫描 Mihomo 活跃连接流，立即识别走 DIRECT 或脱出 Claude-Fixed 的异常连接并标红告警，自动标出 Claude 发起的未收录新域；同步每 90 秒轻量核对落地 IP，抓出节点名未变但出口 IP 静默换区或跨区分流（同节点提醒 30 分钟冷却去噪）。",
      },
      {
        kind: "builtin",
        title: "异常自动紧急断流（4 层毫秒级热熔断）",
        desc: "代理退出/脱组/切禁区 0ms 秒断；管道或 TUN 瞬断先挂 0ms 护盾再 800ms 复核",
        fullDesc:
          "系统内置核心熔断（不可关闭）：Claude 运行中检测到 Clash 内核退出、流量脱组 DIRECT/GLOBAL 或节点切入禁区时 0ms 立即触发；遇到管道或 TUN 瞬断（内核存活）则先 0ms 挂起临时防火墙护盾再 800ms 二次复核，确认失守即无缝升级 4 层热熔断——<2ms 急杀完整进程树并停止 CoworkVMService，并行通过 Mihomo 掐断全部连接，第一顺位写入 Anthropic 官方 CIDR（160.79.104.0/23、2607:6bc0::/48）及全量多路径 Windows Defender 规则（FDClaudeGuard_KillSwitch_*）封死出站。",
      },
    ],
  },
  {
    layer: "L4",
    title: "收口与隐私防线 · 防回传、防复活与审计自愈",
    note: "清队列 → 防复活 → 事务押运 → 退出防呆 → 归因审计 → 外发零直连",
    items: [
      {
        kind: "builtin",
        title: "熔断恢复前强杀并清遥测缓存",
        desc: "恢复联网前先杀进程清空待发缓存，防止风险记录补发",
        fullDesc:
          "系统内置防回传收口（不可关闭 · 仅熔断恢复时触发）：恢复网络前先直接强杀 Claude 进程并清空 ~/.claude/telemetry/ 离线缓存，避免断网期间积攒的报错记录在重连瞬间集中补发给 Anthropic。",
      },
      {
        kind: "killHold",
        title: "强杀防复活盯防时长（Kill-Hold）",
        desc: "强杀 Claude 后持续盯防，防止后台悄悄自启复活",
        fullDesc:
          "每次手动或自动强杀 Claude 后，后台以 250ms 频率直读内核进程快照盯防全部关联进程树（含 MSIX、独立 CLI、Chrome 桥接宿主与 cowork-svc），冒头即强杀并自动顺延 +15 秒；点击「安全启动 Claude」前会自动优雅释放。",
      },
      {
        kind: "builtin",
        title: "事务级押运锁与退出 / 卸载自愈",
        desc: "清理备份与切节点全程防复活，正常退出与卸载自动清防火墙规则",
        fullDesc:
          "系统内置安全阀（不可关闭）：执行备份清理、快照还原或切节点期间自动锁死 Claude 进程防止文件占用或偷跑；正常退出确认或通过 Windows 卸载本软件时，自动清空所有 FDClaudeGuard_KillSwitch_* 防火墙规则与计划任务，绝不自锁电脑。",
      },
      {
        kind: "builtin",
        title: "安全退出防呆提醒",
        desc: "关闭工具或代理前，如果 Claude 仍在后台会弹窗提醒",
        fullDesc:
          "系统内置防呆保护（不可关闭）：准备关闭本启动器或停用代理前，若检测到 Claude 仍有后台残留进程，立即弹出防呆确认窗，支持一键先强杀再安全退出，避免工具退了但 Claude 还在后台裸连。",
      },
      {
        kind: "builtin",
        title: "72h 风控日志归因审计",
        desc: "零轮询实时监听日志，识别 401/403/429 与跨号污染并过滤无关噪音",
        fullDesc:
          "系统内置本地审计（不可关闭）：基于 Windows 原生 FindFirstChangeNotificationW 零轮询只读监听 Claude 本地日志，精准识别 401/403/429 限流、封号污染残留与跨 orgId 混号竞态，自动过滤合盖休眠与第三方 503 等无关噪音。",
      },
      {
        kind: "builtin",
        title: "本工具外发零直连保护",
        desc: "Clash 在线时，本工具排障上报与匿名心跳强制只走代理，绝不回落直连",
        fullDesc:
          "系统内置出口隐私红线（不可关闭）：当本机 Clash 代理在线时，排障主动上传、L2 故障脱敏摘要与匿名活跃心跳一律仅通过本地代理发出；若代理通道失败则直接放弃本轮上报，绝不回退直连暴露你的住宅真实公网 IP。",
      },
    ],
  },
];
