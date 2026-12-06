import "./styles/main.css";
import { ICONS } from "./icons";
import { SITE_CONFIG } from "./site.config";
import staticDataRaw from "./generated/site-data.json";
import type { ReleaseItem, ReleasesManifest, SiteStaticData } from "./types";

const staticData = staticDataRaw as SiteStaticData;

interface ShowcaseScreen {
  id: string;
  tabLabel: string;
  code: string;
  title: string;
  captionTitle: string;
  captionBody: string;
  desc: string;
  terms: string[];
  points: string[];
  shotKey: "console" | "audit" | "nodes" | "settings" | "aitools";
}

const SCREENS: ShowcaseScreen[] = [
  {
    id: "console",
    tabLabel: "控制台",
    code: "01 / 启动前门禁体检",
    title: "12 必检 + 7 建议，全绿再启原生 Claude",
    captionTitle: "控制台 · 启动前真实探针",
    captionBody: "按「代理节点 / Windows 环境 / 本机卫生」分组实测，未全绿直接双击 Claude 自动拦截防裸奔",
    desc: "启动原生 Claude Desktop 或 CLI 前，直连本机 Clash Verge 命名管道逐项实测代理、TUN、Fake-IP、IPv6、系统定位与本机污染残留；必须项未全绿锁定启动，查出隐患直接给出可逆一键修复。",
    terms: ["12 项硬门禁", "防裸奔自动接管", "Clash TUN & Fake-IP", "单号卫生锁"],
    points: [
      "严格按修改对象分三组：代理与节点 / Windows 系统环境 / Claude 本机卫生",
      "支持降权安全激活微软商店 MSIX 与经典 exe 版原生 Claude，不改官方程序本体",
      "环境未全绿时即使用户直接双击原生 Claude，也会自动拦下并切回控制台提醒",
    ],
    shotKey: "console",
  },
  {
    id: "audit",
    tabLabel: "账户审计",
    code: "02 / 双层风控体检",
    title: "本地只读扫描 + 按需云端核验",
    captionTitle: "账户审计 · 双层融合体检",
    captionBody: "第一层纯本地零轮询，第二层按需一次性云端核验（sk 明文内存覆零零落盘）",
    desc: "不保存长期密码也能评估账号健康度：区分「官方红线 / 社区经验 / 隐私降噪」，内置 100 分制风控参考分与 7 类 HTTP 403 精准消歧，帮你在异常升级前提前排雷。",
    terms: ["本地只读零轮询", "sk 用完即焚零落盘", "7 类 403 消歧", "Persona KYC & Portal"],
    points: [
      "第一层纯本地只读扫描配置与离线节律，绝不解密浏览器 Cookie 或后台偷跑账号轮询",
      "第二层按需粘贴 sessionKey 一次性 GET 核验，强制走本机代理且用完原地内存清零",
      "集成实时异常日志流与白皮书级防封宝典，精准区分 CF 入口盾、背景 403 与封号实锤",
    ],
    shotKey: "audit",
  },
  {
    id: "nodes",
    tabLabel: "节点流量",
    code: "03 / 节点验纯与流控",
    title: "筛出干净节点，盯紧每条实时连接",
    captionTitle: "节点流量 · 纯净度与双平台实测",
    captionBody: "实测 ISP / 机房 / 共享代理 / 滥用评级与 Claude + AGY 准入，自动隔离禁区节点",
    desc: "多源情报库实测出口 IP 归属、ASN 类型与滥用评级，同步验证 Claude (API / 网页 CF 盾) 与 Google Antigravity (AGY) 准入；实时监控桌面端、CLI 与网页端连接，发现脱组直连即刻处理。",
    terms: ["ISP / 机房 / 滥用评级", "Claude + AGY 双实测", "落地禁区自动隔离", "同区主备热切"],
    points: [
      "自动识别 HK / MO / CN / RU 等真实落地禁区与 CF 拉黑节点并单独移入隔离区",
      "按延迟、断连率、抖动与 24h 出口漂移综合评分，支持同区热备一键切换锁定",
      "实时连接列表清晰区分桌面客户端 / CLI / 网页端来源，屏蔽第三方遥测域名",
    ],
    shotKey: "nodes",
  },
  {
    id: "settings",
    tabLabel: "安全策略",
    code: "04 / 4 层防线与可逆恢复",
    title: "断流 2 秒热熔断，改系统 100% 可撤回",
    captionTitle: "安全策略 · 4 层纵深防护闭环",
    captionBody: "启动前拦裸奔 → 运行中锁链路 → 断流 2 秒热熔断 → 强杀清遥测与一键还原",
    desc: "切网、电脑休眠唤醒或主力节点掉线时自动触发 2 秒热熔断（Clash 掐流 + 防火墙封出站 + Win32 强杀进程树），防止真实 IP 外露；所有系统与 Clash 改动均留存首次基线，随时无损撤回。",
    terms: ["4 层纵深闭环", "休眠切网 15s 预阻断", "首次基线快照", "5 步一键网络急救"],
    points: [
      "业务域、人机盾与 Stripe 支付域同步锁进 Claude-Fixed，禁用 QUIC 消除双出口风控",
      "强杀后自动清扫 ~/.claude/telemetry 遥测缓存并开启 45 秒防复活盯防",
      "6 项系统与规则改动支持单项/批量精准撤回，配套无门槛 5 步「一键网络急救」",
    ],
    shotKey: "settings",
  },
  {
    id: "aitools",
    tabLabel: "AI 工具箱",
    code: "05 / 试炼与共创",
    title: "封号骑士传互动试炼 + 生态功能祈愿池",
    captionTitle: "AI 工具箱 · 趣味避坑与需求投票",
    captionBody: "三章防封互动试炼寓教于乐，10 项生态功能祈愿池直连版本规划",
    desc: "把晦涩的代理隔离、KYC 应对与高敏期风控知识做成可上手游玩的「封号骑士传」三章试炼，同时开放「功能祈愿池」，让你直接为下一阶段最期待的 AI 生态能力投票或写下心愿。",
    terms: ["三章防封试炼", "Clash 护甲与 KYC 实战", "10 项生态祈愿投票", "自定义心愿"],
    points: [
      "三章互动关卡覆盖节点纯净度、代理护甲、KYC 申诉与防封红线等真实场景",
      "支持从 10 项热门生态能力中单选投票或提交自定义心愿，驱动后续版本迭代",
    ],
    shotKey: "aitools",
  },
];

const METRICS = [
  {
    kicker: "启动前门禁体检",
    dot: "ok",
    val: "12 必检 + 7 建议",
    sub: "全绿才解锁安全启动，防裸奔直连",
  },
  {
    kicker: "节点纯净度实测",
    dot: "blue",
    val: "ISP / 禁区隔离",
    sub: "Claude + AGY 双测，自动筛除脏节点",
  },
  {
    kicker: "运行期纵深防线",
    dot: "ok",
    val: "4 层 · 2 秒热熔断",
    sub: "掐流 + 防火墙封出站 + 强杀清遥测",
  },
  {
    kicker: "安全与可逆红线",
    dot: "blue",
    val: "100% 可逆",
    sub: "首次基线一键撤回 · 0 读对话 · sk 即焚",
  },
];

const PROTECTION_STEPS = [
  {
    num: "1",
    name: "启动前拦裸奔",
    desc: "12 项必检未全绿禁止直连；直接双击原生 Claude 自动拦下并切回控制台。",
    danger: false,
  },
  {
    num: "2",
    name: "运行中锁链路",
    desc: "业务域、人机盾与 Stripe 同步锁进 Claude-Fixed，禁用 QUIC 防双出口并盯紧脱组。",
    danger: false,
  },
  {
    num: "3",
    name: "异常断流 2 秒热熔断",
    desc: "切网、休眠或主力节点掉线立即 Clash 掐流 + 防火墙封出站 + Win32 强杀进程树。",
    danger: true,
  },
  {
    num: "4",
    name: "强杀后防回传",
    desc: "清扫 ~/.claude/telemetry 遥测缓存 + 45 秒防复活盯防；配套 6 项一键还原与网络急救。",
    danger: false,
  },
];

const BENTO_FEATURES = [
  {
    icon: ICONS.hud,
    title: "双形态悬浮雷达 HUD",
    desc: "独立轻量卡片 / 圆形玻璃球自由切换，支持多屏外缘自动贴边收起，随时查看出口延迟、防漏状态与本地融合额度。",
    tag: "Multi-Monitor Auto Dock",
  },
  {
    icon: ICONS.audit,
    title: "对话 0 读取 · sk 用完即焚",
    desc: "本地节律分析仅解析时间戳与计数，绝不读取或上传任何对话正文；云端核验强制走代理并在内存中原地覆零。",
    tag: "Zero Content Read · Zeroize",
  },
  {
    icon: ICONS.bolt,
    title: "绝不破坏订阅 · 6 项一键还原",
    desc: "首次改写系统或 Clash 规则前自动落盘基线快照，100% 保留用户原有订阅；异常断网可随时触发 5 步一键网络急救。",
    tag: "First-Write-Wins · Self-Heal",
  },
  {
    icon: ICONS.key,
    title: "外连白名单门禁 · 开源可审计",
    desc: "基于 Rust + Tauri v2 构建，静态契约锁死全部生产外连域名，客户端内置 Ed25519 公钥验签一键升级，源码全公开。",
    tag: "SECURITY-AUDIT · Ed25519 · GPL-3.0",
  },
];

interface AppState {
  theme: "dark" | "light";
  sourceMode: "loading" | "live" | "fallback";
  latest: ReleaseItem;
  history: ReleaseItem[];
  activeTab: number;
  lightboxIndex: number | null;
  showHistory: boolean;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "约 10.6 MB";
  const mb = bytes / (1024 * 1024);
  return mb >= 1 ? `${mb.toFixed(2)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function formatDate(isoOrDate: string): string {
  if (!isoOrDate) return staticData.fallbackDate;
  return isoOrDate.slice(0, 10);
}

function getShotSrc(shotKey: ShowcaseScreen["shotKey"], theme: "dark" | "light"): string {
  return `/screenshots/${shotKey}-${theme}.webp?v=0412`;
}

function buildFallbackRelease(): ReleaseItem {
  const ver = staticData.fallbackVersion;
  return {
    version: ver,
    publishedAt: staticData.fallbackDate,
    filename: staticData.fallbackFilename,
    url: `${SITE_CONFIG.githubReleasesUrl}/download/v${ver}/${staticData.fallbackFilename}`,
    releasePageUrl: `${SITE_CONFIG.githubReleasesUrl}/tag/v${ver}`,
    sizeBytes: 0,
    sha256: "",
    platform: "windows-x86_64",
    installerType: "NSIS",
    minOs: "Windows 10 / 11 (x64)",
  };
}

function readInitialTheme(): "dark" | "light" {
  const attr = document.documentElement.getAttribute("data-theme");
  return attr === "light" ? "light" : "dark";
}

const state: AppState = {
  theme: readInitialTheme(),
  sourceMode: "loading",
  latest: buildFallbackRelease(),
  history: [],
  activeTab: 0,
  lightboxIndex: null,
  showHistory: false,
};

let toastTimer: number | undefined;

function showToast(message: string): void {
  let el = document.getElementById("site-toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "site-toast";
    el.className = "toast";
    el.setAttribute("role", "status");
    document.body.appendChild(el);
  }
  el.textContent = message;
  el.classList.add("is-open");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    el?.classList.remove("is-open");
  }, 2400);
}

function notifyDirectDownload(filename: string): void {
  showToast(`已触发直接下载 ${filename}，请留意浏览器下载栏`);
}

async function copyText(text: string, buttonEl: HTMLButtonElement | null, toastMsg: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    if (buttonEl) {
      const prev = buttonEl.innerHTML;
      buttonEl.classList.add("is-copied");
      buttonEl.innerHTML = `${ICONS.check}<span>已复制</span>`;
      window.setTimeout(() => {
        buttonEl.classList.remove("is-copied");
        buttonEl.innerHTML = prev;
      }, 1700);
    }
    showToast(toastMsg);
  } catch {
    showToast("复制失败，请手动选中复制");
  }
}

function setTheme(next: "dark" | "light"): void {
  state.theme = next;
  document.documentElement.setAttribute("data-theme", next);
  try {
    localStorage.setItem("fd-site-theme", next);
  } catch {
    // 隐私模式下忽略
  }
  render();
}

function openLightbox(index: number): void {
  state.lightboxIndex = (index + SCREENS.length) % SCREENS.length;
  render();
}

function closeLightbox(): void {
  if (state.lightboxIndex === null) return;
  state.lightboxIndex = null;
  render();
}

function renderHistoryPanel(): string {
  const list = state.history.filter((item) => item.version !== state.latest.version);
  if (!state.showHistory || list.length === 0) return "";

  const rows = list
    .map(
      (item) => `
      <tr>
        <td class="mono" style="color: var(--text-strong); font-weight: 600;">v${escapeHtml(item.version)}</td>
        <td class="mono">${escapeHtml(formatDate(item.publishedAt))}</td>
        <td class="mono">${escapeHtml(formatBytes(item.sizeBytes))}</td>
        <td class="mono" title="${escapeHtml(item.sha256)}">${escapeHtml(item.sha256 ? `${item.sha256.slice(0, 12)}…` : "—")}</td>
        <td style="text-align: right;">
          <a class="mini-btn" href="${escapeHtml(item.url)}" data-direct-download="${escapeHtml(item.filename)}">
            ${ICONS.download}<span>直接下载</span>
          </a>
        </td>
      </tr>
    `
    )
    .join("");

  return `
    <div class="history-panel">
      <table class="history-table">
        <thead>
          <tr>
            <th>版本</th>
            <th>发布日期</th>
            <th>大小</th>
            <th>SHA-256 前缀</th>
            <th style="text-align: right;">安装包</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

function renderLightbox(): string {
  if (state.lightboxIndex === null) return "";
  const screen = SCREENS[state.lightboxIndex];
  const imgSrc = getShotSrc(screen.shotKey, state.theme);

  return `
    <div class="lightbox" id="lightbox-overlay" role="dialog" aria-modal="true" aria-label="界面高清预览">
      <div class="lightbox-inner">
        <div class="lightbox-bar">
          <div>
            <strong>${escapeHtml(screen.tabLabel)}</strong>
            <span style="color: #94a3b8; margin-left: 10px; font-size: 12.5px;">${escapeHtml(screen.captionBody)}</span>
          </div>
          <div class="lightbox-controls">
            <button type="button" class="lb-btn" id="lb-prev" aria-label="上一张">${ICONS.chevronLeft}</button>
            <button type="button" class="lb-btn" id="lb-next" aria-label="下一张">${ICONS.chevronRight}</button>
            <button type="button" class="lb-btn" id="lb-close" aria-label="关闭预览">${ICONS.close}</button>
          </div>
        </div>
        <img class="lightbox-img" src="${escapeHtml(imgSrc)}" alt="${escapeHtml(screen.title)}" />
      </div>
    </div>
  `;
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) return;

  const rel = state.latest;
  const activeScreen = SCREENS[state.activeTab] || SCREENS[0];
  const verifyCmd = `Get-FileHash ".\\${rel.filename}" -Algorithm SHA256`;
  const historyCount = state.history.filter((x) => x.version !== rel.version).length;

  root.innerHTML = `
    <div class="bg-scene" aria-hidden="true">
      <div class="bg-grid"></div>
      <div class="bg-top-glow"></div>
    </div>

    <header class="site-header">
      <div class="container header-inner">
        <a class="brand" href="#top">
          <img class="brand-icon" src="/app-icon.png" alt="FD Claude 安全启动器图标" width="26" height="26" />
          <span class="brand-name">${escapeHtml(staticData.displayName)}</span>
          <span class="version-pill">v${escapeHtml(rel.version)}</span>
        </a>

        <nav class="nav-links" aria-label="主导航">
          <a href="#stage">实机界面</a>
          <a href="#showcase">五大模块</a>
          <a href="#features">安全透明</a>
          <a href="#download">直接下载</a>
        </nav>

        <div class="header-actions">
          <a class="icon-btn" href="${escapeHtml(SITE_CONFIG.githubUrl)}" target="_blank" rel="noopener noreferrer">
            ${ICONS.github}<span>GitHub</span>
          </a>
          <button type="button" class="icon-btn" id="theme-toggle-btn" aria-label="切换浅色或暗色主题">
            ${state.theme === "dark" ? ICONS.sun : ICONS.moon}
            <span>${state.theme === "dark" ? "浅色" : "暗色"}</span>
          </button>
        </div>
      </div>
    </header>

    <main id="top">
      <section class="hero">
        <div class="container">
          <div class="hero-badge-row">
            <span class="pill-badge is-live">
              <span class="dot-pulse"></span>
              <span>现网最新版 v${escapeHtml(rel.version)} · GitHub 官方直链</span>
            </span>
            <span class="pill-badge">Windows 10/11 x64 · ${escapeHtml(staticData.license)} 免费开源 · 配合 Clash Verge Rev</span>
          </div>

          <h1 class="hero-title">
            官方原生 Claude 安全启动器<br />
            <span class="hero-title-accent">环境体检 <span class="title-dot">·</span> 节点验纯 <span class="title-dot">·</span> 4 层防封护航</span>
          </h1>

          <p class="hero-sub">
            直接启动本机<strong>官方原生 Claude Desktop &amp; CLI</strong>，不套壳、不中转、不存账号密码。<br />
            启动前 12 必检 + 7 建议扫清系统隐患与脏节点，运行中锁链路、断流 2 秒热熔断，全部改写 100% 可逆。
          </p>

          <div class="hero-cta-row">
            <a class="btn-primary" href="${escapeHtml(rel.url)}" data-direct-download="${escapeHtml(rel.filename)}">
              ${ICONS.download}
              <span>直接下载 Windows 安装包 (v${escapeHtml(rel.version)})</span>
            </a>
            <a class="btn-secondary" href="#download">
              ${ICONS.terminal}
              <span>SHA-256 校验指纹</span>
            </a>
          </div>

          <div class="hero-meta">
            <span>${escapeHtml(rel.filename)}</span>
            <span class="meta-sep">·</span>
            <span>${escapeHtml(formatBytes(rel.sizeBytes))}</span>
            <span class="meta-sep">·</span>
            <span>更新于 ${escapeHtml(formatDate(rel.publishedAt))}</span>
            <span class="meta-sep">·</span>
            <a class="audit-link" href="${escapeHtml(SITE_CONFIG.securityAuditUrl)}" target="_blank" rel="noopener noreferrer">
              查看开源安全审计白皮书 ↗
            </a>
          </div>

          <div class="metric-bar">
            ${METRICS.map(
              (m) => `
              <div class="metric-cell">
                <div class="metric-kicker">
                  <span class="m-dot ${m.dot === "blue" ? "is-blue" : ""}"></span>
                  <span>${escapeHtml(m.kicker)}</span>
                </div>
                <div class="metric-val">${escapeHtml(m.val)}</div>
                <div class="metric-sub">${escapeHtml(m.sub)}</div>
              </div>
            `
            ).join("")}
          </div>

          <div class="stage-wrap" id="stage">
            <div class="stage-tabs" role="tablist" aria-label="界面实景切换">
              ${SCREENS.map(
                (scr, idx) => `
                <button
                  type="button"
                  role="tab"
                  aria-selected="${idx === state.activeTab ? "true" : "false"}"
                  class="stage-tab ${idx === state.activeTab ? "is-active" : ""}"
                  data-stage-tab="${idx}"
                >
                  ${escapeHtml(scr.tabLabel)}
                </button>
              `
              ).join("")}
            </div>

            <div class="stage-shell">
              <div class="stage-frame" data-open-lightbox="${state.activeTab}" title="点击全屏高清预览">
                <img
                  class="stage-img"
                  src="${escapeHtml(getShotSrc(activeScreen.shotKey, state.theme))}"
                  alt="${escapeHtml(activeScreen.title)}"
                  width="1280"
                  height="800"
                />
                <span class="zoom-chip">${ICONS.expand}<span>全屏高清预览</span></span>
              </div>
            </div>

            <div class="stage-caption-bar">
              <strong>${escapeHtml(activeScreen.captionTitle)}</strong>
              <span>${escapeHtml(activeScreen.captionBody)}</span>
            </div>
          </div>
        </div>
      </section>

      <section class="loop-section" aria-label="四层纵深防护闭环">
        <div class="container">
          <div class="loop-card">
            <div class="loop-head">
              <div class="loop-title">
                <span class="loop-icon">${ICONS.shield}</span>
                <span>核心机制 · 4 层纵深防护与 2 秒热熔断闭环</span>
                <span class="loop-badge">开源可审计 · 零黑箱</span>
              </div>
              <span class="loop-note">不修改官方 Claude 程序本体 · 仅通过系统与 Clash 可逆规则护航</span>
            </div>

            <div class="loop-grid">
              ${PROTECTION_STEPS.map(
                (step) => `
                <div class="loop-step ${step.danger ? "is-danger" : ""}">
                  <div class="step-top">
                    <span class="step-num">${escapeHtml(step.num)}</span>
                    <span class="step-name">${escapeHtml(step.name)}</span>
                  </div>
                  <div class="step-desc">${escapeHtml(step.desc)}</div>
                </div>
              `
              ).join("")}
            </div>
          </div>
        </div>
      </section>

      <section class="section" id="showcase">
        <div class="container">
          <div class="section-center-head">
            <div class="section-kicker">LIVE INTERFACE</div>
            <h2 class="section-title">五大核心界面，真实所见即所得</h2>
            <p class="section-sub">全部截取自软件实机界面，右上角切换深 / 浅双主题即可实时对比视觉效果。</p>
          </div>

          <div class="showcase-stack">
            ${SCREENS.map(
              (scr, idx) => `
              <article class="showcase-row ${idx % 2 === 1 ? "is-reverse" : ""}">
                <div class="showcase-copy">
                  <span class="showcase-num">${escapeHtml(scr.code)}</span>
                  <h3 class="showcase-title">${escapeHtml(scr.title)}</h3>
                  <p class="showcase-desc">${escapeHtml(scr.desc)}</p>
                  <div class="term-pills">
                    ${scr.terms.map((t) => `<span class="term-pill">${escapeHtml(t)}</span>`).join("")}
                  </div>
                  <ul class="showcase-points">
                    ${scr.points
                      .map((p) => `<li><span class="point-dot"></span><span>${escapeHtml(p)}</span></li>`)
                      .join("")}
                  </ul>
                </div>

                <div class="shot-card-media" data-open-lightbox="${idx}" title="点击全屏高清查看">
                  <img
                    src="${escapeHtml(getShotSrc(scr.shotKey, state.theme))}"
                    alt="${escapeHtml(scr.title)}"
                    loading="lazy"
                    width="1280"
                    height="800"
                  />
                  <span class="zoom-chip">${ICONS.expand}<span>放大查看</span></span>
                </div>
              </article>
            `
            ).join("")}
          </div>
        </div>
      </section>

      <section class="section" id="features">
        <div class="container">
          <div class="section-center-head">
            <div class="section-kicker">SECURITY &amp; TRANSPARENCY</div>
            <h2 class="section-title">开源透明、克制、不越界</h2>
            <p class="section-sub">
              全部生产外连域名白名单、提权写操作清单与凭据零落盘核查指引均已写入
              <a class="inline-link" href="${escapeHtml(SITE_CONFIG.securityAuditUrl)}" target="_blank" rel="noopener noreferrer">SECURITY-AUDIT.md ↗</a>
            </p>
          </div>

          <div class="bento-grid">
            ${BENTO_FEATURES.map(
              (item) => `
              <article class="bento-card">
                <div class="bento-icon">${item.icon}</div>
                <h3>${escapeHtml(item.title)}</h3>
                <p>${escapeHtml(item.desc)}</p>
                <span class="bento-tag">${escapeHtml(item.tag)}</span>
              </article>
            `
            ).join("")}
          </div>
        </div>
      </section>

      <section class="section" id="download">
        <div class="container">
          <div class="section-center-head" style="margin-bottom: 24px;">
            <div class="section-kicker">DIRECT DOWNLOAD</div>
            <h2 class="section-title">立即获取 Windows 安装包</h2>
            <p class="section-sub">直连 GitHub Releases 官方构建，本页静默直接下载，附带完整 SHA-256 指纹校验。</p>
          </div>

          <div class="download-shell">
            <div class="download-box">
              <div class="dl-top">
                <div class="dl-title-group">
                  <span class="dl-filename">${escapeHtml(rel.filename)}</span>
                  <div class="dl-submeta">
                    <span>版本 v${escapeHtml(rel.version)}</span>
                    <span>大小 ${escapeHtml(formatBytes(rel.sizeBytes))}</span>
                    <span>发布 ${escapeHtml(formatDate(rel.publishedAt))}</span>
                    <span>Windows 10/11 x64 (NSIS)</span>
                  </div>
                </div>
                <a class="btn-primary btn-primary-sm" href="${escapeHtml(rel.url)}" data-direct-download="${escapeHtml(rel.filename)}">
                  ${ICONS.download}<span>直接下载</span>
                </a>
              </div>

              <div class="hash-stack">
                <div class="hash-block">
                  <div class="hash-row">
                    <span class="hash-title">SHA-256 指纹（GitHub 官方生成）</span>
                    ${
                      rel.sha256
                        ? `<button type="button" class="mini-btn" id="copy-sha-btn">${ICONS.copy}<span>复制</span></button>`
                        : ""
                    }
                  </div>
                  <code class="hash-code">${escapeHtml(rel.sha256 || "同步中…")}</code>
                </div>

                <div class="hash-block">
                  <div class="hash-row">
                    <span class="hash-title">${ICONS.terminal}<span>PowerShell 本地校验</span></span>
                    <button type="button" class="mini-btn" id="copy-cmd-btn">${ICONS.copy}<span>复制</span></button>
                  </div>
                  <code class="hash-code">${escapeHtml(verifyCmd)}</code>
                </div>
              </div>

              <div class="dl-foot-note">
                <span>需配合 Clash Verge Rev 使用；若 Windows SmartScreen 弹出提示，核对 SHA-256 一致后选择“仍要运行”即可。</span>
                ${
                  historyCount > 0
                    ? `<button type="button" class="mini-btn" id="toggle-history-btn"><span>${
                        state.showHistory ? "收起历史版本" : `历史版本 (${historyCount})`
                      }</span>${ICONS.chevronDown}</button>`
                    : ""
                }
              </div>

              ${renderHistoryPanel()}
            </div>
          </div>
        </div>
      </section>
    </main>

    <footer class="site-footer">
      <div class="container footer-inner">
        <div>
          © ${new Date().getFullYear()} ${escapeHtml(staticData.displayName)} (${escapeHtml(new URL(SITE_CONFIG.siteOrigin).host)}) · ${escapeHtml(staticData.license)} 开源协议
        </div>
        <div class="footer-links">
          <a href="${escapeHtml(SITE_CONFIG.githubUrl)}" target="_blank" rel="noopener noreferrer">GitHub 源码</a>
          <a href="${escapeHtml(SITE_CONFIG.securityAuditUrl)}" target="_blank" rel="noopener noreferrer">安全审计白皮书</a>
          <a href="${escapeHtml(SITE_CONFIG.githubReleasesUrl)}" target="_blank" rel="noopener noreferrer">全部 Releases</a>
        </div>
      </div>
    </footer>

    ${renderLightbox()}
  `;

  document.getElementById("theme-toggle-btn")?.addEventListener("click", () => {
    setTheme(state.theme === "dark" ? "light" : "dark");
  });

  document.querySelectorAll<HTMLAnchorElement>("a[data-direct-download]").forEach((anchor) => {
    anchor.addEventListener("click", () => {
      const filename = anchor.getAttribute("data-direct-download") || rel.filename;
      notifyDirectDownload(filename);
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-stage-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.getAttribute("data-stage-tab"));
      if (Number.isInteger(idx) && idx >= 0 && idx < SCREENS.length) {
        state.activeTab = idx;
        render();
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-open-lightbox]").forEach((el) => {
    el.addEventListener("click", () => {
      const idx = Number(el.getAttribute("data-open-lightbox"));
      if (Number.isInteger(idx)) openLightbox(idx);
    });
  });

  document.getElementById("lightbox-overlay")?.addEventListener("click", (ev) => {
    if ((ev.target as HTMLElement)?.id === "lightbox-overlay") closeLightbox();
  });
  document.getElementById("lb-close")?.addEventListener("click", closeLightbox);
  document.getElementById("lb-prev")?.addEventListener("click", () => {
    if (state.lightboxIndex !== null) openLightbox(state.lightboxIndex - 1);
  });
  document.getElementById("lb-next")?.addEventListener("click", () => {
    if (state.lightboxIndex !== null) openLightbox(state.lightboxIndex + 1);
  });

  const shaBtn = document.getElementById("copy-sha-btn") as HTMLButtonElement | null;
  shaBtn?.addEventListener("click", () => {
    if (state.latest.sha256) void copyText(state.latest.sha256, shaBtn, "已复制 SHA-256 指纹");
  });

  const cmdBtn = document.getElementById("copy-cmd-btn") as HTMLButtonElement | null;
  cmdBtn?.addEventListener("click", () => {
    void copyText(verifyCmd, cmdBtn, "已复制 PowerShell 校验命令");
  });

  document.getElementById("toggle-history-btn")?.addEventListener("click", () => {
    state.showHistory = !state.showHistory;
    render();
  });
}

window.addEventListener("keydown", (ev) => {
  if (state.lightboxIndex === null) return;
  if (ev.key === "Escape") closeLightbox();
  else if (ev.key === "ArrowLeft") openLightbox(state.lightboxIndex - 1);
  else if (ev.key === "ArrowRight") openLightbox(state.lightboxIndex + 1);
});

function parseGithubReleases(rawList: unknown[]): ReleaseItem[] {
  const items: ReleaseItem[] = [];
  for (const entry of rawList) {
    if (!entry || typeof entry !== "object") continue;
    const rel = entry as Record<string, unknown>;
    if (rel.draft || rel.prerelease) continue;
    const assets = Array.isArray(rel.assets) ? rel.assets : [];
    const exe = assets.find((a) => {
      if (!a || typeof a !== "object") return false;
      const name = (a as Record<string, unknown>).name;
      return typeof name === "string" && name.toLowerCase().endsWith("-setup.exe");
    }) as Record<string, unknown> | undefined;

    if (!exe || typeof exe.browser_download_url !== "string") continue;
    const version = String(rel.tag_name || "").replace(/^v/i, "").trim();
    if (!version) continue;

    const digestRaw = typeof exe.digest === "string" ? exe.digest.trim() : "";
    const shaMatch = digestRaw.match(/^sha256:([a-fA-F0-9]{64})$/);

    items.push({
      version,
      publishedAt: String(rel.published_at || rel.created_at || ""),
      filename: String(exe.name),
      url: exe.browser_download_url,
      releasePageUrl: String(rel.html_url || `${SITE_CONFIG.githubReleasesUrl}/tag/v${version}`),
      sizeBytes: Number(exe.size) || 0,
      sha256: shaMatch ? shaMatch[1].toUpperCase() : "",
      platform: "windows-x86_64",
      installerType: "NSIS",
      minOs: "Windows 10 / 11 (x64)",
    });
  }
  return items;
}

async function hydrateReleases(): Promise<void> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 6000);

  try {
    const res = await fetch(SITE_CONFIG.releasesApiPath, {
      method: "GET",
      signal: controller.signal,
    });
    const contentType = res.headers.get("content-type") || "";
    if (res.ok && contentType.includes("application/json")) {
      const manifest = (await res.json()) as Partial<ReleasesManifest>;
      if (manifest?.latest?.version && manifest?.latest?.url) {
        state.latest = manifest.latest;
        state.history = Array.isArray(manifest.history) ? manifest.history : [manifest.latest];
        state.sourceMode = "live";
        render();
        return;
      }
    }

    const ghRes = await fetch(SITE_CONFIG.githubApiReleasesUrl, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    });
    if (!ghRes.ok) throw new Error(`HTTP ${ghRes.status}`);
    const ghJson = (await ghRes.json()) as unknown;
    const history = Array.isArray(ghJson) ? parseGithubReleases(ghJson) : [];
    if (history.length === 0) throw new Error("empty releases");

    state.latest = history[0];
    state.history = history;
    state.sourceMode = "live";
    render();
  } catch {
    state.sourceMode = "fallback";
    render();
  } finally {
    window.clearTimeout(timeout);
  }
}

render();
void hydrateReleases();
