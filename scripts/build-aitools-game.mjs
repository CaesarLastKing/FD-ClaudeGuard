import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const srcHtmlPath = path.join(root, "docs/mockups/ui-v3-aitools-rf-arena-preview.html");
const outDir = path.join(root, "public/aitools-game");
const outHtmlPath = path.join(outDir, "index.html");
const outThemeInitPath = path.join(outDir, "theme-init.js");
const outGameJsPath = path.join(outDir, "game.js");

fs.mkdirSync(outDir, { recursive: true });
let html = fs.readFileSync(srcHtmlPath, "utf8");

// 1. 将原型预览用的 ../../public/aitools-game/sprites/ 还原为生产同级 ./sprites/，并兜底替换 3 张已压缩为 JPG 的大海报路径
html = html
  .replaceAll("../../public/aitools-game/sprites/", "./sprites/")
  .replaceAll("ch1_clear_banner.png", "ch1_clear_banner.jpg")
  .replaceAll("ch2_finale_banner.png", "ch2_finale_banner.jpg")
  .replaceAll("death_first_step_banner.png", "death_first_step_banner.jpg");

// 2. 移除硬编码的 data-theme="dark"，改为 <head> 首行外置 theme-init.js 同步首帧对齐主题（0ms 零闪黑）
html = html.replace(
  /<html\s+lang="zh-CN"\s+data-theme="dark"\s*>/i,
  '<html lang="zh-CN">'
);
if (!html.includes("./theme-init.js")) {
  html = html.replace(
    '<meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0" />\n  <script src="./theme-init.js"></script>'
  );
}

// 3. 注入生产嵌入式布局 + 全站设计系统严格对齐样式
//    - 彻底清除 .preview-stage 残余的 padding: 9px 18px 13px（解决顶栏悬浮缝隙与左侧 18px 灰条）
//    - 页头高度严格对齐 58px / padding: 0 24px / 标题 16.5px（与控制台、账户审计、节点流量四页一致）
//    - 主内容区 padding 严格对齐 14px 12px 20px（四页左侧边界严格齐平于 12px）
//    - 双入口卡片重塑为全站统一商业设计标准：10px 圆角 + 上半清晰头图带（高对比毛玻璃角标）+ 下半标准 var(--bg-card) 信息区
//    - 暂停浮条上移避让底部 Clash 护甲条
const embedCss = `
    /* === 生产嵌入式布局与全站 UI 标准严格对齐（自动合入 AiToolsPage） === */
    html, body {
      margin: 0 !important;
      padding: 0 !important;
      width: 100% !important;
      height: 100% !important;
      overflow: hidden !important;
      background: var(--bg-canvas) !important;
    }
    .preview-stage {
      width: 100% !important;
      height: 100% !important;
      padding: 0 !important;
      margin: 0 !important;
      gap: 0 !important;
      align-items: stretch !important;
      justify-content: flex-start !important;
      background: var(--bg-canvas) !important;
    }
    .preview-bar,
    .window-chrome,
    .sidebar {
      display: none !important;
    }
    .app-window {
      width: 100% !important;
      height: 100% !important;
      max-width: none !important;
      max-height: none !important;
      min-height: 0 !important;
      margin: 0 !important;
      border: none !important;
      border-radius: 0 !important;
      box-shadow: none !important;
      background: var(--bg-canvas) !important;
    }
    .app-body {
      height: 100% !important;
      min-height: 0 !important;
    }
    .main-area {
      width: 100% !important;
      height: 100% !important;
      border-radius: 0 !important;
      background: var(--bg-canvas) !important;
    }

    /* 页头严格对齐全站 58px / 24px / 16.5px 标准 */
    .page-hd {
      height: 58px !important;
      padding: 0 24px !important;
      background: var(--bg-header) !important;
      border-bottom: 1px solid var(--divider) !important;
      gap: 14px !important;
    }
    .page-title {
      font-size: 16.5px !important;
      font-weight: 500 !important;
      letter-spacing: -0.015em !important;
      line-height: 1.25 !important;
      color: var(--text-strong) !important;
    }
    .page-sub {
      font-size: 11.5px !important;
      color: var(--text-3) !important;
    }

    /* 主内容区对齐控制台 / 账户审计 / 节点流量 14px 12px 20px 边距与 12px 间距标准 */
    .hub-workspace {
      padding: 14px 12px 20px !important;
      gap: 12px !important;
    }
    .hub-sec-bar {
      padding: 0 2px !important;
    }
    .hub-grid-a {
      gap: 12px !important;
    }

    /* 100% 保留定稿原版全画幅沉浸渐隐双入口卡，仅修复浅色模式下右卡左上角「生态需求投票」在深色云雾上文字隐身问题 */
    [data-theme="light"] .card-a.is-wish-card .card-imm-eyebrow {
      color: rgba(241, 245, 249, 0.94) !important;
      text-shadow: 0 1px 4px rgba(15, 23, 42, 0.65) !important;
    }

    /* 修复小游戏暂停浮条与底部护甲栏重叠：上移留足安全距离 */
    .pause-overlay {
      bottom: 66px !important;
      right: 14px !important;
    }

    /* 修复窄/中宽嵌入式画布下左上英雄卡压盖顶部战术条：左右锁定安全走廊，绝不重叠 */
    .hero-hud-card {
      left: 10px !important;
      top: 10px !important;
      width: 192px !important;
      padding: 6px 10px !important;
    }
    .top-hud-stack {
      top: 10px !important;
      left: 214px !important;
      right: 214px !important;
      transform: none !important;
      max-width: none !important;
    }
    .top-hud-stack .mission-guide-bar {
      max-width: 100% !important;
    }
  </style>`;

html = html.replace("  </style>", embedCss);

// 4. 提取内联 <script> 为独立外置 game.js，避免 Tauri 2 CSP 自动注入 sha256 hash 导致内联事件失效
const scriptOpenIdx = html.indexOf("  <script>");
const scriptCloseIdx = html.lastIndexOf("  </script>");
if (scriptOpenIdx === -1 || scriptCloseIdx === -1 || scriptCloseIdx <= scriptOpenIdx) {
  throw new Error("Cannot locate main <script> block in mockup HTML");
}

let htmlWithoutScript =
  html.slice(0, scriptOpenIdx) +
  '  <script src="./game.js"></script>' +
  html.slice(scriptCloseIdx + "  </script>".length);

let gameScript = html.slice(scriptOpenIdx + "  <script>".length, scriptCloseIdx);

// 5. 让 game.js 的 theme 变量首帧即与 theme-init.js 对齐（彻底消除变量与 DOM 脱节或闪回黑）
const origThemeDecl = 'let theme = "dark";';
if (!gameScript.includes(origThemeDecl)) {
  throw new Error('Cannot locate `let theme = "dark";` in mockup script');
}
gameScript = gameScript.replace(
  origThemeDecl,
  'let theme = (window.__FD_INITIAL_THEME === "light" || window.__FD_INITIAL_THEME === "dark") ? window.__FD_INITIAL_THEME : (document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark");'
);

// 5.1 下移寓言剧情浮幕基准高度，彻底避让左上角英雄状态卡（底缘约 88px），杜绝文字被盖
const origBannerTop = 'const baseTop = (g.act === 3 && g.act3 && g.act3.active) ? 100 : 68;';
if (gameScript.includes(origBannerTop)) {
  gameScript = gameScript.replace(
    origBannerTop,
    'const baseTop = (g.act === 3 && g.act3 && g.act3.active) ? 112 : 98;'
  );
}

// 6. 将全部静态 HTML 和 game.js 动态模板中的内联事件属性转换为 data-fd-* 事件委托（零 eval、100% 免疫任何严格 CSP）
const SUPPORTED_CLICK_ACTIONS = new Set([
  "cancelHubWishModal()",
  "chooseAct3Ending('agree')",
  "chooseAct3Ending('refuse')",
  "closeCodexModal()",
  "closeGameToHubFromFinal()",
  "closeHubWishModal()",
  "closeWishModal()",
  "confirmEnterAct2FromClearModal()",
  "debugAct3Melee()",
  "debugCraftEntityShield()",
  "debugDropShieldNow()",
  "debugFullArmorDemo()",
  "debugGetFdBlessing()",
  "debugGetPrincessCape()",
  "debugStartAct2()",
  "debugStartAct3()",
  "debugTriggerAct3Finale()",
  "debugTriggerAppeal()",
  "dismissSpotlightStep()",
  "enterAct3FromFinale()",
  "enterGameFromHub()",
  "enterHubMode()",
  "event.stopPropagation(); enterGameFromHub();",
  "event.stopPropagation(); openHubWishModal();",
  "if(event.target===this) cancelHubWishModal()",
  "if(event.target===this) closeCodexModal()",
  "if(event.target===this) closeHubWishModal()",
  "muteAllSpotlights()",
  "openChapter1ClearModal()",
  "openCodexModal()",
  "openHubWishModal()",
  "reforgeLifeToAct1('act3')",
  "reforgeLifeToAct1(false)",
  "reforgeLifeToAct1(true)",
  "resumeAfterBlessing()",
  "returnToHubFromGame()",
  "setTheme('dark')",
  "setTheme('light')",
  "startAct1Empty(false)",
  "startFullSpotlightTour()",
  "startGoddessDiceRoll()",
  "submitHubWishSelection()",
  "summonCustomWish()",
  "switchCodexTab('boss')",
  "switchCodexTab('env')",
  "switchCodexTab('hero')",
  "togglePause()",
  "toggleRecordsPopover()",
  "toggleSound()",
  "toggleStatsPopover()",
  "toggleTheme()",
]);

const SUPPORTED_INPUT_ACTIONS = new Set([
  "onCustomInput()",
  "onHubCustomInput()",
]);

const SUPPORTED_FOCUS_ACTIONS = new Set([
  "onHubCustomFocus()",
]);

const SUPPORTED_KEYDOWN_ACTIONS = new Set([
  "if(event.key==='Enter') submitHubWishSelection()",
  "if(event.key==='Enter') summonCustomWish()",
]);

function rewriteInlineAttrs(src, label) {
  let count = 0;
  const out = src.replace(
    /\bon(click|input|focus|keydown)\s*="([^"]*)"/gi,
    (_full, rawEvt, rawExpr) => {
      const evt = rawEvt.toLowerCase();
      const expr = rawExpr.trim();
      if (evt === "click" && !SUPPORTED_CLICK_ACTIONS.has(expr)) {
        throw new Error(`[${label}] Unsupported inline onclick expression: ${expr}`);
      }
      if (evt === "input" && !SUPPORTED_INPUT_ACTIONS.has(expr)) {
        throw new Error(`[${label}] Unsupported inline oninput expression: ${expr}`);
      }
      if (evt === "focus" && !SUPPORTED_FOCUS_ACTIONS.has(expr)) {
        throw new Error(`[${label}] Unsupported inline onfocus expression: ${expr}`);
      }
      if (evt === "keydown" && !SUPPORTED_KEYDOWN_ACTIONS.has(expr)) {
        throw new Error(`[${label}] Unsupported inline onkeydown expression: ${expr}`);
      }
      count += 1;
      return `data-fd-${evt}="${expr}"`;
    }
  );
  return { out, count };
}

const staticRes = rewriteInlineAttrs(htmlWithoutScript, "index.html");
htmlWithoutScript = staticRes.out;
const dynRes = rewriteInlineAttrs(gameScript, "game.js");
gameScript = dynRes.out;

// 7. 注入零 eval 白名单事件分发器 + 宿主桥接 + 祈愿池全链路修复（HUB_WISH_SERVICES.name + 勾选实时上报 + 额度持久化 + 回执）
const hostBridgeAndDispatcher = `

// =========================================================================
// 生产 CSP 免疫白名单事件委托 + 宿主桥接（零 eval / 零内联 handler）
// =========================================================================
(function setupProductionRuntime() {
  // 跨 iframe 文档重载唯一实例标识，彻底杜绝重载前后 reqSeq 重置导致的回执串单
  const wishDocNonce = (() => {
    try {
      if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
        return crypto.randomUUID().replace(/-/g, "").slice(0, 12);
      }
    } catch {}
    return Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  })();

  const CLICK_DISPATCH = {
    "cancelHubWishModal()": () => cancelHubWishModal(),
    "chooseAct3Ending('agree')": () => chooseAct3Ending("agree"),
    "chooseAct3Ending('refuse')": () => chooseAct3Ending("refuse"),
    "closeCodexModal()": () => closeCodexModal(),
    "closeGameToHubFromFinal()": () => closeGameToHubFromFinal(),
    "closeHubWishModal()": () => closeHubWishModal(),
    "closeWishModal()": () => closeWishModal(),
    "confirmEnterAct2FromClearModal()": () => confirmEnterAct2FromClearModal(),
    "debugAct3Melee()": () => debugAct3Melee(),
    "debugCraftEntityShield()": () => debugCraftEntityShield(),
    "debugDropShieldNow()": () => debugDropShieldNow(),
    "debugFullArmorDemo()": () => debugFullArmorDemo(),
    "debugGetFdBlessing()": () => debugGetFdBlessing(),
    "debugGetPrincessCape()": () => debugGetPrincessCape(),
    "debugStartAct2()": () => debugStartAct2(),
    "debugStartAct3()": () => debugStartAct3(),
    "debugTriggerAct3Finale()": () => debugTriggerAct3Finale(),
    "debugTriggerAppeal()": () => debugTriggerAppeal(),
    "dismissSpotlightStep()": () => dismissSpotlightStep(),
    "enterAct3FromFinale()": () => enterAct3FromFinale(),
    "enterGameFromHub()": () => enterGameFromHub(),
    "enterHubMode()": () => enterHubMode(),
    "event.stopPropagation(); enterGameFromHub();": (ev) => {
      ev.stopPropagation();
      enterGameFromHub();
    },
    "event.stopPropagation(); openHubWishModal();": (ev) => {
      ev.stopPropagation();
      openHubWishModal();
    },
    "if(event.target===this) cancelHubWishModal()": (ev, el) => {
      if (ev.target === el) cancelHubWishModal();
    },
    "if(event.target===this) closeCodexModal()": (ev, el) => {
      if (ev.target === el) closeCodexModal();
    },
    "if(event.target===this) closeHubWishModal()": (ev, el) => {
      if (ev.target === el) closeHubWishModal();
    },
    "muteAllSpotlights()": () => muteAllSpotlights(),
    "openChapter1ClearModal()": () => openChapter1ClearModal(),
    "openCodexModal()": () => openCodexModal(),
    "openHubWishModal()": () => openHubWishModal(),
    "reforgeLifeToAct1('act3')": () => reforgeLifeToAct1("act3"),
    "reforgeLifeToAct1(false)": () => reforgeLifeToAct1(false),
    "reforgeLifeToAct1(true)": () => reforgeLifeToAct1(true),
    "resumeAfterBlessing()": () => resumeAfterBlessing(),
    "returnToHubFromGame()": () => returnToHubFromGame(),
    "setTheme('dark')": () => setTheme("dark"),
    "setTheme('light')": () => setTheme("light"),
    "startAct1Empty(false)": () => startAct1Empty(false),
    "startFullSpotlightTour()": () => startFullSpotlightTour(),
    "startGoddessDiceRoll()": () => startGoddessDiceRoll(),
    "submitHubWishSelection()": () => submitHubWishSelection(),
    "summonCustomWish()": () => summonCustomWish(),
    "switchCodexTab('boss')": () => switchCodexTab("boss"),
    "switchCodexTab('env')": () => switchCodexTab("env"),
    "switchCodexTab('hero')": () => switchCodexTab("hero"),
    "togglePause()": () => togglePause(),
    "toggleRecordsPopover()": () => toggleRecordsPopover(),
    "toggleSound()": () => toggleSound(),
    "toggleStatsPopover()": () => toggleStatsPopover(),
    "toggleTheme()": () => toggleTheme(),
  };

  const INPUT_DISPATCH = {
    "onCustomInput()": () => onCustomInput(),
    "onHubCustomInput()": () => onHubCustomInput(),
  };

  const FOCUS_DISPATCH = {
    "onHubCustomFocus()": () => onHubCustomFocus(),
  };

  const KEYDOWN_DISPATCH = {
    "if(event.key==='Enter') submitHubWishSelection()": (ev) => {
      if (ev.key === "Enter") submitHubWishSelection();
    },
    "if(event.key==='Enter') summonCustomWish()": (ev) => {
      if (ev.key === "Enter") summonCustomWish();
    },
  };

  // 支持嵌套节点（按钮内部有 stopPropagation 时阻止继续冒泡到外层卡片）
  document.addEventListener("click", (ev) => {
    let cur = ev.target instanceof Element ? ev.target.closest("[data-fd-click]") : null;
    while (cur) {
      const expr = cur.getAttribute("data-fd-click");
      const fn = expr ? CLICK_DISPATCH[expr] : null;
      if (fn) {
        let stopped = false;
        const proxyEvent = {
          target: ev.target,
          currentTarget: cur,
          stopPropagation() {
            stopped = true;
            ev.stopPropagation();
          },
          preventDefault() {
            ev.preventDefault();
          },
        };
        fn(proxyEvent, cur);
        if (stopped) return;
      }
      cur = cur.parentElement ? cur.parentElement.closest("[data-fd-click]") : null;
    }
  });

  document.addEventListener("input", (ev) => {
    const el = ev.target instanceof Element ? ev.target.closest("[data-fd-input]") : null;
    if (!el) return;
    const expr = el.getAttribute("data-fd-input");
    const fn = expr ? INPUT_DISPATCH[expr] : null;
    if (fn) fn(ev, el);
  });

  document.addEventListener("focusin", (ev) => {
    const el = ev.target instanceof Element ? ev.target.closest("[data-fd-focus]") : null;
    if (!el) return;
    const expr = el.getAttribute("data-fd-focus");
    const fn = expr ? FOCUS_DISPATCH[expr] : null;
    if (fn) fn(ev, el);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const wishOverlay = document.getElementById("hub-wish-overlay");
      if (wishOverlay && wishOverlay.classList.contains("show")) {
        ev.preventDefault();
        cancelHubWishModal();
        return;
      }
    }
    const el = ev.target instanceof Element ? ev.target.closest("[data-fd-keydown]") : null;
    if (!el) return;
    const expr = el.getAttribute("data-fd-keydown");
    const fn = expr ? KEYDOWN_DISPATCH[expr] : null;
    if (fn) fn(ev, el);
  });

  // =========================================================================
  // 宿主桥接（主题同步 / 切页自动挂起 / 本地持久化 / 单选点击提交祈愿 D1 上报）
  // =========================================================================
  const STORAGE_KEY = "fd_aitools_game_state_v1";
  let reqSeq = 0;

  function todayDateKey() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const day = String(d.getDate()).padStart(2, "0");
    return y + "-" + m + "-" + day;
  }

  function resolveSelectedWishNames() {
    const list = typeof HUB_WISH_SERVICES !== "undefined" && Array.isArray(HUB_WISH_SERVICES)
      ? HUB_WISH_SERVICES
      : [];
    return Array.from(wishVotes || []).map((id) => {
      const found = list.find((h) => h.id === id);
      return found ? found.name : id;
    });
  }

  function savePersistentState() {
    try {
      const snap = {
        battleStats: {
          accountSeq: battleStats.accountSeq,
          survivedClears: battleStats.survivedClears,
          appealWins: battleStats.appealWins,
          noKycDeaths: battleStats.noKycDeaths,
          appealFails: battleStats.appealFails,
          everClearedAct1: !!battleStats.everClearedAct1,
          everClearedAct2: !!battleStats.everClearedAct2,
          everGotCape: !!battleStats.everGotCape,
          maxChapterReached: battleStats.maxChapterReached || 1,
        },
        unlockedCodex: Array.from(unlockedCodex || []),
        wishVotes: Array.from(wishVotes || []),
        customWishList: Array.isArray(customWishList) ? [...customWishList] : [],
        wishCustomQuotaUsed: typeof wishCustomQuotaUsed === "number" ? wishCustomQuotaUsed : 0,
        wishCustomQuotaDate: todayDateKey(),
        spotlightDone: !!(typeof spotlightState !== "undefined" && spotlightState.done),
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(snap));
    } catch {}
  }

  function loadPersistentState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const snap = JSON.parse(raw);
      if (snap.battleStats && typeof battleStats === "object") {
        Object.assign(battleStats, snap.battleStats);
      }
      if (Array.isArray(snap.unlockedCodex) && typeof unlockedCodex !== "undefined") {
        snap.unlockedCodex.forEach((id) => unlockedCodex.add(id));
      }
      if (Array.isArray(snap.wishVotes) && typeof wishVotes !== "undefined") {
        snap.wishVotes.forEach((id) => wishVotes.add(id));
      }
      if (Array.isArray(snap.customWishList) && Array.isArray(customWishList)) {
        customWishList.length = 0;
        snap.customWishList.forEach((t) => customWishList.push(t));
      }
      if (typeof wishCustomQuotaUsed === "number") {
        if (snap.wishCustomQuotaDate === todayDateKey() && typeof snap.wishCustomQuotaUsed === "number") {
          wishCustomQuotaUsed = Math.max(0, Math.min(3, snap.wishCustomQuotaUsed));
        } else {
          wishCustomQuotaUsed = 0;
        }
      }
      quotaLoadedDate = todayDateKey();
      if (snap.spotlightDone && typeof spotlightState !== "undefined") {
        spotlightState.done = true;
        spotlightState.wasdDone = true;
      }
      if (typeof syncStatsUi === "function") syncStatsUi();
      if (typeof syncHubCardsUi === "function") syncHubCardsUi();
    } catch {}
  }

  let quotaLoadedDate = todayDateKey();
  function ensureDailyWishQuotaFresh() {
    const nowKey = todayDateKey();
    if (quotaLoadedDate !== nowKey) {
      quotaLoadedDate = nowKey;
      if (typeof wishCustomQuotaUsed === "number") {
        wishCustomQuotaUsed = 0;
      }
      savePersistentState();
      if (typeof syncHubCardsUi === "function") syncHubCardsUi();
    }
  }

  const hostOrigin =
    window.location.origin && window.location.origin !== "null"
      ? window.location.origin
      : "*";

  // 祈愿回执事务态：在宿主 iframe 内严格以父窗口 fd-wishlist-ack (ok === true) 作为落盘与扣额真源
  const WISH_SUBMIT_TIMEOUT_MS = 12000;
  const WISH_FAIL_HINT = "提交失败，未扣减今日次数，请检查代理或网络后重试";
  const WISH_PENDING_LABEL = "正在提交祈愿…";
  let pendingWish = null;
  const settledWishRequestIds = new Set();
  let wishFeedbackMsg = "";

  function isHostedInParent() {
    try {
      return Boolean(window.parent && window.parent !== window);
    } catch {
      return false;
    }
  }

  function applyWishOverlayFeedback() {
    const btn = document.getElementById("btn-hub-wish-submit");
    const inputEl = document.getElementById("hub-custom-wish-input");
    const ftInfo = document.getElementById("hub-wish-ft-info");
    if (pendingWish) {
      if (btn) {
        btn.disabled = true;
        btn.textContent = WISH_PENDING_LABEL;
      }
      if (inputEl) {
        inputEl.disabled = true;
      }
      if (ftInfo) {
        ftInfo.textContent = WISH_PENDING_LABEL;
      }
      return;
    }
    if (btn) {
      btn.textContent = "提交祈愿";
    }
    if (ftInfo && wishFeedbackMsg) {
      ftInfo.textContent = wishFeedbackMsg;
    }
  }

  function settlePendingWish(requestId, ok) {
    if (!requestId || typeof requestId !== "string") return false;
    if (!pendingWish || pendingWish.requestId !== requestId) return false;
    if (settledWishRequestIds.has(requestId)) return false;

    const tx = pendingWish;
    pendingWish = null;
    if (tx.timerId) {
      clearTimeout(tx.timerId);
    }
    settledWishRequestIds.add(requestId);

    if (ok === true) {
      wishFeedbackMsg = "";
      if (tx.kind === "preset" && tx.presetId) {
        wishVotes.add(tx.presetId);
        clearHubWishDraft();
        setDialogOverlayOpen("hub-wish-overlay", false);
        renderHubWishGrid();
        updatePreviewBarState();
        savePersistentState();
        showHubToast("已提交祈愿 · " + tx.presetName);
      } else if (tx.kind === "custom" && tx.customText) {
        wishCustomQuotaUsed = Math.min(
          3,
          (typeof wishCustomQuotaUsed === "number" ? wishCustomQuotaUsed : 0) + 1
        );
        if (!customWishList.includes(tx.customText)) {
          customWishList.push(tx.customText);
        }
        clearHubWishDraft();
        setDialogOverlayOpen("hub-wish-overlay", false);
        renderHubWishGrid();
        updatePreviewBarState();
        savePersistentState();
        showHubToast("已提交祈愿 · " + tx.customText);
      }
      applyWishOverlayFeedback();
      return true;
    }

    // 云端拒绝或超时：绝不扣额、绝不落盘、保留当前预设选中与输入框草稿并恢复按钮可重试
    wishFeedbackMsg = WISH_FAIL_HINT;
    if (typeof syncHubCardsUi === "function") {
      syncHubCardsUi();
    } else {
      if (typeof syncHubCustomInputState === "function") syncHubCustomInputState();
      if (typeof syncHubWishSubmitBtn === "function") syncHubWishSubmitBtn();
      applyWishOverlayFeedback();
    }
    showHubToast(WISH_FAIL_HINT);
    return false;
  }

  if (typeof syncHubWishSubmitBtn === "function") {
    const origSyncSubmitBtn = syncHubWishSubmitBtn;
    syncHubWishSubmitBtn = function patchedSyncHubWishSubmitBtn() {
      origSyncSubmitBtn.apply(this, arguments);
      applyWishOverlayFeedback();
    };
    window.syncHubWishSubmitBtn = syncHubWishSubmitBtn;
  }

  if (typeof syncHubCardsUi === "function") {
    const origSyncHubCardsUi = syncHubCardsUi;
    syncHubCardsUi = function patchedSyncHubCardsUi() {
      origSyncHubCardsUi.apply(this, arguments);
      applyWishOverlayFeedback();
    };
    window.syncHubCardsUi = syncHubCardsUi;
  }

  if (typeof selectHubWishService === "function") {
    const origSelectWish = selectHubWishService;
    selectHubWishService = function patchedSelectHubWishService() {
      if (pendingWish) return;
      wishFeedbackMsg = "";
      return origSelectWish.apply(this, arguments);
    };
    window.selectHubWishService = selectHubWishService;
  }

  if (typeof onHubCustomFocus === "function") {
    const origCustomFocus = onHubCustomFocus;
    onHubCustomFocus = function patchedOnHubCustomFocus() {
      if (pendingWish) return;
      wishFeedbackMsg = "";
      return origCustomFocus.apply(this, arguments);
    };
    window.onHubCustomFocus = onHubCustomFocus;
  }

  if (typeof onHubCustomInput === "function") {
    const origCustomInput = onHubCustomInput;
    onHubCustomInput = function patchedOnHubCustomInput() {
      if (pendingWish) return;
      wishFeedbackMsg = "";
      return origCustomInput.apply(this, arguments);
    };
    window.onHubCustomInput = onHubCustomInput;
  }

  if (typeof openHubWishModal === "function") {
    const origOpenWishModal = openHubWishModal;
    openHubWishModal = function patchedOpenHubWishModal() {
      ensureDailyWishQuotaFresh();
      if (!pendingWish) {
        wishFeedbackMsg = "";
      }
      const res = origOpenWishModal.apply(this, arguments);
      applyWishOverlayFeedback();
      return res;
    };
    window.openHubWishModal = openHubWishModal;
  }

  if (typeof cancelHubWishModal === "function") {
    const origCancelWishModal = cancelHubWishModal;
    cancelHubWishModal = function patchedCancelHubWishModal() {
      if (pendingWish) return;
      wishFeedbackMsg = "";
      return origCancelWishModal.apply(this, arguments);
    };
    window.cancelHubWishModal = cancelHubWishModal;
  }

  if (typeof submitHubWishSelection === "function") {
    const origSubmitSelection = submitHubWishSelection;
    submitHubWishSelection = function patchedSubmitHubWishSelection() {
      ensureDailyWishQuotaFresh();
      if (pendingWish) return null;

      // 非父窗口（独立离线预览）保持原本地直写逻辑
      if (!isHostedInParent()) {
        const result = origSubmitSelection();
        if (!result) return null;
        savePersistentState();
        return result;
      }

      // 宿主 iframe 事务路径：校验输入与配额，绝不提前改状态或落盘，等待 fd-wishlist-ack
      const inputEl = document.getElementById("hub-custom-wish-input");
      const customText = inputEl ? sanitizeCustomWish(inputEl.value).trim() : "";

      let kind = "";
      let presetId = null;
      let presetName = "";
      let selectedItems = [];
      let customWishes = [];

      if (pendingHubWishId) {
        const picked = HUB_WISH_SERVICES.find((s) => s.id === pendingHubWishId);
        if (!picked) return null;
        kind = "preset";
        presetId = picked.id;
        presetName = picked.name;
        selectedItems = [picked.name];
      } else if (customText) {
        if (wishCustomQuotaUsed >= 3) {
          syncHubCustomInputState();
          showHubToast("今日自定义名额已满（3/3）");
          return null;
        }
        kind = "custom";
        customWishes = [customText];
      } else {
        return null;
      }

      const requestId = "wish-" + wishDocNonce + "-" + (++reqSeq);
      const timeoutMs =
        typeof window.__FD_WISH_TIMEOUT_MS === "number" && window.__FD_WISH_TIMEOUT_MS > 0
          ? window.__FD_WISH_TIMEOUT_MS
          : WISH_SUBMIT_TIMEOUT_MS;
      wishFeedbackMsg = "";
      const timerId = setTimeout(() => {
        settlePendingWish(requestId, false);
      }, timeoutMs);

      pendingWish = {
        requestId,
        kind,
        presetId,
        presetName,
        customText,
        timerId,
      };
      applyWishOverlayFeedback();

      function emitSingleWishToHost(reqId, selItems, custWishes) {
        if (selItems.length === 0 && custWishes.length === 0) return false;
        try {
          window.parent.postMessage(
            {
              type: "fd-wishlist-submit",
              requestId: reqId,
              selectedItems: selItems,
              customWishes: custWishes,
            },
            hostOrigin
          );
          return true;
        } catch {
          return false;
        }
      }

      if (!emitSingleWishToHost(requestId, selectedItems, customWishes)) {
        settlePendingWish(requestId, false);
        return null;
      }

      return {
        kind,
        id: presetId,
        name: presetName,
        text: customText,
        requestId,
        pending: true,
      };
    };
    window.submitHubWishSelection = submitHubWishSelection;
  }
  if (typeof syncStatsUi === "function") {
    const origSyncStats = syncStatsUi;
    syncStatsUi = function patchedSyncStatsUi() {
      origSyncStats();
      savePersistentState();
    };
    window.syncStatsUi = syncStatsUi;
  }

  // 监听主应用发来的主题切换、页面可见性（切走自动挂起）与祈愿上报回执（严格校验父窗口与同源）
  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent) return;
    if (hostOrigin !== "*" && ev.origin !== hostOrigin) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "fd-theme" && (msg.theme === "light" || msg.theme === "dark")) {
      document.documentElement.setAttribute("data-theme", msg.theme);
      if (typeof theme !== "undefined") theme = msg.theme;
    } else if (msg.type === "fd-visibility" && msg.visible === false) {
      if (typeof hubMode !== "undefined" && !hubMode && typeof g !== "undefined" && !g.over && !g.paused) {
        g.paused = true;
        g.userPaused = true;
        document.getElementById("pause-overlay")?.classList.add("show");
        document.getElementById("arena-frame")?.classList.add("is-paused");
      }
      savePersistentState();
    } else if (msg.type === "fd-wishlist-ack") {
      const ackRequestId = typeof msg.requestId === "string" ? msg.requestId : "";
      settlePendingWish(ackRequestId, msg.ok === true);
    }
  });

  // 供回归测试验证映射逻辑（无副作用）
  window.__FD_RESOLVE_WISH_NAMES = resolveSelectedWishNames;

  loadPersistentState();
  window.addEventListener("beforeunload", savePersistentState);
  window.parent?.postMessage({ type: "fd-game-ready" }, hostOrigin);
})();
`;

gameScript = gameScript + hostBridgeAndDispatcher;

// 8. 生成外置同步首帧防闪黑脚本 theme-init.js
const themeInitJs = `/* AI 工具箱首帧同步主题脚本（外置同源，零内联 script，彻底杜绝打开瞬间闪黑） */
(function () {
  var resolved = "dark";
  try {
    var parentTheme =
      window.parent && window.parent !== window && window.parent.document
        ? window.parent.document.documentElement.getAttribute("data-theme")
        : null;
    var params = new URLSearchParams(window.location.search);
    var urlTheme = params.get("theme");
    var saved = window.localStorage.getItem("fd-guard-theme");
    if (parentTheme === "light" || parentTheme === "dark") {
      resolved = parentTheme;
    } else if (urlTheme === "light" || urlTheme === "dark") {
      resolved = urlTheme;
    } else if (saved === "light" || saved === "dark") {
      resolved = saved;
    }
  } catch (e) {
    try {
      var p = new URLSearchParams(window.location.search).get("theme");
      if (p === "light" || p === "dark") resolved = p;
    } catch (_) {}
  }
  window.__FD_INITIAL_THEME = resolved;
  document.documentElement.setAttribute("data-theme", resolved);
})();
`;

// 9. 构建期强断言：确保 0 内联 <script>、0 内联 on*= 属性、game.js 语法合法
const inlineScriptMatch = htmlWithoutScript.match(/<script(?![^>]*\bsrc=)[^>]*>/gi);
if (inlineScriptMatch && inlineScriptMatch.length > 0) {
  throw new Error(`Build gate failed: found ${inlineScriptMatch.length} inline <script> tags in index.html`);
}
const remainingStaticInline = htmlWithoutScript.match(/\bon(click|input|focus|keydown|change|submit)\s*=/gi);
if (remainingStaticInline && remainingStaticInline.length > 0) {
  throw new Error(`Build gate failed: found remaining inline handlers in index.html: ${remainingStaticInline.join(", ")}`);
}
const remainingDynInline = gameScript.match(/\bon(click|input|focus|keydown)\s*="/gi);
if (remainingDynInline && remainingDynInline.length > 0) {
  throw new Error(`Build gate failed: found remaining template inline handlers in game.js: ${remainingDynInline.join(", ")}`);
}
// 校验 game.js 语法零错误
new Function(gameScript);

fs.writeFileSync(outThemeInitPath, themeInitJs, "utf8");
fs.writeFileSync(outGameJsPath, gameScript, "utf8");
fs.writeFileSync(outHtmlPath, htmlWithoutScript, "utf8");

console.log(
  `Built production AI Tools (CSP-safe, 0 inline scripts, converted ${staticRes.count} static + ${dynRes.count} dynamic handlers):`
);
console.log("  -", outHtmlPath, (fs.statSync(outHtmlPath).size / 1024).toFixed(1), "KB");
console.log("  -", outThemeInitPath, (fs.statSync(outThemeInitPath).size / 1024).toFixed(1), "KB");
console.log("  -", outGameJsPath, (fs.statSync(outGameJsPath).size / 1024).toFixed(1), "KB");
