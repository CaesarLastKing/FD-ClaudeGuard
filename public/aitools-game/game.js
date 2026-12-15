
    // =========================================================================
    // 1. 全图鉴配置与 17 张透明底 PNG 精灵预加载（1:1 采用已定稿设定图）
    // =========================================================================
    const SPRITE_FILES = {
      shard_rule: "./sprites/shard_rule.png",
      shard_tun: "./sprites/shard_tun.png",
      shard_dns: "./sprites/shard_dns.png",
      clash_armor: "./sprites/clash_armor.png",
      shield_entity: "./sprites/clash_armor.png",
      shield_entity_drop: "./sprites/clash_armor.png",
      shield_fd_drop: "./sprites/shield_fd_drop.png",
      knight_stage0: "./sprites/hero_b_codex_0.png?v=1",
      knight_stage1: "./sprites/hero_b_codex_1.png?v=2",
      knight_fdset: "./sprites/hero_b_codex_2.png?v=1",
      knight_stage3: "./sprites/hero_b_codex_3.png?v=1",
      hero_b_stage0: "./sprites/hero_b_stage0_2x4.png?v=4",
      hero_b_stage1: "./sprites/hero_b_stage1_2x4.png?v=5",
      hero_b_stage2: "./sprites/hero_b_stage2_2x4.png?v=4",
      hero_b_stage3: "./sprites/hero_b_stage3_2x4.png?v=4",
      claude_princess: "./sprites/claude_princess.png?v=8",
      dario_dragon: "./sprites/dario_dragon.png?v=8",
      dario_dragonlord: "./sprites/dario_dragonlord.png?v=8",
      dario_human: "./sprites/dario_human.png?v=8",
      tombstone_403: "./sprites/tombstone_403.png",
      tentacle_pollution: "./sprites/tentacle_pollution.png",
      tentacle_proxy: "./sprites/tentacle_proxy.png",
      tentacle_multi: "./sprites/tentacle_multi.png",
      tentacle_pay: "./sprites/tentacle_pay.png",
      goddess_fortune: "./sprites/goddess_fortune.png?v=5",
      fd_set_item: "./sprites/fd_set_item.png",
      mob_dns: "./sprites/mob_dns.png",
      mob_webrtc: "./sprites/mob_webrtc.png",
      mob_timezone: "./sprites/mob_timezone.png",
      mob_proxy: "./sprites/mob_proxy.png",
      mob_boot: "./sprites/mob_boot.png",
      mob_ntp: "./sprites/mob_ntp.png",
      mob_geo: "./sprites/mob_geo.png",
      tower_location: "./sprites/tower_location.png",
      tower_ipv6: "./sprites/tower_ipv6.png",
      tower_env: "./sprites/tower_env.png",
      bg_act1: "./sprites/bg_act1_wasteland.jpg",
      bg_act2: "./sprites/bg_act2_altar.jpg",
      bg_act3: "./sprites/bg_act3_lair.jpg?v=8",
    };
    const SPRITES = {};
    Object.entries(SPRITE_FILES).forEach(([key, src]) => {
      const img = new Image();
      img.src = src;
      SPRITES[key] = img;
    });

    /**
     * 78/22 高颜值普通用户「真·分件多骨骼引擎」精确标定：
     * - 离屏干净擦除静止下垂的旧右臂（绝不出现 3 条胳膊），并把独立「持剑右臂+真剑」挂在右肩关节实现真挥臂劈砍；
     * - 完整从裤腰切分左右双腿（大腿+小腿+运动鞋整体独立自然迈步），彻底告别僵硬木偶步；
     * - 3 阶绯红披风精确设定 bodyCenterX 锚定躯干重心，变身披风绝不瞬移！
     */
    const HERO_RIG_MAP = {
      knight_stage0: {
        bodyCenterX: 0.50,
        splitY: 0.50, leftLeg: [0.12, 0.52], rightLeg: [0.52, 0.99], hipY: 0.49,
        clearArm: [0.00, 0.255, 0.20, 0.57],
        shoulderX: 0.23, shoulderY: 0.235,
        shieldX: 0.78, shieldY: 0.37,
      },
      knight_stage1: {
        bodyCenterX: 0.50,
        splitY: 0.50, leftLeg: [0.12, 0.52], rightLeg: [0.52, 0.99], hipY: 0.49,
        clearArm: [0.00, 0.275, 0.20, 0.57],
        shoulderX: 0.24, shoulderY: 0.235,
        shieldX: 0.79, shieldY: 0.37,
      },
      knight_fdset: {
        bodyCenterX: 0.50,
        splitY: 0.50, leftLeg: [0.12, 0.52], rightLeg: [0.52, 0.99], hipY: 0.49,
        clearArm: [0.00, 0.275, 0.20, 0.57],
        shoulderX: 0.24, shoulderY: 0.235,
        shieldX: 0.80, shieldY: 0.37,
      },
      knight_stage3: {
        bodyCenterX: 0.785,
        splitY: 0.50, leftLeg: [0.62, 0.81], rightLeg: [0.81, 1.00], hipY: 0.49,
        clearArm: [0.60, 0.70, 0.24, 0.57],
        shoulderX: 0.68, shoulderY: 0.235,
        shieldX: 0.91, shieldY: 0.37,
      },
    };
    const HERO_RIG_CACHE = {};

    function getHeroRig(key) {
      if (HERO_RIG_CACHE[key]) return HERO_RIG_CACHE[key];
      const img = SPRITES[key];
      const cfg = HERO_RIG_MAP[key];
      if (!img || !cfg || !img.complete || img.naturalWidth === 0) return null;

      const w = img.naturalWidth;
      const h = img.naturalHeight;
      const ySplit = Math.floor(h * cfg.splitY);
      const lX0 = Math.floor(w * cfg.leftLeg[0]);
      const lX1 = Math.floor(w * cfg.leftLeg[1]);
      const rX0 = Math.floor(w * cfg.rightLeg[0]);
      const rX1 = Math.floor(w * cfg.rightLeg[1]);
      const legH = h - ySplit;

      // 1) 上半身层：保留头、卫衣、护甲、3 阶绯红披风，精准擦除双腿 + 垂下的静态旧右臂
      const upper = document.createElement("canvas");
      upper.width = w;
      upper.height = h;
      const uctx = upper.getContext("2d");
      uctx.drawImage(img, 0, 0);
      const clearY = Math.min(h, ySplit + Math.max(2, Math.round(h * 0.015)));
      uctx.clearRect(lX0, clearY, lX1 - lX0, h - clearY);
      uctx.clearRect(rX0, clearY, rX1 - rX0, h - clearY);
      if (cfg.clearArm) {
        const [ax0, ax1, ay0, ay1] = cfg.clearArm;
        uctx.clearRect(Math.floor(w * ax0), Math.floor(h * ay0), Math.ceil(w * (ax1 - ax0)), Math.ceil(h * (ay1 - ay0)));
      }

      // 2) 左腿独立切片（完整裤腿 + 运动鞋）
      const legL = document.createElement("canvas");
      legL.width = Math.max(1, lX1 - lX0);
      legL.height = Math.max(1, legH);
      legL.getContext("2d").drawImage(img, lX0, ySplit, legL.width, legH, 0, 0, legL.width, legH);

      // 3) 右腿独立切片（完整裤腿 + 运动鞋）
      const legR = document.createElement("canvas");
      legR.width = Math.max(1, rX1 - rX0);
      legR.height = Math.max(1, legH);
      legR.getContext("2d").drawImage(img, rX0, ySplit, legR.width, legH, 0, 0, legR.width, legH);

      const rig = {
        w, h, ySplit, legH,
        bodyCenterX: w * (cfg.bodyCenterX ?? 0.5),
        lX0, lX1, rX0, rX1,
        hipLX: (lX0 + lX1) * 0.5,
        hipRX: (rX0 + rX1) * 0.5,
        hipY: h * cfg.hipY,
        shoulderX: w * cfg.shoulderX,
        shoulderY: h * cfg.shoulderY,
        shieldX: w * cfg.shieldX,
        shieldY: h * cfg.shieldY,
        upper, legL, legR,
      };
      HERO_RIG_CACHE[key] = rig;
      return rig;
    }

    /**
     * 按原图纵横比居中绘制 PNG 精灵（未加载完成返回 false 由调用方走兜底绘制）
     */
    function drawSprite(key, x, y, targetH, opts = {}) {
      const img = SPRITES[key];
      if (!img || !img.complete || img.naturalWidth === 0) return false;
      const aspect = img.naturalWidth / img.naturalHeight;
      const drawH = targetH;
      const drawW = drawH * aspect;
      ctx.save();
      ctx.translate(x, y);
      if (opts.rotate) ctx.rotate(opts.rotate);
      if (opts.flipX) ctx.scale(-1, 1);
      if (opts.glowColor) {
        ctx.shadowColor = opts.glowColor;
        ctx.shadowBlur = opts.glowBlur || 12;
      }
      if (opts.flash) {
        ctx.filter = "brightness(2.2) contrast(1.15)";
      }
      ctx.drawImage(img, -drawW / 2, -drawH / 2, drawW, drawH);
      ctx.restore();
      return true;
    }

    const WISH_HEROES = [
      { id: "pure_isp", service: "独享纯净家宽", role: "🏡 家宽游侠", color: "#22c55e" },
      { id: "claude_pro", service: "Claude成品PRO", role: "👑 皇冠法师", color: "#a855f7" },
      { id: "kyc_pass", service: "KYC服务", role: "🪪 绿卡卫士", color: "#10b981" },
      { id: "multi_iso", service: "多账户隔离", role: "📦 沙箱特工", color: "#14b8a6" },
      { id: "ai_topup", service: "AI直充服务", role: "⚡ 闪电直充", color: "#06b6d4" },
      { id: "mcp_hub", service: "中转站", role: "⚡ 路由中转师", color: "#6366f1" },
      { id: "cheap_pay", service: "低价代充", role: "💸 羊毛刺客", color: "#f59e0b" },
      { id: "us_gift", service: "美区礼品卡", role: "🍎 内购游侠", color: "#38bdf8" },
      { id: "gmail_acc", service: "Gmail账户", role: "✉️ 谷歌信使", color: "#ef4444" },
      { id: "team_duo", service: "Team组队", role: "🤝 车队队长", color: "#ec4899" },
    ];

    // 第一幕 3 枚 Clash 碎片（Clash安装 / 节点机场 / TUN模式 -> 合成 Clash 网络盾）
    const SHARD_TYPES = [
      { key: "rule", label: "Clash 安装", color: "#3b93fa", shape: "hex" },
      { key: "tun", label: "节点机场", color: "#38bdf8", shape: "ring" },
      { key: "dns", label: "TUN 模式", color: "#34d399", shape: "diamond" },
    ];

    // 全部 7 只可移动小怪图鉴（含真实项目防封原理短注，悬停/击杀/编年史同步展示）
    const MOB_CATALOG = [
      { kind: "dns", label: "DNS 泄露", color: "#34d399", tip: "防本地真实运营商 DNS 暴露" },
      { kind: "webrtc", label: "WebRTC 泄露", color: "#a855f7", tip: "防浏览器直连泄露真实 IP" },
      { kind: "timezone", label: "时区一致", color: "#f59e0b", tip: "防系统时区与节点地区冲突" },
      { kind: "proxy_ext", label: "插件冲突", color: "#ec4899", tip: "防多代理插件互相劫持漏流" },
      { kind: "boot", label: "启动顺序", color: "#06b6d4", tip: "防先开客户端裸连再开代理" },
      { kind: "ntp", label: "时钟偏差", color: "#38bdf8", tip: "防系统时钟漂移触发风控校验" },
      { kind: "geo", label: "出口合规", color: "#fb7185", tip: "防脏出口/高危地区节点直出" },
    ];

    // 全部 3 座固定位置塔（Windows 必过 3 项，含真实防封原理）
    const TOWER_CATALOG = [
      { kind: "location", label: "系统定位塔", rx: 0.28, ry: 0.42, tip: "关闭 Windows 系统定位防地理穿帮" },
      { kind: "ipv6", label: "IPv6 探测塔", rx: 0.62, ry: 0.68, tip: "禁用 IPv6 防双栈绕过代理直连" },
      { kind: "env", label: "变量冲突塔", rx: 0.56, ry: 0.30, tip: "清理系统代理环境变量防回传异常" },
    ];

    const ROAD_HAZARDS = [
      { label: "🤖 人机节律异常" },
      { label: "🔌 断连遥测泄露" },
      { label: "📡 异常心跳频段" },
    ];

    // 第二/三章 4 条守护触手（含真实风控红线原理）
    const TENTACLE_DEFS = [
      { id: "t1", label: "污染连坐", sprite: "tentacle_pollution", ox: 0, oy: -124, color: "#ec4899", isPay: false, tip: "同指纹/同节点关联连坐封号" },
      { id: "t2", label: "第三方反代", sprite: "tentacle_proxy", ox: 158, oy: 0, color: "#a855f7", isPay: false, tip: "中转反代特征易被风控批量封禁" },
      { id: "t3", label: "多号接替", sprite: "tentacle_multi", ox: 0, oy: 124, color: "#f43f5e", isPay: false, tip: "未隔离环境切号触发多号关联" },
      { id: "t4", label: "充值渠道", sprite: "tentacle_pay", ox: -158, oy: 0, color: "#f59e0b", isPay: true, tip: "虚拟黑卡/代充风控一刀切红线" },
    ];

    const PRINCESS_CHEER_LINES = [
      "「绯红披风已随风起舞，愿圣光护佑孤勇的骑士。」",
      "「黑翼虽蔽长空，持盾之心不移，终见晨曦。」",
      "「禁咒触手终将枯萎，我会在圣坛之下为你守望。」",
      "「纵使恶龙凝视，圣剑所指之处自有微光。」",
    ];

    const FATE_DOOM_FABLES = [
      "幸运之神不眷顾你，魔王否决了释放你的灵魂。暮色合拢，孤灯渐熄，唯有重铸洁净之契方能归来。",
      "幸运之神不眷顾你，魔王否决了释放你的灵魂。黑曜石门缓缓闭合，旧日之名已沉入沉默之海。",
      "幸运之神不眷顾你，魔王否决了释放你的灵魂。尘埃落定于暗影王座之前，旅人且待下一次破晓。",
    ];

    // 统计口径：本账号受击具体明细（仅显示受击过的具体来源，重开清零）；
    // 累世档案严格独立互斥（通过存活 / 申诉解封 / 未KYC / 封号坟墓），绝不重复计数！
    const battleStats = {
      probe: 0,
      tower: 0,
      mob: 0,
      road: 0,
      tentacle: 0,
      payTentacle: 0,
      hitDetails: {}, // { "系统定位塔": { count: 2, tone: "warn" }, "DNS 泄露": { count: 1, tone: "" }, ... }
      accountSeq: 0,      // 独立新建账号计数（第 N 世）：仅在新建洁净账号时 +1，暂停恢复/申诉原地复活不变
      survivedClears: 0,  // 通过存活（完整通关第三章并活下来的账号数）
      noKycDeaths: 0,     // 未KYC 废号数（未拿到 KYC 即阵亡，无申诉资格，与封号坟墓彻底互斥）
      appealFails: 0,     // 封号坟墓（持 KYC 后遭 403 封号：申诉驳回 或 申诉用尽二次封号）
      appealWins: 0,      // 申诉解封（持 KYC 首次 403 后 35% 申诉成功，同号原地复活次数）
      everClearedAct1: false, // 是否曾经完整通关第一章踏入第二章（解锁「第二章：满甲重开（不含KYC）」）
      everClearedAct2: false, // 是否曾经通关第二章（解锁「第三章：披风满甲重开」）
      maxChapterReached: 1,   // 历史最高到达章节
      everGotCape: false,     // 是否曾经救出公主披上绯红披风
    };

    function getTotalDeaths() {
      return battleStats.noKycDeaths + battleStats.appealFails;
    }

    /**
     * 将受击来源规范化为精确具体的实体名（区分具体哪个信号塔、哪个影怪、哪个触手！）
     */
    function normalizeHitSourceName(source, cat, isPayTentacle) {
      const raw = String(source || "").trim();
      if (cat === "probe") {
        return raw.includes("分裂") ? "高速分裂球" : "普通龙息探测球";
      }
      if (cat === "tentacle") {
        const m = raw.match(/「([^」]+)」/);
        const name = m ? m[1] : (raw.replace(/^触手抽击/, "").trim() || "红线触手");
        return isPayTentacle ? `${name} (支付触手)` : `${name} (触手)`;
      }
      if (cat === "tower") {
        return raw.replace(/激光$/, "").trim() || "固定信号塔";
      }
      if (cat === "mob") {
        return raw.replace(/激光$/, "").trim() || "影怪";
      }
      if (cat === "road") {
        return raw.replace(/^[^\u4e00-\u9fa5A-Za-z0-9]+\s*/, "").trim() || "人机禁区";
      }
      return raw || "暗影侵蚀";
    }

    function recordHitStat(cat, isPayTentacle, source) {
      if (cat === "probe") battleStats.probe += 1;
      else if (cat === "tower") battleStats.tower += 1;
      else if (cat === "mob") battleStats.mob += 1;
      else if (cat === "road") battleStats.road += 1;
      else if (cat === "tentacle") {
        battleStats.tentacle += 1;
        if (isPayTentacle) battleStats.payTentacle += 1;
      }
      const key = normalizeHitSourceName(source, cat, isPayTentacle);
      const tone = cat === "tentacle" ? "bad" : (cat === "tower" || cat === "road" ? "warn" : "");
      if (!battleStats.hitDetails[key]) {
        battleStats.hitDetails[key] = { count: 0, tone };
      }
      battleStats.hitDetails[key].count += 1;
      syncStatsUi();
    }

    function syncStatsUi() {
      const topSurvived = document.getElementById("st-top-survived");
      const topWins = document.getElementById("st-top-wins");
      const topNoKyc = document.getElementById("st-top-nokyc");
      const topFails = document.getElementById("st-top-fails");
      if (topSurvived) topSurvived.textContent = String(battleStats.survivedClears);
      if (topWins) topWins.textContent = String(battleStats.appealWins);
      if (topNoKyc) topNoKyc.textContent = String(battleStats.noKycDeaths);
      if (topFails) topFails.textContent = String(battleStats.appealFails);
      const popSurvived = document.getElementById("st-survived-clears");
      if (popSurvived) popSurvived.textContent = String(battleStats.survivedClears);
      const popNoKyc = document.getElementById("st-nokyc-deaths");
      if (popNoKyc) popNoKyc.textContent = String(battleStats.noKycDeaths);
      document.getElementById("st-appeal-fails").textContent = String(battleStats.appealFails);
      const winsPopEl = document.getElementById("st-appeal-wins");
      if (winsPopEl) winsPopEl.textContent = `${battleStats.appealWins} 次`;
      if (typeof syncHubCardsUi === "function") syncHubCardsUi();

      // 动态渲染本账号历劫明细：只显示真正受过攻击的具体来源（无受击时整块隐藏！）
      const sec = document.getElementById("hit-details-section");
      const grid = document.getElementById("hit-detail-grid");
      if (sec && grid) {
        const entries = Object.entries(battleStats.hitDetails).filter(([, v]) => v && v.count > 0);
        if (entries.length === 0) {
          sec.style.display = "none";
          grid.innerHTML = "";
        } else {
          sec.style.display = "flex";
          grid.innerHTML = entries.map(([name, info]) => {
            const cls = "hit-detail-chip" + (info.tone ? ` is-${info.tone}` : "");
            return `<div class="${cls}"><span>${escapeHtml(name)}</span><strong>${info.count}</strong></div>`;
          }).join("");
        }
      }
    }

    function closeTopPopovers() {
      document.getElementById("stats-popover")?.classList.remove("show");
      document.getElementById("btn-stats-toggle")?.classList.remove("is-open");
      document.getElementById("records-popover")?.classList.remove("show");
      document.getElementById("btn-records-toggle")?.classList.remove("is-open");
    }

    function toggleStatsPopover() {
      const pop = document.getElementById("stats-popover");
      const btn = document.getElementById("btn-stats-toggle");
      const willOpen = !pop.classList.contains("show");
      closeTopPopovers();
      if (willOpen) {
        pop.classList.add("show");
        btn.classList.add("is-open");
      }
    }

    function toggleRecordsPopover() {
      const pop = document.getElementById("records-popover");
      const btn = document.getElementById("btn-records-toggle");
      const willOpen = !pop.classList.contains("show");
      closeTopPopovers();
      if (willOpen) {
        pop.classList.add("show");
        btn.classList.add("is-open");
      }
    }

    // =========================================================================
    // 现代 App 式上下文触发聚光灯引导（哪里有变化，压暗屏幕高亮哪里 + 1 句气泡）
    // - 刚进入游戏直接可自由移动，角色头顶轻浮 WASD 提示（移动即淡出）
    // - 首次移动完成 -> 高亮顶部战术提示条
    // - 首次拾碎片/合甲 -> 高亮底部装备栏
    // - 首次掉血 -> 高亮左上角血量与 KYC 预警
    // - 首次解锁新图鉴 -> 高亮右上角图鉴入口
    // - 顶栏「?」可随时按顺序逐步演示 4 个关键区域
    // =========================================================================
    const SPOTLIGHT_DEFS = {
      mission: {
        selector: "#mission-guide-bar",
        badge: "战况指引",
        title: "顶部战术提示",
        desc: "下一步该做什么、节点是否断流、套装防护是否拉满，都会在这里实时提醒。",
        pad: 7,
      },
      equip: {
        selector: "#action-dock",
        badge: "核心装备",
        title: "防封装备与被动栏",
        desc: "拾齐 3 枚碎片合出 Clash 护甲，再左键杀 1 只影怪领 FD 加护剑盾锁死断流、开启自动清怪。",
        pad: 8,
      },
      hp: {
        selector: "#hero-hud-card",
        badge: "风控警戒",
        title: "血量与 KYC 预警",
        desc: "血量 >70 可正常使用；降到 ≤70 会刷出 KYC 钥匙，拿不到阵亡就无法申诉。",
        pad: 7,
      },
      codex: {
        selector: "#btn-codex-toggle",
        badge: "角色图鉴",
        title: "角色与装备图鉴",
        desc: "刚遭遇的新角色或新装备已自动收录，随时点这里查阅；通关一次解锁全部。",
        pad: 6,
      },
    };
    const SPOTLIGHT_TOUR_ORDER = ["mission", "hp", "equip", "codex"];
    const spotlightState = {
      active: false,
      muted: false,
      seen: {},
      queue: [],          // 手动点击「?」时的多步演示队列
      tourIndex: 0,
      tourTotal: 0,
      currentKey: null,
      pausedBefore: false,
      wasdDone: false,
      movedDist: 0,
      pendingMoveTipTimer: 0,
    };

    function positionSpotlightUi(def) {
      const targetEl = document.querySelector(def.selector);
      const hole = document.getElementById("spotlight-hole");
      const pop = document.getElementById("spotlight-popover");
      const arrow = document.getElementById("spotlight-arrow");
      if (!targetEl || !hole || !pop) return false;
      const rect = targetEl.getBoundingClientRect();
      if (rect.width < 4 || rect.height < 4) return false;

      const pad = def.pad ?? 7;
      const hx = Math.max(6, rect.left - pad);
      const hy = Math.max(6, rect.top - pad);
      const hw = Math.min(window.innerWidth - 12, rect.width + pad * 2);
      const hh = Math.min(window.innerHeight - 12, rect.height + pad * 2);

      hole.style.left = `${hx}px`;
      hole.style.top = `${hy}px`;
      hole.style.width = `${hw}px`;
      hole.style.height = `${hh}px`;

      // 智能上下避让放置气泡（按真实渲染高度精准计算，确保与高亮框严格保持 14px 呼吸间距！）
      const popW = Math.min(296, window.innerWidth - 24);
      const popH = Math.max(120, pop.offsetHeight || 152);
      const spaceBelow = window.innerHeight - (hy + hh);
      const placeAbove = spaceBelow < popH + 22 && hy > popH + 22;

      const targetCenterX = hx + hw * 0.5;
      let px = targetCenterX - popW * 0.5;
      px = Math.max(12, Math.min(window.innerWidth - popW - 12, px));
      const py = placeAbove ? Math.max(12, hy - popH - 14) : Math.min(window.innerHeight - popH - 12, hy + hh + 14);

      pop.style.left = `${px}px`;
      pop.style.top = `${py}px`;
      if (arrow) {
        arrow.className = `spotlight-arrow ${placeAbove ? "is-bottom" : "is-top"}`;
        const arrowX = Math.max(16, Math.min(popW - 26, targetCenterX - px - 5));
        arrow.style.left = `${arrowX}px`;
      }
      return true;
    }

    /** 统一同步模态浮层的显隐类与无障碍 aria-hidden（避免关闭状态的 [role="dialog"] 滞留可访问树） */
    function setDialogOverlayOpen(overlayId, isOpen) {
      const overlay = document.getElementById(overlayId);
      if (!overlay) return;
      overlay.classList.toggle("show", !!isOpen);
      overlay.setAttribute("aria-hidden", isOpen ? "false" : "true");
      if (overlay.getAttribute("role") === "dialog") {
        overlay.setAttribute("aria-hidden", isOpen ? "false" : "true");
      }
      const nestedDialog = overlay.querySelector('[role="dialog"]');
      if (nestedDialog) {
        nestedDialog.setAttribute("aria-hidden", isOpen ? "false" : "true");
      }
    }

    /** 判定当前是否处于阵亡/结算/过场等锁定态，期间禁用顶栏暂停与聚光灯导览防并发叠层 */
    function isArenaControlsLocked() {
      const resOv = document.getElementById("result-overlay");
      const resVisible = !!(resOv && (resOv.classList.contains("show") || resOv.classList.contains("is-dimming")));
      return !!(
        hubMode ||
        !hasPickedOnce ||
        g.over ||
        g.player.appealPending ||
        g.stageOutro ||
        g.pendingChapterModal ||
        resVisible
      );
    }

    /** 同步顶栏暂停按钮与聚光灯导览按钮的可用态 */
    function syncTopBarArenaControls() {
      const locked = isArenaControlsLocked();
      const pauseBtn = document.getElementById("btn-pause");
      const guideBtn = document.getElementById("btn-help-guide");
      if (pauseBtn) {
        pauseBtn.disabled = locked;
        pauseBtn.setAttribute("aria-disabled", locked ? "true" : "false");
      }
      if (guideBtn) {
        guideBtn.disabled = locked;
        guideBtn.setAttribute("aria-disabled", locked ? "true" : "false");
      }
    }

    function openSpotlightKey(key, isTour) {
      const def = SPOTLIGHT_DEFS[key];
      if (!def) return false;
      closeTopPopovers();

      const tourEl = document.getElementById("spotlight-tour");
      if (!tourEl) return false;

      if (!spotlightState.active) {
        spotlightState.pausedBefore = !!g.userPaused;
      }
      spotlightState.active = true;
      spotlightState.currentKey = key;
      g.paused = true;
      input.leftDown = false;
      Object.keys(input.keys).forEach((k) => { input.keys[k] = false; });

      document.getElementById("spotlight-badge").textContent = def.badge;
      document.getElementById("spotlight-title").textContent = def.title;
      document.getElementById("spotlight-desc").textContent = def.desc;
      const stepTxt = document.getElementById("spotlight-step-txt");
      const okBtn = document.getElementById("spotlight-ok-btn");
      const muteBtn = document.getElementById("spotlight-mute-btn");

      if (isTour && spotlightState.tourTotal > 1) {
        stepTxt.textContent = `${spotlightState.tourIndex + 1} / ${spotlightState.tourTotal}`;
        okBtn.textContent = (spotlightState.tourIndex + 1 < spotlightState.tourTotal) ? "下一步 →" : "完成导览";
        if (muteBtn) {
          muteBtn.style.display = "inline-block";
          muteBtn.textContent = "跳过导览";
          muteBtn.onclick = () => { spotlightState.queue = []; dismissSpotlightStep(); };
        }
      } else {
        stepTxt.textContent = "点任意处继续";
        okBtn.textContent = "知道了";
        if (muteBtn) {
          muteBtn.style.display = "inline-block";
          muteBtn.textContent = "不再自动提示";
          muteBtn.onclick = () => muteAllSpotlights();
        }
      }

      if (key === "mission" && g.fableBanner) g.fableBanner = null;
      setDialogOverlayOpen("spotlight-tour", true);
      const ok = positionSpotlightUi(def);
      if (!ok) {
        dismissSpotlightStep();
        return false;
      }
      return true;
    }

    /**
     * 事件触发式局部高亮：每个区域本会话只自动提示一次，且不打断结算/申诉/暂停/图鉴
     */
    function triggerContextualSpotlight(key) {
      if (spotlightState.muted || spotlightState.seen[key] || spotlightState.active) return;
      if (hubMode || g.over || g.player.appealPending || g.pendingChapterModal || g.execCinematic) return;
      if (document.getElementById("codex-overlay")?.classList.contains("show")) return;
      spotlightState.seen[key] = true;
      spotlightState.queue = [];
      spotlightState.tourIndex = 0;
      spotlightState.tourTotal = 1;
      openSpotlightKey(key, false);
    }

    function startFullSpotlightTour() {
      if (isArenaControlsLocked()) return;
      if (document.getElementById("codex-overlay")?.classList.contains("show")) return;
      spotlightState.queue = [...SPOTLIGHT_TOUR_ORDER];
      spotlightState.tourIndex = 0;
      spotlightState.tourTotal = spotlightState.queue.length;
      openSpotlightKey(spotlightState.queue[0], true);
    }

    function dismissSpotlightStep() {
      if (!spotlightState.active) return;
      if (spotlightState.queue.length > 0 && spotlightState.tourIndex + 1 < spotlightState.queue.length) {
        spotlightState.tourIndex += 1;
        openSpotlightKey(spotlightState.queue[spotlightState.tourIndex], true);
        return;
      }
      spotlightState.active = false;
      spotlightState.currentKey = null;
      spotlightState.queue = [];
      setDialogOverlayOpen("spotlight-tour", false);
      if (!hubMode && !g.over && !g.player.appealPending && !g.pendingChapterModal) {
        if (spotlightState.pausedBefore) {
          setPauseState(true);
        } else {
          setPauseState(false);
        }
      }
    }

    function muteAllSpotlights() {
      spotlightState.muted = true;
      spotlightState.wasdDone = true;
      document.getElementById("hero-wasd-hint")?.classList.remove("show");
      dismissSpotlightStep();
    }

    function updateHeroWasdHint() {
      const el = document.getElementById("hero-wasd-hint");
      if (!el) return;
      const shouldShow = !hubMode && g.playerBorn && !g.over && !g.paused
        && !spotlightState.wasdDone && !spotlightState.muted && !spotlightState.active && g.act === 1;
      el.classList.toggle("show", shouldShow);
      if (!shouldShow) return;
      const p = g.player;
      el.style.left = `${Math.max(54, Math.min(cw - 54, p.x))}px`;
      el.style.top = `${Math.max(92, p.y - 40)}px`;
      document.getElementById("wk-w")?.classList.toggle("is-pressed", !!(input.keys.w || input.keys.up));
      document.getElementById("wk-a")?.classList.toggle("is-pressed", !!(input.keys.a || input.keys.left));
      document.getElementById("wk-s")?.classList.toggle("is-pressed", !!(input.keys.s || input.keys.down));
      document.getElementById("wk-d")?.classList.toggle("is-pressed", !!(input.keys.d || input.keys.right));
    }

    window.addEventListener("resize", () => {
      if (spotlightState.active && spotlightState.currentKey) {
        const def = SPOTLIGHT_DEFS[spotlightState.currentKey];
        if (def) positionSpotlightUi(def);
      }
    });

    // =========================================================================
    // 渐进解锁「角色 / 装备图鉴」（首次遭遇即时收录，通关第三章一次解锁全部！）
    // =========================================================================
    const CODEX_ITEMS = [
      // 骑士与装备（hero）
      { id: "knight_0", cat: "hero", name: "裸连普通用户（0 阶）", role: "初始主角", img: "./sprites/hero_b_codex_0.png?v=1", desc: "身着朴素暖灰长袖卫衣，手握防身短匕首，移速与攻速受限，需步步为营。", proj: "对应裸连访问环境：无代理无守护，任何常规探测都能直接重创账号。" },
      { id: "clash_shards", cat: "hero", name: "Clash 三碎片", role: "基础组件", img: "./sprites/shard_tun.png", desc: "散落于战场的 Clash 安装、节点机场与 TUN 模式碎片，集齐合甲。", proj: "对应搭建安全代理链路的三道前置基建，缺一不可。" },
      { id: "knight_1", cat: "hero", name: "Clash 轻甲用户（1 阶）", role: "网络护甲", img: "./sprites/hero_b_codex_1.png?v=2", desc: "身着冷灰蓝铁皮轻甲（+9甲，仍持短匕首、尚未获得剑盾），但每 15s 会因节点断流而脱落。", proj: "单靠代理节点仍有波动断流与漏流量风险，需要进一步领取 FD 加护剑盾锁定防线。" },
      { id: "knight_2", cat: "hero", name: "FD 加护剑盾用户（2 阶）", role: "核心套装", img: "./sprites/hero_b_codex_2.png?v=1", desc: "装备素灰轻甲、冷钢单手剑与暗灰铆钉风筝盾（+8甲 / 10攻），靠近自动清怪并解锁 3 大被动。", proj: "对应 FD 安全启动器一键自动清理残留环境、锁死断流与异常遥测回传。" },
      { id: "knight_3", cat: "hero", name: "绯红披风觉醒用户（3 阶）", role: "终极形态", img: "./sprites/hero_b_codex_3.png?v=1", desc: "献血救出 Claude 公主获赠暗红素布披风，移速攻速解放至全速，披风永不脱落。", proj: "完成全套防封基建与核心通道打通，迎战终极黑名单反扑。" },
      { id: "fd_set", cat: "hero", name: "FD 加护剑盾", role: "安全神器", img: "./sprites/fd_set_item.png", desc: "击杀首只影怪并合甲后现身，提供自动熔断、FD 盾隐与净化反震。", proj: "集自动清环境、防断流回传、满甲弹消普通龙息探测球于一身。" },
      { id: "clash_armor", cat: "hero", name: "Clash 网络护甲", role: "代理防具", img: "./sprites/clash_armor.png", desc: "三碎片合成的基础防具，提供 +9 护甲，节点断流时会掉落原地。", proj: "对应 TUN 全局代理护甲，稳定承载日常出口流量。" },
      { id: "kyc_key", cat: "hero", name: "翠色 KYC 钥匙", role: "命脉凭证", img: "./sprites/shard_rule.png", desc: "生命 ≤70 时刷在远离魔王的安全区，拾取后停止失血并解锁唯一 1 次申诉。", proj: "对应实名 KYC 认证：血量 >70 安心用，触发后拿不到就无法申诉。" },

      // 环境影怪与信号塔（env）
      { id: "mob_dns", cat: "env", name: "DNS 泄露影怪", role: "环境泄露", img: "./sprites/mob_dns.png", desc: "首只现身的巡游影怪，击杀后 +1 护甲并解锁信号塔与 FD 加护剑盾。", proj: "对应本机 DNS 未走代理导致解析泄露，易暴露真实归属地。" },
      { id: "mob_webrtc", cat: "env", name: "WebRTC 泄露影怪", role: "环境泄露", img: "./sprites/mob_webrtc.png", desc: "暗影巡游者，贴身撞击或激光偷袭，击杀后 +1 护甲。", proj: "对应浏览器 WebRTC 穿透代理暴露内网与真实出口 IP。" },
      { id: "mob_timezone", cat: "env", name: "时区错位影怪", role: "环境泄露", img: "./sprites/mob_timezone.png", desc: "游走于荒原的时钟影怪，击杀后 +1 护甲。", proj: "对应系统时区与代理落地地区不一致触发环境异常评分。" },
      { id: "mob_proxy", cat: "env", name: "代理冲突影怪", role: "环境泄露", img: "./sprites/mob_proxy.png", desc: "干扰代理通道的暗影怪，击杀后 +1 护甲。", proj: "对应多代理插件或残留端口抢占导致流量分流异常。" },
      { id: "mob_boot", cat: "env", name: "残留进程影怪", role: "环境泄露", img: "./sprites/mob_boot.png", desc: "纠缠不散的后台幽灵，击杀后 +1 护甲。", proj: "对应旧账号客户端残留进程或缓存未清净引发关联风控。" },
      { id: "mob_ntp", cat: "env", name: "时间漂移影怪", role: "环境泄露", img: "./sprites/mob_ntp.png", desc: "发射误差脉冲的巡游怪，击杀后 +1 护甲。", proj: "对应本机时钟偏移异常导致 TLS / 风控签名校验告警。" },
      { id: "mob_geo", cat: "env", name: "语言地区影怪", role: "环境泄露", img: "./sprites/mob_geo.png", desc: "潜伏的定位追踪影怪，击杀后 +1 护甲。", proj: "对应系统区域与浏览器语言指纹与目标节点严重背离。" },
      { id: "tower_location", cat: "env", name: "系统定位信号塔", role: "固定信号塔", img: "./sprites/tower_location.png", desc: "周期扫描并降下红圈激光，清塔 +2 护甲，清完 3 塔通关第一章。", proj: "对应 Windows 系统定位服务在后台悄悄回传真实坐标。" },
      { id: "tower_ipv6", cat: "env", name: "IPv6 探测信号塔", role: "固定信号塔", img: "./sprites/tower_ipv6.png", desc: "发射高频穿透红圈，清塔 +2 护甲。", proj: "对应未关闭本机 IPv6 导致流量绕开代理直连暴露。" },
      { id: "tower_env", cat: "env", name: "变量冲突信号塔", role: "固定信号塔", img: "./sprites/tower_env.png", desc: "释放高危信号干扰，清塔 +2 护甲。", proj: "对应系统环境变量残留脏代理地址引发异常遥测与回传。" },

      // 魔王与圣坛（boss）
      { id: "dario_dragon", cat: "boss", name: "骑龙魔王 Dario", role: "一二章领主", img: "./sprites/dario_dragon.png?v=6", desc: "盘踞天际喷吐 30 伤龙息探测球与 36 伤分裂球，受击或掉甲时紧盯狂射 20s。", proj: "象征 Claude 风控系统的常规巡检与实时异常紧盯机制。" },
      { id: "tentacle_pay", cat: "boss", name: "四大红线触手", role: "第二章守卫", img: "./sprites/tentacle_pay.png", desc: "充值渠道、污染连坐、第三方反代、多号接替，每条斩断后 60s 复生。", proj: "对应黑卡充值、共享脏 IP、违规反代与高频切号四大致命红线。" },
      { id: "claude_princess", cat: "boss", name: "Claude 公主", role: "圣坛目标", img: "./sprites/claude_princess.png?v=6", desc: "被四条触手囚于荒原圣坛，斩断四触并献祭鲜血后获救并赐予绯红披风。", proj: "象征每位开发者费尽心血守护、只为稳定使用的 Claude 服务本身。" },
      { id: "goddess_fortune", cat: "boss", name: "幸运女神", role: "403 申诉圣殿", img: "./sprites/goddess_fortune.png?v=5", desc: "持 KYC 首次濒死时现身投掷命运圣骰：35% 申诉解封原地复活（每号仅 1 次）。", proj: "对应提交人工申诉工单的玄学概率：成了续命，败了彻底没号。" },
      { id: "dario_dragonlord", cat: "boss", name: "高甲嗜血龙人 Dario", role: "第三章 Boss", img: "./sprites/dario_dragonlord.png?v=6", desc: "人龙合一，总血量 = 历史阵亡数 × 100；近战 70 伤并吸血（吸 10 回 20）。", proj: "象征历史违规与封号沉淀而成的黑名单权重——死过越多，对手越强。" },
      { id: "tombstone_403", cat: "boss", name: "403 封号嘲讽墓碑", role: "第三章护盾", img: "./sprites/tombstone_403.png", desc: "龙人按历史阵亡数唤出护主无敌碑，AOE 横扫每刀扣 1/15 血，全碎震晕龙人。", proj: "每一座都是过往倒在 403 判决下的旧账号，唯有亲手劈碎方能破防。" },
      { id: "dario_human", cat: "boss", name: "高速逃窜 · 人形 Dario", role: "第三章半血", img: "./sprites/dario_human.png?v=6", desc: "血量过半震碎龙鳞退化人形并极速绕场逃窜，追至 1 血触发终局交易抉择。", proj: "风控防线瓦解后的最后博弈：妥协达成共生交易，或坚持不死不休。" },
    ];

    const unlockedCodex = new Set(["knight_0", "clash_shards", "mob_dns", "dario_dragon"]);
    let activeCodexTab = "hero";
    let codexHasUnread = false;

    function unlockCodex(id) {
      if (!id || unlockedCodex.has(id)) return;
      if (!CODEX_ITEMS.some((it) => it.id === id)) return;
      unlockedCodex.add(id);
      codexHasUnread = true;
      document.getElementById("btn-codex-toggle")?.classList.add("has-new");
      if (document.getElementById("codex-overlay")?.classList.contains("show")) {
        renderCodexBody();
      }
      // 首次遭遇新角色/新装备并自动收录进图鉴时，高亮右上角图鉴入口（仅 1 次）
      if (g.playerBorn && g.t > 1.2) {
        setTimeout(() => triggerContextualSpotlight("codex"), 160);
      }
    }

    function unlockAllCodex() {
      CODEX_ITEMS.forEach((it) => unlockedCodex.add(it.id));
      codexHasUnread = true;
      document.getElementById("btn-codex-toggle")?.classList.add("has-new");
      if (document.getElementById("codex-overlay")?.classList.contains("show")) {
        renderCodexBody();
      }
    }

    let codexPausedBefore = false;
    function openCodexModal() {
      closeTopPopovers();
      codexHasUnread = false;
      document.getElementById("btn-codex-toggle")?.classList.remove("has-new");
      codexPausedBefore = !!g.userPaused;
      if (!g.over && !g.player.appealPending && !g.pendingChapterModal && !hubMode) {
        g.paused = true;
        input.leftDown = false;
      }
      renderCodexBody();
      setDialogOverlayOpen("codex-overlay", true);
    }

    function closeCodexModal() {
      setDialogOverlayOpen("codex-overlay", false);
      if (!hubMode && !g.over && !g.player.appealPending && !g.pendingChapterModal && !spotlightState.active) {
        g.paused = codexPausedBefore;
      }
    }

    function switchCodexTab(cat) {
      activeCodexTab = cat;
      document.querySelectorAll("#codex-tabs .codex-tab").forEach((el) => {
        el.classList.toggle("is-active", el.dataset.cat === cat);
      });
      renderCodexBody();
    }

    function renderCodexBody() {
      const pill = document.getElementById("codex-prog-pill");
      const sub = document.getElementById("codex-sub");
      const body = document.getElementById("codex-body");
      if (!body) return;
      const total = CODEX_ITEMS.length;
      const got = unlockedCodex.size;
      if (pill) pill.textContent = `已解锁 ${got} / ${total}`;
      if (sub) {
        sub.textContent = got >= total
          ? "全图鉴已集齐 · 可随时查阅全部角色、装备与防封隐喻"
          : "遭遇新角色或装备自动解锁 · 通关第三章一次解锁全部图鉴";
      }
      const list = CODEX_ITEMS.filter((it) => it.cat === activeCodexTab);
      body.innerHTML = list.map((it) => {
        const unlocked = unlockedCodex.has(it.id);
        if (!unlocked) {
          return `
            <div class="codex-entry is-locked">
              <div class="codex-art"><img src="${it.img}" alt="未解锁" /></div>
              <div class="codex-info">
                <div class="codex-name-row">
                  <span class="codex-name">???</span>
                  <span class="codex-role-tag">${escapeHtml(it.role)}</span>
                </div>
                <div class="codex-desc">尚未在战场遭遇此目标，遇见后自动收录图鉴（通关一次解锁全部）。</div>
              </div>
            </div>
          `;
        }
        return `
          <div class="codex-entry">
            <div class="codex-art"><img src="${it.img}" alt="${escapeHtml(it.name)}" /></div>
            <div class="codex-info">
              <div class="codex-name-row">
                <span class="codex-name">${escapeHtml(it.name)}</span>
                <span class="codex-role-tag">${escapeHtml(it.role)}</span>
              </div>
              <div class="codex-desc">${escapeHtml(it.desc)}</div>
              <div class="codex-proj">${escapeHtml(it.proj)}</div>
            </div>
          </div>
        `;
      }).join("");
    }

    // 封号骑士传：账号世数与章节彻底解耦
    // 仅新建洁净账户（首局、死亡重开、通关重开）才递增 accountSeq；暂离恢复与申诉原地复活绝不涨世数！
    const chronicleLogs = [];
    let chronicleRunNonce = 0;

    function getCurrentLifeNumber() {
      return Math.max(1, battleStats.accountSeq || 1);
    }

    function formatChronicleTime() {
      const sec = Math.max(0, Math.floor(typeof g !== "undefined" && g ? g.t : 0));
      const mm = String(Math.floor(sec / 60)).padStart(2, "0");
      const ss = String(sec % 60).padStart(2, "0");
      return `${mm}:${ss}`;
    }

    function getChapterTitleById(id) {
      if (id === 3) return "第三章 · 龙人觉醒与古老的契约";
      if (id === 2) return "第二章 · 暗影圣坛与营救 Claude";
      return "第一章 · 荒原铸甲与清剿风控";
    }

    function getCurrentChapterMeta() {
      const act = typeof g !== "undefined" && g ? g.act : 1;
      return { id: act, title: getChapterTitleById(act) };
    }

    function addChronicle(text, tone = "", chapterOverride = null) {
      const chap = chapterOverride
        ? { id: chapterOverride, title: getChapterTitleById(chapterOverride) }
        : getCurrentChapterMeta();
      chronicleLogs.push({
        chapterId: chap.id,
        chapterTitle: chap.title,
        time: formatChronicleTime(),
        text,
        tone,
        aggKey: null,
        meta: null,
      });
      if (chronicleLogs.length > 100) chronicleLogs.shift();
      renderChronicle();
    }

    /**
     * 按本世 + 本章聚合高频同类事件（普通龙息探测球受击、外层盾弹消、KYC 缓回/失血），保持先后顺序不刷屏
     */
    function addChronicleAggregate(aggKey, updater, tone = "") {
      const chap = getCurrentChapterMeta();
      const fullKey = `${chronicleRunNonce}_c${chap.id}_${aggKey}`;
      let entry = chronicleLogs.find((item) => item.aggKey === fullKey);
      if (!entry) {
        entry = {
          chapterId: chap.id,
          chapterTitle: chap.title,
          time: formatChronicleTime(),
          text: "",
          tone,
          aggKey: fullKey,
          meta: {},
        };
        chronicleLogs.push(entry);
        if (chronicleLogs.length > 100) chronicleLogs.shift();
      }
      entry.text = updater(entry.meta);
      if (tone) entry.tone = tone;
      renderChronicle();
    }

    function resetCurrentLifeStatsAndChronicle() {
      chronicleRunNonce += 1;
      battleStats.probe = 0;
      battleStats.tower = 0;
      battleStats.mob = 0;
      battleStats.road = 0;
      battleStats.tentacle = 0;
      battleStats.payTentacle = 0;
      battleStats.hitDetails = {};
      chronicleLogs.length = 0;
      syncStatsUi();
      renderChronicle();
    }

    function renderChronicle() {
      const titleEl = document.getElementById("chronicle-pop-title");
      if (titleEl) {
        titleEl.textContent = `📖 封号骑士传 · 第 ${getCurrentLifeNumber()} 世防封手记`;
      }
      const box = document.getElementById("chronicle-scroll");
      if (!box) return;
      if (chronicleLogs.length === 0) {
        box.innerHTML = `<div class="chronicle-entry is-current"><span class="chronicle-idx tabular">--:--</span><span class="chronicle-body">旅人尚未新建洁净账户，荒原的风正等待启程……</span></div>`;
        return;
      }
      const lastIdx = chronicleLogs.length - 1;
      let lastChap = -1;
      let seqInChap = 0;
      const htmlParts = [];
      chronicleLogs.forEach((item, idx) => {
        if (item.chapterId !== lastChap) {
          lastChap = item.chapterId;
          seqInChap = 0;
          const chapCls = "chronicle-chapter-hd" + (item.chapterId === 3 ? " is-act3" : (item.chapterId === 2 ? " is-act2" : ""));
          const chapIco = item.chapterId === 3 ? "🔥" : (item.chapterId === 2 ? "⚔️" : "🛡️");
          htmlParts.push(`<div class="${chapCls}"><span>${chapIco}</span><span>${item.chapterTitle}</span></div>`);
        }
        seqInChap += 1;
        const cls = "chronicle-entry"
          + (idx === lastIdx ? " is-current" : "")
          + (item.tone ? ` is-${item.tone}` : "");
        const seq = String(seqInChap).padStart(2, "0");
        htmlParts.push(`<div class="${cls}"><span class="chronicle-idx tabular">${seq}·${item.time}</span><span class="chronicle-body">${item.text}</span></div>`);
      });
      box.innerHTML = htmlParts.join("");
      box.scrollTop = box.scrollHeight;
    }

    function resetBattleStats() {
      Object.keys(battleStats).forEach((k) => { battleStats[k] = 0; });
      chronicleLogs.length = 0;
      chronicleRunNonce += 1;
      syncStatsUi();
      renderChronicle();
      showToast("全部账号档案已清空", "本世历劫与跨死亡累计均已归零。");
    }

    document.addEventListener("click", (e) => {
      const wrap = document.getElementById("stats-wrap");
      if (wrap && !wrap.contains(e.target)) {
        document.getElementById("stats-popover").classList.remove("show");
        document.getElementById("btn-stats-toggle").classList.remove("is-open");
      }
    });

    // =========================================================================
    // 2. Web Audio API 轻量合成音效
    // =========================================================================
    let audioCtx = null;
    let soundEnabled = true;
    function playSfx(type) {
      if (!soundEnabled) return;
      if (!audioCtx) {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (Ctx) audioCtx = new Ctx();
      }
      if (!audioCtx) return;
      if (audioCtx.state === "suspended") audioCtx.resume().catch(() => {});
      const now = audioCtx.currentTime;
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.connect(gain); gain.connect(audioCtx.destination);

      if (type === "pickup" || type === "heal") {
        osc.type = "sine"; osc.frequency.setValueAtTime(520, now); osc.frequency.exponentialRampToValueAtTime(880, now + 0.13);
        gain.gain.setValueAtTime(0.09, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.15);
        osc.start(now); osc.stop(now + 0.16);
      } else if (type === "craft" || type === "bless" || type === "win") {
        osc.type = "triangle"; osc.frequency.setValueAtTime(440, now); osc.frequency.setValueAtTime(554, now + 0.08); osc.frequency.setValueAtTime(659, now + 0.16); osc.frequency.setValueAtTime(880, now + 0.24);
        gain.gain.setValueAtTime(0.12, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.4);
        osc.start(now); osc.stop(now + 0.42);
      } else if (type === "slash") {
        osc.type = "sawtooth"; osc.frequency.setValueAtTime(430, now); osc.frequency.exponentialRampToValueAtTime(145, now + 0.08);
        gain.gain.setValueAtTime(0.075, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.09);
        osc.start(now); osc.stop(now + 0.1);
      } else if (type === "blink" || type === "block") {
        osc.type = "sine"; osc.frequency.setValueAtTime(760, now); osc.frequency.exponentialRampToValueAtTime(260, now + 0.16);
        gain.gain.setValueAtTime(0.11, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.18);
        osc.start(now); osc.stop(now + 0.19);
      } else if (type === "drop") {
        osc.type = "triangle"; osc.frequency.setValueAtTime(260, now); osc.frequency.exponentialRampToValueAtTime(95, now + 0.22);
        gain.gain.setValueAtTime(0.14, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
        osc.start(now); osc.stop(now + 0.25);
      } else if (type === "laser") {
        osc.type = "sawtooth"; osc.frequency.setValueAtTime(520, now); osc.frequency.exponentialRampToValueAtTime(220, now + 0.14);
        gain.gain.setValueAtTime(0.09, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.16);
        osc.start(now); osc.stop(now + 0.17);
      } else if (type === "split") {
        osc.type = "square"; osc.frequency.setValueAtTime(640, now); osc.frequency.exponentialRampToValueAtTime(340, now + 0.08);
        gain.gain.setValueAtTime(0.055, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.09);
        osc.start(now); osc.stop(now + 0.1);
      } else if (type === "hurt") {
        osc.type = "sawtooth"; osc.frequency.setValueAtTime(200, now); osc.frequency.exponentialRampToValueAtTime(68, now + 0.22);
        gain.gain.setValueAtTime(0.14, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.24);
        osc.start(now); osc.stop(now + 0.25);
      } else if (type === "sacrifice") {
        osc.type = "sine"; osc.frequency.setValueAtTime(280, now); osc.frequency.exponentialRampToValueAtTime(660, now + 0.45);
        gain.gain.setValueAtTime(0.13, now); gain.gain.exponentialRampToValueAtTime(0.001, now + 0.5);
        osc.start(now); osc.stop(now + 0.52);
      }
    }

    // =========================================================================
    // 3. 全局状态机（完全按定稿逻辑实现）
    // =========================================================================
    const canvas = document.getElementById("arena-canvas");
    const ctx = canvas.getContext("2d");
    const arenaFrame = document.getElementById("arena-frame");

    let theme = (window.__FD_INITIAL_THEME === "light" || window.__FD_INITIAL_THEME === "dark") ? window.__FD_INITIAL_THEME : (document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark");
    let cw = 960, ch = 520, dpr = 1;
    const votedServices = new Set();
    let customQuotaUsed = 0;
    let activeHero = WISH_HEROES[0];
    let hasPickedOnce = false;

    const ENTITY_SHIELD_TTL = 15.0; // 合成后的实体 Clash 盾 15s 自动掉落在原地

    const g = {
      running: false,
      paused: true,
      userPaused: false,
      over: false,
      playerBorn: false,  // 第一章初始无角色，许愿池选角后带出生特效降生！
      spawnFx: null,      // 青金圣光出生 / 重铸生命法阵特效
      fableBanner: null,  // 缓慢渐隐的沉浸寓言横幅 { text, t, dur }
      act: 1,
      stage: 1,
      t: 0,
      shake: 0,
      score: 100,
      mobTouchCount: 0,
      mobsSpawned: false,
      towersSpawned: false,
      towersCut: 0,
      mobsCleared: 0,
      mobQueue: [],       // 7 只移动小怪队列
      towerQueue: [],     // 3 座固定信号塔队列（严格遵守页面总数 <= 4，死 1 补 1！）
      enemyRespawnCd: 0,
      outerShieldNotified: false,
      recentHitSources: [],
      tentaclesCut: 0,
      hitstop: 0,
      hitSparks: [],
      player: {
        x: 150, y: 270, facing: 1, walkPhase: 0, isMoving: false, stepDustCd: 0,
        velX: 0, velY: 0, prevStepSide: 1, blinkTimer: 3.2,
        capeNodes: [{ x: 0, y: 0 }, { x: 0, y: 8 }, { x: 0, y: 16 }, { x: 0, y: 24 }],
        hp: 100, maxHp: 100,
        invuln: 0, hurtFlash: 0, hurtAnim: 0, hurtRecoilX: 0, hurtRecoilY: 0,
        mobArmorBonus: 0,      // 每击杀 1 只移动小怪 +1 甲（共 7 只 = +7 甲）
        towerArmorBonus: 0,    // 每清除 1 座固定塔 +2 甲（共 3 座 = +6 甲）
        shards: { rule: false, tun: false, dns: false },
        shieldState: "shards", // "shards" | "entity" | "blessed" | "dropped"
        entityTimer: 0,
        hadBlessedBeforeDrop: false,
        hasSword: false,
        slashCd: 0, slashAnim: 0, slashAngle: 0, slashSwingSign: 1, slashLungeX: 0, slashLungeY: 0,
        idleSwingCd: 3.4, idleSwingAnim: 0,
        blockAnim: 0, blockColor: "#38bdf8", blockAngle: 0,
        tauntCd: 0, tauntAnim: 0,
        cds: { blink: 0, stealth: 0, knock: 0 },
        maxCd: 30.0,
        stealthVisualTimer: 0,
        kycTriggeredOnce: false,
        kycDebuffActive: false,
        kycDrainAcc: 0,
        kycHoTActive: false,
        kycHoTTimer: 15.0,
        kycHoTCount: 0,
        tentacleMarks: 0,
        appealUsed: false,
        appealPending: false,
        hasClaude: false,
      },
      dario: {
        x: 840, y: 108,
        probeCd: 0.9,
        aggro20Timer: 0,
        rage: 0,
        pausedForSacrifice: false,
        lookAngle: Math.PI,
      },
      shardPickups: [],
      droppedShield: null,
      shrine: null,
      kycKey: null,
      probes: [],
      lasers: [],
      mobs: [],
      towers: [],
      whipTentacles: [],  // 护甲达 30 弹消普通龙息探测球后，地面甩打抽击的暗影触角！
      whipSpawnCd: 2.2,
      roadHazards: [],    // 地面红色探测区
      claudeFruit: null,
      tentacles: [],
      slashes: [],
      particles: [],
      floats: [],
      ripples: [],
      roadSpawnCd: 2.6,
      reviveTentacleCd: 9.5,
      princessCheerIdx: 0,
      princessCheerTimer: 0,
      act3: {
        active: false,
        introAnim: 0,
        introDur: 2.6,
        bossHp: 200,
        bossMaxHp: 200,
        bossForm: "dragonlord", // "dragonlord" | "human"
        bossX: 780,
        bossY: 220,
        bossVx: 0,
        bossVy: 0,
        bossFacing: -1,
        bossHurtFlash: 0,
        bossAtkCd: 2.0,
        bossMeleeState: "idle", // idle | windup | strike | recover
        bossMeleeTimer: 0,
        bossMeleeTargetX: 0,
        bossMeleeTargetY: 0,
        bossMeleeHitDone: false,
        tombstones: [],
        tombstoneCd: 6.5,
        tombstonesBroken: 0,
        relayQueue: [],
        relayTimer: 0,
        relayGapCd: 0,
        relayDoneCount: 0,
        relayTotal: 3,
        degradeFx: 0,
        fleeTurnCd: 0,
        finaleFreeze: null,
      },
    };

    const input = {
      mouseX: 300, mouseY: 260, inside: false, leftDown: false,
      keys: { w: false, a: false, s: false, d: false, up: false, down: false, left: false, right: false },
    };

    function collectedShardCount() {
      const s = g.player.shards;
      return (s.rule ? 1 : 0) + (s.tun ? 1 : 0) + (s.dns ? 1 : 0);
    }

    // 精准护甲闭环：Clash盾(9) + FD加护(8) + 7只移动小怪(各+1=7) + 3座固定塔(各+2=6) = 30 护甲；第三章每劈碎 1 座封号墓碑额外 +2 护甲（上限 +14）！
    function getPlayerArmor() {
      const p = g.player;
      if (p.shieldState === "dropped") return 0; // 掉盾后立刻失去全部护甲，普通龙息探测球与高级触手皆造成全额高伤！
      const clearBonus = p.mobArmorBonus + p.towerArmorBonus + (p.tombstoneArmorBonus || 0);
      if (p.shieldState === "blessed") return 17 + clearBonus;
      if (p.shieldState === "entity") return 9 + clearBonus;
      return collectedShardCount() * 3 + clearBonus;
    }

    // 最外层防护光罩清晰度（0.0 ~ 1.0）：随清除 7 只移动小怪(+7)与 3 座固定塔(+6)逐步变得晶莹通透！
    function getOuterBarrierClarity() {
      const p = g.player;
      if (p.shieldState === "dropped") return 0;
      const bonus = p.mobArmorBonus + p.towerArmorBonus; // 0 .. 13
      const base = p.shieldState === "blessed" ? 0.14 : (p.shieldState === "entity" ? 0.08 : 0);
      if (bonus <= 0 && base === 0) return 0;
      return Math.min(1, base + (bonus / 13) * (1 - base));
    }

    // 攻击机制对比：
    // - 穿戴 FD 加护套装：10 攻 + 自动挥剑 + 左键连挥
    // - 掉 FD 加护盾：0 攻（剑盾离手不可攻击）
    // - 无 FD 加护期：4 攻（仅限鼠标左键单点手动攻击，不能按住连发、不能自动攻击）
    function getPlayerAttack() {
      const p = g.player;
      if (p.hasSword) return p.shieldState === "blessed" ? 10 : 0;
      return g.playerBorn ? 4 : 0;
    }

    function hasAutoAttack() {
      return g.player.hasSword && g.player.shieldState === "blessed";
    }

    // Dario 瞄准与射速状态机：
    // - 刚开始时普攻降速（低速巡检），直到触发探测受击/主动嘲讽/刚拿 KYC（20s 紧盯加速）或掉盾/掉护甲后才大幅加快速度！
    function getDarioFiringProfile() {
      const p = g.player, d = g.dario;
      if (d.pausedForSacrifice) {
        return { mode: "paused", aimPlayer: false, interval: 99, speed: 0, label: "停火待祭" };
      }
      if (d.aggro20Timer > 0) {
        return { mode: "aggro", aimPlayer: true, interval: 0.72, speed: 252, label: `盯紧加速 ${d.aggro20Timer.toFixed(1)}s` };
      }
      if (p.shieldState === "dropped") {
        return { mode: "unshielded", aimPlayer: true, interval: 1.05, speed: 195, label: "掉甲紧盯快射" };
      }
      if (p.shieldState === "blessed") {
        return { mode: "blessed", aimPlayer: false, interval: 2.8, speed: 106, label: "有加护 · 低速散射" };
      }
      if (p.shieldState === "shards" && collectedShardCount() === 0) {
        return { mode: "calm", aimPlayer: true, interval: 2.35, speed: 122, label: "低速巡检" };
      }
      const sCnt = p.shieldState === "entity" ? 3 : collectedShardCount();
      const cdT = [2.35, 2.45, 2.6, 2.75];
      const spT = [122, 118, 112, 108];
      return { mode: "entity", aimPlayer: true, interval: cdT[sCnt], speed: spT[sCnt], label: "护甲 · 缓速巡检" };
    }

    /**
     * 自动将暗黑魔王 Dario 的状态变化写入本世编年史（仅在状态档位真实切换时落笔，不刷屏）
     */
    function syncDarioStateChronicle(reasonHint) {
      if (!g.playerBorn || g.over) return;
      const d = g.dario;
      const prof = getDarioFiringProfile();
      if (d.lastLoggedMode === prof.mode) return;
      const prev = d.lastLoggedMode;
      d.lastLoggedMode = prof.mode;

      if (prof.mode === "aggro") {
        const why = reasonHint ? `因【${escapeHtml(reasonHint)}】触发警戒，` : "";
        addChronicle(`<strong>魔王状态 · 紧盯加速：</strong>${why}暗黑魔王 Dario 锁定骑士，探测球大幅提速连射（持续 ${Math.max(1, Math.round(d.aggro20Timer))}s）。`, "hurt");
      } else if (prof.mode === "unshielded") {
        addChronicle(`<strong>魔王状态 · 掉甲紧盯快射：</strong>护甲/安全套装脱落，暗黑魔王 Dario 立刻加速精准锁射龙息探测球！`, "hurt");
      } else if (prof.mode === "calm") {
        addChronicle(`<strong>魔王初始态 · 低速巡检：</strong>暗黑魔王 Dario 尚未被惊动，普通龙息探测球处于低速缓射状态（触发受击或掉甲后才会提速）。`, "ok");
      } else if (prof.mode === "entity") {
        addChronicle(`<strong>魔王状态 · 护甲缓速巡检：</strong>结界护甲初成，暗黑魔王 Dario 维持低速巡检。`, "ok");
      } else if (prof.mode === "blessed") {
        addChronicle(`<strong>魔王状态 · 有加护低速散射：</strong>受 FD 加护剑盾干扰，暗黑魔王 Dario 失去精准瞄准，改为低速随机散射龙息探测球！`, "ok");
      } else if (prof.mode === "paused") {
        addChronicle(`<strong>魔王状态 · 停火待祭：</strong>四条主触手已断，暗黑魔王 Dario 暂时停火。`, "ok", 2);
      }
    }

    // 统一触发「吸引魔王 Dario 注意」：盯紧玩家方向、大幅加快攻速，并立刻缩短下发球冷却！
    function triggerDarioAttention(reason, duration = 20.0) {
      const d = g.dario;
      const wasCalm = d.aggro20Timer <= 0.1;
      d.aggro20Timer = Math.max(d.aggro20Timer, duration);
      // 关键修复：立刻将下一次发射冷却压短至 0.25s，玩家瞬间感受到魔王盯上并加速攻击！
      d.probeCd = Math.min(d.probeCd, 0.25);
      if (wasCalm) {
        addFloat(d.x - 24, d.y + 42, `👁️ 注意到你了！紧盯加速 ${Math.round(duration)}s`, "#fda4af", true);
      }
      syncDarioStateChronicle(reason);
    }

    // 标准 2D 动作游戏打击反馈：32ms 命中微顿帧（Hitstop）+ 锋利十字斩击高光 + 极轻镜头打击震感
    function triggerHitImpact(tx, ty, color = "#fde047", isHeavy = false) {
      g.hitstop = Math.max(g.hitstop || 0, isHeavy ? 0.044 : 0.030);
      g.shake = Math.max(g.shake || 0, isHeavy ? 4.8 : 2.8);
      if (!g.hitSparks) g.hitSparks = [];
      g.hitSparks.push({
        x: tx, y: ty,
        angle: (Math.random() - 0.5) * 0.9,
        color,
        r: isHeavy ? 26 : 19,
        t: 0,
        dur: isHeavy ? 0.19 : 0.14,
      });
    }

    // 标准 2D 动作游戏举盾格挡反馈：整面实盾沿威胁方向前顶 + 沉身稳下盘 + 金属弹反火花 + 微推斥
    function triggerShieldBlockVisual(color = "#60a5fa", threatAngle = null) {
      const p = g.player;
      if (p.shieldState === "entity" || p.shieldState === "blessed") {
        p.blockAnim = 0.44;
        p.blockColor = color;
        if (typeof threatAngle === "number" && !Number.isNaN(threatAngle)) {
          p.blockAngle = threatAngle;
          if (Math.abs(Math.cos(threatAngle)) > 0.15) p.facing = Math.cos(threatAngle) > 0 ? 1 : -1;
        } else {
          p.blockAngle = p.facing > 0 ? 0 : Math.PI;
        }
        const bx = p.x + Math.cos(p.blockAngle) * 18;
        const by = p.y - 4 + Math.sin(p.blockAngle) * 10;
        spawnBurst(bx, by, color, 9, 2.8);
        if (!g.hitSparks) g.hitSparks = [];
        g.hitSparks.push({ x: bx, y: by, angle: p.blockAngle, color, r: 17, t: 0, dur: 0.16 });
        g.shake = Math.max(g.shake || 0, 2.2);
      }
    }

    // 右键「嘲讽 + 举盾迎敌」：2.5 秒冷却，吸引魔王 Dario 注意并同步做出标准前推举盾架势
    function triggerTauntSkill() {
      const p = g.player;
      if (g.paused || g.over || p.appealPending || !g.playerBorn) return;
      if (p.tauntCd > 0) {
        addFloat(p.x, p.y - 34, `嘲讽冷却 ${p.tauntCd.toFixed(1)}s`, "#94a3b8", false);
        return;
      }
      p.tauntCd = 2.5;
      p.tauntAnim = 0.55;
      const aimAng = input.inside ? Math.atan2(input.mouseY - p.y, input.mouseX - p.x) : (p.facing > 0 ? 0 : Math.PI);
      triggerShieldBlockVisual(p.shieldState === "blessed" ? "#fbbf24" : "#60a5fa", aimAng);
      addRipple(p.x, p.y, 120, "#f97316");
      addFloat(p.x, p.y - 38, "📢 嘲讽举盾！吸引魔王 Dario 注意", "#fb923c", true);
      triggerDarioAttention("骑士主动嘲讽", 20.0);
      addChronicle(`<strong>主动嘲讽：</strong>骑士举盾高声挑衅，引来暗黑魔王 Dario 紧盯加速。`, "hurt");
      playSfx("laser");
    }

    const MAX_ACTIVE_ENEMIES = 4; // 全场硬上限：任何时刻怪总数不超过 4 个！
    const ENEMY_EMERGE_SEC = 5.0; // 新出现的怪必须缓慢 5 秒完全现形后才可攻击！
    function getActiveEnemyCount() {
      return g.act === 1 ? (g.towers.length + g.mobs.length) : g.tentacles.length;
    }

    function resizeCanvas() {
      const rect = arenaFrame.getBoundingClientRect();
      if (rect.width < 10 || rect.height < 10) return;
      cw = rect.width; ch = rect.height;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(cw * dpr);
      canvas.height = Math.round(ch * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.dario.x = cw - 86; g.dario.y = 108;
      if (g.claudeFruit) { g.claudeFruit.x = cw * 0.5; g.claudeFruit.y = ch * 0.45; }
    }
    window.addEventListener("resize", resizeCanvas);

    // =========================================================================
    // 4. 暂停控制 & 许愿唤灵台
    // =========================================================================
    function setPauseState(paused) {
      g.userPaused = !!paused;
      g.paused = g.userPaused;
      input.leftDown = false;
      document.getElementById("pause-overlay").classList.toggle("show", g.userPaused);
      arenaFrame.classList.toggle("is-paused", g.userPaused);
      const btn = document.getElementById("btn-pause");
      if (btn) btn.classList.toggle("is-paused", g.userPaused);
      const ico = document.getElementById("pause-ico");
      const txt = document.getElementById("pause-txt");
      if (ico) ico.textContent = g.userPaused ? "▶" : "⏸";
      if (txt) txt.textContent = g.userPaused ? "继续" : "暂停";
    }

    function togglePause() {
      if (isArenaControlsLocked()) return;
      setPauseState(!g.userPaused);
    }

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[m]));
    }
    function renderWishGrid() {
      const grid = document.getElementById("wish-grid");
      grid.innerHTML = "";
      WISH_HEROES.forEach((h) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "wish-hero-card"
          + (activeHero.id === h.id && hasPickedOnce ? " is-active" : "")
          + (votedServices.has(h.id) ? " is-voted" : "");
        btn.onclick = () => selectWishHero(h);
        btn.innerHTML = `
          <div class="wish-hero-top">
            <span class="wish-hero-service">${escapeHtml(h.service)}</span>
            <span class="wish-voted-dot"></span>
          </div>
        `;
        grid.appendChild(btn);
      });
      const vcEl = document.getElementById("voted-count"); if (vcEl) vcEl.textContent = String(votedServices.size);
    }
    function sanitizeCustomWish(raw) {
      return raw.replace(/[^\u4e00-\u9fa5a-zA-Z0-9\s\-\+\.\/]/g, "").slice(0, 10);
    }
    function onCustomInput() {
      const el = document.getElementById("custom-wish-input");
      const clean = sanitizeCustomWish(el.value);
      if (el.value !== clean) el.value = clean;
      document.getElementById("custom-wish-count").textContent = `${clean.length}/10`;
    }
    function summonCustomWish() {
      const el = document.getElementById("custom-wish-input");
      const text = sanitizeCustomWish(el.value).trim();
      if (!text) return showToast("请输入想要的服务", "支持最多 10 字。");
      if (customQuotaUsed >= 3) return showToast("今日自定义名额已满 (3/3)", "可直接选择上方 10 个服务。");
      customQuotaUsed += 1;
      const col = ["#06b6d4", "#f472b6", "#fbbf24"][(customQuotaUsed - 1) % 3];
      el.value = ""; document.getElementById("custom-wish-count").textContent = "0/10";
      selectWishHero({ id: "custom_" + text, service: text, role: `✨ ${text.slice(0, 5)}唤灵`, color: col });
    }
    let pendingReforge = false;
    let pendingInheritGear = false;
    function showFableBanner(text, dur = 4.6) {
      g.fableBanner = { text, t: 0, dur: Math.max(2.8, Number(dur) || 3.2) };
    }

    function triggerSpawnMagicFx(x, y, label) {
      g.spawnFx = { x, y, t: 0, dur: 1.45, label: label || "圣光降生" };
      addRipple(x, y, 96, "#38bdf8");
      addRipple(x, y, 64, "#fbbf24");
      spawnBurst(x, y, "#38bdf8", 18, 3.2);
      spawnBurst(x, y, "#fde047", 14, 2.6);
      playSfx("craft");
    }

    function selectWishHero(hero) {
      const firstVote = !votedServices.has(hero.id);
      votedServices.add(hero.id);
      activeHero = hero;
      const needSpawn = !g.playerBorn || !hasPickedOnce || g.over;
      const isReforge = pendingReforge;
      const inheritGear = pendingInheritGear;
      pendingReforge = false;
      pendingInheritGear = false;
      hasPickedOnce = true;
      document.getElementById("hero-corner-dot").style.background = hero.color;
      document.getElementById("hero-corner-name").textContent = hero.service;
      document.getElementById("btn-close-wish").style.display = "inline-flex";
      renderWishGrid();
      closeWishModal();
      if (needSpawn) {
        startAct1(isReforge, inheritGear);
      } else {
        addFloat(g.player.x, g.player.y - 30, `化身 ${hero.role}`, hero.color, true);
      }
      if (firstVote) showToast(`已立契 · ${hero.service}`, "结界碎片已散落于第一章大地。");
      playSfx("pickup");
    }
    function openWishModal(isReforgeMode, inheritGearMode) {
      g.paused = true; input.leftDown = false; renderWishGrid();
      const titleEl = document.querySelector(".wish-modal-title");
      const subEl = document.querySelector(".wish-modal-sub");
      if (isReforgeMode && inheritGearMode) {
        titleEl.textContent = "🛡️ 继承套装重铸 · 携 Clash 盾 + FD 套装重返第一章";
        subEl.textContent = "新建洁净账户并继承 Clash 盾 + FD 加护剑盾（KYC 不可继承）；新号开局将立刻触发 20s 魔王紧盯敏感期";
      } else if (isReforgeMode) {
        titleEl.textContent = "✨ 重铸生命 · 新建洁净账户重返第一章";
        subEl.textContent = "旧号已葬入封号坟墓，你另辟净土新建一个洁净账户；新号开局将立刻触发 20s 魔王紧盯敏感期";
      } else {
        titleEl.textContent = "许愿立契 · 新建你的洁净账户踏入第一章";
        subEl.textContent = "第一章初始空无一人，择一愿景创建新账户踏入战场（新号开局即触发 20s 魔王紧盯敏感期）";
      }
      document.getElementById("wish-overlay").classList.add("show");
    }
    function closeWishModal() {
      document.getElementById("wish-overlay").classList.remove("show");
      if (g.playerBorn && hasPickedOnce && !g.over && !g.player.appealPending && !g.userPaused) g.paused = false;
    }

    // =========================================================================
    // 5. 第一章（初始空场 -> 许愿创建新账户降生）& 7 怪补位 & 第二幕高级甩地触手
    // =========================================================================
    // 远离玩家且严格远离右上角魔王 Dario 的安全刷新点（专供 KYC 钥匙与 FD 剑盾加护使用！）
    function getSafeDropPointAwayFromDario() {
      const dx = g.dario ? g.dario.x : (cw - 86);
      const dy = g.dario ? g.dario.y : 108;
      const candidates = [
        { x: 118, y: ch - 130 },          // 左下安全区
        { x: 122, y: 148 },               // 左上安全区（避开状态卡）
        { x: cw * 0.36, y: ch - 130 },    // 中下偏左
        { x: cw * 0.62, y: ch - 134 },    // 中下偏右
        { x: cw * 0.36, y: 142 },         // 中上偏左
        { x: cw * 0.24, y: ch * 0.54 },   // 中左
      ];
      // 过滤掉距离魔王 Dario 过近（< 280px）的点位，确保绝不刷在魔王身边！
      const safe = candidates.filter((c) => Math.hypot(c.x - dx, c.y - dy) >= 280);
      const pool = safe.length > 0 ? safe : candidates;
      let best = pool[0], bestScore = -1;
      pool.forEach((c) => {
        const dPlayer = Math.hypot(c.x - g.player.x, c.y - g.player.y);
        const dDario = Math.hypot(c.x - dx, c.y - dy);
        // 优先离玩家足够远，同时兼顾离魔王越远越好
        const score = dPlayer + Math.min(340, dDario) * 0.45;
        if (score > bestScore) { bestScore = score; best = c; }
      });
      return best;
    }

    function getFarPointFromPlayer() {
      const corners = [
        { x: 102, y: 142 }, { x: cw - 155, y: ch - 134 },
        { x: 108, y: ch - 134 }, { x: cw * 0.42, y: 138 },
      ];
      let best = corners[0], bestD = -1;
      corners.forEach((c) => {
        const d = Math.hypot(c.x - g.player.x, c.y - g.player.y);
        if (d > bestD) { bestD = d; best = c; }
      });
      return best;
    }

    function resetAct1World(born) {
      resizeCanvas();
      g.running = true; g.paused = !born; g.userPaused = false; g.over = false;
      g.playerBorn = !!born;
      g.spawnFx = null;
      g.fableBanner = null;
      g.execCinematic = null;
      g.stageOutro = null;
      g.pendingChapterModal = null;
      g.survivalCountedThisLife = false;
      g.appealedThisLife = false;
      g.maxArmorThisLife = 0;
      g.everHadClashThisLife = false;
      g.everHadFdSetThisLife = false;
      g.act = 1; g.stage = 1; g.t = 0; g.shake = 0;
      g.score = 100; g.mobTouchCount = 0;
      g.mobsSpawned = false; g.towersSpawned = false;
      g.moreShardsSpawned = false; g.towersUnlocked = false;
      g.towersCut = 0; g.mobsCleared = 0; g.tentaclesCut = 0;
      g.mobQueue = []; g.towerQueue = [...TOWER_CATALOG]; g.enemyRespawnCd = 0;
      g.outerShieldNotified = false;
      g.recentHitSources = [];

      const p = g.player;
      p.x = cw * 0.14; p.y = ch * 0.48;
      p.hp = 100; p.invuln = 0.6; p.hurtFlash = 0;
      p.mobArmorBonus = 0; p.towerArmorBonus = 0; p.tombstoneArmorBonus = 0;
      p.shards = { rule: false, tun: false, dns: false };
      p.shieldState = "shards";
      p.entityTimer = 0;
      p.hadBlessedBeforeDrop = false;
      p.hasSword = false; p.slashCd = 0; p.slashAnim = 0; p.slashAngle = 0;
      p.idleSwingCd = 3.2; p.idleSwingAnim = 0;
      p.blockAnim = 0; p.tauntCd = 0; p.tauntAnim = 0;
      p.isMoving = false; p.stepDustCd = 0;
      p.cds = { blink: 0, stealth: 0, knock: 0 };
      p.stealthVisualTimer = 0;
      p.kycTriggeredOnce = false; p.kycDebuffActive = false; p.kycDrainAcc = 0; p.hasKyc = false;
      p.kycHoTActive = false; p.kycHoTTimer = 30.0; p.kycHoTCount = 0;
      p.tentacleMarks = 0; p.appealUsed = false; p.appealPending = false; p.banCountedThisLife = false; p.hasClaude = false;

      g.dario.x = cw - 86; g.dario.y = 108;
      g.dario.probeCd = 1.6; g.dario.aggro20Timer = 0; g.dario.rage = 0; g.dario.pausedForSacrifice = false; g.dario.lastLoggedMode = null;
      g.dario.dragonBiteAnim = 0; g.dario.staffSwingAnim = 0; g.dario.isDragonLord = false;
      g.tentacleRespawnTimers = { t1: 0, t2: 0, t3: 0, t4: 0 };
      g.cutTentacleIds = new Set();
      g.bloodStreams = [];
      g.act3 = {
        active: false,
        introAnim: 0,
        introDur: 2.6,
        bossHp: 200,
        bossMaxHp: 200,
        bossForm: "dragonlord",
        bossX: cw - 120,
        bossY: ch * 0.44,
        bossVx: 0,
        bossVy: 0,
        bossFacing: -1,
        bossHurtFlash: 0,
        bossAtkCd: 2.0,
        bossMeleeState: "idle",
        bossMeleeTimer: 0,
        bossMeleeTargetX: 0,
        bossMeleeTargetY: 0,
        bossMeleeHitDone: false,
        tombstones: [],
        tombstoneCd: 6.5,
        tombstonesBroken: 0,
        relayQueue: [],
        relayTimer: 0,
        relayGapCd: 0,
        relayDoneCount: 0,
        relayTotal: 3,
        degradeFx: 0,
        fleeTurnCd: 0,
        finaleFreeze: null,
      };

      // 第一章开局精准分步：先只出现「Clash 安装」1 枚碎片 + 1 只影怪！
      g.shardPickups = [
        { ...SHARD_TYPES[0], x: cw * 0.30, y: ch * 0.34, bob: 0 },
      ];
      g.droppedShield = null; g.shrine = null; g.kycKey = null;
      g.probes = []; g.lasers = []; g.mobs = []; g.towers = [];
      g.whipTentacles = []; g.whipSpawnCd = 2.2;
      g.roadHazards = []; g.claudeFruit = null; g.tentacles = []; g.act2TauntCutscene = null;
      g.slashes = []; g.particles = []; g.floats = []; g.ripples = [];

      if (born) {
        // 初始化 7 只影怪顺序（DNS 泄露打头阵），开局只先刷出第 1 只影怪！
        const dnsMob = MOB_CATALOG[0];
        const others = MOB_CATALOG.slice(1).sort(() => Math.random() - 0.5);
        g.mobQueue = [...others];
        g.mobs = [createMobEntity(dnsMob, cw * 0.44, ch * 0.52, 0, ENEMY_EMERGE_SEC)];
        g.mobsSpawned = true;
      }

      document.getElementById("pause-overlay").classList.remove("show");
      arenaFrame.classList.remove("is-paused");
      document.getElementById("btn-pause").classList.remove("is-paused");
      document.getElementById("pause-ico").textContent = "⏸";
      document.getElementById("pause-txt").textContent = "暂停";
      hideResultOverlay();
      syncHud();
    }

    function startAct1Empty(isReforge, inheritGear) {
      hasPickedOnce = true;
      startAct1(!!isReforge, !!inheritGear);
    }

    function startAct1(isReforge, inheritGear) {
      document.getElementById("fable-choice-dock")?.classList.remove("show");
      // 账号世数独立自增：只有真正新建洁净账户时才 +1（暂停恢复 / 申诉原地复活绝不涨世数）！
      battleStats.accountSeq += 1;
      resetCurrentLifeStatsAndChronicle();
      resetAct1World(true);
      const lifeNum = getCurrentLifeNumber();
      const p = g.player;
      triggerSpawnMagicFx(p.x, p.y, inheritGear ? "继承直入二章" : (isReforge ? "重铸账户" : "新契降生"));

      if (inheritGear) {
        const goAct3 = inheritGear === "act3";
        // 硬规则：继承重开也是新建一个洁净新号（直入第二章或第三章），满 30 护甲，严格不含 KYC！
        p.shards = { rule: true, tun: true, dns: true };
        p.shieldState = "blessed";
        p.hadBlessedBeforeDrop = true;
        p.hasSword = true;
        p.mobArmorBonus = 7;
        p.towerArmorBonus = 6;
        p.tombstoneArmorBonus = 0;
        g.everHadClashThisLife = true;
        g.everHadFdSetThisLife = true;
        g.maxArmorThisLife = 30;
        g.outerShieldNotified = true;
        g.shardPickups = [];
        g.shrine = null;
        g.mobs = []; g.mobQueue = []; g.mobsCleared = 7;
        g.towers = []; g.towerQueue = []; g.towersCut = 3;
        if (goAct3) {
          p.hasClaude = true;
          addChronicle(
            `<strong>重开新号 · 披风满甲直入第三章（第 ${lifeNum} 世）：</strong>另建洁净新号，携 <strong>满 30 甲 + FD 加护剑盾 + 绯红披风（不含 KYC）</strong> 直入第三章正面迎战龙人 Dario！`,
            "ok",
            3
          );
          enterAct3();
        } else {
          addChronicle(
            `<strong>重开新号 · 满甲直入第二章（第 ${lifeNum} 世）：</strong>另建洁净新号并沿用已配好的 <strong>满 30 甲环境</strong>（Clash 护甲 +9、FD 加护剑盾 +8、7 影怪 +7、3 固定塔 +6 = <strong>套装防护拉满 / 10 攻</strong>；<strong>不含 KYC</strong>）。作为新号直接踏入第二章，立刻触发 <strong>20s 新号敏感期</strong>！`,
            "ok",
            2
          );
          enterAct2(true);
        }
        syncDarioStateChronicle();
        syncStatsUi();
        syncHud();
        return;
      }

      showFableBanner(
        isReforge
          ? "已另建洁净账户重返第一章：先拾取 Clash 安装碎片，稳步迎战初现影怪……"
          : "你在星辉中新建了一枚洁净账户：先拾取 Clash 安装碎片，稳步开启防封之旅……",
        4.6
      );
      addChronicle(
        isReforge
          ? `<strong>重铸新账户（第 ${lifeNum} 世）：</strong>封号骑士白手重开。前期移速 1/2、攻速 2/3（救出公主披绯红披风后解放全速）；血量 >70 可正常稳定使用，降至 ≤70 将触发唯一 1 次 KYC 认证。`
          : `<strong>新建洁净账户（第 ${lifeNum} 世）：</strong>封号骑士踏入风控荒原。前期移速 1/2、攻速 2/3（救出公主披绯红披风后解放全速）；血量 >70 可正常稳定使用，降至 ≤70 将触发唯一 1 次 KYC 认证。`,
        "ok",
        1
      );
      syncDarioStateChronicle();
      syncStatsUi();
      syncHud();
    }

    // =========================================================================
    // 统一两段式淡出/浮现过渡引擎（背景缓慢暗化退场 -> 结算/申诉卡缓缓浮现）
    // =========================================================================
    let resultRevealTimer = null;
    let resultSwitchTimer = null;

    function hideResultOverlay() {
      if (resultRevealTimer) { clearTimeout(resultRevealTimer); resultRevealTimer = null; }
      if (resultSwitchTimer) { clearTimeout(resultSwitchTimer); resultSwitchTimer = null; }
      const overlay = document.getElementById("result-overlay");
      const card = document.getElementById("result-card");
      if (overlay) {
        overlay.classList.remove("show");
        overlay.classList.remove("is-dimming");
      }
      if (card) card.classList.remove("is-switching");
      arenaFrame.classList.remove("is-stage-outro");
      syncTopBarArenaControls();
    }

    function showResultOverlaySmooth(prepareCardFn, dimDelayMs = 640) {
      if (resultRevealTimer) { clearTimeout(resultRevealTimer); resultRevealTimer = null; }
      if (resultSwitchTimer) { clearTimeout(resultSwitchTimer); resultSwitchTimer = null; }
      // 任何结算/申诉卡浮现前，强制清理可能残留的第三章终局双抉择按钮与聚光灯引导，绝不穿帮叠层！
      document.getElementById("fable-choice-dock")?.classList.remove("show");
      spotlightState.active = false;
      spotlightState.currentKey = null;
      spotlightState.queue = [];
      setDialogOverlayOpen("spotlight-tour", false);
      const overlay = document.getElementById("result-overlay");
      const card = document.getElementById("result-card");
      if (!overlay || !card) return;
      if (typeof prepareCardFn === "function") prepareCardFn();
      arenaFrame.classList.add("is-stage-outro");
      if (dimDelayMs <= 0) {
        overlay.classList.add("is-dimming");
        overlay.classList.add("show");
        syncTopBarArenaControls();
        return;
      }
      overlay.classList.remove("show");
      overlay.classList.add("is-dimming");
      syncTopBarArenaControls();
      resultRevealTimer = setTimeout(() => {
        resultRevealTimer = null;
        overlay.classList.add("show");
        syncTopBarArenaControls();
      }, dimDelayMs);
    }

    // 通关/终局慢动作收尾引擎：先让最后一个通关动作进入子弹时间慢动作（~1.15s）并淡出 HUD，再平稳衔接背景淡出与结算缓现
    function startStageOutro(kind, onDone) {
      if (g.stageOutro) return;
      input.leftDown = false;
      g.userPaused = false;
      const dur = kind === "ch2_clear" ? 1.25 : (kind === "ch3_clear" ? 0.85 : 1.12);
      g.stageOutro = { kind, t: 0, dur, onDone };
      arenaFrame.classList.add("is-stage-outro");
      syncTopBarArenaControls();
      if (kind === "ch1_clear") {
        addFloat(g.player.x, g.player.y - 46, "✨ 三座信号塔已净 · 第一章通关", "#7dd3fc", true);
        playSfx("win");
      }
    }

    // 重开新账号（false: 第一章白手重开 / true: 第二章满甲重开 / 'act3': 第三章披风满甲重开）
    function reforgeLifeToAct1(inheritGear) {
      hideResultOverlay();
      startAct1(true, inheritGear === "act3" ? "act3" : !!inheritGear);
    }

    // 死亡/通关后点击「关闭游戏」-> 结束本轮并返回设计图 A 入口卡片
    function closeGameToHubFromFinal() {
      const dock = document.getElementById("fable-choice-dock");
      if (dock) dock.classList.remove("show");
      g.over = true;
      g.paused = true;
      g.userPaused = false;
      g.pendingChapterModal = null;
      g.stageOutro = null;
      hideResultOverlay();
      document.getElementById("pause-overlay")?.classList.remove("show");
      arenaFrame.classList.remove("is-paused");
      enterHubMode();
    }

    // =========================================================================
    // 全新「海报级沉浸卷轴」结算与命运申诉统一渲染器（该大极大、该小极小）
    // =========================================================================
    function renderPosterModal(cfg) {
      const heroEl = document.getElementById("poster-hero");
      const heroImg = document.getElementById("poster-hero-img");
      const eyebrowEl = document.getElementById("poster-eyebrow");
      const titleEl = document.getElementById("poster-title");
      const bodyEl = document.getElementById("poster-body");
      const footerEl = document.getElementById("poster-footer");
      if (!heroEl || !bodyEl || !footerEl) return;

      heroEl.className = "poster-hero"
        + (cfg.compact ? " is-compact" : "")
        + (cfg.appealBg ? " is-appeal-bg" : "");
      if (heroImg) {
        if (cfg.heroImg) {
          heroImg.src = cfg.heroImg;
          heroImg.style.display = "block";
        } else {
          heroImg.style.display = "none";
        }
      }
      if (eyebrowEl) {
        eyebrowEl.className = "poster-eyebrow" + (cfg.eyebrowTone ? ` is-${cfg.eyebrowTone}` : "");
        eyebrowEl.textContent = cfg.eyebrow || "";
      }
      if (titleEl) titleEl.textContent = cfg.title || "";
      bodyEl.innerHTML = cfg.bodyHtml || "";
      footerEl.className = "poster-footer" + (cfg.footerCenter ? " is-center" : "");
      footerEl.innerHTML = cfg.footerHtml || "";
    }

    // 极小低调的 3 项累世档案注脚（通关 · 未KYC · 坟墓），安静退居底部不抢故事 C 位
    function buildPosterFootnoteHtml() {
      return `
        <div class="poster-footnote tabular">
          <span>累世档案</span>
          <span>·</span>
          <span>通关 <b>${battleStats.survivedClears}</b></span>
          <span>·</span>
          <span>未KYC <b>${battleStats.noKycDeaths}</b></span>
          <span>·</span>
          <span>坟墓 <b>${battleStats.appealFails}</b></span>
        </div>
      `;
    }

    // 精炼游记风《本世骑士手记》（2~3 句有画面感，彻底告别后台流水账！）
    function buildLifeChronicleSummary(outcomeType, extraDetail) {
      const lifeNum = getCurrentLifeNumber();
      const peakArmor = Math.max(getPlayerArmor(), g.maxArmorThisLife || 0);
      const kycTxt = g.player.hasKyc ? "过翠钥 KYC" : "未持 KYC";
      const appealTxt = g.appealedThisLife ? "、曾获幸运女神申诉解封" : "";
      const droppedWhenDead = g.player.shieldState === "dropped";

      if (outcomeType === "clear_agree" || outcomeType === "clear_refuse") {
        const tombTxt = g.act3.tombstonesBroken > 0 ? `，终在龙人战中劈碎 ${g.act3.tombstonesBroken} 座封号墓碑` : "";
        const endTxt = outcomeType === "clear_refuse"
          ? "，拒绝妥协斩杀肉身，与永生恶龙立下不死不休之宿命。"
          : "，与魔王立契带走 Claude。";
        return `第 ${lifeNum} 世 · 荒原铸就 Clash 护甲与 FD 加护剑盾，净三塔、${kycTxt}${appealTxt}；于暗影圣坛斩断四触、披绯红披风${tombTxt}${endTxt}`;
      }

      const gearTxt = (g.player.shieldState === "blessed" || g.everHadFdSetThisLife)
        ? (droppedWhenDead ? `曾领 FD 加护剑盾（最高 ${peakArmor} 甲，因套装脱落裸防）` : `身披 Clash 护甲与 FD 加护剑盾（${peakArmor} 甲）`)
        : ((g.player.shieldState === "entity" || g.everHadClashThisLife)
          ? (droppedWhenDead ? `曾合 Clash 护甲（节点断流掉甲）` : `已合 Clash 网络护甲（${peakArmor} 甲）`)
          : `初入荒原尚处裸连阶段`);
      const progressTxt = g.act === 1
        ? `止步第一章（净塔 ${g.towersCut}/3、除影 ${g.mobsCleared}/7）`
        : (g.act === 2
          ? `止步第二章暗影圣坛（已斩断 ${g.tentaclesCut}/4 条触手）`
          : `止步第三章龙人决战（龙人余 ${Math.max(0, Math.round(g.act3.bossHp))}/${g.act3.bossMaxHp} 血）`);
      const tailTxt = extraDetail || "最终倒在 403 判决之下。";
      return `第 ${lifeNum} 世 · ${gearTxt}，${kycTxt}${appealTxt}，${progressTxt}；${tailTxt}`;
    }

    // 统一最终结算底部行动栏（左低调关闭，右按最高到达章节解锁：第一章 / 第二章满甲 / 第三章披风满甲重开）
    function buildPosterFinalFooterHtml() {
      if (battleStats.everClearedAct2) {
        return `
          <button type="button" class="poster-btn-ghost" data-fd-click="closeGameToHubFromFinal()">关闭</button>
          <div class="poster-ft-right">
            <button type="button" class="poster-btn-sub" data-fd-click="reforgeLifeToAct1(false)">一章重开</button>
            <button type="button" class="poster-btn-sub" data-fd-click="reforgeLifeToAct1(true)">二章满甲</button>
            <button type="button" class="poster-btn-pri" data-fd-click="reforgeLifeToAct1('act3')">🔥 第三章 · 披风重开</button>
          </div>
        `;
      }
      if (battleStats.everClearedAct1) {
        return `
          <button type="button" class="poster-btn-ghost" data-fd-click="closeGameToHubFromFinal()">关闭</button>
          <div class="poster-ft-right">
            <button type="button" class="poster-btn-sub" data-fd-click="reforgeLifeToAct1(false)">第一章重开</button>
            <button type="button" class="poster-btn-pri" data-fd-click="reforgeLifeToAct1(true)">🛡️ 第二章 · 满甲重开（不含KYC）</button>
          </div>
        `;
      }
      return `
        <button type="button" class="poster-btn-ghost" data-fd-click="closeGameToHubFromFinal()">关闭</button>
        <div class="poster-ft-right">
          <button type="button" class="poster-btn-pri" data-fd-click="reforgeLifeToAct1(false)">⚔️ 第一章重开</button>
        </div>
      `;
    }

    // 统一最终死亡海报结算（无 KYC 废号 / 申诉驳回 / 终审封禁）
    function openFinalDeathSummaryModal(deathKind, hitList, extraNote, dimDelayMs = 640) {
      const lifeNum = getCurrentLifeNumber();
      const isNoKyc = deathKind === "no_kyc";
      const isAppealReject = deathKind === "appeal_reject";
      const eyebrow = isNoKyc
        ? `第 ${lifeNum} 世 · 未获 KYC 废号`
        : (isAppealReject ? `第 ${lifeNum} 世 · 申诉驳回` : `第 ${lifeNum} 世 · 终审封禁`);
      const title = isNoKyc
        ? "死在第一步的路上"
        : (isAppealReject ? "申诉驳回 · 葬入封号坟墓" : "彻底封号 · 再无申诉机会");
      const causeTxt = isNoKyc
        ? `死因：${hitList}（未获 KYC · 无法申诉）`
        : (isAppealReject
          ? `死因：${hitList}（${extraNote || "命运圣骰驳回"}）`
          : `死因：${hitList}（每号仅 1 次申诉已用尽）`);
      const fable = isNoKyc
        ? "你尚未拿到远方那把翠色 KYC 钥匙便耗尽生命，连站上命运申诉台的资格都未触及。荒原石碑为你记下一笔：未过 KYC 的废号，只能另起新号重来。"
        : (isAppealReject
          ? "幸运女神的圣骰未能眷顾此账号，魔王否决了灵魂释放。这一世已成定局，唯有洁净新号能再次踏入风控荒原。"
          : "每个账号仅有一次申诉机会，此前解封续命的筹码已然耗尽。再度触发 403 判决后，此号永久葬入封号坟墓。");
      const journal = buildLifeChronicleSummary(
        deathKind,
        isNoKyc ? `因【${hitList}】倒下并归入未 KYC。` : `因【${hitList}】触发终审 403 葬入坟墓。`
      );

      showResultOverlaySmooth(() => {
        renderPosterModal({
          heroImg: "./sprites/death_first_step_banner.jpg?v=5",
          eyebrow,
          eyebrowTone: "bad",
          title,
          bodyHtml: `
            <div class="poster-cause-pill"><span>●</span><span>${escapeHtml(causeTxt)}</span></div>
            <p class="poster-fable">${escapeHtml(fable)}</p>
            <div class="poster-rule"></div>
            <div class="poster-journal">${escapeHtml(journal)}</div>
            ${buildPosterFootnoteHtml()}
          `,
          footerHtml: buildPosterFinalFooterHtml(),
        });
      }, dimDelayMs);
    }

    function createMobEntity(m, x, y, idx, emergeSec = ENEMY_EMERGE_SEC) {
      const mobCodexMap = { dns: "mob_dns", webrtc: "mob_webrtc", tz: "mob_timezone", proxy: "mob_proxy", boot: "mob_boot", ntp: "mob_ntp", geo: "mob_geo" };
      if (m && mobCodexMap[m.kind]) unlockCodex(mobCodexMap[m.kind]);
      return {
        kind: m.kind, label: m.label, color: m.color, tip: m.tip || "",
        x, y,
        vx: (Math.random() - 0.5) * 52, vy: (Math.random() - 0.5) * 52,
        hp: 30, maxHp: 30, r: 20, hurtFlash: 0, moveCd: 1.2 + Math.random(),
        touchCd: 0,
        emergeTimer: emergeSec, // 缓慢 5 秒完全现形后才能攻击！
        emergeTotal: Math.max(0.1, emergeSec),
        cycle: (idx || 0) * 1.4, maxRedR: 58, curRedR: 0, laserCd: 0,
      };
    }

    function createTowerEntity(td, idx, emergeSec = ENEMY_EMERGE_SEC) {
      const towerCodexMap = { location: "tower_location", ipv6: "tower_ipv6", env: "tower_env" };
      if (td && towerCodexMap[td.kind]) unlockCodex(towerCodexMap[td.kind]);
      return {
        kind: td.kind, label: td.label, tip: td.tip || "",
        x: cw * td.rx,
        y: Math.min(ch - 142, cw * 0 + ch * td.ry),
        hp: 100, maxHp: 100, hurtFlash: 0,
        emergeTimer: emergeSec, // 新出现的塔同样缓慢 5 秒完全现形后才可攻击！
        emergeTotal: Math.max(0.1, emergeSec),
        cycle: idx * 1.9, maxRedR: 96, curRedR: 0, laserCd: 0,
      };
    }

    // 吃掉第 1 枚「Clash 安装」碎片后：刷出「节点机场」+「TUN 模式」两枚碎片，并再刷出 2 只影怪（共 3 只影怪）！
    function onClashInstallShardPicked() {
      if (g.moreShardsSpawned) return;
      g.moreShardsSpawned = true;
      g.shardPickups.push(
        { ...SHARD_TYPES[1], x: cw * 0.46, y: ch * 0.66, bob: 2 },
        { ...SHARD_TYPES[2], x: cw * 0.64, y: ch * 0.30, bob: 4 }
      );
      addRipple(cw * 0.46, ch * 0.66, 58, SHARD_TYPES[1].color);
      addRipple(cw * 0.64, ch * 0.30, 58, SHARD_TYPES[2].color);
      // 再补出 2 只影怪（与开局 1 只凑成 3 只影怪）
      const spawnPts = [{ x: cw * 0.58, y: ch * 0.38 }, { x: cw * 0.48, y: ch * 0.64 }];
      for (let k = 0; k < 2; k++) {
        if (g.mobQueue.length > 0 && g.mobs.length < 3) {
          const nextDef = g.mobQueue.shift();
          const pt = spawnPts[k];
          g.mobs.push(createMobEntity(nextDef, pt.x, pt.y, g.mobs.length, ENEMY_EMERGE_SEC));
          addRipple(pt.x, pt.y, 48, nextDef.color);
        }
      }
      addFloat(cw * 0.5, ch * 0.24, "✨ 节点机场 & TUN 模式现身 · 新增 2 只影怪苏醒", "#38bdf8", true);
      addChronicle(`<strong>阶段推进：</strong>拾取【Clash 安装】后，【节点机场】与【TUN 模式】碎片现身，同时另有 2 只泄露影怪开始苏醒（场上共 3 影怪）。`, "ok", 1);
    }

    // 兼容调试按钮的旧名
    function spawnMobsOnFirstShard() {
      if (!g.moreShardsSpawned) onClashInstallShardPicked();
    }

    // 杀死第 1 只影怪后：开始出现 1 座固定信号塔 + 补 1 只影怪，此后严格维持「1 座塔 + 3 只影怪」！
    function onFirstMobKilledUnlockTowers() {
      if (g.towersUnlocked) return;
      g.towersUnlocked = true;
      g.towersSpawned = true;
      if (g.towerQueue.length > 0 && g.towers.length < 1) {
        const td = g.towerQueue.shift();
        const tw = createTowerEntity(td, 0, ENEMY_EMERGE_SEC);
        g.towers.push(tw);
        addRipple(tw.x, tw.y, 64, "#f43f5e");
        addFloat(tw.x, tw.y - 38, `📡 固定塔解锁 · ${tw.label} (5s构筑)`, "#fda4af", true);
      }
      if (g.mobQueue.length > 0 && g.mobs.length < 3) {
        spawnOneMobFromQueue();
      }
      addChronicle(`<strong>解锁固定信号塔：</strong>击杀首只影怪后，固定信号塔开始登场！此后在三塔清完前，场上将维持<strong>「1 座固定塔 + 3 只影怪」</strong>的阵型。`, "ok", 1);
      trySpawnFdShrineIfReady();
    }

    function spawnOneMobFromQueue() {
      if (g.mobQueue.length === 0 || g.mobs.length >= 3) return false;
      const nextDef = g.mobQueue.shift();
      const pt = getFarPointFromPlayer();
      const nx = Math.max(90, Math.min(cw - 140, pt.x + (Math.random() - 0.5) * 110));
      const ny = Math.max(100, Math.min(ch - 135, pt.y + (Math.random() - 0.5) * 80));
      g.mobs.push(createMobEntity(nextDef, nx, ny, g.mobsCleared, ENEMY_EMERGE_SEC));
      addRipple(nx, ny, 48, nextDef.color);
      addFloat(nx, ny - 26, `👾 ${nextDef.label} 缓慢浮现 (5s)`, nextDef.color, false);
      return true;
    }

    // 统一刷怪保阵调度器：解锁塔后严格保持「1 座固定塔 + 3 只影怪」（直到塔或怪队列清完）！
    function ensureAtLeastOneTowerOnField() {
      if (g.act !== 1) return;
      if (!g.towersUnlocked && !g.player.hasSword) return;
      if (g.towers.length < 1 && g.towerQueue.length > 0) {
        const td = g.towerQueue.shift();
        const tw = createTowerEntity(td, g.towersCut, ENEMY_EMERGE_SEC);
        g.towers.push(tw);
        addRipple(tw.x, tw.y, 58, "#f43f5e");
        addFloat(tw.x, tw.y - 36, `📡 ${tw.label} 正在缓慢构筑 (5s)`, "#fda4af", false);
      }
    }

    function spawnOneNextEnemy() {
      if (g.act !== 1 || getActiveEnemyCount() >= MAX_ACTIVE_ENEMIES) return;
      if (g.towersUnlocked && g.towers.length < 1 && g.towerQueue.length > 0) {
        const td = g.towerQueue.shift();
        const tw = createTowerEntity(td, g.towersCut, ENEMY_EMERGE_SEC);
        g.towers.push(tw);
        addRipple(tw.x, tw.y, 58, "#f43f5e");
        addFloat(tw.x, tw.y - 36, `📡 ${tw.label} 正在缓慢构筑 (5s)`, "#fda4af", false);
        return;
      }
      if (g.towersUnlocked && g.mobs.length < 3 && g.mobQueue.length > 0) {
        spawnOneMobFromQueue();
        return;
      }
      if (!g.towersUnlocked && g.moreShardsSpawned && g.mobs.length < 3 && g.mobQueue.length > 0) {
        spawnOneMobFromQueue();
      }
    }

    // 硬规则：集齐全部 3 枚碎片 AND 杀死第 1 只影怪后，才在远离魔王的安全区域刷出「FD 安全加护（剑盾套装）」！
    function trySpawnFdShrineIfReady() {
      const p = g.player;
      if (g.act !== 1 || p.hasSword || g.shrine) return;
      if (collectedShardCount() >= 3 && g.mobsCleared >= 1) {
        const far = getSafeDropPointAwayFromDario();
        g.shrine = { x: far.x, y: far.y, pulse: 0 };
        addRipple(far.x, far.y, 118, "#f97316");
        addFloat(far.x, far.y - 36, "✨ FD 加护剑盾已降临！", "#fbbf24", true);
        showToast("✨ FD 加护剑盾已现身！", "已集齐 3 碎片并首杀影怪，快前往安全区领取 FD 加护剑盾。");
        addChronicle(`<strong>FD 加护剑盾现身：</strong>已集齐 3 枚碎片并击杀首只影怪，远离魔王处浮现发光的<strong> FD 加护剑盾</strong>！`, "ok", 1);
      }
    }

    // 地面甩打抽击的暗影触角（满甲弹消普通龙息探测球后的全新穿甲威胁！）
    function spawnWhipTentacle() {
      const p = g.player;
      const ang = Math.random() * Math.PI * 2;
      const rootX = Math.max(84, Math.min(cw - 120, p.x + Math.cos(ang) * (88 + Math.random() * 52)));
      const rootY = Math.max(102, Math.min(ch - 70, p.y + Math.sin(ang) * (68 + Math.random() * 42)));
      const strikeAng = Math.atan2(p.y - rootY, p.x - rootX);
      const strikeDist = 76;
      g.whipTentacles.push({
        rootX, rootY,
        targetX: rootX + Math.cos(strikeAng) * strikeDist,
        targetY: rootY + Math.sin(strikeAng) * strikeDist,
        t: 0, warnDur: 0.95, slamDur: 0.22, lingerDur: 0.55,
        hit: false,
      });
    }

    // 集齐 3 枚碎片 -> 合并成「Clash 网络护甲」(+9甲)；若已击杀第 1 只影怪则立即召唤远处 FD 加护剑盾！
    function craftEntityClashShield() {
      const p = g.player;
      p.shieldState = "entity";
      p.entityTimer = ENTITY_SHIELD_TTL; // 15s 自动掉落原地计时
      g.everHadClashThisLife = true;
      g.maxArmorThisLife = Math.max(g.maxArmorThisLife || 0, getPlayerArmor());
      unlockCodex("knight_1");
      unlockCodex("clash_armor");
      g.stage = 2;
      g.fableBanner = null; // 阶段切换立刻清掉开局旧提示，杜绝串台
      addRipple(p.x, p.y, 110, "#60a5fa");
      spawnBurst(p.x, p.y, "#60a5fa", 20, 3.6);
      addFloat(p.x, p.y - 38, "🛡️ 合成 Clash 网络护甲 (+9甲)", "#60a5fa", true);
      showFableBanner(
        g.mobsCleared < 1
          ? "Clash 护甲已合！节点每 15s 会断流掉甲，杀 1 只影怪召唤 FD 加护剑盾锁住防线"
          : "Clash 护甲已合！快领远方 FD 加护剑盾，防断流并开启自动清环境",
        4.0
      );
      playSfx("craft");

      const needKillTip = g.mobsCleared < 1
        ? "再左键点杀 1 只影怪即可召唤 <strong>FD 加护剑盾</strong>（防断流 + 自动清理环境）！"
        : "远方已浮现 <strong>FD 加护剑盾</strong>，快去领取以防断流并开启自动清怪！";
      addChronicle(
        `<strong>集齐三碎片 · 合成 Clash 网络护甲（护甲 +9）：</strong>整合 Clash 安装、节点机场、TUN 模式，护甲升至 <strong>${getPlayerArmor()}</strong>。单靠 Clash 易因节点断流每 15s 掉甲，且手动排查环境又慢又繁琐；${needKillTip}`,
        "ok",
        1
      );

      if (g.mobsCleared >= 1) {
        trySpawnFdShrineIfReady();
      } else {
        showToast("已合成 Clash 网络护甲", "节点每 15s 会断流掉甲，杀 1 只影怪召唤 FD 加护剑盾锁住防线！");
      }
      syncDarioStateChronicle();
      syncHud();
    }

    function grantFdBlessing() {
      const p = g.player;
      p.shieldState = "blessed";
      p.hadBlessedBeforeDrop = true;
      p.hasSword = true;
      g.everHadClashThisLife = true;
      g.everHadFdSetThisLife = true;
      g.maxArmorThisLife = Math.max(g.maxArmorThisLife || 0, getPlayerArmor());
      unlockCodex("knight_2");
      unlockCodex("fd_set");
      g.shrine = null; g.droppedShield = null;
      g.stage = 3; g.shake = 6;
      g.fableBanner = null;
      addRipple(p.x, p.y, 145, "#f97316");
      spawnBurst(p.x, p.y, "#f97316", 24, 4.2);
      addFloat(p.x, p.y - 42, "⚔️ FD 加护剑盾就位 · 自动清环境 + 防断流", "#fbbf24", true);
      showFableBanner("⚔️ FD 加护剑盾就位：靠近自动清怪不用手点，顺手锁死节点断流和异常回传！", 4.2);
      addChronicle(
        `<strong>穿戴 FD 加护剑盾（防断流防回传 + 自动清环境）：</strong>护甲跃升至 <strong>${getPlayerArmor()}</strong>，攻击升至 <strong>10</strong>！解锁<strong>靠近自动挥剑清怪</strong>与<strong>自动熔断 / FD 盾隐 / 净化反震</strong>三大被动。清完 3 座固定信号塔即可进第二章。`,
        "ok",
        1
      );
      ensureAtLeastOneTowerOnField();
      syncDarioStateChronicle();
      playSfx("bless");
      syncHud();
    }

    // 实体盾 / 加护盾掉落在原地（节点断流导致 Clash 护甲脱落；第三章中 FD 加护剑盾仍会掉，但绯红披风永久不掉！）
    function dropShieldOnGround(reason) {
      const p = g.player;
      if (p.shieldState !== "entity" && p.shieldState !== "blessed") return;
      const wasBlessed = p.shieldState === "blessed";
      g.maxArmorThisLife = Math.max(g.maxArmorThisLife || 0, getPlayerArmor());
      p.hadBlessedBeforeDrop = wasBlessed;
      p.shieldState = "dropped";
      p.entityTimer = 0;
      g.fableBanner = null;
      g.droppedShield = {
        x: Math.max(60, Math.min(cw - 80, p.x + (Math.random() - 0.5) * 34)),
        y: Math.max(92, Math.min(ch - 60, p.y + (Math.random() - 0.5) * 30)),
        isBlessed: wasBlessed,
        pickupDelay: 0.9,
        pulse: 0,
      };
      addRipple(g.droppedShield.x, g.droppedShield.y, 68, wasBlessed ? "#f59e0b" : "#60a5fa");
      addFloat(p.x, p.y - 40, wasBlessed ? "⚠️ FD 加护剑盾脱落（披风保留）" : "⚠️ 节点断流，Clash 护甲掉了！", "#fbbf24", true);
      addChronicle(
        `<strong>${wasBlessed ? "FD 加护剑盾脱落（暂不可挥剑）" : "节点断流 · Clash 护甲掉了"}：</strong>因【${escapeHtml(reason || "节点断流")}】，${wasBlessed ? "FD 加护剑盾离手、护甲与攻击归 0，快回原地拾回恢复自动清怪与防护（绯红披风全速保留）" : "节点断流导致 Clash 护甲掉落、裸连暴露，快捡回来或升级 FD 加护剑盾防断流"}。`,
        "hurt"
      );
      playSfx("drop");
      syncDarioStateChronicle();
      syncHud();
    }

    // 血量降至 70 及以下（<= 70）立即触发 KYC 认证，单次生命严格只能触发 1 次！钥匙必定刷在远离魔王的安全区域！
    function checkLowHpKycTrigger() {
      const p = g.player;
      if (p.hp > 0 && p.hp <= 70 && !p.kycTriggeredOnce) {
        p.kycTriggeredOnce = true;
        p.kycDebuffActive = true;
        p.kycDrainAcc = 0;
        unlockCodex("kyc_key");
        const far = getSafeDropPointAwayFromDario();
        g.kycKey = { x: far.x, y: far.y, bob: 0 };
        addRipple(far.x, far.y, 105, "#34d399");
        addFloat(p.x, p.y - 38, "🪪 血≤70触发 KYC · 翠钥已现", "#fbbf24", true);
        addChronicle(`<strong>触发 KYC 认证（每世仅 1 次 · 血≤70）：</strong>生命降至 ${Math.round(p.hp)}，进入无 KYC 焦虑流失状态（每 10s 缓慢扣 10 血）。<strong>防封提示：</strong>未完成身份认证的裸号容错率为零、无法申诉且不可继承，归零将直接「死在第一步的路上」！`, "hurt");
        showToast("血脉警示 · KYC 降临", "每 10s 缓扣 10 血，速寻远方翠钥解锁申诉与回血！");
        playSfx("hurt");
      }
    }

    function createTentacleByDef(td, fx, fy, isRevived, idx, opts = {}) {
      const isFast = !!opts.fast;
      return {
        id: isRevived ? `rev_${td.id}_${Date.now()}` : td.id,
        defId: td.id,
        label: isRevived ? `${td.label}·复活` : td.label,
        tip: td.tip || "",
        sprite: td.sprite, color: td.color, isPay: td.isPay,
        x: Math.max(92, Math.min(cw - 140, fx + td.ox)),
        y: Math.max(96, Math.min(ch - 116, fy + td.oy)),
        isMain: !isRevived,
        isRevived: !!isRevived,
        emergeTimer: opts.emergeSec != null ? opts.emergeSec : ENEMY_EMERGE_SEC,
        emergeTotal: Math.max(0.1, opts.emergeSec != null ? opts.emergeSec : ENEMY_EMERGE_SEC),
        swayPhase: (idx || 0) * 1.45,
        hp: opts.hp != null ? opts.hp : (isRevived ? 160 : 200),
        maxHp: opts.hp != null ? opts.hp : (isRevived ? 160 : 200),
        r: isRevived ? 26 : 28,
        attackR: isFast ? 132 : (isRevived ? 120 : 118),
        attackInterval: isFast ? 1.55 : (isRevived ? 2.0 : 2.4),
        windupDur: isFast ? 0.40 : 0.50,
        slamCd: isFast ? (0.55 + (idx || 0) * 0.22) : (0.85 + (idx || 0) * 0.35),
        slamState: "idle",
        slamTimer: 0,
        slamTargetX: fx + td.ox, slamTargetY: fy + td.oy,
        slamHitDone: false,
        hurtFlash: 0,
      };
    }

    // 第一章通关过场海报（轻快承上启下，突出解锁环境遗产与暗影圣坛悬念，不堆累世大档案）
    function openChapter1ClearModal(dimDelayMs = 620) {
      g.paused = true;
      g.pendingChapterModal = "ch1_clear";
      input.leftDown = false;
      battleStats.everClearedAct1 = true;
      battleStats.maxChapterReached = Math.max(battleStats.maxChapterReached, 2);
      const remainMobs = g.mobs.length + g.mobQueue.length;
      showResultOverlaySmooth(() => {
        renderPosterModal({
          heroImg: "./sprites/ch1_clear_banner.jpg?v=5",
          eyebrow: `CHAPTER 1 CLEAR · 第 ${getCurrentLifeNumber()} 世`,
          eyebrowTone: "ok",
          title: "荒原三塔已净",
          bodyHtml: `
            <p class="poster-fable">三座系统风控信号塔轰然倒塌，Clash 护甲与 FD 加护剑盾已在实战中淬火成形。暗影圣坛深处，支付触手与红线雷区正等待闯入者。</p>
            <div class="poster-rule"></div>
            <div class="poster-journal">
              当前护甲 ${getPlayerArmor()}/30 · ${remainMobs > 0 ? `残余 ${remainMobs} 只影怪将随行入二章` : "7 只环境影怪已全部清净"}。<br/>
              已解锁环境遗产：后续即便阵亡，也可携满甲直入第二章（新号不含 KYC）。
            </div>
          `,
          footerHtml: `
            <button type="button" class="poster-btn-ghost" data-fd-click="returnToHubFromGame()">← 暂存返回</button>
            <div class="poster-ft-right">
              <button type="button" class="poster-btn-pri" data-fd-click="confirmEnterAct2FromClearModal()">⚔️ 踏入第二章 · 暗影圣坛</button>
            </div>
          `,
        });
      }, dimDelayMs);
      playSfx("win");
      syncStatsUi();
      syncHud();
    }

    function confirmEnterAct2FromClearModal() {
      g.pendingChapterModal = null;
      hideResultOverlay();
      g.over = false;
      g.paused = false;
      if (g.player.hp <= 0) g.player.hp = 100;
      g.everHadClashThisLife = true;
      g.everHadFdSetThisLife = true;
      enterAct2(false);
    }

    // 第二章两阶段剧本：
    // 阶段 0：保留第一章未清完影怪，先只出现 1 条「充值渠道」触手 + 地面红色雷区；
    // 阶段 1：击败「充值渠道」触手后，Claude 公主现身 + 其余 3 条触手登场（每种在场唯一、全场 ≤4、每条死后 60s 才复活）！
    function enterAct2(isInheritedStart) {
      g.act = 2; g.stage = 0;
      unlockCodex("tentacle_pay");
      battleStats.everClearedAct1 = true;
      battleStats.maxChapterReached = Math.max(battleStats.maxChapterReached, 2);
      g.tentaclesCut = 0;
      g.cutTentacleIds = new Set();
      g.tentacleRespawnTimers = { t1: 0, t2: 0, t3: 0, t4: 0 };
      g.princessCheerIdx = 0; g.princessCheerTimer = 0;
      g.shardPickups = []; g.shrine = null;
      // 硬规则：第一章未清理完的影怪（g.mobs 与 g.mobQueue）保留带入第二章！
      g.towers = []; g.lasers = []; g.whipTentacles = [];
      g.player.shards = { rule: true, tun: true, dns: true };
      g.player.hasClaude = false;
      if (g.player.shieldState !== "blessed") {
        g.player.shieldState = "blessed";
        g.player.hadBlessedBeforeDrop = true;
        g.player.hasSword = true;
        g.droppedShield = null;
      }
      g.dario.aggro20Timer = isInheritedStart ? 20.0 : 0;
      g.dario.rage = 0; g.dario.pausedForSacrifice = false; g.dario.isDragonLord = false;
      if (isInheritedStart) {
        g.dario.probeCd = 0.6;
      }
      g.roadHazards = []; g.roadSpawnCd = 1.6; // 第二章开局立即刷地面雷区！
      const fx = cw * 0.50, fy = ch * 0.46;
      g.claudeFruit = null; // 先击败「充值渠道」触手后，Claude 公主才会现身！

      // 将带入第二章的残余影怪轻微挪至外围，避免直接叠在圣坛正中
      g.mobs.forEach((mb, idx) => {
        if (Math.hypot(mb.x - fx, mb.y - fy) < 155) {
          const ang = idx * 2.1 + 0.6;
          mb.x = Math.max(82, Math.min(cw - 130, fx + Math.cos(ang) * 235));
          mb.y = Math.max(96, Math.min(ch - 115, fy + Math.sin(ang) * 165));
        }
      });

      // 第二章阶段 0：先只出现 1 条「充值渠道」触手怪 + 地面红色雷区！
      const payDef = TENTACLE_DEFS.find((t) => t.id === "t4") || TENTACLE_DEFS[3];
      const payTc = createTentacleByDef({ ...payDef, ox: 0, oy: 0 }, fx, fy, false, 0);
      g.tentacles = [payTc];

      // 开局立刻在附近先埋下 1 片地面雷区（清晰提示“充值渠道触手 + 地面雷区”组合）
      const pickRoad = ROAD_HAZARDS[0];
      g.roadHazards.push({
        x: Math.max(120, Math.min(cw - 160, fx - 120)),
        y: Math.max(115, Math.min(ch - 140, fy + 76)),
        r: 56, t: 0, warnDur: 1.4, activeDur: 1.8, hit: false, label: pickRoad.label,
      });

      g.player.x = cw * 0.14; g.player.y = ch * 0.46;
      const remainMobs = g.mobs.length + g.mobQueue.length;
      const mobNote = remainMobs > 0 ? `（第一章尚余 ${remainMobs} 只影怪随行入场）` : "";
      addRipple(fx, fy, 120, "#f59e0b");
      showFableBanner(`第二章开启 · 先斩断【充值渠道】触手并躲避地面雷区，方能唤醒 Claude 公主……`, 4.4);
      addChronicle(
        `<strong>踏入第二章 · 支付雷区前哨：</strong>率先遭遇【充值渠道】触手（120 血，基础 50 伤）与地面红色雷区（基础 38 伤）${mobNote}！击败充值渠道触手后，Claude 公主与其余 3 条守护触手将现身圣坛。`,
        "ok",
        2
      );
      playSfx("bless");
      syncHud();
    }

    // 击败前哨「充值渠道」触手 -> Claude 公主现身圣坛 + 其余 3 条守护触手登场 + 充值渠道进入 60s 独立复活冷却！
    function onPayTentacleDefeatedOpenAltar() {
      g.stage = 1;
      unlockCodex("claude_princess");
      const fx = cw * 0.50, fy = ch * 0.46;
      g.claudeFruit = { x: fx, y: fy, r: 30, sacrificeProg: 0 };
      const otherDefs = TENTACLE_DEFS.filter((t) => t.id !== "t4"); // 正上 t1 / 正右 t2 / 正下 t3
      otherDefs.forEach((td, idx) => {
        if (!g.tentacles.some((t) => t.defId === td.id) && g.tentacles.length < MAX_ACTIVE_ENEMIES) {
          g.tentacles.push(createTentacleByDef(td, fx, fy, false, idx));
        }
      });
      // 刚被击败的 t4 充值渠道 1 分钟（60s）后才会复活！
      g.tentacleRespawnTimers.t4 = 60.0;
      addRipple(fx, fy, 165, "#fbbf24");
      spawnBurst(fx, fy, "#fde047", 24, 3.8);
      showFableBanner("充值渠道触手已断！Claude 公主现身圣坛，其余 3 条触手破土苏醒（触手死后 60s 复活）……", 4.6);
      addChronicle(
        `<strong>圣坛显现 · 公主与四触规则：</strong>斩断【充值渠道】触手后，<strong>Claude 公主</strong>现身中央，其余 3 条触手（污染连坐 / 第三方反代 / 多号接替）破土护卫！每种触手在场唯一、全场最多 4 条，每条被斩杀后须经 <strong>60 秒</strong> 才会复活；4 种触手全部斩断过即可停火血契救走公主！`,
        "ok",
        2
      );
      playSfx("bless");
      syncHud();
    }

    // 触手独立 60 秒复活机制：每种触手在场至多 1 条、全场至多 4 条，死亡 60 秒后于对应正方向复活！
    function respawnSpecificTentacle(defId) {
      if (g.tentacles.length >= MAX_ACTIVE_ENEMIES) return false;
      if (g.tentacles.some((t) => t.defId === defId)) return false;
      const td = TENTACLE_DEFS.find((t) => t.id === defId);
      if (!td) return false;
      const fx = g.claudeFruit ? g.claudeFruit.x : cw * 0.50;
      const fy = g.claudeFruit ? g.claudeFruit.y : ch * 0.46;
      const rev = createTentacleByDef(td, fx, fy, true, Math.floor(Math.random() * 4));
      g.tentacles.push(rev);
      addRipple(rev.x, rev.y, 64, td.color);
      addFloat(rev.x, rev.y - 34, `⚠️ ${td.label}·复活 (5s苏醒)`, td.color, true);
      addChronicle(`<strong>触手复生（60s 冷却完成）：</strong>【${td.label}】触手（90 血，每 3s 甩砸）于圣坛旁再度破土！`, "hurt", 2);
      playSfx("split");
      return true;
    }

    // =========================================================================
    // 6. 精确攻防结算（3 自动技能严格分工 + 20s 真实受击追击 + 战报埋点 + 1血灵魂申诉）
    // =========================================================================
    function applyRealDamage(rawDmg, source, bypassInvuln, statCat, isPayTentacle) {
      const p = g.player;
      if (!bypassInvuln && p.invuln > 0) return false;
      if (g.over || p.appealPending) return false;
      const armor = getPlayerArmor();
      const actual = Math.max(0, rawDmg - armor);
      // 精确护甲比较：当套装防护拉满（护甲 >= 攻击伤害）且未掉盾时，普通龙息探测球直接不破甲 0 伤弹消！
      if (actual === 0 && p.shieldState !== "dropped") {
        triggerShieldBlockVisual("#38bdf8");
        addRipple(p.x, p.y, 44, "#38bdf8");
        addFloat(p.x, p.y - 30, "🛡️ 套装防护拉满 · 龙息探测球不破甲", "#67e8f9", false);
        if (source === "探测球") {
          addChronicleAggregate("probe_blocked", (m) => {
            m.count = (m.count || 0) + 1;
            return `<strong>套装防护已拉满：</strong>普通龙息探测球不破甲，累计 0 伤弹消 ×${m.count}。`;
          }, "ok");
        }
        playSfx("block");
        return false;
      }
      if (statCat) recordHitStat(statCat, !!isPayTentacle, source);
      if (source && !g.recentHitSources.includes(source)) {
        g.recentHitSources.push(source);
        if (g.recentHitSources.length > 3) g.recentHitSources.shift();
      }
      p.hp = Math.max(0, p.hp - actual);
      p.hurtFlash = 0.26;
      p.hurtAnim = 0.34;
      p.hurtRecoilX = -p.facing * 13;
      p.hurtRecoilY = -5;
      p.invuln = 0.5;
      g.shake = 7.5;
      spawnBurst(p.x, p.y - 6, "#f43f5e", 10, 3.2);
      addRipple(p.x, p.y - 4, 38, "rgba(244, 63, 94, 0.72)");
      if (armor > 0) triggerShieldBlockVisual(p.shieldState === "blessed" ? "#fbbf24" : "#60a5fa");
      triggerDarioAttention(source, 20.0);
      const blocked = Math.max(0, rawDmg - actual);
      const note = armor > 0 ? `-${actual}(甲挡${blocked}) ${source}` : `-${actual} ${source}`;
      addFloat(p.x, p.y - 30, note, "#f43f5e", true);
      // 记录伤害编年史：普通龙息探测球自动汇总，触手/固定塔/影怪/分裂球均写清原始基础伤害与护甲抵挡明细！
      if (source === "探测球") {
        addChronicleAggregate("probe_normal", (m) => {
          m.count = (m.count || 0) + 1;
          m.totalDmg = (m.totalDmg || 0) + actual;
          m.totalBlocked = (m.totalBlocked || 0) + blocked;
          const blkTxt = m.totalBlocked > 0 ? `，护甲共挡 ${m.totalBlocked}` : "";
          return `<strong>普通龙息探测球汇总（基础 30 伤/颗）：</strong>累计遭受探测球袭扰 ×${m.count}（共损血 ${m.totalDmg}${blkTxt}）。`;
        }, "hurt");
      } else {
        const blkTxt = blocked > 0 ? `，甲挡 ${blocked}` : "";
        addChronicle(`<strong>受击 · ${escapeHtml(source || "暗影侵蚀")}（基础 ${rawDmg} 伤）：</strong>实损 ${actual} 血${blkTxt}，余血 ${Math.round(p.hp)}。`, "hurt");
      }
      playSfx("hurt");
      if (p.hp <= 0) {
        triggerExecutionTo1Hp(source);
        return true;
      }
      checkLowHpKycTrigger();
      // 首次真实掉血时，屏幕变暗聚光灯高亮左上角血量与 KYC 预警（仅触发 1 次）
      if (!spotlightState.seen.hp && p.hp > 0) {
        setTimeout(() => triggerContextualSpotlight("hp"), 180);
      }
      return true;
    }

    // 结算：探测球命中玩家（优先判断满甲防护：套装防护拉满时普通龙息探测球直接不破甲 0 伤弹消，不耗被动！）
    function resolveProbeHit(pr) {
      const p = g.player;
      const rawDmg = pr.hasSplit ? 36 : 30; // 普通龙息探测球 30 伤（套装防护拉满不破甲），高速分裂球 36 伤（能破甲！）
      const armor = getPlayerArmor();
      if (p.shieldState !== "dropped" && armor >= rawDmg) {
        triggerShieldBlockVisual("#38bdf8");
        addRipple(p.x, p.y, 46, "#38bdf8");
        addFloat(p.x, p.y - 32, "🛡️ 套装防护拉满 · 龙息探测球不破甲", "#67e8f9", false);
        addChronicleAggregate("probe_blocked", (m) => {
          m.count = (m.count || 0) + 1;
          return `<strong>套装防护已拉满：</strong>普通龙息龙息探测球不破甲，累计 0 伤弹消 ×${m.count}。`;
        }, "ok");
        playSfx("block");
        return;
      }

      if (p.shieldState === "blessed") {
        if (p.cds.stealth <= 0) {
          p.cds.stealth = p.maxCd;
          p.stealthVisualTimer = 1.4;
          triggerShieldBlockVisual("#38bdf8");
          triggerDarioAttention("探测球碰撞", 12.0);
          addRipple(p.x, p.y, 60, "#38bdf8");
          addFloat(p.x, p.y - 34, "🛡️ FD 盾隐免伤", "#38bdf8", true);
          addChronicle(`<strong>触发技能 · FD 盾隐：</strong>免疫【${pr.hasSplit ? "高速分裂探测球" : "探测球"}】伤害（进入 30s 冷却）。`, "ok");
          playSfx("block");
          return;
        }
        if (p.cds.knock <= 0) {
          p.cds.knock = p.maxCd;
          triggerShieldBlockVisual("#34d399");
          triggerDarioAttention("探测球反震", 12.0);
          g.probes.forEach((other) => {
            const a = Math.atan2(other.y - p.y, other.x - p.x);
            const sp = Math.hypot(other.vx, other.vy);
            other.vx = Math.cos(a) * sp; other.vy = Math.sin(a) * sp;
          });
          addRipple(p.x, p.y, 108, "#34d399");
          addFloat(p.x, p.y - 34, "✨ 净化反震", "#34d399", true);
          addChronicle(`<strong>触发技能 · 净化反震：</strong>震退来袭【${pr.hasSplit ? "高速分裂探测球" : "探测球"}】（进入 30s 冷却）。`, "ok");
          playSfx("block");
          return;
        }
        applyRealDamage(rawDmg, pr.hasSplit ? "高速分裂探测球" : "探测球", true, "probe");
        dropShieldOnGround("对球技能全冷却受击");
        return;
      }
      if (p.shieldState === "entity") {
        applyRealDamage(rawDmg, pr.hasSplit ? "高速分裂探测球" : "探测球", false, "probe");
        return;
      }
      applyRealDamage(rawDmg, pr.hasSplit ? "高速分裂探测球" : "探测球", false, "probe");
    }

    // 结算：小怪、信号塔、路面禁区或高级触手攻击命中
    // 硬规则：当伤害 <= 护甲且未掉盾时，直接被外层防护抵消（0伤），绝不触发被动技能与冷却！
    function resolveMobOrTowerAttack(sourceLabel, rawDmg, isMobTouch, statCat, isPayTentacle) {
      const p = g.player;
      if (p.invuln > 0) return;

      const armor = getPlayerArmor();
      if (!isMobTouch && p.shieldState !== "dropped" && rawDmg <= armor) {
        triggerShieldBlockVisual("#38bdf8");
        addRipple(p.x, p.y, 44, "#38bdf8");
        addFloat(p.x, p.y - 30, "🛡️ 外层盾抵消 (0伤)", "#67e8f9", false);
        playSfx("block");
        return;
      }

      if (isMobTouch) {
        g.mobTouchCount += 1;
      }

      // 只有伤害 > 护甲（能破防造成威胁）时，才触发自动熔断并进入 30s 冷却！
      if (p.shieldState === "blessed") {
        if (p.cds.blink <= 0) {
          p.cds.blink = p.maxCd;
          triggerShieldBlockVisual("#fb923c");
          triggerDarioAttention(sourceLabel, 12.0);
          const ang = Math.atan2(p.y - ch * 0.5, p.x - cw * 0.5) + (Math.random() - 0.5) * 1.2;
          const ox = p.x, oy = p.y;
          p.x = Math.max(46, Math.min(cw - 46, p.x + Math.cos(ang) * 145));
          p.y = Math.max(90, Math.min(ch - 52, p.y + Math.sin(ang) * 145));
          p.invuln = 0.7;
          addRipple(ox, oy, 56, "#f97316");
          addRipple(p.x, p.y, 64, "#fbbf24");
          addFloat(p.x, p.y - 36, `⚡ 自动熔断闪现 (${sourceLabel})`, "#fb923c", true);
          addChronicle(`<strong>触发技能 · 自动熔断：</strong>规避【${escapeHtml(sourceLabel)}】破甲打击并瞬移脱险（进入 30s 冷却）。`, "ok");
          playSfx("blink");
          return;
        }
        applyRealDamage(rawDmg, sourceLabel, true, statCat, isPayTentacle);
        dropShieldOnGround("熔断冷却中受击");
        return;
      }

      if (p.shieldState === "entity") {
        applyRealDamage(rawDmg, sourceLabel, true, statCat, isPayTentacle);
        dropShieldOnGround(`被${sourceLabel}击落`);
        return;
      }

      applyRealDamage(rawDmg, sourceLabel, false, statCat, isPayTentacle);
    }

    // 发射慢速激光弹道（踩中小怪或信号塔展开的红圈时触发）
    function fireSlowLaser(ox, oy, label, isTower) {
      const p = g.player;
      const ang = Math.atan2(p.y - oy, p.x - ox);
      const speed = isTower ? 148 : 132;
      g.lasers.push({
        x: ox, y: oy,
        vx: Math.cos(ang) * speed, vy: Math.sin(ang) * speed,
        ang, len: isTower ? 34 : 26, r: isTower ? 9 : 7.5,
        label, statCat: isTower ? "tower" : "mob", dmg: isTower ? 30 : 24, life: 4.5,
      });
      addFloat(ox, oy - 28, `⚡ ${label}发射慢速激光!`, "#f43f5e", false);
      playSfx("laser");
    }

    // 橘色圣剑自动斩击（FD加护高攻10）& 无加护期左键单点低伤攻击（4攻，无法自动、不可按住连发）
    function triggerSwordSlash(angle, isManual) {
      const p = g.player;
      const atk = getPlayerAttack();
      if (atk <= 0) {
        if (isManual && p.slashCd <= 0) {
          p.slashCd = 0.45;
          addFloat(p.x, p.y - 34, p.shieldState === "dropped" && p.hadBlessedBeforeDrop ? "FD 加护剑盾离手 · 暂不可挥剑" : "尚未降生", "#94a3b8", false);
        }
        return;
      }
      if (p.slashCd > 0) return;
      const isBlessedSword = hasAutoAttack();
      // 攻速曲线：获得公主绯红披风前为全速的 2/3（挥剑间隔 ×1.5），披上绯红披风后解放全速！
      const baseCd = isBlessedSword ? 0.34 : 0.42;
      p.slashCd = p.hasClaude ? baseCd : (baseCd * 1.5);
      p.slashAnim = 0.28;
      p.slashAngle = angle;
      p.slashSwingSign = -(p.slashSwingSign || 1);
      p.slashLungeX = Math.cos(angle) * (isBlessedSword ? 14 : 10);
      p.slashLungeY = Math.sin(angle) * (isBlessedSword ? 9 : 6);
      p.idleSwingAnim = 0;
      if (Math.abs(Math.cos(angle)) > 0.1) p.facing = Math.cos(angle) > 0 ? 1 : -1;
      const range = isBlessedSword ? 96 : 74;
      g.slashes.push({ x: p.x, y: p.y, angle, r: range, t: 0, dur: 0.24, weak: !isBlessedSword, swingSign: p.slashSwingSign });
      // 挥剑带出冷银/炽金剑气微尘粒子，增强打击手感
      for (let sp = 0; sp < (isBlessedSword ? 7 : 4); sp++) {
        const a = angle + (Math.random() - 0.5) * 1.1;
        const spd = 75 + Math.random() * 90;
        g.particles.push({
          x: p.x + Math.cos(a) * 18, y: p.y - 4 + Math.sin(a) * 18,
          vx: Math.cos(a) * spd, vy: Math.sin(a) * spd,
          r: isBlessedSword ? 2.2 : 1.7,
          color: isBlessedSword ? "#fbbf24" : "#cbd5e1",
          alpha: 0.9, life: 0.24,
        });
      }
      playSfx("slash");

      // 只有穿戴 FD 加护套装才能摧毁 3 座固定信号塔（每摧毁 1 座 +2 护甲，死 1 补 1！）
      if (isBlessedSword) {
        for (let i = g.towers.length - 1; i >= 0; i--) {
          const tw = g.towers[i];
          if (tw.emergeTimer > 0) continue; // 5 秒缓慢现形中不交战
          if (Math.hypot(tw.x - p.x, tw.y - p.y) <= range + 26) {
            tw.hp = Math.max(0, tw.hp - atk); tw.hurtFlash = 0.14;
            triggerHitImpact(tw.x, tw.y - 6, "#fbbf24", tw.hp <= 0);
            spawnBurst(tw.x, tw.y, "#f97316", 7, 2.6);
            addFloat(tw.x, tw.y - 36, `-${atk}`, "#fb923c", false);
            if (tw.hp <= 0) {
              g.towers.splice(i, 1); g.towersCut += 1; g.shake = 5;
              p.towerArmorBonus = Math.min(6, p.towerArmorBonus + 2);
              addRipple(tw.x, tw.y, 88, "#34d399");
              const tipNote = tw.tip ? ` · ${tw.tip}` : "";
              addFloat(tw.x, tw.y - 38, `✓ 摧毁 ${tw.label} (+2甲${tipNote})`, "#34d399", true);
              addChronicle(`<strong>摧毁信号塔 · ${escapeHtml(tw.label)}（${escapeHtml(tw.tip || "系统级风控排查")}）：</strong>护甲 +2（当前总护甲 <strong>${getPlayerArmor()}/30</strong>，已净塔 ${g.towersCut}/3，外层防护罩愈发清晰）。`, "ok", 1);
              playSfx("pickup");
              if (g.towerQueue.length > 0 || g.mobQueue.length > 0) g.enemyRespawnCd = 0.6;
              if (!g.outerShieldNotified && getPlayerArmor() >= 30 && p.shieldState === "blessed") {
                g.outerShieldNotified = true;
                addRipple(p.x, p.y, 130, "#38bdf8");
                showFableBanner("外层防护已达圆满（30 甲），普通探测再难伤你分毫！", 3.6);
                addChronicle(`<strong>满甲里程碑（30/30 护甲）：</strong>Clash 盾(+9) + FD 套装(+8) + 7 泄露怪(+7) + 3 信号塔(+6) = <strong>30 满甲</strong>！外层结界圆满，普通龙息探测球（30 伤 ≤ 30 甲）遇盾直接 0 伤弹消，不再消耗被动技能冷却。`, "ok", 1);
              }
            }
          }
        }
      }

      for (let i = g.mobs.length - 1; i >= 0; i--) {
        const mb = g.mobs[i];
        if (mb.emergeTimer > 0) continue; // 5 秒缓慢现形中不交战
        if (Math.hypot(mb.x - p.x, mb.y - p.y) <= range + mb.r) {
          mb.hp = Math.max(0, mb.hp - atk); mb.hurtFlash = 0.14;
          triggerHitImpact(mb.x, mb.y, isBlessedSword ? "#fde047" : "#e2e8f0", mb.hp <= 0);
          spawnBurst(mb.x, mb.y, mb.color, 6, 2.3);
          addFloat(mb.x, mb.y - 24, `-${atk}`, isBlessedSword ? "#fbbf24" : "#94a3b8", false);
          if (mb.hp <= 0) {
            g.mobs.splice(i, 1); g.mobsCleared += 1;
            p.mobArmorBonus = Math.min(7, p.mobArmorBonus + 1);
            const tipNote = mb.tip ? ` · ${mb.tip}` : "";
            addFloat(mb.x, mb.y - 26, `✓ 清除 ${mb.label} (+1甲${tipNote})`, "#34d399", true);
            addChronicle(`<strong>清除影怪 · ${escapeHtml(mb.label)}（${escapeHtml(mb.tip || "环境泄露修复")}）：</strong>护甲 +1（当前总护甲 <strong>${getPlayerArmor()}/30</strong>，已除影 ${g.mobsCleared}/7）。`, "ok", g.act);
            playSfx("pickup");
            if (g.act === 1) {
              if (!g.towersUnlocked && g.mobsCleared >= 1) {
                onFirstMobKilledUnlockTowers();
              } else if (g.towerQueue.length > 0 || g.mobQueue.length > 0) {
                g.enemyRespawnCd = 0.6;
              }
              trySpawnFdShrineIfReady();
            }
            if (!g.outerShieldNotified && getPlayerArmor() >= 30 && p.shieldState === "blessed") {
              g.outerShieldNotified = true;
              addRipple(p.x, p.y, 130, "#38bdf8");
              showFableBanner("🛡️ 套装防护已拉满，普通龙息龙息探测球不破甲！（仅防分裂球与红线触手）", 4.0);
              addChronicle(`<strong>套装防护拉满（30/30）：</strong>Clash 护甲(+9) + FD 加护剑盾(+8) + 7 环境泄露(+7) + 3 信号塔(+6) = <strong>防护拉满</strong>！普通龙息探测球直接不破甲 0 伤弹消，不再消耗被动技能冷却。`, "ok", 1);
            }
          }
        }
      }
      // 第一幕主线：拿到 Clash 护甲 + FD 剑盾套装并清除全部 3 座固定塔后，先慢动作确认通关 -> 背景渐隐 -> 第一章通关结算缓现！
      if (g.act === 1 && isBlessedSword && g.towers.length === 0 && g.towerQueue.length === 0 && !g.stageOutro) {
        startStageOutro("ch1_clear", () => openChapter1ClearModal(640));
        return;
      }

      // 第二幕：斩击高级触手怪（阶段 0 先斩充值渠道唤醒公主，阶段 1 斩断 4 种触手触发停火血契，每条死后 60s 才复活！）
      if (g.act === 2 && g.tentacles.length > 0) {
        for (let i = g.tentacles.length - 1; i >= 0; i--) {
          const tc = g.tentacles[i];
          if (tc.emergeTimer > 0) continue;
          if (Math.hypot(tc.x - p.x, tc.y - p.y) <= range + tc.r) {
            tc.hp = Math.max(0, tc.hp - atk); tc.hurtFlash = 0.15;
            triggerHitImpact(tc.x, tc.y - 4, "#fbbf24", tc.hp <= 0);
            spawnBurst(tc.x, tc.y, tc.color, 8, 2.7);
            addFloat(tc.x, tc.y - 26, `-${atk}`, "#fb923c", false);
            if (tc.hp <= 0) {
              g.tentacles.splice(i, 1);
              g.cutTentacleIds.add(tc.defId);
              g.tentaclesCut = g.cutTentacleIds.size;
              g.tentacleRespawnTimers[tc.defId] = 60.0; // 严格 1 分钟（60s）后才复活！
              g.shake = 5;
              addRipple(tc.x, tc.y, 78, "#34d399");
              addFloat(tc.x, tc.y - 32, tc.isRevived ? `✓ 击退复生触手 (60s后复生)` : `✓ 斩断【${tc.label}】(${g.tentaclesCut}/4)`, "#34d399", true);
              addChronicle(
                tc.isRevived
                  ? `<strong>击退复生触手：</strong>斩退再度袭来的【${escapeHtml(tc.label)}】（60 秒后方可再次复活）。`
                  : `<strong>斩断守护触手 · ${escapeHtml(tc.label)}（${escapeHtml(tc.tip || "高危风控红线")}）：</strong>已斩断（${g.tentaclesCut}/4，60 秒后复活）。`,
                "ok",
                2
              );
              playSfx("pickup");

              // 阶段 0：击败首个「充值渠道」触手 -> 唤醒 Claude 公主与其余 3 条触手！
              if (g.stage === 0 && tc.defId === "t4") {
                onPayTentacleDefeatedOpenAltar();
                return;
              }
            }
          }
        }
        if (g.stage === 1 && g.cutTentacleIds.size >= 4) {
          enterSacrificePhase();
        }
      }

      // 第三章：斩击狂暴触手、403 封号墓碑、以及 200 血龙人/人形 Dario！
      if (g.act === 3 && g.act3.active && g.act3.introAnim <= 0 && !g.act3.finaleFreeze) {
        const a3 = g.act3;
        // 3a) 斩击第三章触手（第一节 4 条狂暴全出；第二节单条 30s 轮替接力）
        for (let i = g.tentacles.length - 1; i >= 0; i--) {
          const tc = g.tentacles[i];
          if (tc.emergeTimer > 0) continue;
          if (Math.hypot(tc.x - p.x, tc.y - p.y) <= range + tc.r) {
            tc.hp = Math.max(0, tc.hp - atk); tc.hurtFlash = 0.15;
            triggerHitImpact(tc.x, tc.y - 4, "#fbbf24", tc.hp <= 0);
            spawnBurst(tc.x, tc.y, tc.color, 8, 2.7);
            addFloat(tc.x, tc.y - 26, `-${atk}`, "#fb923c", false);
            if (tc.hp <= 0) {
              g.tentacles.splice(i, 1);
              g.shake = 5;
              addRipple(tc.x, tc.y, 76, "#34d399");
              playSfx("pickup");
              if (g.stage === 1) {
                g.tentaclesCut += 1;
                addFloat(tc.x, tc.y - 32, `✓ 斩断狂暴触手【${tc.label}】(${g.tentaclesCut}/4)`, "#34d399", true);
                if (g.tentacles.length === 0) {
                  enterAct3Stage2();
                  return;
                }
              } else if (g.stage === 2) {
                a3.relayDoneCount += 1;
                a3.relayTimer = 0;
                addFloat(tc.x, tc.y - 32, `✓ 斩断轮替触手【${tc.label}】(${a3.relayDoneCount}/${a3.relayTotal})`, "#34d399", true);
                addChronicle(`<strong>第三章第二节 · 斩断轮替触手：</strong>切断【${escapeHtml(tc.label)}】（${a3.relayDoneCount}/${a3.relayTotal}）。`, "ok", 3);
                if (a3.relayDoneCount >= a3.relayTotal) {
                  enterAct3Stage3();
                  return;
                } else {
                  a3.relayGapCd = 1.4;
                }
              }
            }
          }
        }

        // 3b) 斩击 403 封号墓碑（嘲讽墓碑硬规则：无论攻击力多高，每次攻击严格只消耗墓碑 1/15 血！）
        for (let i = a3.tombstones.length - 1; i >= 0; i--) {
          const tb = a3.tombstones[i];
          if (tb.emergeTimer > 0) continue;
          if (Math.hypot(tb.x - p.x, tb.y - p.y) <= range + 28) {
            tb.hp = Math.max(0, tb.hp - 1);
            tb.hurtFlash = 0.16;
            triggerHitImpact(tb.x, tb.y - 8, "#fda4af", tb.hp <= 0);
            spawnBurst(tb.x, tb.y, "#f43f5e", 7, 2.4);
            addFloat(tb.x, tb.y - 34, `-1/15 破碑 (${tb.hp}/${tb.maxHp})`, "#fda4af", false);
            if (tb.hp <= 0) {
              a3.tombstones.splice(i, 1);
              a3.tombstonesBroken += 1;
              // 每次消灭 1 座 403 墓碑：永久 +2 护甲（上限 +14），显著缓解第三章高强度肉搏压力！
              const prevBonus = p.tombstoneArmorBonus || 0;
              const nextBonus = Math.min(14, prevBonus + 2);
              const gainedArmor = nextBonus - prevBonus;
              p.tombstoneArmorBonus = nextBonus;
              if (gainedArmor > 0) {
                g.maxArmorThisLife = Math.max(g.maxArmorThisLife || 0, getPlayerArmor());
                addFloat(p.x, p.y - 44, `🛡️ 破碑汲甲 +${gainedArmor} (护甲 ${getPlayerArmor()})`, "#38bdf8", true);
              }
              g.shake = 7;
              addRipple(tb.x, tb.y, 82, "#34d399");
              spawnBurst(tb.x, tb.y, "#94a3b8", 16, 3.2);
              playSfx("craft");
              if (a3.tombstones.length === 0) {
                addFloat(tb.x, tb.y - 38, "🪦 全部封号墓碑已碎 · 龙鳞破防眩晕 3.0s！", "#34d399", true);
                addChronicle(`<strong>踏碎全部嘲讽墓碑（护甲升至 ${getPlayerArmor()}）：</strong>亲手劈碎过往封禁案底石碑，汲取护甲并震碎龙人黑曜龙鳞，令其陷入 <strong>3.0s 破甲眩晕</strong>！`, "ok", 3);
                a3.bossStunTimer = 3.0;
                a3.bossMeleeState = "idle";
                if (a3.bossHp > 1) {
                  damageAct3Boss(12, "破碑反噬");
                }
              } else {
                addFloat(tb.x, tb.y - 36, `🪦 碎碑 +2甲！(尚余 ${a3.tombstones.length} 座)`, "#fbbf24", true);
              }
              syncHud();
            }
          }
        }

        // 3c) 斩击龙人 / 人形 Dario（200 血 Boss！）
        if (Math.hypot(a3.bossX - p.x, a3.bossY - p.y) <= range + 42) {
          if (a3.tombstones.length > 0) {
            addRipple(a3.bossX, a3.bossY, 54, "#f43f5e");
            addFloat(a3.bossX, a3.bossY - 56, "🪦 封号墓碑护主 · 请先砍碎你的墓碑!", "#fda4af", true);
            playSfx("block");
          } else if (g.stage === 1 && g.tentacles.length > 0) {
            // 第一节四触未断前，触手结界大幅减伤（只受 3 点刮痧伤，提示先断狂暴四触）
            triggerHitImpact(a3.bossX, a3.bossY - 12, "#fda4af", false);
            damageAct3Boss(Math.max(2, Math.round(atk * 0.3)), "剑斩(触手护盾减伤)");
          } else {
            triggerHitImpact(a3.bossX, a3.bossY - 12, "#fde047", true);
            damageAct3Boss(atk, "圣剑斩击");
          }
        }
      }
    }

    // =========================================================================
    // 403 慢动作激光处决演出（3.8s，不可躲避！）-> 演出完毕衔接游戏风申诉/死亡弹窗
    // =========================================================================
    let fateRolling = false;
    let lastExecutionHitList = "";
    function triggerExecutionTo1Hp(reason) {
      const p = g.player;
      if (g.execCinematic || g.over || g.stageOutro) return;
      input.leftDown = false;
      p.appealPending = true;
      p.hp = Math.max(1, p.hp); // 演出期间残存 1 血定格，激光贯胸后再最终落定
      g.shake = 5;
      g.dario.staffSwingAnim = 3.8;
      g.execCinematic = {
        t: 0,
        dur: 3.8,
        reason: reason || "暗影探测禁区",
        beamFired: false,
        beamImpacted: false,
        isSecondDeath: !!(p.hasKyc && p.appealUsed),
        noKycDeath: !p.hasKyc,
      };
      const inAct3Boss = g.act === 3 && g.act3 && g.act3.active;
      const fx = inAct3Boss ? g.act3.bossX : (g.dario.x - 24);
      const fy = inAct3Boss ? (g.act3.bossY - 62) : (g.dario.y - 52);
      addFloat(fx, fy, "⚡ Dario 挥动魔杖 · 403 判决!", "#f43f5e", true);
      playSfx("split");
      syncHud();
    }

    function openExecutionResultModal(reason) {
      const p = g.player;
      input.leftDown = false; g.shake = 9;
      fateRolling = false;
      playSfx("hurt");

      // 动态拼入玩家本局实际触发的项目风控攻击源，构成与项目结合的死亡原因
      const hitList = g.recentHitSources.length > 0
        ? g.recentHitSources.join("、")
        : (reason || "暗影探测禁区");
      lastExecutionHitList = hitList;

      // 分支 A：未取得 KYC 认证无法申诉 -> 仅记入「未KYC」（与「封号坟墓」彻底互斥），进入统一最终死亡结算！
      if (!p.hasKyc) {
        battleStats.noKycDeaths += 1;
        p.hp = 0; p.appealPending = false; g.over = true; g.paused = true;
        syncStatsUi();
        addChronicle(
          `<strong>未获 KYC 废号阵亡（计入未KYC）：</strong>遭暗黑魔王 Dario 挥杖 403 判决激光贯穿（诱因：【${escapeHtml(reason || hitList)}】）。未取得翠色 KYC 钥匙，无申诉资格，账号直接作废。`,
          "doom"
        );
        openFinalDeathSummaryModal("no_kyc", hitList, "", 620);
        syncHud();
        return;
      }

      // 分支 B：已有 KYC，但本账号唯一 1 次申诉机会已用尽 -> 记入「封号坟墓」，进入统一最终死亡结算！
      if (p.appealUsed) {
        battleStats.appealFails += 1;
        p.hp = 0; p.appealPending = false; g.over = true; g.paused = true;
        syncStatsUi();
        addChronicle(
          `<strong>彻底封号（计入封号坟墓）：</strong>遭魔王 Dario 二次 403 判决激光击杀（诱因：【${escapeHtml(reason || hitList)}】），本账号唯一 1 次申诉机会已用尽，永久封禁葬入封号坟墓。`,
          "doom"
        );
        openFinalDeathSummaryModal("final_ban", hitList, "", 620);
        syncHud();
        return;
      }

      // 分支 C：已持有 KYC 且首次濒死 -> 使用本账号唯一 1 次申诉机会，解锁幸运女神图鉴，呈现统一海报风格命运申诉圣殿！
      p.appealUsed = true;
      p.hp = 1; p.appealPending = true; g.paused = true;
      unlockCodex("goddess_fortune");
      syncStatsUi();
      addChronicle(`<strong>403 判决降临 · 发起唯一申诉（已持 KYC）：</strong>遭魔王 Dario 挥杖 403 激光贯穿（诱因：【${escapeHtml(reason || hitList)}】），生命仅余 1 点，凭 KYC 凭证发起本账号唯一 1 次命运申诉。`, "hurt");

      showResultOverlaySmooth(() => {
        renderPosterModal({
          compact: true,
          appealBg: true,
          eyebrow: `HTTP 403 · 第 ${getCurrentLifeNumber()} 世唯一 1 次申诉`,
          title: "命运申诉 · 生命残存一点",
          bodyHtml: `
            <div class="poster-cause-pill"><span>●</span><span>403 触发诱因：${escapeHtml(hitList)}</span></div>
            <p class="poster-fable">幸而你已完成翠钥 KYC 认证，得以祈求幸运女神投掷本账号唯一一次命运圣骰。</p>
            <div class="fate-dice-stage" style="width:100%;">
              <div class="fate-ceremony-row">
                <div class="goddess-avatar-wrap">
                  <img class="goddess-sprite" id="goddess-sprite" src="./sprites/goddess_fortune.png?v=5" alt="幸运女神" />
                </div>
                <div class="fate-dice-cube tabular" id="fate-dice-cube" aria-label="命运多面圣骰">
                  <svg width="34" height="34" viewBox="0 0 36 36" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round">
                    <polygon points="18,3 31,10.5 31,25.5 18,33 5,25.5 5,10.5" fill="rgba(214,175,102,0.12)"></polygon>
                    <polygon points="18,8 27,23 9,23" fill="rgba(214,175,102,0.14)"></polygon>
                    <line x1="18" y1="3" x2="18" y2="8"></line>
                    <line x1="31" y1="10.5" x2="27" y2="23"></line>
                    <line x1="5" y1="10.5" x2="9" y2="23"></line>
                    <line x1="18" y1="33" x2="27" y2="23"></line>
                    <line x1="18" y1="33" x2="9" y2="23"></line>
                    <circle cx="18" cy="18.2" r="1.8" fill="currentColor"></circle>
                  </svg>
                </div>
              </div>
              <div class="fate-dice-rule tabular" id="fate-dice-rule">圣骰 1 ~ 35 申诉解封（原地复活 +50 血） · 36 ~ 100 遭魔王否决</div>
              <div class="fate-oracle-text" id="fate-oracle-text"></div>
            </div>
          `,
          footerCenter: true,
          footerHtml: `
            <button type="button" class="poster-btn-pri" id="btn-roll-fate" data-fd-click="startGoddessDiceRoll()">🎲 祈求幸运女神投掷命运骰子</button>
          `,
        });
      }, 620);
      syncHud();
    }

    function startGoddessDiceRoll() {
      if (fateRolling) return;
      fateRolling = true;
      const btn = document.getElementById("btn-roll-fate");
      const cube = document.getElementById("fate-dice-cube");
      const goddess = document.getElementById("goddess-sprite");
      const rule = document.getElementById("fate-dice-rule");
      const oracle = document.getElementById("fate-oracle-text");
      if (btn) { btn.disabled = true; btn.textContent = "✨ 幸运女神正在投掷命运骰子..."; }
      if (goddess) goddess.classList.add("is-tossing");
      cube.classList.remove("is-blessed", "is-doomed");
      cube.classList.add("is-rolling");
      rule.textContent = "命运圣骰于星辉间翻飞……";
      playSfx("split");

      let ticks = 0;
      const totalTicks = 16;
      const timer = setInterval(() => {
        ticks += 1;
        cube.textContent = String(1 + Math.floor(Math.random() * 100));
        if (ticks % 4 === 0) playSfx("split");
        if (ticks >= totalTicks) {
          clearInterval(timer);
          fateRolling = false;
          if (goddess) goddess.classList.remove("is-tossing");
          cube.classList.remove("is-rolling");
          const finalRoll = 1 + Math.floor(Math.random() * 100);
          const blessed = finalRoll <= 35; // 精确 35% 幸存，65% 入封号坟墓
          cube.textContent = String(finalRoll);
          const p = g.player;

          if (blessed) {
            battleStats.appealWins += 1;
            g.appealedThisLife = true;
            syncStatsUi();
            addChronicle(`<strong>申诉解封（35% 幸存 · 同号原地复活）：</strong>命运圣骰落定 ${finalRoll} 点（≤35），幸运女神眷顾解封并恢复 +50 生命（保留当前章节与进度）。本账号唯一 1 次申诉已用尽，再次濒死将直接封号！`, "ok");
            cube.classList.add("is-blessed");
            rule.textContent = `命运点数 ${finalRoll}（≤ 35）· 申诉解封成功（每号仅 1 次，本号已用尽）`;
            oracle.className = "fate-oracle-text show is-blessed";
            oracle.textContent = "「幸运女神的目光落于旅人肩头，申诉通过为你拨回半盏生命之火（+50 生命），保留原章节进度继续前行。」";
            document.getElementById("poster-footer").innerHTML = `
              <button type="button" class="poster-btn-pri" data-fd-click="resumeAfterBlessing()">✨ 承接解封 · 原地重返战场 (+50 生命)</button>
            `;
            playSfx("win");
          } else {
            battleStats.appealFails += 1;
            syncStatsUi();
            addChronicle(`<strong>申诉驳回 · 封号死亡（计入封号坟墓）：</strong>命运圣骰落定 ${finalRoll} 点（>35），魔王否决灵魂释放，账号永久封禁葬入封号坟墓。`, "doom");
            p.hp = 0;
            p.appealPending = false;
            g.over = true;
            g.paused = true;
            cube.classList.add("is-doomed");
            rule.textContent = `命运点数 ${finalRoll}（> 35）· 申诉驳回 · 即将进入最终结算……`;
            const fable = FATE_DOOM_FABLES[battleStats.appealFails % FATE_DOOM_FABLES.length];
            oracle.className = "fate-oracle-text show is-doomed";
            oracle.textContent = `「${fable}」`;
            document.getElementById("poster-footer").innerHTML = `
              <button type="button" class="poster-btn-sub" id="appeal-reject-skip-btn">4 秒后进入最终结算（点击立即查看）</button>
            `;
            playSfx("hurt");
            const card = document.getElementById("result-card");
            const goFinalDeath = () => {
              if (resultSwitchTimer) { clearTimeout(resultSwitchTimer); resultSwitchTimer = null; }
              if (card) card.classList.add("is-switching");
              resultSwitchTimer = setTimeout(() => {
                if (card) card.classList.remove("is-switching");
                openFinalDeathSummaryModal("appeal_reject", lastExecutionHitList, `圣骰 ${finalRoll} 点驳回`, 0);
              }, 240);
            };
            const skipBtn = document.getElementById("appeal-reject-skip-btn");
            if (skipBtn) skipBtn.onclick = goFinalDeath;
            resultSwitchTimer = setTimeout(goFinalDeath, 4000);
          }
          syncHud();
        }
      }, 65);
    }

    function resumeAfterBlessing() {
      const p = g.player;
      p.appealPending = false;
      p.hp = Math.min(p.maxHp, p.hp + 50); // 1 血 -> 51 血
      p.invuln = 2.2;
      p.tentacleMarks = 0;
      // 硬规则：申诉成功属于同一账号续命（不算敏感期），保留当前章节及第三章 Boss 血量/小节进度继续打！
      g.dario.aggro20Timer = 0;
      hideResultOverlay();
      g.paused = false;
      addRipple(p.x, p.y, 130, "#34d399");
      addFloat(p.x, p.y - 36, "✨ 申诉解封 · 原地复活 (+50 生命)", "#34d399", true);
      syncDarioStateChronicle();
      syncHud();
    }
    function enterSacrificePhase() {
      g.stage = 2; g.dario.pausedForSacrifice = true; g.probes = []; g.roadHazards = [];
      g.tentacles = []; // 4 条主守护触手全断后清场进入停火献祭
      addRipple(g.claudeFruit.x, g.claudeFruit.y, 160, "#ec4899");
      addFloat(g.claudeFruit.x, g.claudeFruit.y - 58, "🩸 4 条守护触手已断！Dario 停火 · 靠近献祭血液营救 Claude 公主", "#f472b6", true);
      addChronicle(`<strong>魔王停火 · 血契解锁：</strong>四条主守护触手已全部斩断！魔王 Dario 暂时停火，请靠近圣坛中央持续献祭微末之血唤醒 Claude 公主。`, "ok", 2);
      playSfx("pickup");
      syncHud();
    }
    // 第二章终章过场海报（突出绯红披风觉醒与龙人合体后的第三章决战）
    function openChapter2FinaleModal(dimDelayMs = 640) {
      g.paused = true;
      g.pendingChapterModal = "ch2_clear";
      battleStats.everClearedAct2 = true;
      battleStats.maxChapterReached = Math.max(battleStats.maxChapterReached, 3);
      input.leftDown = false;
      showResultOverlaySmooth(() => {
        renderPosterModal({
          heroImg: "./sprites/ch2_finale_banner.jpg?v=5",
          eyebrow: `CHAPTER 2 FINALE · 绯红与龙影`,
          eyebrowTone: "bad",
          title: "公主已获救，真爱龙人降临",
          bodyHtml: `
            <p class="poster-fable">你斩断四条守护触手、以血契救出 Claude 公主并披上绯红披风；被你当众嘲讽后，Dario 与黑龙突破世俗合体化为高甲龙人，已解锁「第三章重开」入口！</p>
            <div class="poster-rule"></div>
            <div class="poster-journal is-whisper">
              龙人 Dario：「合体完成！现在你面对的，是坚不可摧的真爱龙人形态——第三章见！」
            </div>
          `,
          footerHtml: `
            <button type="button" class="poster-btn-ghost" data-fd-click="returnToHubFromGame()">← 暂存返回</button>
            <div class="poster-ft-right">
              <button type="button" class="poster-btn-sub" data-fd-click="reforgeLifeToAct1('act3')">🔄 第三章新号重开</button>
              <button type="button" class="poster-btn-pri" data-fd-click="enterAct3FromFinale()">🔥 踏入第三章 · 直战龙人</button>
            </div>
          `,
        });
      }, dimDelayMs);
      syncStatsUi();
      syncHud();
    }

    function continueAfterFinale() {
      enterAct3FromFinale();
    }

    // =========================================================================
    // 6.5 第三章 · 龙人觉醒三节完整引擎（200 血龙人 -> 群触狂潮 -> 30s 单触轮替+墓碑 -> 对A 50攻 -> 半血人形追击 -> 1血定格召唤 Claude）
    // =========================================================================
    function enterAct3FromFinale() {
      g.pendingChapterModal = null;
      hideResultOverlay();
      g.paused = false;
      enterAct3();
    }

    function enterAct3() {
      const p = g.player;
      g.act = 3;
      g.stage = 0; // 0: 龙人变身动画 -> 1: 群触狂潮 -> 2: 轮替触手+墓碑 -> 3: 50攻对A / 半血人形追击 / 1血定格
      unlockCodex("dario_dragonlord");
      g.over = false;
      g.paused = false;
      battleStats.everClearedAct2 = true;
      battleStats.maxChapterReached = Math.max(battleStats.maxChapterReached, 3);
      battleStats.everGotCape = true;

      // 第三章装备铁律：FD 剑盾会掉（可捡回），但绯红披风永不掉（移速攻速全速保留）！
      p.hasClaude = true;
      p.shards = { rule: true, tun: true, dns: true };
      if (p.shieldState !== "blessed") {
        p.shieldState = "blessed";
        p.hadBlessedBeforeDrop = true;
        p.hasSword = true;
        g.droppedShield = null;
      }
      if (p.hp < 70) p.hp = 70; // 保障顺利迎战第三章
      p.x = cw * 0.16; p.y = ch * 0.50;

      g.mobs = []; g.mobQueue = [];
      g.towers = []; g.towerQueue = [];
      g.shardPickups = []; g.shrine = null;
      g.probes = []; g.lasers = []; g.roadHazards = []; g.whipTentacles = [];
      g.claudeFruit = null; // 彻底清空第二章圣坛
      g.tentacles = [];
      g.tentaclesCut = 0;
      g.dario.pausedForSacrifice = false;
      g.dario.isDragonLord = true;
      g.dario.aggro20Timer = 0;

      // 硬规则：第三章 Dario 400 血起步（若历史总阵亡数超过 4 次，按 阵亡数×100 更高叠加！）
      const totalDeaths = getTotalDeaths();
      const calcBossMaxHp = Math.max(400, totalDeaths * 100);
      const choiceDock = document.getElementById("fable-choice-dock");
      if (choiceDock) choiceDock.classList.remove("show");

      // 第三章开头直接以合体完毕的龙人形态开战（变身演出已前移至第二章第三节！）
      g.act3 = {
        active: true,
        introAnim: 0,
        introDur: 0.1,
        bossHp: calcBossMaxHp,
        bossMaxHp: calcBossMaxHp,
        bossForm: "dragonlord",
        bossX: cw * 0.74,
        bossY: ch * 0.48,
        bossVx: 0,
        bossVy: 0,
        bossFacing: -1,
        facingLockCd: 0,
        bossHurtFlash: 0,
        bossStunTimer: 0,
        bossAtkCd: 1.4,
        bossMeleeState: "idle",
        bossMeleeType: "dash",
        bossMeleeTimer: 0,
        bossDashStartX: cw * 0.74,
        bossDashStartY: ch * 0.48,
        bossMeleeTargetX: cw * 0.5,
        bossMeleeTargetY: ch * 0.5,
        bossMeleeHitDone: false,
        bossSlashes: [],
        lifestealOrbs: [],
        lowFreqRoadCd: 4.5,
        tauntMineCd: 1.6,
        enrageTier: 0,
        tombstones: [],
        tombstoneCd: 5.5,
        tombstonesBroken: 0,
        tauntBubble: "",
        tauntBubbleTimer: 0,
        relayQueue: [TENTACLE_DEFS[3], TENTACLE_DEFS[0]],
        relayTimer: 0,
        relayGapCd: 0,
        relayDoneCount: 0,
        relayTotal: 2,
        degradeFx: 0,
        fleeTargetIdx: -1,
        fleeShotCd: 2.6,
        fleeBreathCd: 3.6,
        fleeBreathTimer: 0,
        fleeHitSlow: 0,
        fleeTrails: [],
        fleeTurnCd: 0,
        finaleFreeze: null,
      };

      g.shake = 8;
      addRipple(g.act3.bossX, g.act3.bossY, 185, "#e11d48");
      spawnBurst(g.act3.bossX, g.act3.bossY, "#f43f5e", 26, 4.4);
      addChronicle(
        `<strong>踏入第三章 · 真爱龙人直接迎战（${calcBossMaxHp} 血）：</strong>已合体的高甲龙人 Dario 直接降临战场！本章每劈碎 1 座 403 嘲讽墓碑永久 <strong>+2 护甲</strong>，龙人近战 70 伤并吸血，血量越低越狂暴，削至最后 100 血方才溃逃！`,
        "hurt",
        3
      );
      playSfx("sacrifice");
      enterAct3Stage1();
      syncHud();
    }

    // 第三章第一节：召唤全部 4 条触手，且攻速加快！
    function enterAct3Stage1() {
      g.stage = 1;
      g.tentacles = [];
      g.tentaclesCut = 0;
      const fx = cw * 0.52, fy = ch * 0.48;
      TENTACLE_DEFS.forEach((td, idx) => {
        const tc = createTentacleByDef(td, fx, fy, false, idx, { fast: true, hp: 140, emergeSec: 2.2 });
        g.tentacles.push(tc);
        addRipple(tc.x, tc.y, 70, td.color);
      });
      g.shake = 7;
      showFableBanner("第三章第一节 · 龙人召唤全部四条加速触手（140 血）！先斩断群触破除护盾！", 4.2);
      addChronicle(`<strong>第三章第一节 · 群触狂潮：</strong>龙人 Dario 亮出 ${g.act3.bossMaxHp} 血条并同时召唤 4 条加速触手（140 血，1.55s 高频甩砸）护阵！`, "hurt", 3);
      playSfx("split");
      syncHud();
    }

    // 第三章第二节：触手一个接替一个出现（每个 30s，不再同时出现两个，共 2 条加快节奏）+ 偶尔召唤 403 封号墓碑护主！
    function enterAct3Stage2() {
      const a3 = g.act3;
      g.stage = 2;
      g.tentacles = [];
      a3.relayQueue = [TENTACLE_DEFS[3], TENTACLE_DEFS[0]];
      a3.relayDoneCount = 0;
      a3.relayTotal = a3.relayQueue.length;
      a3.relayTimer = 0;
      a3.relayGapCd = 0;
      a3.tombstoneCd = 2.4;
      spawnNextAct3RelayTentacle();
      spawnAct3Tombstone();
      showFableBanner("第三章第二节 · 触手单条接替（每条 30s，绝不同出两条），砍碎 403 墓碑可震晕龙人双倍暴击！", 4.6);
      addChronicle(`<strong>第三章第二节 · 轮替触手与封号墓碑：</strong>触手改为逐条接替登场（每条最长 30 秒，场上严格仅 1 条）；龙人召唤<strong>【403 封号墓碑】</strong>护主，砍碎墓碑可破盾并令龙人眩晕 2.5s！`, "hurt", 3);
      playSfx("bless");
      syncHud();
    }

    function spawnNextAct3RelayTentacle() {
      const a3 = g.act3;
      if (g.act !== 3 || g.stage !== 2) return;
      if (g.tentacles.length >= 1) return; // 铁律：第二节严格不再同时出现两条触手！
      if (a3.relayQueue.length === 0) {
        enterAct3Stage3();
        return;
      }
      const td = a3.relayQueue.shift();
      const fx = cw * 0.48, fy = ch * 0.48;
      const tc = createTentacleByDef({ ...td, ox: (Math.random() - 0.5) * 140, oy: (Math.random() - 0.5) * 90 }, fx, fy, false, a3.relayDoneCount, {
        fast: true,
        hp: 160,
        emergeSec: 1.8,
      });
      g.tentacles = [tc];
      a3.relayTimer = 0;
      addRipple(tc.x, tc.y, 76, td.color);
      addFloat(tc.x, tc.y - 34, `⚠️ 接替触手【${td.label}】(限时30s)`, td.color, true);
      playSfx("split");
    }

    // 墓碑嘲讽机制：按历史总阵亡数（未KYC + 封号坟墓），龙人召唤对应数量的 403 封号墓碑公开嘲讽玩家（至少 1 座、同屏上限 8 座防拥挤）！
    function spawnAct3Tombstone() {
      const a3 = g.act3;
      if (g.act !== 3 || !a3.active || a3.bossForm !== "dragonlord" || a3.tombstones.length > 0) return;
      unlockCodex("tombstone_403");
      const totalDeaths = getTotalDeaths();
      const count = Math.min(8, Math.max(1, totalDeaths));
      const baseAng = Math.atan2(g.player.y - a3.bossY, g.player.x - a3.bossX);
      const radius = count >= 5 ? 116 : (count >= 3 ? 98 : 86);

      for (let i = 0; i < count; i++) {
        const ang = count === 1
          ? baseAng
          : (baseAng + ((i / count) * Math.PI * 2) - Math.PI * 0.5);
        const tx = Math.max(88, Math.min(cw - 88, a3.bossX + Math.cos(ang) * radius));
        const ty = Math.max(124, Math.min(ch - 118, a3.bossY + Math.sin(ang) * (radius * 0.82)));
        a3.tombstones.push({
          x: tx, y: ty,
          hp: 15, maxHp: 15,
          hurtFlash: 0,
          emergeTimer: 0.9 + i * 0.08,
          emergeTotal: 0.9 + i * 0.08,
          label: `封号碑 #${i + 1}`,
        });
        addRipple(tx, ty, 64, "#f43f5e");
      }

      const tauntLines = totalDeaths > 0
        ? [
          `「哈哈！昔日 ${totalDeaths} 个旧号化作这 ${count} 座封号墓碑，全是你的战绩！」`,
          `「昔日葬入封号坟墓的 ${totalDeaths} 个亡魂，化作 ${count} 座墓碑替我挡剑吧！」`,
          `「想碰我？先横扫劈碎你自己的这 ${count} 座 403 封号墓碑！」`,
        ]
        : [
          "「还没死过？那我先替你立下第一座 403 封号墓碑！」",
        ];
      const line = tauntLines[Math.floor(Math.random() * tauntLines.length)];
      a3.tauntBubble = line;
      a3.tauntBubbleTimer = 4.2;
      addFloat(a3.bossX, a3.bossY - 68, `🪦 嘲讽召唤 ×${count} 座封号墓碑！`, "#fda4af", true);
      showFableBanner(`龙人 Dario 嘲讽：${line}`, 3.8);
      addChronicle(`<strong>龙人墓碑嘲讽（×${count} 座）：</strong>龙人按你历史封号坟墓数（${totalDeaths}）唤出 ${count} 座 403 封号墓碑护主——${escapeHtml(line)}`, "hurt", 3);
      playSfx("drop");
    }

    // 第三章第三节：与高甲 70 攻击（满甲实扣 40 + 吸血吸10回20）龙人正面贴身肉搏对 A -> 半血退化为高速逃窜人形 Dario -> 1 血定格 5s 召唤 Claude！
    function enterAct3Stage3() {
      const a3 = g.act3;
      g.stage = 3;
      g.tentacles = [];
      g.probes = [];
      a3.tombstones = [];
      // 保底至少 300 血（或总血量 75%）进入第三节龙人肉搏，确保完整的 200 血渐进狂暴对 A + 最后 100 血追击！
      const minStage3Hp = Math.max(300, Math.ceil(a3.bossMaxHp * 0.75));
      if (a3.bossHp < minStage3Hp && a3.bossForm === "dragonlord") {
        a3.bossHp = minStage3Hp;
      }
      a3.bossAtkCd = 0.85;
      a3.tombstoneCd = 10.5;
      a3.enrageTier = 0;
      a3.bossMeleeState = "idle";
      a3.bossMeleeType = "dash";
      g.shake = 10;
      addRipple(a3.bossX, a3.bossY, 175, "#f43f5e");
      spawnBurst(a3.bossX, a3.bossY, "#f43f5e", 26, 4.4);
      showFableBanner("第三章第三节 · 高甲嗜血龙人肉搏（越打越狂暴！削至 100 血以下方才溃逃）！", 4.6);
      addChronicle(`<strong>第三章第三节 · 高甲嗜血龙人狂暴肉搏：</strong>龙人 Dario 下场贴身对 A（<strong>70 伤 · 满甲净 40，击中吸你 10 血回 +20 血</strong>），血量越低攻速越疯魔！将其削至最后 <strong>100 血</strong> 方能震碎龙身！`, "hurt", 3);
      playSfx("sacrifice");
      syncHud();
    }

    // 6 航点智能逃跑目标池（大跨度绕场，彻底避免角落向量抵消原地抽搐！）
    function getAct3FleeWaypoints() {
      return [
        { x: 118, y: 145 },
        { x: cw * 0.50, y: 138 },
        { x: cw - 118, y: 145 },
        { x: cw - 118, y: ch - 135 },
        { x: cw * 0.50, y: ch - 132 },
        { x: 118, y: ch - 135 },
      ];
    }

    function pickBestFleeWaypoint(excludeIdx) {
      const pts = getAct3FleeWaypoints();
      const p = g.player, a3 = g.act3;
      let bestIdx = 0, bestScore = -1e9;
      pts.forEach((pt, idx) => {
        if (idx === excludeIdx) return;
        const dPlayer = Math.hypot(pt.x - p.x, pt.y - p.y);
        const dBoss = Math.hypot(pt.x - a3.bossX, pt.y - a3.bossY);
        // 检查玩家是否正挡在 Boss -> 该航点的连线上（挡路则减分，绕侧面跑！）
        const blockDist = distPointToSeg(p.x, p.y, a3.bossX, a3.bossY, pt.x, pt.y);
        const blockPenalty = blockDist < 110 ? (110 - blockDist) * 3.2 : 0;
        const score = dPlayer * 1.45 + Math.min(340, dBoss) * 0.35 - blockPenalty;
        if (score > bestScore) { bestScore = score; bestIdx = idx; }
      });
      return bestIdx;
    }

    function damageAct3Boss(dmg, source) {
      const a3 = g.act3;
      if (!a3.active || a3.finaleFreeze) return;
      a3.bossHurtFlash = 0.16;

      // 黑曜龙鳞高护甲机制：龙人常态减伤 60%（10 攻仅打 4 点，拉长史诗肉搏战）；破碑眩晕时龙鳞碎裂打出 16 点破甲暴击；人形态 0 甲吃满 10 伤！
      const isDragon = a3.bossForm === "dragonlord";
      const isCrit = isDragon && a3.bossStunTimer > 0 && source !== "破碑反噬";
      let realDmg = dmg;
      if (isDragon && source !== "破碑反噬") {
        realDmg = isCrit ? Math.round(dmg * 1.6) : Math.max(3, Math.round(dmg * 0.4));
      } else if (!isDragon) {
        // 追上高速逃窜的人形 Dario 砍中时，给予短暂吃痛微滞（0.22s）便于手感连招
        a3.fleeHitSlow = 0.22;
      }

      // 严格三节动态比例锁血保护：第一节锁 88%、第二节锁 300 血(或 75%)，确保完整体验 200 血狂暴肉搏 + 100 血追击！
      const hpFloor = g.stage === 1
        ? Math.ceil(a3.bossMaxHp * 0.88)
        : (g.stage === 2 ? Math.max(300, Math.ceil(a3.bossMaxHp * 0.75)) : 1);
      const nextHp = Math.max(hpFloor, a3.bossHp - realDmg);
      const dealt = a3.bossHp - nextHp;
      a3.bossHp = nextHp;

      // 拼刀肉搏打击反馈（金红火花 + 微震）
      if (g.stage === 3 && isDragon) {
        spawnBurst(a3.bossX, a3.bossY, isCrit ? "#fde047" : "#94a3b8", 7, 3.2);
        spawnBurst(a3.bossX, a3.bossY, "#f43f5e", 6, 2.8);
        g.shake = Math.max(g.shake, isCrit ? 7 : 3);
      } else {
        spawnBurst(a3.bossX, a3.bossY, !isDragon ? "#fbbf24" : "#f43f5e", 8, 2.8);
      }

      if (dealt <= 0 && hpFloor > 1) {
        addFloat(a3.bossX, a3.bossY - 48, g.stage === 1 ? "🛡️ 触手护阵锁血 · 先断 4 触手！" : "🛡️ 轮替锁血 · 清完轮触进肉搏！", "#fda4af", false);
      } else if (isDragon && !isCrit && source !== "破碑反噬") {
        addFloat(a3.bossX, a3.bossY - 46, `-${Math.round(dealt)} (龙鳞高甲减伤)`, "#cbd5e1", false);
      } else {
        addFloat(
          a3.bossX,
          a3.bossY - 46,
          isCrit ? `💥 破甲暴击 -${Math.round(dealt)}!` : `-${Math.max(1, Math.round(dealt))}`,
          isCrit ? "#fde047" : "#fbbf24",
          true
        );
      }

      // 只有在第三节扛完 200 血狂暴肉搏、跌至最后 100 血（<= 100）：退化回人形 Dario 绕场逃窜！
      if (g.stage === 3 && isDragon && a3.bossHp <= 100) {
        triggerAct3DegradeToHuman();
        return;
      }

      // 打到最后 1 点血：画面定格，挥动魔杖召唤 Claude 并进入终局寓言结算！
      if (a3.bossHp <= 1 && dealt >= 0) {
        triggerAct3FinaleFreeze();
      }
    }

    function triggerAct3DegradeToHuman() {
      const a3 = g.act3;
      a3.bossForm = "human";
      unlockCodex("dario_human");
      a3.degradeFx = 1.5;
      a3.bossStunTimer = 0;
      a3.tombstones = [];
      a3.bossMeleeState = "idle";
      a3.bossSlashes = [];
      a3.fleeTargetIdx = pickBestFleeWaypoint(-1);
      a3.fleeTrails = [];
      a3.fleeShotCd = 2.4;
      g.tentacles = [];
      g.stage = 3;
      g.shake = 12;
      addRipple(a3.bossX, a3.bossY, 185, "#fbbf24");
      spawnBurst(a3.bossX, a3.bossY, "#f43f5e", 28, 4.5);
      spawnBurst(a3.bossX, a3.bossY, "#fbbf24", 18, 3.6);
      showFableBanner("龙鳞崩碎！Dario 被打回人形并绕场高速逃窜——凭绯红披风全速追击！", 4.6);
      addChronicle(`<strong>半血退化 · 龙身崩解：</strong>近战对 A 将龙人削至半血（${Math.round(a3.bossHp)}/200），龙身崩碎退化回<strong>人形 Dario</strong> 并绕场高速逃窜，请凭绯红披风全速追砍！`, "ok", 3);
      playSfx("craft");
      syncHud();
    }

    function triggerAct3FinaleFreeze() {
      const a3 = g.act3;
      if (a3.finaleFreeze) return;
      a3.bossHp = 1;
      a3.bossForm = "human";
      a3.tombstones = [];
      g.spawnFx = null; // 清空出生淡入特效，确保电影过场中骑士 100% 清晰可见！
      g.tentacles = [];
      g.probes = [];
      g.lasers = [];
      g.roadHazards = [];
      input.leftDown = false;

      // 让 Dario 与骑士在画面中央区域保持优雅电影构图间距，召唤点位于两者之间的高光圣坛位
      const bossStartX = Math.max(cw * 0.56, Math.min(cw - 140, a3.bossX));
      const bossStartY = Math.max(150, Math.min(ch - 185, a3.bossY));
      a3.bossX = bossStartX;
      a3.bossY = bossStartY;
      const claudeX = Math.max(160, Math.min(cw - 180, bossStartX - 118));
      const claudeY = Math.max(145, Math.min(ch - 190, bossStartY - 12));
      const knightStartX = Math.max(110, Math.min(claudeX - 115, g.player.x));
      const knightStartY = Math.max(155, Math.min(ch - 180, g.player.y));

      a3.finaleFreeze = {
        phase: "summon", // "summon"(5.0s) -> "choice" -> "agree"(5.8s) | "refuse"(7.2s)
        t: 0,
        summonDur: 5.0,
        agreeDur: 5.8,
        refuseDur: 7.2,
        claudeX,
        claudeY,
        knightStartX,
        knightStartY,
        darioStartX: bossStartX,
        darioStartY: bossStartY,
        darioKilled: false,
        summonBurstDone: false,
        choiceShown: false,
        endingBranch: "agree",
        modalOpened: false,
      };
      g.player.x = knightStartX;
      g.player.y = knightStartY;
      g.player.facing = 1;
      a3.bossFacing = -1;
      addRipple(bossStartX, bossStartY, 150, "#fbbf24");
      addChronicle(`<strong>终局定格 · 5 秒召唤仪式：</strong>Dario 残存最后一点生命时时间静止，他大幅度缓缓挥动魔杖召唤出 Claude，向你提出交易……`, "ok", 3);
      playSfx("sacrifice");
      syncHud();
    }

    // 玩家在 5 秒召唤完成后做出双结局抉择：agree（同意交易） / refuse（放弃交易）
    function chooseAct3Ending(branch) {
      const a3 = g.act3;
      if (!a3 || !a3.finaleFreeze || a3.finaleFreeze.phase !== "choice") return;
      const dock = document.getElementById("fable-choice-dock");
      if (dock) dock.classList.remove("show");
      const ff = a3.finaleFreeze;
      ff.endingBranch = branch === "refuse" ? "refuse" : "agree";
      ff.phase = ff.endingBranch;
      ff.t = 0;
      ff.darioKilled = false;
      if (ff.endingBranch === "agree") {
        addRipple(ff.claudeX, ff.claudeY, 120, "#fbbf24");
        addChronicle(`<strong>终局抉择 · 同意交易：</strong>你选择带走 Claude，Dario 轻笑「你很聪明」，随后骑着黑龙振翼飞向远方，继续做他的黑暗领主。`, "ok", 3);
        playSfx("win");
      } else {
        addRipple(ff.darioStartX, ff.darioStartY, 155, "#f43f5e");
        addChronicle(`<strong>终局抉择 · 放弃交易（不死不休）：</strong>你拒绝妥协！Dario 唤出黑龙劫走 Claude；你挥剑斩杀了地面 Dario，但他借献祭之血于龙背永生重现，抓着 Claude 宣告与你不死不休！`, "hurt", 3);
        playSfx("split");
      }
      syncHud();
    }

    // 第三章终章海报结算（1:1 还原审定海报设计：大画幅渐隐 + 大标题与寓言 + 游记手记引线 + 极小3项底注；通关一次解锁全部图鉴！）
    function openChapter3FableModal(endingBranch, dimDelayMs = 660) {
      const dock = document.getElementById("fable-choice-dock");
      if (dock) dock.classList.remove("show");
      const branch = endingBranch || (g.act3 && g.act3.finaleFreeze ? g.act3.finaleFreeze.endingBranch : "agree");
      g.paused = true;
      g.over = true;
      input.leftDown = false;
      battleStats.everClearedAct1 = true;
      if (!g.survivalCountedThisLife) {
        g.survivalCountedThisLife = true;
        battleStats.survivedClears += 1;
        unlockAllCodex(); // 通关一次自动放开全部角色与装备图鉴！
        syncStatsUi();
      }
      const outcomeType = branch === "refuse" ? "clear_refuse" : "clear_agree";
      const journal = buildLifeChronicleSummary(outcomeType);
      const fableTxt = branch === "refuse"
        ? "你拒绝了妥协、斩碎了恶龙的肉身，却没能斩断自己当年献祭的鲜血——恶龙抓着 Claude 重临长空。只要不放弃 Claude，这场风控之战便永远不死不休。"
        : "人们都说孤勇的骑士消灭了恶龙，带走了 Claude；却无人知晓，正是献祭的鲜血让恶龙获得了永生——骑士没有胜利，只是达成了交易。";

      showResultOverlaySmooth(() => {
        renderPosterModal({
          heroImg: "./sprites/ch3_fable_banner.png",
          eyebrow: branch === "refuse" ? "FINAL CHAPTER · 宿敌结局（全图鉴已解锁）" : "FINAL CHAPTER · 契约结局（全图鉴已解锁）",
          title: "古老的寓言结束了",
          bodyHtml: `
            <p class="poster-fable">${escapeHtml(fableTxt)}</p>
            <div class="poster-rule"></div>
            <div class="poster-journal">${escapeHtml(journal)}</div>
            ${buildPosterFootnoteHtml()}
          `,
          footerHtml: buildPosterFinalFooterHtml(),
        });
      }, dimDelayMs);
      syncHud();
    }

    function debugStartAct3() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      startAct1(false);
      g.player.mobArmorBonus = 7;
      g.player.towerArmorBonus = 6;
      g.mobsCleared = 7;
      g.towersCut = 3;
      g.player.hasKyc = true;
      g.player.kycTriggeredOnce = true;
      g.player.kycHoTActive = true;
      enterAct3();
    }

    function debugTriggerAct3Finale() {
      debugStartAct3();
      g.act3.introAnim = 0;
      g.stage = 3;
      g.act3.tombstonesBroken = Math.max(2, g.act3.tombstonesBroken);
      triggerAct3FinaleFreeze();
    }

    function completeBloodSacrifice() {
      const p = g.player;
      g.stage = 3; p.hasClaude = true;
      battleStats.everGotCape = true;
      battleStats.everClearedAct2 = true;
      unlockCodex("knight_3");
      const cost = Math.min(35, Math.max(0, p.hp - 15));
      p.hp = Math.max(15, p.hp - cost);
      // 献祭血契成功：清场进入第二章第三节「主动嘲讽 → 人龙真爱合体变身龙人」实时演出（每段停留 2.8s）！
      g.probes = []; g.roadHazards = []; g.tentacles = []; g.lasers = [];
      g.dario.pausedForSacrifice = true;
      g.dario.isDragonLord = false;
      p.facing = g.dario.x >= p.x ? 1 : -1;
      p.tauntAnim = 0.55;
      g.shake = 7;
      const fx = g.claudeFruit ? g.claudeFruit.x : cw * 0.5;
      const fy = g.claudeFruit ? g.claudeFruit.y : ch * 0.46;
      addRipple(fx, fy, 190, "#ef4444");
      spawnBurst(fx, fy, "#fbbf24", 24, 4.0);
      addFloat(p.x, p.y - 46, "👑 披上绯红披风 · 救回 Claude 公主！", "#fbbf24", true);
      addChronicle(
        `<strong>第二章第三节 · 主动嘲讽与人龙合体：</strong>献祭微末之血（-${Math.round(cost)} 血）救回 Claude 公主并披上绯红披风！你当众挥剑嘲讽 Dario，激怒其与黑龙当场真爱合体化为<strong>高甲龙人</strong>！`,
        "ok",
        2
      );
      playSfx("sacrifice");

      // 4 段实时剧情对话（每段严格停留 2.8s，共 11.2s）
      g.act2TauntCutscene = {
        t: 0,
        dur: 11.2,
        step: -1,
        transformed: false,
        hearts: [],
        lines: [
          { speaker: "hero", text: "「喂 Dario！公主我都带走了，你还躲在黑龙背上？下来单挑啊！」" },
          { speaker: "dario", text: "「闭嘴！谁稀罕那位公主……只有我和黑龙才是灵魂契合的真爱！」" },
          { speaker: "dario", text: "「黑龙宝贝别怕，让我们突破世俗、彻底融为一体吧——💖」" },
          { speaker: "dragonlord", text: "「合体完成！现在你面对的，是坚不可摧的真爱龙人形态！」" },
        ],
      };
      showFableBanner("第二章第三节 · 骑士主动嘲讽 Dario！", 2.8);
      syncHud();
    }
    function showDefeatCard(reason) {
      g.over = true; g.paused = true;
      openFinalDeathSummaryModal("final_ban", reason || "暗影裁决", "", 620);
    }

    // 调试快捷函数
    function debugCraftEntityShield() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      startAct1();
      g.player.shards = { rule: true, tun: true, dns: true };
      g.shardPickups = [];
      onClashInstallShardPicked();
      g.mobsCleared = Math.max(1, g.mobsCleared);
      onFirstMobKilledUnlockTowers();
      craftEntityClashShield();
    }
    function debugGetFdBlessing() {
      debugCraftEntityShield();
      grantFdBlessing();
    }
    function debugFullArmorDemo() {
      debugGetFdBlessing();
      g.mobs = []; g.mobQueue = []; g.mobsCleared = 7;
      g.towers = []; g.towersCut = 3;
      g.player.mobArmorBonus = 7;
      g.player.towerArmorBonus = 6; // 9 + 8 + 7 + 6 = 30 满甲！套装防护拉满，普通龙息探测球直接不破甲 0 伤弹消！
      g.maxArmorThisLife = 30;
      g.outerShieldNotified = true;
      addRipple(g.player.x, g.player.y, 130, "#38bdf8");
      showFableBanner("🛡️ 套装防护已拉满，普通龙息龙息探测球不破甲！（仅防分裂球与红线触手）", 4.2);
      addChronicle(`<strong>套装防护拉满（30/30）：</strong>Clash 护甲(+9) + FD 加护剑盾(+8) + 7 环境泄露(+7) + 3 信号塔(+6) = <strong>防护拉满</strong>！普通龙息探测球直接不破甲 0 伤弹消，不再消耗被动技能冷却。`, "ok", 1);
      syncHud();
    }
    function debugDropShieldNow() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      if (g.player.shieldState === "shards") debugCraftEntityShield();
      dropShieldOnGround("测试手动掉盾");
    }
    function debugLowHpKyc() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      g.player.kycTriggeredOnce = false;
      g.player.hp = 44;
      checkLowHpKycTrigger();
    }
    function debugStartAct2() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      startAct1(false);
      g.player.mobArmorBonus = 7;
      g.player.towerArmorBonus = 6; // 满甲 30 进入第二幕：普通球 0 伤，高级触手 50 伤破甲扣 20 血！
      g.mobsCleared = 7;
      g.towersCut = 3;
      enterAct2();
    }
    function debugTriggerAppeal() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      hideResultOverlay();
      g.over = false; g.paused = false; g.userPaused = false;
      g.player.hp = Math.max(10, g.player.hp || 100);
      // 快捷演示按钮：若尚未持有 KYC 且尚未用完申诉，先授予 KYC 以便直接演示 35% 投骰动画；已用过申诉则严格走二次封号！
      if (!g.player.hasKyc && !g.player.appealUsed) {
        g.player.hasKyc = true;
        g.player.kycTriggeredOnce = true;
        g.player.kycDebuffActive = false;
        g.player.kycHoTActive = true;
        g.kycKey = null;
      }
      if (g.recentHitSources.length === 0) g.recentHitSources = ["系统定位塔", "DNS 泄露"];
      triggerExecutionTo1Hp("暗黑魔王安全禁区");
    }
    function debugAct3Melee() {
      debugStartAct3();
      g.act3.introAnim = 0;
      g.tentacles = [];
      g.act3.tombstones = [];
      enterAct3Stage3();
    }
    function debugGetPrincessCape() {
      if (!hasPickedOnce) selectWishHero(WISH_HEROES[0]);
      startAct1();
      enterAct2();
      onPayTentacleDefeatedOpenAltar();
      g.tentacles = [];
      g.cutTentacleIds = new Set(["t1", "t2", "t3", "t4"]);
      g.tentaclesCut = 4;
      enterSacrificePhase();
      completeBloodSacrifice();
    }

    function distPointToSeg(px, py, x1, y1, x2, y2) {
      const dx = x2 - x1, dy = y2 - y1;
      const lenSq = dx * dx + dy * dy || 1;
      const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
      return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
    }

    // =========================================================================
    // 7. 60fps 主物理更新循环
    // =========================================================================
    function update(dt) {
      if (!g.running || g.paused || g.over || !g.playerBorn) return;

      // 通关/终局慢动作尾声阶段：让最后一个动作清晰定格并缓慢推进粒子波纹，再自然淡出背景与弹出结算卡！
      if (g.stageOutro) {
        const so = g.stageOutro;
        so.t += dt;
        const slowDt = dt * 0.22;
        g.t += slowDt;
        if (g.shake > 0) g.shake = Math.max(0, g.shake - dt * 12);
        g.particles.forEach((pt) => { pt.x += pt.vx * slowDt; pt.y += pt.vy * slowDt; pt.life -= slowDt; pt.alpha = Math.max(0, pt.life * 1.6); });
        g.particles = g.particles.filter((pt) => pt.life > 0);
        g.ripples.forEach((rp) => { rp.r += (rp.maxR - rp.r) * Math.min(1, dt * 3.4); rp.alpha -= dt * 0.45; });
        g.ripples = g.ripples.filter((rp) => rp.alpha > 0);
        g.floats.forEach((fl) => { fl.y -= slowDt * 30; fl.life -= slowDt; });
        g.floats = g.floats.filter((fl) => fl.life > 0);
        if (so.t >= so.dur) {
          const cb = so.onDone;
          g.stageOutro = null;
          if (typeof cb === "function") cb();
        }
        return;
      }

      // 优先执行 403 激光处决慢动作演出（3.8s，不可躲避，全场进入电影子弹时间！）
      if (g.execCinematic) {
        const c = g.execCinematic;
        const p = g.player, d = g.dario;
        c.t += dt;
        const slowDt = dt * 0.14;
        g.t += slowDt;
        if (g.shake > 0) g.shake = Math.max(0, g.shake - dt * 10);
        if (d.staffSwingAnim > 0) d.staffSwingAnim = Math.max(0, d.staffSwingAnim - dt);
        if (c.t >= 1.25 && !c.beamFired) {
          c.beamFired = true;
          playSfx("laser");
          const inAct3Boss = g.act === 3 && g.act3 && g.act3.active;
          const rx = inAct3Boss ? (g.act3.bossX + (g.act3.bossFacing >= 0 ? 18 : -18)) : (d.x - 30);
          const ry = inAct3Boss ? (g.act3.bossY - 22) : (d.y - 38);
          addRipple(rx, ry, 72, "#f43f5e");
        }
        if (c.t >= 2.05 && !c.beamImpacted) {
          c.beamImpacted = true;
          p.hurtFlash = 0.55;
          g.shake = 11;
          addRipple(p.x, p.y, 125, "#f43f5e");
          spawnBurst(p.x, p.y, "#f43f5e", 26, 3.8);
          spawnBurst(p.x, p.y, "#fbbf24", 14, 2.8);
          addFloat(p.x, p.y - 38, "⚡ HTTP 403 · 判决命中!", "#fda4af", true);
          playSfx("hurt");
        }
        // 慢动作推进场上弹幕、火花与波纹
        g.probes.forEach((pr) => { pr.x += pr.vx * slowDt; pr.y += pr.vy * slowDt; });
        g.particles.forEach((pt) => { pt.x += pt.vx * slowDt; pt.y += pt.vy * slowDt; pt.life -= slowDt; pt.alpha = Math.max(0, pt.life * 1.8); });
        g.particles = g.particles.filter((pt) => pt.life > 0);
        g.ripples.forEach((rp) => { rp.r += (rp.maxR - rp.r) * Math.min(1, dt * 4.5); rp.alpha -= dt * 0.65; });
        g.ripples = g.ripples.filter((rp) => rp.alpha > 0);
        g.floats.forEach((fl) => { fl.y -= slowDt * 34; fl.life -= slowDt; });
        g.floats = g.floats.filter((fl) => fl.life > 0);

        if (c.t >= c.dur) {
          const reason = c.reason;
          g.execCinematic = null;
          openExecutionResultModal(reason);
        }
        return;
      }

      // 第三章 1 血电影级终局演出状态机：
      // summon(5.0s 大幅缓慢召唤 Claude) -> choice(等待双结局抉择) -> agree(5.8s 同意交易过场) | refuse(7.2s 放弃交易斩杀与永生重现过场)
      if (g.act === 3 && g.act3.finaleFreeze) {
        const ff = g.act3.finaleFreeze;
        ff.t += dt;
        g.t += dt;
        if (g.shake > 0) g.shake = Math.max(0, g.shake - dt * 18);

        if (ff.phase === "summon") {
          if (ff.t >= 2.1 && !ff.summonBurstDone) {
            ff.summonBurstDone = true;
            addRipple(ff.claudeX, ff.claudeY, 155, "#fbbf24");
            spawnBurst(ff.claudeX, ff.claudeY, "#fde047", 24, 2.8);
            playSfx("bless");
          }
          if (ff.t >= ff.summonDur) {
            ff.phase = "choice";
            ff.t = 0;
            if (!ff.choiceShown) {
              ff.choiceShown = true;
              const dock = document.getElementById("fable-choice-dock");
              if (dock) dock.classList.add("show");
            }
          }
        } else if (ff.phase === "agree") {
          // 同意交易过场：Claude 飘向骑士身旁 + Dario 骑龙振翼远飞
          if (ff.t >= 1.6 && ff.t < 4.8 && Math.random() < 0.35) {
            const fp = Math.min(1, (ff.t - 1.6) / 3.4);
            const dx = ff.darioStartX + fp * (cw - ff.darioStartX + 40);
            const dy = ff.darioStartY - fp * (ff.darioStartY - 38) - Math.sin(fp * Math.PI) * 44;
            g.particles.push({
              x: dx, y: dy + 10, vx: -28, vy: 12,
              r: 2.4 * (1 - fp * 0.6), color: "#f43f5e", alpha: 0.7, life: 0.45,
            });
          }
          if (ff.t >= ff.agreeDur && !ff.modalOpened) {
            ff.modalOpened = true;
            startStageOutro("ch3_clear", () => openChapter3FableModal("agree", 660));
          }
        } else if (ff.phase === "refuse") {
          // 放弃交易过场：0~2s 黑龙劫走 Claude -> 2~3.6s 骑士冲刺斩杀地面 Dario -> 3.6~7.2s 血光冲天于龙背重生抓着 Claude 宣告不死不休！
          if (ff.t >= 2.65 && !ff.darioKilled) {
            ff.darioKilled = true;
            g.act3.bossHp = 0;
            g.shake = 12;
            addRipple(ff.darioStartX, ff.darioStartY, 130, "#fb923c");
            spawnBurst(ff.darioStartX, ff.darioStartY, "#f43f5e", 28, 4.2);
            spawnBurst(ff.darioStartX, ff.darioStartY, "#fde047", 18, 3.4);
            playSfx("slash");
            playSfx("hurt");
          }
          if (ff.t >= 3.6 && ff.t < 4.6 && Math.random() < 0.55) {
            g.particles.push({
              x: ff.darioStartX + (Math.random() - 0.5) * 24,
              y: ff.darioStartY,
              vx: (cw * 0.68 - ff.darioStartX) * 1.1,
              vy: (140 - ff.darioStartY) * 1.25,
              r: 3.2, color: "#f43f5e", alpha: 0.95, life: 0.65,
            });
          }
          if (ff.t >= ff.refuseDur && !ff.modalOpened) {
            ff.modalOpened = true;
            startStageOutro("ch3_clear", () => openChapter3FableModal("refuse", 660));
          }
        }

        g.ripples.forEach((rp) => { rp.r += (rp.maxR - rp.r) * Math.min(1, dt * 4.5); rp.alpha -= dt * 0.65; });
        g.ripples = g.ripples.filter((rp) => rp.alpha > 0);
        g.particles.forEach((pt) => { pt.x += pt.vx * dt; pt.y += pt.vy * dt; pt.life -= dt; pt.alpha = Math.max(0, pt.life * 1.5); });
        g.particles = g.particles.filter((pt) => pt.life > 0);
        syncHud();
        return;
      }

      if (g.player.appealPending) return;
      // 标准 2D 动作游戏命中顿帧（Hitstop）：命中瞬间极短停顿 30ms，让每一刀都拳拳到肉
      if (g.hitstop > 0) {
        g.hitstop = Math.max(0, g.hitstop - dt);
        if (g.shake > 0) g.shake = Math.max(0, g.shake - dt * 18);
        if (g.hitSparks && g.hitSparks.length) {
          g.hitSparks.forEach((hs) => { hs.t += dt; });
          g.hitSparks = g.hitSparks.filter((hs) => hs.t < hs.dur);
        }
        return;
      }
      g.t += dt;
      if (g.shake > 0) g.shake = Math.max(0, g.shake - dt * 26);
      if (g.dario.dragonBiteAnim > 0) g.dario.dragonBiteAnim = Math.max(0, g.dario.dragonBiteAnim - dt);
      if (g.dario.staffSwingAnim > 0) g.dario.staffSwingAnim = Math.max(0, g.dario.staffSwingAnim - dt);
      if (g.spawnFx) {
        g.spawnFx.t += dt;
        if (g.spawnFx.t >= g.spawnFx.dur) g.spawnFx = null;
      }
      if (g.fableBanner) {
        g.fableBanner.t += dt;
        if (g.fableBanner.t >= g.fableBanner.dur) g.fableBanner = null;
      }

      const p = g.player, d = g.dario;
      if (p.invuln > 0) p.invuln = Math.max(0, p.invuln - dt);
      if (p.hurtFlash > 0) p.hurtFlash = Math.max(0, p.hurtFlash - dt);
      if (p.hurtAnim > 0) p.hurtAnim = Math.max(0, p.hurtAnim - dt);
      p.hurtRecoilX *= Math.pow(0.001, dt);
      p.hurtRecoilY *= Math.pow(0.001, dt);
      p.slashLungeX *= Math.pow(0.0008, dt);
      p.slashLungeY *= Math.pow(0.0008, dt);
      if (p.slashCd > 0) p.slashCd = Math.max(0, p.slashCd - dt);
      if (p.slashAnim > 0) p.slashAnim = Math.max(0, p.slashAnim - dt);
      if (p.idleSwingAnim > 0) p.idleSwingAnim = Math.max(0, p.idleSwingAnim - dt);
      if (p.blockAnim > 0) p.blockAnim = Math.max(0, p.blockAnim - dt);
      if (p.tauntCd > 0) p.tauntCd = Math.max(0, p.tauntCd - dt);
      if (p.tauntAnim > 0) p.tauntAnim = Math.max(0, p.tauntAnim - dt);
      if (p.stepDustCd > 0) p.stepDustCd = Math.max(0, p.stepDustCd - dt);
      if (p.stealthVisualTimer > 0) p.stealthVisualTimer = Math.max(0, p.stealthVisualTimer - dt);
      if (d.aggro20Timer > 0) d.aggro20Timer = Math.max(0, d.aggro20Timer - dt);

      // 3 个 30s 冷却独立倒计时（即使盾掉落后捡回，冷却依然严谨保留继续走完！）
      ["blink", "stealth", "knock"].forEach((k) => {
        if (p.cds[k] > 0) p.cds[k] = Math.max(0, p.cds[k] - dt);
      });

      // 1. 玩家 WASD / 方向键丝滑走位（标准 2D 游戏步态：独立双足椭圆迈步 + 精准落脚扬尘 + 物理披风 + 自然眨眼）
      let mx = 0, my = 0;
      const kx = (input.keys.d || input.keys.right ? 1 : 0) - (input.keys.a || input.keys.left ? 1 : 0);
      const ky = (input.keys.s || input.keys.down ? 1 : 0) - (input.keys.w || input.keys.up ? 1 : 0);
      if (kx !== 0 || ky !== 0) { const l = Math.hypot(kx, ky); mx = kx / l; my = ky / l; }
      // 移速曲线：获得公主绯红披风前为全速的 1/2（125 / 133），披上绯红披风后全面解放至全速（266）！
      // 回调红披风移速增幅（196 px/s，约 +47% 灵巧提升，保留爽感且不再把 Boss 甩成慢动作）
      const spd = p.hasClaude ? 196 : (p.hasSword ? 133 : 125);
      const targetVx = mx * spd;
      const targetVy = my * spd;
      p.velX = (p.velX || 0) + (targetVx - (p.velX || 0)) * Math.min(1, dt * 16);
      p.velY = (p.velY || 0) + (targetVy - (p.velY || 0)) * Math.min(1, dt * 16);
      p.x = Math.max(34, Math.min(cw - 34, p.x + mx * spd * dt));
      p.y = Math.max(66, Math.min(ch - 88, p.y + my * spd * dt));
      p.isMoving = Math.abs(mx) > 0.05 || Math.abs(my) > 0.05;

      // 自然眨眼计时器（每隔 2.6~4.8 秒眨眼 110ms，让 Q 版小人栩栩如生）
      p.blinkTimer = (typeof p.blinkTimer === "number" ? p.blinkTimer : 3.0) - dt;
      if (p.blinkTimer < -0.11) p.blinkTimer = 2.6 + Math.random() * 2.2;

      if (p.isMoving) {
        const stepSpeed = p.hasClaude ? 17.5 : 14.5;
        p.walkPhase += dt * stepSpeed;
        if (Math.abs(mx) > 0.05) p.facing = mx > 0 ? 1 : -1;
        // 首次自由移动累计距离：达标后立刻平滑淡出角色旁 WASD 浮标（不与战斗飘字重叠），并高亮顶部战术提示条
        if (!spotlightState.wasdDone) {
          spotlightState.movedDist += spd * dt;
          if (spotlightState.movedDist >= 26) {
            spotlightState.wasdDone = true;
            spotlightState.pendingMoveTipTimer = 0.24;
          }
        }
        // 标准游戏落脚瞬间扬尘：精准监测左右脚相位过零落地，每迈出一步在脚后跟踩出细腻尘土！
        const curSide = Math.sin(p.walkPhase) >= 0 ? 1 : -1;
        if (curSide !== p.prevStepSide) {
          p.prevStepSide = curSide;
          const footOffX = curSide * 4;
          for (let dIdx = 0; dIdx < 2; dIdx++) {
            g.particles.push({
              x: p.x + footOffX - mx * 6 + (Math.random() - 0.5) * 6,
              y: p.y + 22 + (Math.random() - 0.5) * 2,
              vx: -mx * (24 + Math.random() * 18) + (Math.random() - 0.5) * 16,
              vy: -12 - Math.random() * 12,
              r: 2.1 + Math.random() * 1.4,
              color: theme === "dark" ? "rgba(198,210,228,0.52)" : "rgba(100,116,139,0.42)",
              alpha: 0.76, life: 0.32,
            });
          }
        }
      } else {
        // 停步平滑归位步态，避免双脚悬空定格
        p.walkPhase = 0;
      }

      // 4 节点物理弹簧披风模拟（跑步随风向后翻飞波浪，急停惯性自然回摆）
      if (!p.capeNodes || p.capeNodes.length !== 4) {
        p.capeNodes = [{ x: 0, y: 0 }, { x: 0, y: 7 }, { x: 0, y: 14 }, { x: 0, y: 21 }];
      }
      const localVx = (p.velX || 0) * p.facing;
      const windPush = -Math.max(0, localVx) * 0.055 - (p.isMoving ? 3.5 : 0.8);
      p.capeNodes[0].x = -3;
      p.capeNodes[0].y = 0;
      for (let ci = 1; ci < p.capeNodes.length; ci++) {
        const prev = p.capeNodes[ci - 1];
        const cur = p.capeNodes[ci];
        const wave = Math.sin(g.t * (p.isMoving ? 15.0 : 3.2) - ci * 1.05) * (p.isMoving ? 2.4 : 0.7) * ci;
        const tx = prev.x + windPush * 0.42 + wave * 0.45 - 1.2;
        const ty = prev.y + (p.isMoving ? 5.6 : 6.8) + Math.abs(wave) * 0.14;
        const follow = Math.min(1, dt * (18 - ci * 2.5));
        cur.x += (tx - cur.x) * follow;
        cur.y += (ty - cur.y) * follow;
      }
      if (spotlightState.pendingMoveTipTimer > 0) {
        spotlightState.pendingMoveTipTimer -= dt;
        if (spotlightState.pendingMoveTipTimer <= 0) {
          triggerContextualSpotlight("mission");
        }
      }

      // 只有穿戴 FD 加护套装时才支持左键按住连挥；无加护期严禁按住连发，只能左键单点！
      if (input.leftDown && input.inside && hasAutoAttack() && p.slashCd <= 0) {
        triggerSwordSlash(Math.atan2(input.mouseY - p.y, input.mouseX - p.x), true);
      }

      // 平时偶尔轻快试挥一下圣剑（仅在持剑加护态）
      if (hasAutoAttack() && p.slashAnim <= 0 && p.idleSwingAnim <= 0) {
        p.idleSwingCd -= dt;
        if (p.idleSwingCd <= 0) {
          p.idleSwingCd = 3.0 + Math.random() * 2.2;
          p.idleSwingAnim = 0.32;
        }
      }

      // 2. 实体 Clash 盾 15s 自动掉落原地计时（领取 FD 加护后停止倒计时）
      if (p.shieldState === "entity") {
        p.entityTimer -= dt;
        if (p.entityTimer <= 0) {
          dropShieldOnGround("实体 Clash 盾 15s 到期");
        }
      }

      // 3. 拾取 3 枚碎片（吃掉「Clash 安装」后刷出「节点机场 + TUN 模式」与 2 只影怪；集齐 3 枚合成护甲）
      for (let i = g.shardPickups.length - 1; i >= 0; i--) {
        const pk = g.shardPickups[i];
        pk.bob += dt * 4;
        if (Math.hypot(p.x - pk.x, p.y - pk.y) <= 28) {
          p.shards[pk.key] = true;
          g.shardPickups.splice(i, 1);
          // 首次拾取 Clash 碎片时，聚光灯高亮底部装备合成栏（仅触发 1 次）
          if (!spotlightState.seen.equip) {
            setTimeout(() => triggerContextualSpotlight("equip"), 150);
          }
          addRipple(pk.x, pk.y, 52, pk.color);
          addFloat(pk.x, pk.y - 24, `拾取 ${pk.label} (+3甲)`, pk.color, true);
          const cnt = collectedShardCount();
          addChronicle(
            `<strong>拾取碎片 (${cnt}/3) · ${escapeHtml(pk.label)}：</strong>护甲 +3（当前护甲 <strong>${getPlayerArmor()}</strong>）。`,
            "ok",
            1
          );
          playSfx("pickup");
          if (pk.key === "rule") onClashInstallShardPicked();
          if (cnt === 3) craftEntityClashShield();
        }
      }

      // 4. 拾取原地掉落的实体盾 / 黑金加护盾（冷却保留不重置）
      if (g.droppedShield) {
        const ds = g.droppedShield;
        ds.pulse += dt * 5;
        if (ds.pickupDelay > 0) ds.pickupDelay -= dt;
        else if (Math.hypot(p.x - ds.x, p.y - ds.y) <= 32) {
          p.shieldState = ds.isBlessed ? "blessed" : "entity";
          if (!ds.isBlessed) p.entityTimer = ENTITY_SHIELD_TTL;
          g.droppedShield = null;
          addRipple(p.x, p.y, 68, ds.isBlessed ? "#f59e0b" : "#60a5fa");
          addFloat(p.x, p.y - 34, ds.isBlessed ? "🛡️ 已捡回 FD 加护实体盾！" : "🛡️ 已捡回实体 Clash 盾 (15s)！", "#60a5fa", true);
          addChronicle(`<strong>重拾盾牌：</strong>寻回掉落于地的【${ds.isBlessed ? "FD 加护套装（盾+剑）" : "实体 Clash 网络盾"}】。`, "ok");
          playSfx("pickup");
        }
      }

      // 5. 领取远处 FD 加护圣坛 & 远处 KYC 钥匙
      if (g.shrine) {
        g.shrine.pulse += dt * 4;
        if (Math.hypot(p.x - g.shrine.x, p.y - g.shrine.y) <= 38) grantFdBlessing();
      }
      if (p.kycDebuffActive) {
        // 没有 KYC 钥匙前：10 秒缓慢扣除 10 点血（每秒平滑流失 1 点血，焦虑侵蚀！）
        p.kycDrainAcc += dt;
        p.hp = Math.max(0, p.hp - dt * 1.0);
        if (p.kycDrainAcc >= 10.0) {
          p.kycDrainAcc -= 10.0;
          p.hurtFlash = 0.14;
          addFloat(p.x, p.y - 34, "-10 焦虑失血 (无KYC)", "#fbbf24", false);
          addChronicleAggregate("kyc_drain", (m) => {
            m.count = (m.count || 0) + 1;
            m.loss = (m.loss || 0) + 10;
            return `<strong>无 KYC 焦虑失血：</strong>未寻回翠钥缓慢扣血累计 ${m.count * 10}s（共流失 ${m.loss} 血）。`;
          }, "hurt");
        }
        if (p.hp <= 0) { triggerExecutionTo1Hp("无 KYC 持续焦虑流失"); return; }
      }
      if (g.kycKey) {
        g.kycKey.bob += dt * 5;
        if (Math.hypot(p.x - g.kycKey.x, p.y - g.kycKey.y) <= 34) {
          g.kycKey = null; p.kycDebuffActive = false; p.kycDrainAcc = 0; p.hasKyc = true;
          const instantHeal = Math.min(40, p.maxHp - p.hp);
          p.hp = Math.min(p.maxHp, p.hp + 40);
          p.kycHoTActive = true;
          p.kycHoTTimer = 30.0;
          p.kycHoTCount = 0;
          addRipple(p.x, p.y, 112, "#34d399");
          spawnBurst(p.x, p.y, "#34d399", 20, 3.6);
          addFloat(p.x, p.y - 38, `🔑 已获 KYC · +${Math.round(instantHeal) || 40}血 · 敏感期20s`, "#34d399", true);
          addChronicle(`<strong>通过 KYC 认证（触发 20s 敏感期）：</strong>拾取翠色 KYC 钥匙，解除焦虑流失并解锁<strong>【本账号唯一 1 次命运申诉资格】</strong>；立刻回血 +${Math.round(instantHeal)} 并激活常驻缓回（<strong>+5血/30s</strong>），同时刚过 KYC 进入 20s 敏感期引来魔王紧盯！`, "ok");
          showToast("💚 KYC 认证完成 · 敏感期 20s", "已解锁申诉资格并回血 +40，之后每 30s 缓回 +5 血。");
          // 硬规则：获取 KYC 之后也算敏感期，魔王立刻紧盯加速 20s！
          triggerDarioAttention("刚完成 KYC 认证（敏感期）", 20.0);
          playSfx("heal");
        }
      }
      // KYC 钥匙激活后的常驻缓慢回血状态：每 30 秒恢复 +5 血
      if (p.kycHoTActive) {
        p.kycHoTTimer -= dt;
        if (p.kycHoTTimer <= 0) {
          p.kycHoTTimer += 30.0;
          p.kycHoTCount += 1;
          if (p.hp < p.maxHp) {
            const gain = Math.min(5, p.maxHp - p.hp);
            p.hp = Math.min(p.maxHp, p.hp + 5);
            addRipple(p.x, p.y, 64, "#34d399");
            addFloat(p.x, p.y - 32, `💚 KYC 缓回 +${Math.round(gain)}`, "#34d399", true);
            addChronicleAggregate("kyc_hot", (m) => {
              m.count = (m.count || 0) + 1;
              m.heal = (m.heal || 0) + Math.round(gain);
              return `<strong>KYC 缓慢回血（+5血/30s）：</strong>翠钥生机累计生效 ×${m.count}（共回血 +${m.heal}）。`;
            }, "ok");
            playSfx("heal");
          } else {
            addFloat(p.x, p.y - 32, "💚 KYC 缓回维持满血", "#6ee7b7", false);
          }
        }
      }

      // 6. 恶龙嘴部吐出普通龙息探测球（第一/二章由右上角骑龙炮台吐出；第三章由场上龙人 Dario 自行接管！）
      syncDarioStateChronicle();
      if (g.act !== 3 && !d.pausedForSacrifice) {
        const prof = getDarioFiringProfile();
        const mouthX = d.x - 42, mouthY = d.y + 18;
        d.lookAngle = prof.aimPlayer ? Math.atan2(p.y - mouthY, p.x - mouthX) : (Math.sin(g.t * 0.9) * 1.4 + Math.PI * 0.7);
        d.probeCd -= dt;
        if (d.probeCd <= 0 && g.probes.length < 8) {
          d.probeCd = prof.interval;
          d.dragonBiteAnim = 0.36; // 龙嘴张合吐息动效！
          const ang = prof.aimPlayer
            ? (Math.atan2(p.y - mouthY, p.x - mouthX) + (Math.random() - 0.5) * 0.16)
            : (Math.random() * Math.PI * 2);
          g.probes.push({
            x: mouthX, y: mouthY,
            vx: Math.cos(ang) * prof.speed, vy: Math.sin(ang) * prof.speed,
            r: 9.5, bounces: 0, maxBounces: 2, hasSplit: false, splitCd: 0.35,
          });
          spawnBurst(mouthX, mouthY, "#f43f5e", 5, 1.8);
        }
      }

      // 7. 探测球移动（碰壁第 2 次消失 + 撞小怪分裂提速限 1 次）
      const newSplits = [];
      for (let i = g.probes.length - 1; i >= 0; i--) {
        const pr = g.probes[i];
        pr.x += pr.vx * dt; pr.y += pr.vy * dt;
        if (pr.splitCd > 0) pr.splitCd -= dt;
        let bounced = false;
        if (pr.x < 18) { pr.x = 18; pr.vx = Math.abs(pr.vx); bounced = true; }
        else if (pr.x > cw - 18) { pr.x = cw - 18; pr.vx = -Math.abs(pr.vx); bounced = true; }
        if (pr.y < 64) { pr.y = 64; pr.vy = Math.abs(pr.vy); bounced = true; }
        else if (pr.y > ch - 18) { pr.y = ch - 18; pr.vy = -Math.abs(pr.vy); bounced = true; }
        if (bounced) {
          pr.bounces += 1;
          if (pr.bounces >= pr.maxBounces) {
            spawnBurst(pr.x, pr.y, "#f43f5e", 5, 1.4);
            g.probes.splice(i, 1);
            continue;
          }
        }
        if (!pr.hasSplit && pr.splitCd <= 0 && g.probes.length + newSplits.length < 10) {
          const hitMob = g.mobs.find((o) => Math.hypot(o.x - pr.x, o.y - pr.y) <= o.r + pr.r);
          if (hitMob) {
            const baseAng = Math.atan2(pr.vy, pr.vx);
            const boosted = Math.hypot(pr.vx, pr.vy) * 1.35;
            [-0.46, 0.46].forEach((off) => {
              newSplits.push({
                x: pr.x, y: pr.y,
                vx: Math.cos(baseAng + off) * boosted, vy: Math.sin(baseAng + off) * boosted,
                r: 7.5, bounces: 0, maxBounces: 2, hasSplit: true, splitCd: 99,
              });
            });
            addFloat(pr.x, pr.y - 16, "⚡ 撞怪加速分裂!", "#fb7185", false);
            playSfx("split");
            g.probes.splice(i, 1);
            continue;
          }
        }
        if (Math.hypot(pr.x - p.x, pr.y - p.y) <= pr.r + 15) {
          g.probes.splice(i, 1);
          resolveProbeHit(pr);
        }
      }
      g.probes.push(...newSplits);

      // 8. 慢速红色激光弹道移动与命中检测（精准传入 tower / mob 统计分类）
      for (let i = g.lasers.length - 1; i >= 0; i--) {
        const ls = g.lasers[i];
        ls.x += ls.vx * dt; ls.y += ls.vy * dt; ls.life -= dt;
        if (ls.life <= 0 || ls.x < -30 || ls.x > cw + 30 || ls.y < -30 || ls.y > ch + 30) {
          g.lasers.splice(i, 1); continue;
        }
        if (Math.hypot(ls.x - p.x, ls.y - p.y) <= ls.r + 14) {
          g.lasers.splice(i, 1);
          resolveMobOrTowerAttack(`${ls.label}激光`, ls.dmg, false, ls.statCat || "mob");
        }
      }

      // 9. 影怪（第一/二章通用：未清理完的影怪会保留到第二章继续骚扰，清完仍可 +1 甲！）
      g.mobs.forEach((mb) => {
        if (mb.hurtFlash > 0) mb.hurtFlash -= dt;
        if (mb.emergeTimer > 0) {
          mb.emergeTimer = Math.max(0, mb.emergeTimer - dt);
          mb.curRedR = 0;
          return; // 缓慢 5 秒现形中：完全不攻击、不展红圈、不碰伤玩家！
        }
        if (mb.touchCd > 0) mb.touchCd -= dt;
        if (mb.laserCd > 0) mb.laserCd -= dt;
        mb.moveCd -= dt;
        if (mb.moveCd <= 0) {
          mb.moveCd = 1.4 + Math.random();
          const a = Math.random() * Math.PI * 2;
          mb.vx = Math.cos(a) * 52; mb.vy = Math.sin(a) * 52;
        }
        mb.x = Math.max(70, Math.min(cw - 140, mb.x + mb.vx * dt));
        mb.y = Math.max(96, Math.min(ch - 135, mb.y + mb.vy * dt));

        mb.cycle = (mb.cycle + dt) % 4.8;
        if (mb.cycle >= 2.4) {
          const prog = (mb.cycle - 2.4) / 2.4;
          mb.curRedR = 12 + (mb.maxRedR - 12) * prog;
          if (mb.laserCd <= 0 && Math.hypot(p.x - mb.x, p.y - mb.y) <= mb.curRedR + 6) {
            mb.laserCd = 2.6;
            fireSlowLaser(mb.x, mb.y, mb.label, false);
          }
        } else {
          mb.curRedR = 0;
        }

        if (mb.touchCd <= 0 && Math.hypot(p.x - mb.x, p.y - mb.y) <= mb.r + 14) {
          mb.touchCd = 1.4;
          resolveMobOrTowerAttack(mb.label, 18, true, "mob");
        }
      });

      // 9b. 第一章专属：解锁塔后严格保持「1 座固定塔 + 3 只影怪」与固定信号塔更新
      if (g.act === 1) {
        if ((g.towersUnlocked || p.hasSword) && g.towers.length < 1 && g.towerQueue.length > 0) {
          ensureAtLeastOneTowerOnField();
        }
        if ((g.towersUnlocked || g.moreShardsSpawned) && getActiveEnemyCount() < MAX_ACTIVE_ENEMIES) {
          const needTower = g.towersUnlocked && g.towers.length < 1 && g.towerQueue.length > 0;
          const needMob = g.mobs.length < 3 && g.mobQueue.length > 0;
          if (needTower || needMob) {
            g.enemyRespawnCd -= dt;
            if (g.enemyRespawnCd <= 0) {
              g.enemyRespawnCd = 0.6;
              spawnOneNextEnemy();
            }
          }
        }

        g.towers.forEach((tw) => {
          if (tw.hurtFlash > 0) tw.hurtFlash -= dt;
          if (tw.emergeTimer > 0) {
            tw.emergeTimer = Math.max(0, tw.emergeTimer - dt);
            tw.curRedR = 0;
            return; // 缓慢 5 秒构筑现形中：完全不攻击！
          }
          if (tw.laserCd > 0) tw.laserCd -= dt;
          tw.cycle = (tw.cycle + dt) % 5.6;
          if (tw.cycle >= 2.8) {
            const prog = (tw.cycle - 2.8) / 2.8;
            tw.curRedR = 18 + (tw.maxRedR - 18) * prog;
            if (tw.laserCd <= 0 && Math.hypot(p.x - tw.x, p.y - tw.y) <= tw.curRedR + 6) {
              tw.laserCd = 2.6;
              fireSlowLaser(tw.x, tw.y, tw.label, true);
            }
          } else {
            tw.curRedR = 0;
          }
        });
      }

      // 10. 第二幕：路面禁区 + 围绕公主 4 条永生甩地触手（<= 4 只，死 1 补 1，新怪缓慢 5s 现形后攻击！）
      if (g.act === 2) {
        // 第二章第三节：主动嘲讽 -> 人龙粉紫爱心融合变身龙人实时演出（每段 2.8s）
        if (g.act2TauntCutscene) {
          const cs = g.act2TauntCutscene;
          cs.t += dt;
          const step = Math.min(3, Math.floor(cs.t / 2.8));
          if (step !== cs.step) {
            cs.step = step;
            const cur = cs.lines[step];
            if (cur) showFableBanner(cur.text, 2.8);
            if (step === 0) {
              p.tauntAnim = 0.55;
              playSfx("pickup");
            } else if (step === 1) {
              addRipple(g.dario.x - 16, g.dario.y, 110, "#ec4899");
              playSfx("split");
            } else if (step === 2) {
              g.shake = 8;
              addRipple(g.dario.x - 16, g.dario.y, 150, "#d946ef");
              playSfx("sacrifice");
            }
          }
          // 2.8s~8.4s 持续生成粉紫爱心融合粒子
          if (cs.t >= 2.8 && cs.t <= 8.4 && Math.random() < 0.35) {
            cs.hearts.push({
              x: g.dario.x - 16 + (Math.random() - 0.5) * 90,
              y: g.dario.y + 10 + (Math.random() - 0.5) * 65,
              vx: (Math.random() - 0.5) * 28,
              vy: -26 - Math.random() * 24,
              life: 1.1, maxLife: 1.1,
              icon: Math.random() < 0.65 ? "💖" : "💜",
            });
          }
          cs.hearts.forEach((h) => { h.x += h.vx * dt; h.y += h.vy * dt; h.life -= dt; });
          cs.hearts = cs.hearts.filter((h) => h.life > 0);
          // 7.4s 粉紫光茧炸裂 -> 正式变身龙人形态！
          if (!cs.transformed && cs.t >= 7.4) {
            cs.transformed = true;
            g.dario.isDragonLord = true;
            unlockCodex("dario_dragonlord");
            g.shake = 14;
            addRipple(g.dario.x - 16, g.dario.y, 210, "#e11d48");
            addRipple(g.dario.x - 16, g.dario.y, 165, "#ec4899");
            spawnBurst(g.dario.x - 16, g.dario.y, "#f472b6", 26, 4.6);
            spawnBurst(g.dario.x - 16, g.dario.y, "#e11d48", 28, 4.8);
            addFloat(g.dario.x - 16, g.dario.y - 68, "🔥 真爱合体 · 龙人 Dario 降临！", "#f472b6", true);
            playSfx("craft");
          }
          if (cs.t >= cs.dur) {
            g.act2TauntCutscene = null;
            startStageOutro("ch2_clear", () => openChapter2FinaleModal(640));
          }
        }
        if (p.hasClaude) {
          g.princessCheerTimer += dt;
          if (g.princessCheerTimer >= 5.2) {
            g.princessCheerTimer = 0;
            g.princessCheerIdx = (g.princessCheerIdx + 1) % PRINCESS_CHEER_LINES.length;
          }
        }
        if (g.stage === 0 || g.stage === 1 || g.stage === 3) {
          g.roadSpawnCd -= dt;
          if (g.roadSpawnCd <= 0 && g.roadHazards.length < 2) {
            g.roadSpawnCd = 3.2;
            const pick = ROAD_HAZARDS[Math.floor(Math.random() * ROAD_HAZARDS.length)];
            g.roadHazards.push({
              x: Math.max(90, Math.min(cw - 120, p.x + (Math.random() - 0.5) * 140)),
              y: Math.max(105, Math.min(ch - 135, p.y + (Math.random() - 0.5) * 110)),
              r: 56, t: 0, warnDur: 1.2, activeDur: 1.6, hit: false, label: pick.label,
            });
          }
          for (let i = g.roadHazards.length - 1; i >= 0; i--) {
            const rh = g.roadHazards[i];
            rh.t += dt;
            if (rh.t >= rh.warnDur && !rh.hit && Math.hypot(p.x - rh.x, p.y - rh.y) <= rh.r + 6) {
              rh.hit = true;
              d.rage = Math.min(100, d.rage + 28);
              resolveMobOrTowerAttack(rh.label, 38, false, "road");
            }
            if (rh.t >= rh.warnDur + rh.activeDur) g.roadHazards.splice(i, 1);
          }

          // 每种触手独立 60 秒复活冷却：每种在场唯一、全场触手最多 4 个、死后满 1 分钟才复活！
          if ((g.stage === 1 || g.stage === 3) && g.tentacleRespawnTimers) {
            ["t1", "t2", "t3", "t4"].forEach((defId) => {
              if (g.tentacleRespawnTimers[defId] > 0) {
                g.tentacleRespawnTimers[defId] = Math.max(0, g.tentacleRespawnTimers[defId] - dt);
                if (g.tentacleRespawnTimers[defId] <= 0 && g.tentacles.length < MAX_ACTIVE_ENEMIES && !g.tentacles.some((t) => t.defId === defId)) {
                  respawnSpecificTentacle(defId);
                }
              }
            });
          }

          g.tentacles.forEach((tc) => {
            tc.swayPhase += dt * 2.4;
            if (tc.emergeTimer > 0) {
              tc.emergeTimer = Math.max(0, tc.emergeTimer - dt);
              return; // 缓慢 5 秒现形中：完全不蓄力不抽击！
            }
            if (tc.hurtFlash > 0) tc.hurtFlash -= dt;

            if (tc.slamState === "idle") {
              if (tc.slamCd > 0) tc.slamCd = Math.max(0, tc.slamCd - dt);
              const dist = Math.hypot(p.x - tc.x, p.y - tc.y);
              if (tc.slamCd <= 0 && dist <= tc.attackR) {
                tc.slamState = "windup";
                tc.slamTimer = 0.65;
                const ang = Math.atan2(p.y - tc.y, p.x - tc.x);
                const reach = Math.min(96, Math.max(46, dist));
                tc.slamTargetX = tc.x + Math.cos(ang) * reach;
                tc.slamTargetY = tc.y + Math.sin(ang) * reach;
                tc.slamHitDone = false;
              }
            } else if (tc.slamState === "windup") {
              tc.slamTimer -= dt;
              if (tc.slamTimer <= 0) {
                tc.slamState = "slam";
                tc.slamTimer = 0.22;
                g.shake = Math.max(g.shake, 4);
                playSfx("slash");
              }
            } else if (tc.slamState === "slam") {
              tc.slamTimer -= dt;
              if (!tc.slamHitDone && tc.slamTimer <= 0.14) {
                tc.slamHitDone = true;
                const hitSeg = distPointToSeg(p.x, p.y, tc.x, tc.y, tc.slamTargetX, tc.slamTargetY) <= 24;
                const hitTip = Math.hypot(p.x - tc.slamTargetX, p.y - tc.slamTargetY) <= 34;
                if ((hitSeg || hitTip) && p.invuln <= 0) {
                  p.tentacleMarks += 1;
                  recordHitStat("tentacle", tc.isPay, `触手抽击「${tc.label}」`);
                  if (p.tentacleMarks >= 2) {
                    p.tentacleMarks = 0;
                    triggerExecutionTo1Hp(`高级触手「${tc.label}」双印记`);
                  } else {
                    resolveMobOrTowerAttack(`触手抽击「${tc.label}」`, 50, false, null, tc.isPay);
                  }
                }
              }
              if (tc.slamTimer <= 0) {
                tc.slamState = "recover";
                tc.slamTimer = 0.45;
              }
            } else if (tc.slamState === "recover") {
              tc.slamTimer -= dt;
              if (tc.slamTimer <= 0) {
                tc.slamState = "idle";
                tc.slamCd = tc.attackInterval;
              }
            }
          });
        } else if (g.stage === 2 && g.claudeFruit) {
          if (Math.hypot(p.x - g.claudeFruit.x, p.y - g.claudeFruit.y) <= 58) {
            g.claudeFruit.sacrificeProg += dt / 0.9;
            if (g.claudeFruit.sacrificeProg >= 1) completeBloodSacrifice();
          } else {
            g.claudeFruit.sacrificeProg = Math.max(0, g.claudeFruit.sacrificeProg - dt * 0.6);
          }
        }
      }

      // 10b. 第三章完整三节更新（开场龙人变身 -> 第一节群触狂潮 -> 第二节 30s 单触轮替+墓碑 -> 第三节 50 攻对 A -> 半血人形逃窜）
      if (g.act === 3 && g.act3.active) {
        const a3 = g.act3;
        if (a3.bossHurtFlash > 0) a3.bossHurtFlash = Math.max(0, a3.bossHurtFlash - dt);
        if (a3.degradeFx > 0) a3.degradeFx = Math.max(0, a3.degradeFx - dt);
        if (a3.bossStunTimer > 0) a3.bossStunTimer = Math.max(0, a3.bossStunTimer - dt);
        if (a3.facingLockCd > 0) a3.facingLockCd = Math.max(0, a3.facingLockCd - dt);
        if (a3.tauntBubbleTimer > 0) a3.tauntBubbleTimer = Math.max(0, a3.tauntBubbleTimer - dt);
        if (a3.fleeHitSlow > 0) a3.fleeHitSlow = Math.max(0, a3.fleeHitSlow - dt);
        if (a3.bossSlashes && a3.bossSlashes.length > 0) {
          a3.bossSlashes.forEach((bs) => { bs.t += dt; });
          a3.bossSlashes = a3.bossSlashes.filter((bs) => bs.t < bs.dur);
        }
        if (a3.fleeTrails && a3.fleeTrails.length > 0) {
          a3.fleeTrails.forEach((tr) => { tr.life -= dt; });
          a3.fleeTrails = a3.fleeTrails.filter((tr) => tr.life > 0);
        }
        if (a3.lifestealOrbs && a3.lifestealOrbs.length > 0) {
          a3.lifestealOrbs.forEach((ob) => { ob.t += dt; });
          a3.lifestealOrbs = a3.lifestealOrbs.filter((ob) => ob.t < ob.dur);
        }

        // 第三章全程保留低频雷区（与第二章同款地面红圈，但低频：7.2s 刷 1 个，场上最多 1 个！）
        if (a3.introAnim <= 0 && !a3.finaleFreeze) {
          a3.lowFreqRoadCd -= dt;
          if (a3.lowFreqRoadCd <= 0 && g.roadHazards.length < 1) {
            a3.lowFreqRoadCd = 7.2;
            const pick = ROAD_HAZARDS[Math.floor(Math.random() * ROAD_HAZARDS.length)];
            g.roadHazards.push({
              x: Math.max(95, Math.min(cw - 125, p.x + (Math.random() - 0.5) * 180)),
              y: Math.max(110, Math.min(ch - 135, p.y + (Math.random() - 0.5) * 130)),
              r: 54, t: 0, warnDur: 1.35, activeDur: 1.7, hit: false, label: pick.label,
            });
          }
          for (let i = g.roadHazards.length - 1; i >= 0; i--) {
            const rh = g.roadHazards[i];
            rh.t += dt;
            if (rh.t >= rh.warnDur && !rh.hit && Math.hypot(p.x - rh.x, p.y - rh.y) <= rh.r + 6) {
              rh.hit = true;
              resolveMobOrTowerAttack(rh.label, 38, false, "road");
            }
            if (rh.t >= rh.warnDur + rh.activeDur) g.roadHazards.splice(i, 1);
          }
        }

        // 阶段 0：龙人变身动画（2.6s 完成后自动亮血条并召唤第一节全部 4 条触手！）
        if (a3.introAnim > 0) {
          a3.introAnim = Math.max(0, a3.introAnim - dt);
          if (Math.random() < 0.35) {
            spawnBurst(a3.bossX, a3.bossY, Math.random() < 0.5 ? "#e11d48" : "#fbbf24", 2, 2.2);
          }
          if (a3.introAnim <= 0 && g.stage === 0) {
            enterAct3Stage1();
          }
        } else {
          // 403 封号墓碑苏醒与受击闪白
          a3.tombstones.forEach((tb) => {
            if (tb.emergeTimer > 0) tb.emergeTimer = Math.max(0, tb.emergeTimer - dt);
            if (tb.hurtFlash > 0) tb.hurtFlash = Math.max(0, tb.hurtFlash - dt);
          });

          // 触手统一 AI（第一节 4 条加速狂潮；第二节单条 30s 接替轮换，绝不同时出现两条！）
          if (g.stage === 2) {
            if (g.tentacles.length === 0) {
              if (a3.relayGapCd > 0) {
                a3.relayGapCd -= dt;
                if (a3.relayGapCd <= 0) spawnNextAct3RelayTentacle();
              } else if (a3.relayQueue.length > 0) {
                spawnNextAct3RelayTentacle();
              }
            } else {
              a3.relayTimer += dt;
              if (a3.relayTimer >= 30.0) {
                // 每条最长 30 秒，超时自动轮换接替下一条！
                const old = g.tentacles[0];
                g.tentacles = [];
                a3.relayDoneCount += 1;
                a3.relayTimer = 0;
                addFloat(old.x, old.y - 32, `⏳ ${old.label} 30s轮替消散`, "#94a3b8", false);
                if (a3.relayDoneCount >= a3.relayTotal) {
                  enterAct3Stage3();
                } else {
                  a3.relayGapCd = 1.0;
                }
              }
            }
          }

          g.tentacles.forEach((tc) => {
            tc.swayPhase += dt * 3.1;
            if (tc.emergeTimer > 0) {
              tc.emergeTimer = Math.max(0, tc.emergeTimer - dt);
              return;
            }
            if (tc.hurtFlash > 0) tc.hurtFlash -= dt;
            const wDur = tc.windupDur || 0.45;
            if (tc.slamState === "idle") {
              if (tc.slamCd > 0) tc.slamCd = Math.max(0, tc.slamCd - dt);
              const dist = Math.hypot(p.x - tc.x, p.y - tc.y);
              if (tc.slamCd <= 0 && dist <= tc.attackR) {
                tc.slamState = "windup";
                tc.slamTimer = wDur;
                const ang = Math.atan2(p.y - tc.y, p.x - tc.x);
                const reach = Math.min(106, Math.max(48, dist));
                tc.slamTargetX = tc.x + Math.cos(ang) * reach;
                tc.slamTargetY = tc.y + Math.sin(ang) * reach;
                tc.slamHitDone = false;
              }
            } else if (tc.slamState === "windup") {
              tc.slamTimer -= dt;
              if (tc.slamTimer <= 0) {
                tc.slamState = "slam";
                tc.slamTimer = 0.20;
                g.shake = Math.max(g.shake, 4);
                playSfx("slash");
              }
            } else if (tc.slamState === "slam") {
              tc.slamTimer -= dt;
              if (!tc.slamHitDone && tc.slamTimer <= 0.13) {
                tc.slamHitDone = true;
                const hitSeg = distPointToSeg(p.x, p.y, tc.x, tc.y, tc.slamTargetX, tc.slamTargetY) <= 24;
                const hitTip = Math.hypot(p.x - tc.slamTargetX, p.y - tc.slamTargetY) <= 34;
                if ((hitSeg || hitTip) && p.invuln <= 0) {
                  recordHitStat("tentacle", tc.isPay, `第三章触手「${tc.label}」`);
                  resolveMobOrTowerAttack(`狂暴触手「${tc.label}」`, 46, false, null, tc.isPay);
                }
              }
              if (tc.slamTimer <= 0) {
                tc.slamState = "recover";
                tc.slamTimer = 0.36;
              }
            } else if (tc.slamState === "recover") {
              tc.slamTimer -= dt;
              if (tc.slamTimer <= 0) {
                tc.slamState = "idle";
                tc.slamCd = tc.attackInterval;
              }
            }
          });

          // Boss AI 分阶段行为：
          if (a3.bossForm === "dragonlord") {
            if (g.stage === 1) {
              // 第一节：龙人右侧悬浮压阵，定期释放加速探测球
              a3.bossX += (cw * 0.80 - a3.bossX) * Math.min(1, dt * 3);
              a3.bossY += ((ch * 0.46 + Math.sin(g.t * 2.1) * 48) - a3.bossY) * Math.min(1, dt * 3);
              a3.bossFacing = p.x < a3.bossX ? -1 : 1;
              a3.bossAtkCd -= dt;
              if (a3.bossAtkCd <= 0 && g.probes.length < 6) {
                a3.bossAtkCd = 2.0;
                const ang = Math.atan2(p.y - a3.bossY, p.x - a3.bossX);
                g.probes.push({
                  x: a3.bossX - 24, y: a3.bossY,
                  vx: Math.cos(ang) * 165, vy: Math.sin(ang) * 165,
                  r: 9.5, bounces: 0, maxBounces: 2, hasSplit: false, splitCd: 0.4,
                });
                spawnBurst(a3.bossX - 24, a3.bossY, "#f43f5e", 6, 2.0);
              }
            } else if (g.stage === 2) {
              // 第二节：龙人召唤 403 封号墓碑护主 + 嘲讽期间持续挥动法杖发起雷区轰炸！
              a3.bossX += ((cw * 0.72 + Math.cos(g.t * 0.9) * 56) - a3.bossX) * Math.min(1, dt * 2.5);
              a3.bossY += ((ch * 0.48 + Math.sin(g.t * 1.4) * 76) - a3.bossY) * Math.min(1, dt * 2.5);
              a3.bossFacing = p.x < a3.bossX ? -1 : 1;
              if (a3.tombstones.length === 0) {
                a3.tombstoneCd -= dt;
                if (a3.tombstoneCd <= 0) {
                  a3.tombstoneCd = 8.0;
                  spawnAct3Tombstone();
                }
              } else {
                // 嘲讽护盾期间不再发呆：挥动法杖在玩家脚下及周边召唤预警雷区！
                a3.tauntMineCd = (a3.tauntMineCd != null ? a3.tauntMineCd : 1.6) - dt;
                if (a3.tauntMineCd <= 0 && g.roadHazards.length < 4) {
                  a3.tauntMineCd = 2.4;
                  const pickRoad = ROAD_HAZARDS[Math.floor(Math.random() * ROAD_HAZARDS.length)];
                  // 第 1 发精准预判玩家脚下，第 2 发封锁侧翼走位
                  const spots = [
                    { x: p.x + (p.velX || 0) * 0.25, y: p.y + (p.velY || 0) * 0.25, r: 54 },
                    { x: p.x + (Math.random() - 0.5) * 165, y: p.y + (Math.random() - 0.5) * 125, r: 50 },
                  ];
                  spots.forEach((sp, idx) => {
                    if (idx === 1 && g.roadHazards.length >= 3) return;
                    g.roadHazards.push({
                      x: Math.max(84, Math.min(cw - 84, sp.x)),
                      y: Math.max(106, Math.min(ch - 108, sp.y)),
                      r: sp.r, t: 0, warnDur: 1.15, activeDur: 1.45, hit: false,
                      label: `法杖雷区·${pickRoad.label}`,
                    });
                  });
                  addRipple(a3.bossX, a3.bossY - 10, 68, "#fb7185");
                  addFloat(a3.bossX, a3.bossY - 60, "🪄 嘲讽法杖 · 雷区轰炸！", "#fda4af", false);
                  playSfx("split");
                }
              }
            } else if (g.stage === 3) {
              // 第三节（200 血龙人渐进狂暴正面肉搏对 A，血量越低越快，直至 ≤100 血才崩解逃窜！）
              if (a3.bossStunTimer > 0) {
                a3.bossMeleeState = "idle";
              } else {
                // 动态狂暴阶梯（>220 常态 | ≤220 一阶狂暴 | ≤160 嗜血终极狂暴）
                const nextTier = a3.bossHp <= 160 ? 2 : (a3.bossHp <= 220 ? 1 : 0);
                if (nextTier > (a3.enrageTier || 0)) {
                  a3.enrageTier = nextTier;
                  g.shake = Math.max(g.shake, nextTier === 2 ? 12 : 8);
                  addRipple(a3.bossX, a3.bossY, nextTier === 2 ? 175 : 135, "#ef4444");
                  spawnBurst(a3.bossX, a3.bossY, "#ef4444", 22, 4.4);
                  const msg = nextTier === 2
                    ? "🔥 龙人 Dario 陷入【嗜血终极狂暴】！攻速与突进频率暴涨！"
                    : "⚡ 龙人 Dario 怒血沸腾，进入【狂暴肉搏】阶段！";
                  showFableBanner(msg, 3.6);
                  addFloat(a3.bossX, a3.bossY - 68, nextTier === 2 ? "🔥 嗜血狂暴!!" : "⚡ 狂暴加速!", "#ef4444", true);
                  addChronicle(`<strong>${nextTier === 2 ? "嗜血终极狂暴" : "龙人狂暴加速"}：</strong>龙人血量跌破 ${nextTier === 2 ? 160 : 220}，攻击频率与突进速度大幅飙升！`, "hurt", 3);
                  playSfx("sacrifice");
                }
                const enrageTier = a3.enrageTier || 0;
                const chaseSpd = enrageTier === 2 ? 222 : (enrageTier === 1 ? 204 : 186);
                const windupDur = enrageTier === 2 ? 0.38 : (enrageTier === 1 ? 0.46 : 0.54);
                const recoverDur = enrageTier === 2 ? 0.26 : (enrageTier === 1 ? 0.34 : 0.42);
                const nextAtkCd = enrageTier === 2 ? 0.56 : (enrageTier === 1 ? 0.78 : 1.05);

                if (a3.tombstones.length === 0) {
                  a3.tombstoneCd -= dt;
                  if (a3.tombstoneCd <= 0) {
                    a3.tombstoneCd = 13.5;
                    spawnAct3Tombstone();
                  }
                } else {
                  // 肉搏阶段召唤出墓碑时，同样配合法杖雷区施压！
                  a3.tauntMineCd = (a3.tauntMineCd != null ? a3.tauntMineCd : 1.8) - dt;
                  if (a3.tauntMineCd <= 0 && g.roadHazards.length < 3) {
                    a3.tauntMineCd = 2.6;
                    g.roadHazards.push({
                      x: Math.max(84, Math.min(cw - 84, p.x)),
                      y: Math.max(106, Math.min(ch - 108, p.y)),
                      r: 52, t: 0, warnDur: 1.1, activeDur: 1.4, hit: false,
                      label: "狂暴法杖雷区",
                    });
                    addFloat(a3.bossX, a3.bossY - 60, "🪄 法杖雷区!", "#fda4af", false);
                  }
                }
                const distP = Math.hypot(p.x - a3.bossX, p.y - a3.bossY);
                if (a3.bossMeleeState === "idle") {
                  if (a3.facingLockCd <= 0 && Math.abs(p.x - a3.bossX) > 18) {
                    a3.bossFacing = p.x < a3.bossX ? -1 : 1;
                    a3.facingLockCd = 0.16;
                  }
                  if (a3.bossAtkCd > 0) a3.bossAtkCd -= dt;
                  if (distP > 64) {
                    const ang = Math.atan2(p.y - a3.bossY, p.x - a3.bossX);
                    a3.bossX = Math.max(78, Math.min(cw - 78, a3.bossX + Math.cos(ang) * chaseSpd * dt));
                    a3.bossY = Math.max(98, Math.min(ch - 108, a3.bossY + Math.sin(ang) * chaseSpd * dt));
                  }
                  if (a3.bossAtkCd <= 0 && distP <= 225) {
                    a3.bossMeleeState = "windup";
                    a3.bossMeleeTimer = windupDur;
                    a3.bossDashStartX = a3.bossX;
                    a3.bossDashStartY = a3.bossY;
                    const ang = Math.atan2(p.y - a3.bossY, p.x - a3.bossX);
                    a3.bossMeleeType = distP > 110 ? "dash" : (a3.bossMeleeType === "dash" ? "slam" : "dash");
                    const lungeDist = a3.bossMeleeType === "dash" ? Math.min(185, Math.max(92, distP + 28)) : Math.min(64, distP * 0.62);
                    a3.bossMeleeTargetX = Math.max(76, Math.min(cw - 76, a3.bossX + Math.cos(ang) * lungeDist));
                    a3.bossMeleeTargetY = Math.max(96, Math.min(ch - 106, a3.bossY + Math.sin(ang) * lungeDist));
                    a3.bossMeleeHitDone = false;
                    addFloat(
                      a3.bossX,
                      a3.bossY - 58,
                      enrageTier >= 1
                        ? (a3.bossMeleeType === "dash" ? "🔥 狂暴龙爪突劈!" : "⚡ 狂暴震地砸击!")
                        : (a3.bossMeleeType === "dash" ? "🔥 龙爪突进重劈 (70伤·满甲净40)!" : "⚡ 龙威震地砸击 (70伤·满甲净40)!"),
                      enrageTier >= 2 ? "#ef4444" : "#fda4af",
                      true
                    );
                  }
                } else if (a3.bossMeleeState === "windup") {
                  a3.bossMeleeTimer -= dt;
                  if (a3.bossMeleeTimer <= 0) {
                    a3.bossMeleeState = "strike";
                    a3.bossMeleeTimer = 0.22;
                    g.shake = Math.max(g.shake, enrageTier >= 1 ? 11 : 9);
                    playSfx("slash");
                  }
                } else if (a3.bossMeleeState === "strike") {
                  a3.bossMeleeTimer -= dt;
                  const prog = Math.min(1, 1 - a3.bossMeleeTimer / 0.22);
                  const ease = 1 - Math.pow(1 - prog, 3);
                  a3.bossX = a3.bossDashStartX + (a3.bossMeleeTargetX - a3.bossDashStartX) * ease;
                  a3.bossY = a3.bossDashStartY + (a3.bossMeleeTargetY - a3.bossDashStartY) * ease;
                  if (!a3.bossMeleeHitDone && prog >= 0.45) {
                    a3.bossMeleeHitDone = true;
                    const slashAng = Math.atan2(a3.bossMeleeTargetY - a3.bossDashStartY, a3.bossMeleeTargetX - a3.bossDashStartX);
                    a3.bossSlashes.push({
                      x: a3.bossMeleeTargetX,
                      y: a3.bossMeleeTargetY,
                      angle: slashAng,
                      kind: a3.bossMeleeType,
                      t: 0,
                      dur: 0.34,
                    });
                    addRipple(a3.bossMeleeTargetX, a3.bossMeleeTargetY, a3.bossMeleeType === "slam" ? 96 : 78, "#f43f5e");
                    spawnBurst(a3.bossMeleeTargetX, a3.bossMeleeTargetY, "#f43f5e", 16, 3.6);
                    const dHit = Math.hypot(p.x - a3.bossMeleeTargetX, p.y - a3.bossMeleeTargetY);
                    const dBody = Math.hypot(p.x - a3.bossX, p.y - a3.bossY);
                    const hitR = a3.bossMeleeType === "slam" ? 84 : 72;
                    if ((dHit <= hitR || dBody <= 68) && p.invuln <= 0) {
                      const hpBeforeHit = p.hp;
                      resolveMobOrTowerAttack(
                        a3.bossMeleeType === "dash" ? "龙人突进重劈" : "龙人震地砸击",
                        70,
                        false,
                        "probe"
                      );
                      if (p.hp < hpBeforeHit && !g.over && !g.execCinematic && !p.appealPending) {
                        const drained = Math.min(10, Math.max(0, p.hp));
                        p.hp = Math.max(0, p.hp - drained);
                        const healGain = Math.min(20, a3.bossMaxHp - a3.bossHp);
                        a3.bossHp = Math.min(a3.bossMaxHp, a3.bossHp + 20);
                        for (let k = 0; k < 5; k++) {
                          a3.lifestealOrbs.push({
                            sx: p.x + (Math.random() - 0.5) * 16,
                            sy: p.y + (Math.random() - 0.5) * 16,
                            t: -k * 0.05,
                            dur: 0.45,
                          });
                        }
                        addFloat(p.x, p.y - 48, `🩸 -10 被龙人吸血!`, "#fda4af", true);
                        addFloat(a3.bossX, a3.bossY - 62, `🩸 嗜血回血 +${Math.round(healGain) || 20}!`, "#f43f5e", true);
                        addChronicle(`<strong>龙人肉搏吸血：</strong>龙人近战命中你并发动嗜血汲取，额外吸取 <strong>10 血</strong>、龙人回复 <strong>+20 血</strong>（当前 ${Math.ceil(a3.bossHp)}/${a3.bossMaxHp}）。`, "hurt", 3);
                        if (p.hp <= 0) {
                          triggerExecutionTo1Hp("龙人近战嗜血汲取");
                        } else {
                          checkLowHpKycTrigger();
                        }
                      }
                    }
                  }
                  if (a3.bossMeleeTimer <= 0) {
                    a3.bossMeleeState = "recover";
                    a3.bossMeleeTimer = recoverDur;
                  }
                } else if (a3.bossMeleeState === "recover") {
                  a3.bossMeleeTimer -= dt;
                  if (a3.bossMeleeTimer <= 0) {
                    a3.bossMeleeState = "idle";
                    a3.bossAtkCd = nextAtkCd;
                  }
                }
              }
            }
          } else {
            // 最后 100 血退化回人形 Dario：适配披风新移速(196)，以 188 px/s 绕场逃窜（需斜线切角拦截！）
            const wps = getAct3FleeWaypoints();
            if (a3.fleeTargetIdx < 0 || a3.fleeTargetIdx >= wps.length) {
              a3.fleeTargetIdx = pickBestFleeWaypoint(-1);
            }
            let target = wps[a3.fleeTargetIdx];
            const distToTarget = Math.hypot(target.x - a3.bossX, target.y - a3.bossY);
            const playerNearTarget = Math.hypot(target.x - p.x, target.y - p.y) < 155;
            const playerBlocking = distPointToSeg(p.x, p.y, a3.bossX, a3.bossY, target.x, target.y) < 82
              && Math.hypot(p.x - a3.bossX, p.y - a3.bossY) < distToTarget;
            if (distToTarget < 54 || playerNearTarget || playerBlocking) {
              a3.fleeTargetIdx = pickBestFleeWaypoint(a3.fleeTargetIdx);
              target = wps[a3.fleeTargetIdx];
            }
            if (a3.fleeBreathTimer > 0) {
              a3.fleeBreathTimer = Math.max(0, a3.fleeBreathTimer - dt);
            } else {
              a3.fleeBreathCd -= dt;
              if (a3.fleeBreathCd <= 0) {
                a3.fleeBreathCd = 3.6;
                a3.fleeBreathTimer = 0.42;
              }
            }
            const runAng = Math.atan2(target.y - a3.bossY, target.x - a3.bossX);
            let fleeSpd = 188;
            if (a3.fleeBreathTimer > 0) fleeSpd = 148;
            if (a3.fleeHitSlow > 0) fleeSpd = 126;
            a3.bossVx = Math.cos(runAng) * fleeSpd;
            a3.bossVy = Math.sin(runAng) * fleeSpd;
            a3.bossX = Math.max(64, Math.min(cw - 64, a3.bossX + a3.bossVx * dt));
            a3.bossY = Math.max(96, Math.min(ch - 102, a3.bossY + a3.bossVy * dt));
            // 朝向带迟滞阈值与 0.22s 防抖锁，彻底告别左右鬼畜闪烁！
            if (a3.facingLockCd <= 0 && Math.abs(a3.bossVx) > 24) {
              const wantFace = a3.bossVx > 0 ? 1 : -1;
              if (wantFace !== a3.bossFacing) {
                a3.bossFacing = wantFace;
                a3.facingLockCd = 0.22;
              }
            }
            // 奔跑金色残影
            a3.fleeTurnCd -= dt;
            if (a3.fleeTurnCd <= 0) {
              a3.fleeTurnCd = 0.09;
              a3.fleeTrails.push({ x: a3.bossX, y: a3.bossY, facing: a3.bossFacing, life: 0.28, maxLife: 0.28 });
            }
            // 逃跑中惊慌回身丢 1 颗自保小红球增加追击乐趣
            a3.fleeShotCd -= dt;
            if (a3.fleeShotCd <= 0 && g.probes.length < 3) {
              a3.fleeShotCd = 2.8;
              const backAng = Math.atan2(p.y - a3.bossY, p.x - a3.bossX);
              g.probes.push({
                x: a3.bossX, y: a3.bossY,
                vx: Math.cos(backAng) * 145, vy: Math.sin(backAng) * 145,
                r: 8.5, bounces: 0, maxBounces: 1, hasSplit: false, splitCd: 99,
              });
            }
          }
        }
      }

      // 11. 橘色圣剑自动斩击（只攻击已完全苏醒 emergeTimer <= 0 的目标；支持第三章触手、封号墓碑与 200 血 Boss！）
      if (hasAutoAttack() && p.slashCd <= 0) {
        const targets = [];
        g.towers.forEach((t) => { if (t.emergeTimer <= 0) targets.push({ x: t.x, y: t.y }); });
        g.mobs.forEach((m) => { if (m.emergeTimer <= 0) targets.push({ x: m.x, y: m.y }); });
        if (g.act === 2 || g.act === 3) {
          g.tentacles.forEach((tc) => { if (tc.emergeTimer <= 0) targets.push({ x: tc.x, y: tc.y }); });
        }
        if (g.act === 3 && g.act3.active && g.act3.introAnim <= 0 && !g.act3.finaleFreeze) {
          g.act3.tombstones.forEach((tb) => { if (tb.emergeTimer <= 0) targets.push({ x: tb.x, y: tb.y }); });
          targets.push({ x: g.act3.bossX, y: g.act3.bossY });
        }
        let nearest = null, bestD = 104;
        targets.forEach((t) => { const dd = Math.hypot(t.x - p.x, t.y - p.y); if (dd < bestD) { bestD = dd; nearest = t; } });
        if (nearest) triggerSwordSlash(Math.atan2(nearest.y - p.y, nearest.x - p.x));
      }

      g.slashes.forEach((s) => { s.t += dt; }); g.slashes = g.slashes.filter((s) => s.t < s.dur);
      if (g.hitSparks && g.hitSparks.length) {
        g.hitSparks.forEach((hs) => { hs.t += dt; });
        g.hitSparks = g.hitSparks.filter((hs) => hs.t < hs.dur);
      }
      g.particles.forEach((pt) => { pt.x += pt.vx * dt; pt.y += pt.vy * dt; pt.vx *= 0.94; pt.vy *= 0.94; pt.life -= dt; pt.alpha = Math.max(0, pt.life * 1.8); });
      g.particles = g.particles.filter((pt) => pt.life > 0);
      g.ripples.forEach((rp) => { rp.r += (rp.maxR - rp.r) * Math.min(1, dt * 10); rp.alpha -= dt * 2.2; });
      g.ripples = g.ripples.filter((rp) => rp.alpha > 0);
      g.floats.forEach((fl) => { fl.y -= dt * 34; fl.life -= dt; });
      g.floats = g.floats.filter((fl) => fl.life > 0);

      syncHud();
    }

    // =========================================================================
    // 8. 精致 2D 矢量形象渲染（1:1 对应两张已定稿形象设定图！）
    // =========================================================================
    function addRipple(x, y, maxR, color) { g.ripples.push({ x, y, r: 10, maxR, color, alpha: 0.95 }); }
    function spawnBurst(x, y, color, count, speed) {
      for (let i = 0; i < count; i++) {
        const a = (Math.PI * 2 * i) / count + (Math.random() - 0.5) * 0.4;
        const sp = speed * (0.45 + Math.random() * 0.85);
        g.particles.push({ x, y, vx: Math.cos(a) * sp * 60, vy: Math.sin(a) * sp * 60, r: 2 + Math.random() * 2.5, color, alpha: 1, life: 0.45 + Math.random() * 0.25 });
      }
    }
    function addFloat(x, y, text, color, big) {
      // 同区飘字防叠罗汉：限制同一位置附近最多同屏 3 条，超出则淘汰最旧的，杜绝 6~7 层糊脸！
      const nearby = g.floats.filter((f) => Math.abs(f.x - x) < 78);
      if (nearby.length >= 3) {
        const oldest = nearby[0];
        const idx = g.floats.indexOf(oldest);
        if (idx >= 0) g.floats.splice(idx, 1);
      }
      let adjY = y;
      let guard = 0;
      while (guard < 4 && g.floats.some((f) => Math.abs(f.x - x) < 78 && Math.abs(f.y - adjY) < 17)) {
        adjY -= 18;
        guard += 1;
      }
      g.floats.push({ x, y: adjY, text, color, big: !!big, life: 1.05, maxLife: 1.05 });
    }

    // 绘制精致「实体 Clash 盾 / 黑金 FD 加护盾」
    function drawEntityShieldGraphic(x, y, scale, isBlessed, tilt) {
      ctx.save();
      ctx.translate(x, y);
      if (tilt) ctx.rotate(tilt);
      ctx.scale(scale, scale);

      // 盾身外框（钛金属 / 黑金）
      ctx.beginPath();
      ctx.moveTo(0, -18);
      ctx.lineTo(14, -12);
      ctx.lineTo(13, 3);
      ctx.quadraticCurveTo(10, 14, 0, 19);
      ctx.quadraticCurveTo(-10, 14, -13, 3);
      ctx.lineTo(-14, -12);
      ctx.closePath();

      const grad = ctx.createLinearGradient(-14, -16, 14, 18);
      if (isBlessed) {
        grad.addColorStop(0, "#27272f");
        grad.addColorStop(0.5, "#181920");
        grad.addColorStop(1, "#33291b");
      } else {
        grad.addColorStop(0, "#475569");
        grad.addColorStop(0.5, "#1e293b");
        grad.addColorStop(1, "#334155");
      }
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.lineWidth = 2.4;
      ctx.strokeStyle = isBlessed ? "#fbbf24" : "#94a3b8";
      ctx.stroke();

      // 内三色棱镜核心（蓝 + 青 + 绿融合）
      ctx.beginPath();
      ctx.moveTo(0, -8); ctx.lineTo(7, -1); ctx.lineTo(0, 9); ctx.lineTo(-7, -1); ctx.closePath();
      ctx.fillStyle = isBlessed ? "#38bdf8" : "#34d399";
      ctx.fill();
      ctx.beginPath();
      ctx.moveTo(0, -8); ctx.lineTo(7, -1); ctx.lineTo(0, 1); ctx.closePath();
      ctx.fillStyle = "#3b93fa";
      ctx.fill();
      ctx.beginPath();
      ctx.moveTo(0, -8); ctx.lineTo(-7, -1); ctx.lineTo(0, 1); ctx.closePath();
      ctx.fillStyle = "#67e8f9";
      ctx.fill();

      ctx.restore();
    }

    // 超闪圣光柱 + 双层旋转星芒 + 闪烁星粒特效（专用于 FD 安全加护圣坛 & 🔑 KYC 钥匙！）
    function drawSuperShine(x, y, colPrimary, colAccent, baseR, phase, isDark) {
      ctx.save();
      ctx.translate(x, y);

      // 1) 垂直柔光圣柱（随时间脉动）
      const beamAlpha = (isDark ? 0.28 : 0.2) + Math.sin(phase * 1.4) * 0.1;
      const beamGrad = ctx.createLinearGradient(0, 24, 0, -92);
      beamGrad.addColorStop(0, colPrimary);
      beamGrad.addColorStop(0.55, colAccent);
      beamGrad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.save();
      ctx.globalAlpha = beamAlpha;
      ctx.fillStyle = beamGrad;
      ctx.beginPath();
      ctx.moveTo(-baseR * 0.72, 16);
      ctx.lineTo(-baseR * 0.36, -92);
      ctx.lineTo(baseR * 0.36, -92);
      ctx.lineTo(baseR * 0.72, 16);
      ctx.closePath();
      ctx.fill();
      ctx.restore();

      // 2) 中心强发光径向光晕
      const haloR = baseR * (1.42 + Math.sin(phase * 1.8) * 0.16);
      const rad = ctx.createRadialGradient(0, 0, 2, 0, 0, haloR);
      rad.addColorStop(0, "rgba(255,255,255,0.68)");
      rad.addColorStop(0.35, colAccent);
      rad.addColorStop(0.7, colPrimary);
      rad.addColorStop(1, "rgba(255,255,255,0)");
      ctx.save();
      ctx.globalAlpha = isDark ? 0.56 : 0.42;
      ctx.fillStyle = rad;
      ctx.beginPath();
      ctx.arc(0, 0, haloR, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      // 3) 扩散脉冲涟漪双环
      [0, 0.5].forEach((off) => {
        const u = ((phase * 0.36 + off) % 1);
        const rr = baseR * (0.75 + u * 1.05);
        ctx.save();
        ctx.globalAlpha = (1 - u) * 0.85;
        ctx.strokeStyle = u < 0.5 ? "#ffffff" : colAccent;
        ctx.lineWidth = 2.4 * (1 - u * 0.5);
        ctx.beginPath();
        ctx.arc(0, 0, rr, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      });

      // 4) 双层反向旋转 4 角十字星芒射线
      [
        { rot: phase * 0.55, len: baseR * 1.25, wid: 5.5, col: colAccent, a: 0.85 },
        { rot: -phase * 0.8 + Math.PI / 4, len: baseR * 0.92, wid: 3.6, col: "#ffffff", a: 0.92 },
      ].forEach((st) => {
        ctx.save();
        ctx.rotate(st.rot);
        ctx.globalAlpha = st.a;
        ctx.fillStyle = st.col;
        for (let i = 0; i < 4; i++) {
          ctx.rotate(Math.PI / 2);
          ctx.beginPath();
          ctx.moveTo(0, -st.len);
          ctx.quadraticCurveTo(st.wid, -st.wid, st.wid, 0);
          ctx.quadraticCurveTo(st.wid, st.wid, 0, st.len);
          ctx.quadraticCurveTo(-st.wid, st.wid, -st.wid, 0);
          ctx.quadraticCurveTo(-st.wid, -st.wid, 0, -st.len);
          ctx.fill();
        }
        ctx.restore();
      });

      // 5) 6 颗环绕升腾的四角闪亮星粒
      for (let i = 0; i < 6; i++) {
        const a = phase * 0.9 + (i * Math.PI * 2) / 6;
        const dist = baseR * (0.78 + (i % 2) * 0.32);
        const sx = Math.cos(a) * dist;
        const sy = Math.sin(a) * dist * 0.72 - ((phase * 14 + i * 11) % 24) + 6;
        const twinkle = 0.45 + Math.abs(Math.sin(phase * 3.2 + i * 1.7)) * 0.55;
        const sr = 3.2 + (i % 2) * 2.2;
        ctx.save();
        ctx.translate(sx, sy);
        ctx.globalAlpha = twinkle;
        ctx.fillStyle = i % 2 === 0 ? "#ffffff" : colAccent;
        ctx.beginPath();
        ctx.moveTo(0, -sr * 1.5); ctx.lineTo(sr * 0.35, -sr * 0.35);
        ctx.lineTo(sr * 1.5, 0); ctx.lineTo(sr * 0.35, sr * 0.35);
        ctx.lineTo(0, sr * 1.5); ctx.lineTo(-sr * 0.35, sr * 0.35);
        ctx.lineTo(-sr * 1.5, 0); ctx.lineTo(-sr * 0.35, -sr * 0.35);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      }

      ctx.restore();
    }

    // 绘制 5 秒缓慢现形蓄势进度环（新出现的塔、移动小怪、触手通用！）
    function drawEmergeRing(emergeTimer, emergeTotal, color, radius) {
      const prog = Math.max(0, Math.min(1, 1 - emergeTimer / Math.max(0.1, emergeTotal)));
      ctx.save();
      ctx.strokeStyle = "rgba(255,255,255,0.12)";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(0, 12, radius, 0, Math.PI * 2); ctx.stroke();
      ctx.strokeStyle = color || "#fbbf24";
      ctx.lineWidth = 2.4;
      ctx.beginPath(); ctx.arc(0, 12, radius, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * prog); ctx.stroke();
      ctx.restore();
    }

    // 绘制 3 座固定机器塔 / 信号塔（支持 5 秒缓慢现形淡入！）
    function drawMachineTower(tw, isDark) {
      ctx.save();
      ctx.translate(tw.x, tw.y);
      const emerging = tw.emergeTimer > 0;
      const eProg = emerging ? Math.max(0, 1 - tw.emergeTimer / tw.emergeTotal) : 1;

      if (!emerging && tw.curRedR > 0) {
        ctx.beginPath(); ctx.arc(0, 6, tw.curRedR, 0, Math.PI * 2);
        ctx.fillStyle = isDark ? "rgba(239, 68, 68, 0.065)" : "rgba(225, 29, 72, 0.045)";
        ctx.fill();
        ctx.strokeStyle = isDark ? "rgba(244, 63, 94, 0.36)" : "rgba(225, 29, 72, 0.34)";
        ctx.setLineDash([6, 5]); ctx.lineWidth = 1.2; ctx.stroke(); ctx.setLineDash([]);
      } else if (!emerging) {
        ctx.beginPath(); ctx.arc(0, 6, tw.maxRedR, 0, Math.PI * 2);
        ctx.strokeStyle = isDark ? "rgba(255,255,255,0.03)" : "rgba(15,23,42,0.045)";
        ctx.setLineDash([4, 7]); ctx.lineWidth = 1; ctx.stroke(); ctx.setLineDash([]);
      } else {
        drawEmergeRing(tw.emergeTimer, tw.emergeTotal, "#f43f5e", 26);
      }

      ctx.fillStyle = isDark ? "rgba(0,0,0,0.48)" : "rgba(15,23,42,0.16)";
      ctx.beginPath(); ctx.ellipse(0, 32, 26 * (0.5 + eProg * 0.5), 8 * (0.5 + eProg * 0.5), 0, 0, Math.PI * 2); ctx.fill();

      ctx.save();
      if (emerging) {
        ctx.globalAlpha = 0.16 + eProg * 0.84;
        const sc = 0.55 + eProg * 0.45;
        ctx.translate(0, (1 - eProg) * 18);
        ctx.scale(sc, sc);
      }
      const flash = tw.hurtFlash > 0;
      const spriteKey = tw.kind === "location" ? "tower_location" : (tw.kind === "ipv6" ? "tower_ipv6" : "tower_env");
      const drawn = drawSprite(spriteKey, 0, -6, 82, {
        flash,
        glowColor: tw.curRedR > 0 ? "rgba(244,63,94,0.28)" : "rgba(0,0,0,0.28)",
        glowBlur: tw.curRedR > 0 ? 8 : 5,
      });
      if (!drawn) {
        ctx.fillStyle = flash ? "#fb923c" : "#475569";
        ctx.fillRect(-14, -22, 28, 44);
      }
      ctx.restore();

      if (!emerging) {
        ctx.fillStyle = isDark ? "rgba(15,23,42,0.85)" : "rgba(15,23,42,0.18)";
        ctx.fillRect(-28, -54, 56, 5.5);
        ctx.fillStyle = "#f97316";
        ctx.fillRect(-28, -54, 56 * (tw.hp / tw.maxHp), 5.5);
      }
      ctx.fillStyle = emerging ? "#fda4af" : (isDark ? "#e2e8f0" : "#1e293b");
      ctx.font = "500 10.5px sans-serif"; ctx.textAlign = "center";
      ctx.fillText(emerging ? `${tw.label} · 苏醒 ${tw.emergeTimer.toFixed(1)}s` : `${tw.label} (${tw.hp})`, 0, 47);
      if (tw.tip && input.inside && Math.hypot(input.mouseX - tw.x, input.mouseY - tw.y) <= 58) {
        ctx.fillStyle = isDark ? "rgba(148,163,184,0.88)" : "rgba(71,85,105,0.9)";
        ctx.font = "400 9px sans-serif";
        ctx.fillText(tw.tip, 0, 60);
      }
      ctx.restore();
    }

    // 绘制 7 种移动小怪（支持 5 秒缓慢现形淡入，苏醒前不攻击！）
    function drawMobGraphic(mb, isDark) {
      ctx.save();
      ctx.translate(mb.x, mb.y);
      const emerging = mb.emergeTimer > 0;
      const eProg = emerging ? Math.max(0, 1 - mb.emergeTimer / mb.emergeTotal) : 1;

      if (!emerging && mb.curRedR > 0) {
        ctx.beginPath(); ctx.arc(0, 2, mb.curRedR, 0, Math.PI * 2);
        ctx.fillStyle = isDark ? "rgba(239, 68, 68, 0.055)" : "rgba(225, 29, 72, 0.04)";
        ctx.fill();
        ctx.strokeStyle = isDark ? "rgba(244, 63, 94, 0.32)" : "rgba(225, 29, 72, 0.3)";
        ctx.setLineDash([5, 4]); ctx.lineWidth = 1.1; ctx.stroke(); ctx.setLineDash([]);
      } else if (emerging) {
        drawEmergeRing(mb.emergeTimer, mb.emergeTotal, mb.color, 21);
      }

      ctx.fillStyle = isDark ? "rgba(0,0,0,0.42)" : "rgba(15,23,42,0.14)";
      ctx.beginPath(); ctx.ellipse(0, 23, 18 * (0.5 + eProg * 0.5), 6 * (0.5 + eProg * 0.5), 0, 0, Math.PI * 2); ctx.fill();

      ctx.save();
      if (emerging) {
        ctx.globalAlpha = 0.16 + eProg * 0.84;
        const sc = 0.52 + eProg * 0.48;
        ctx.translate(0, (1 - eProg) * 14);
        ctx.scale(sc, sc);
      }
      const fl = mb.hurtFlash > 0;
      const bob = emerging ? 0 : Math.sin(g.t * 7 + mb.x) * 2.5;
      const mobSpriteMap = {
        dns: "mob_dns",
        webrtc: "mob_webrtc",
        timezone: "mob_timezone",
        proxy_ext: "mob_proxy",
        boot: "mob_boot",
        ntp: "mob_ntp",
        geo: "mob_geo",
      };
      const drawn = drawSprite(mobSpriteMap[mb.kind] || "mob_webrtc", 0, bob - 2, 54, {
        flash: fl,
        flipX: mb.vx < -5,
        glowColor: mb.curRedR > 0 ? "rgba(244,63,94,0.32)" : "rgba(0,0,0,0.28)",
        glowBlur: mb.curRedR > 0 ? 9 : 5,
      });

      if (!drawn) {
        ctx.fillStyle = fl ? "#ffffff" : mb.color;
        ctx.beginPath(); ctx.arc(0, bob, 14, 0, Math.PI * 2); ctx.fill();
      }
      ctx.restore();

      if (!emerging) {
        ctx.fillStyle = isDark ? "rgba(15,23,42,0.85)" : "rgba(15,23,42,0.18)";
        ctx.fillRect(-18, -36, 36, 4.5);
        ctx.fillStyle = "#f97316";
        ctx.fillRect(-18, -36, 36 * (mb.hp / mb.maxHp), 4.5);
      }
      ctx.fillStyle = emerging ? mb.color : (isDark ? "#e2e8f0" : "#1e293b");
      ctx.font = "500 10px sans-serif"; ctx.textAlign = "center";
      ctx.fillText(emerging ? `${mb.label} · 苏醒 ${mb.emergeTimer.toFixed(1)}s` : mb.label, 0, 36);
      if (mb.tip && input.inside && Math.hypot(input.mouseX - mb.x, input.mouseY - mb.y) <= 48) {
        ctx.fillStyle = isDark ? "rgba(148,163,184,0.88)" : "rgba(71,85,105,0.9)";
        ctx.font = "400 9px sans-serif";
        ctx.fillText(mb.tip, 0, 48);
      }
      ctx.restore();
    }

    /**
     * 绘制一/二/三章「暗黑手绘独立风」俯视战场场景底图：
     * - 采用 cover 等比铺满，避免变形；
     * - 暗色模式：轻压暗 + 四周自然暗角，保留古石板/法阵/黑曜裂纹肌理的同时确保前景角色与弹幕高对比可读；
     * - 浅色模式：柔雾提亮低饱和古卷质感，绝不黑成一坨，也绝不退回调试网格线。
     */
    function drawArenaBackground(isDark) {
      const bgKey = g.act === 3 ? "bg_act3" : (g.act === 2 ? "bg_act2" : "bg_act1");
      const bgImg = SPRITES[bgKey];

      ctx.fillStyle = isDark ? "#0d1016" : "#e7ecf3";
      ctx.fillRect(0, 0, cw, ch);

      if (bgImg && bgImg.complete && bgImg.naturalWidth > 0) {
        const iw = bgImg.naturalWidth;
        const ih = bgImg.naturalHeight;
        const scale = Math.max(cw / iw, ch / ih);
        const dw = iw * scale;
        const dh = ih * scale;
        const dx = (cw - dw) * 0.5;
        const dy = (ch - dh) * 0.5;

        ctx.save();
        if (!isDark) {
          ctx.filter = g.act === 3 ? "brightness(1.36) saturate(0.75) contrast(0.90)" : "brightness(1.48) saturate(0.5) contrast(0.84)";
        } else {
          ctx.filter = g.act === 3 ? "brightness(1.04) contrast(1.06)" : "brightness(0.88) contrast(1.04)";
        }
        ctx.drawImage(bgImg, dx, dy, dw, dh);
        ctx.restore();

        // 第三章火山龙穴：四周外缘动态暖橙熔岩辉光呼吸（清晰通透、绝不暗黑糊团！）
        if (g.act === 3 && isDark) {
          const lavaPulse = 0.14 + Math.sin(g.t * 2.4) * 0.04;
          const lavaGrad = ctx.createRadialGradient(cw * 0.5, ch * 0.5, Math.min(cw, ch) * 0.36, cw * 0.5, ch * 0.5, Math.max(cw, ch) * 0.68);
          lavaGrad.addColorStop(0, "rgba(251, 146, 60, 0)");
          lavaGrad.addColorStop(0.72, `rgba(234, 88, 12, ${(lavaPulse * 0.45).toFixed(3)})`);
          lavaGrad.addColorStop(1, `rgba(249, 115, 22, ${lavaPulse.toFixed(3)})`);
          ctx.fillStyle = lavaGrad;
          ctx.fillRect(0, 0, cw, ch);
        }

        // 双主题融合雾层与柔和暗角，让战斗弹幕、血条与人物剪影始终一目了然
        const vig = ctx.createRadialGradient(cw * 0.5, ch * 0.5, Math.min(cw, ch) * 0.24, cw * 0.5, ch * 0.5, Math.max(cw, ch) * 0.72);
        if (isDark) {
          vig.addColorStop(0, g.act === 3 ? "rgba(10, 13, 20, 0.05)" : "rgba(10, 13, 20, 0.14)");
          vig.addColorStop(0.7, g.act === 3 ? "rgba(8, 10, 16, 0.14)" : "rgba(8, 10, 16, 0.26)");
          vig.addColorStop(1, g.act === 3 ? "rgba(18, 8, 6, 0.32)" : "rgba(5, 7, 12, 0.56)");
        } else {
          vig.addColorStop(0, "rgba(244, 247, 252, 0.62)");
          vig.addColorStop(0.75, "rgba(232, 238, 247, 0.52)");
          vig.addColorStop(1, "rgba(203, 213, 225, 0.58)");
        }
        ctx.fillStyle = vig;
        ctx.fillRect(0, 0, cw, ch);
      }

      // 克制的环境漂浮尘埃/余烬微粒（随章节氛围变化）
      const dustColor = g.act === 3
        ? (isDark ? "rgba(251, 146, 60, 0.28)" : "rgba(180, 83, 9, 0.16)")
        : (g.act === 2
          ? (isDark ? "rgba(192, 132, 252, 0.22)" : "rgba(126, 34, 206, 0.14)")
          : (isDark ? "rgba(148, 163, 184, 0.2)" : "rgba(71, 85, 105, 0.14)"));
      ctx.save();
      ctx.fillStyle = dustColor;
      for (let i = 0; i < 14; i++) {
        const seed = i * 97.31;
        const px = ((seed * 13.7 + g.t * (6 + (i % 4) * 3)) % (cw + 40)) - 20;
        const py = ((seed * 7.9 - g.t * (5 + (i % 3) * 2.5)) % (ch + 40) + ch + 40) % (ch + 40) - 20;
        const pr = 1.1 + (i % 3) * 0.55;
        ctx.beginPath();
        ctx.arc(px, py, pr, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
    }

    function render() {
      const isDark = theme === "dark";
      const p = g.player;

      ctx.save();
      if (g.shake > 0.2) ctx.translate((Math.random() - 0.5) * g.shake, (Math.random() - 0.5) * g.shake);

      // 1. 三章「暗黑手绘独立风」真实战场场景底图（彻底替代网格底板，双主题自适应压暗/柔化）
      drawArenaBackground(isDark);
      updateHeroWasdHint();

      // 2. 3 枚 Clash 碎片（采用透明底高清 PNG 精灵！）
      g.shardPickups.forEach((pk) => {
        const yOff = Math.sin(pk.bob) * 4;
        ctx.save(); ctx.translate(pk.x, pk.y + yOff);
        // 底部柔和光环
        ctx.beginPath(); ctx.arc(0, 0, 22 + Math.sin(pk.bob) * 2.5, 0, Math.PI * 2);
        ctx.fillStyle = isDark ? "rgba(59,147,250,0.09)" : "rgba(59,147,250,0.07)";
        ctx.fill();
        const drawn = drawSprite(`shard_${pk.key}`, 0, 0, 38, {
          glowColor: pk.color, glowBlur: isDark ? 14 : 6,
        });
        if (!drawn) {
          ctx.strokeStyle = pk.color; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(0, 0, 12, 0, Math.PI * 2); ctx.stroke();
        }
        ctx.fillStyle = isDark ? "#cbd5e1" : "#334155"; ctx.font = "500 10.5px sans-serif"; ctx.textAlign = "center";
        ctx.fillText(pk.label, 0, 30);
        ctx.restore();
      });

      // 3. 原地掉落的实体 Clash 网络盾 / 黑金加护盾（采用透明底 PNG 精灵！）
      if (g.droppedShield) {
        const ds = g.droppedShield;
        ctx.save();
        ctx.translate(ds.x, ds.y);
        const rr = 30 + Math.sin(ds.pulse) * 5;
        ctx.beginPath(); ctx.ellipse(0, 10, rr, rr * 0.45, 0, 0, Math.PI * 2);
        ctx.strokeStyle = ds.isBlessed ? "#fbbf24" : "#38bdf8";
        ctx.fillStyle = ds.isBlessed ? "rgba(245,158,11,0.16)" : "rgba(56,189,248,0.16)";
        ctx.lineWidth = 2; ctx.fill(); ctx.stroke();
        const drawn = drawSprite(ds.isBlessed ? "shield_fd_drop" : "clash_armor", 0, -2, ds.isBlessed ? 48 : 44, {
          glowColor: ds.isBlessed ? "#fbbf24" : "#38bdf8", glowBlur: 14,
        });
        if (!drawn) drawEntityShieldGraphic(0, -2, 0.95, ds.isBlessed, -0.35);
        ctx.fillStyle = ds.isBlessed ? "#fde68a" : "#7dd3fc";
        ctx.font = "500 10px sans-serif"; ctx.textAlign = "center";
        ctx.fillText(ds.isBlessed ? "FD 加护剑盾 · 已脱落" : "Clash 护甲 · 已脱落", 0, 36);
        ctx.restore();
      }

      // 4. 远处 FD 安全加护套装（无真人！简洁发光的盾+剑套装，克制柔和暖金光晕）
      if (g.shrine) {
        const s = g.shrine;
        const glowR = 34 + Math.sin(s.pulse * 1.4) * 3.5;
        ctx.save(); ctx.translate(s.x, s.y);
        // 克制柔和暖金呼吸光圈（不再浮夸炫目）
        const rad = ctx.createRadialGradient(0, 0, 6, 0, 0, glowR * 1.35);
        rad.addColorStop(0, "rgba(253, 224, 71, 0.28)");
        rad.addColorStop(0.6, "rgba(249, 115, 22, 0.12)");
        rad.addColorStop(1, "rgba(249, 115, 22, 0)");
        ctx.fillStyle = rad;
        ctx.beginPath(); ctx.arc(0, 0, glowR * 1.35, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = "rgba(251, 191, 36, 0.45)";
        ctx.lineWidth = 1.4;
        ctx.beginPath(); ctx.arc(0, 0, glowR, 0, Math.PI * 2); ctx.stroke();

        const drawn = drawSprite("fd_set_item", 0, Math.sin(s.pulse * 1.2) * 3, 56, {
          glowColor: "rgba(251, 191, 36, 0.55)", glowBlur: 12,
        });
        if (!drawn) {
          drawEntityShieldGraphic(-6, 0, 0.72, true, -0.12);
        }
        ctx.fillStyle = isDark ? "rgba(24, 18, 10, 0.85)" : "rgba(255, 247, 237, 0.94)";
        ctx.strokeStyle = "rgba(251, 191, 36, 0.7)"; ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.roundRect(-52, -50, 104, 19, 9.5); ctx.fill(); ctx.stroke();
        ctx.fillStyle = isDark ? "#fef08a" : "#b45309"; ctx.font = "500 10px sans-serif"; ctx.textAlign = "center";
        ctx.fillText("✨ FD 加护剑盾", 0, -37);
        ctx.restore();
      }

      // 5. 3 座固定机器塔 & 移动小怪
      g.towers.forEach((tw) => drawMachineTower(tw, isDark));
      g.mobs.forEach((mb) => drawMobGraphic(mb, isDark));

      // 6. 远处 🔑 KYC 钥匙（超闪翡翠圣光柱 + 双层旋转十字星芒 + 闪烁星粒！）
      if (g.kycKey) {
        const k = g.kycKey;
        const ky = k.y + Math.sin(k.bob) * 5;
        drawSuperShine(k.x, ky, "#10b981", "#a7f3d0", 36, k.bob * 0.85, isDark);
        ctx.save(); ctx.translate(k.x, ky);
        ctx.shadowColor = "#34d399"; ctx.shadowBlur = 20;
        ctx.fillStyle = isDark ? "rgba(6, 78, 59, 0.82)" : "rgba(236, 253, 245, 0.95)";
        ctx.strokeStyle = "#6ee7b7"; ctx.lineWidth = 2.4;
        ctx.beginPath(); ctx.arc(0, 0, 23, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
        ctx.shadowBlur = 0;
        ctx.font = "600 20px sans-serif"; ctx.textAlign = "center"; ctx.fillText("🔑", 0, 7);
        ctx.fillStyle = isDark ? "rgba(6, 40, 32, 0.9)" : "rgba(236, 253, 245, 0.96)";
        ctx.strokeStyle = "#34d399"; ctx.lineWidth = 1.4;
        ctx.beginPath(); ctx.roundRect(-44, 26, 88, 20, 10); ctx.fill(); ctx.stroke();
        ctx.fillStyle = isDark ? "#a7f3d0" : "#047857"; ctx.font = "500 10.5px sans-serif";
        ctx.fillText("🔑 KYC 钥匙", 0, 40);
        ctx.restore();
      }

      // 7. 第二幕路面红色探测区（降噪柔化版：淡红细虚线，38 伤可穿 30 甲）+ 4 条甩地触手 + Claude 公主
      g.roadHazards.forEach((rh) => {
        const active = rh.t >= rh.warnDur;
        ctx.save(); ctx.translate(rh.x, rh.y);
        ctx.beginPath(); ctx.arc(0, 0, rh.r, 0, Math.PI * 2);
        ctx.fillStyle = active ? "rgba(239,68,68,0.09)" : "rgba(245,158,11,0.05)"; ctx.fill();
        ctx.strokeStyle = active ? "rgba(244,63,94,0.48)" : "rgba(245,158,11,0.42)";
        ctx.setLineDash([5, 4]); ctx.lineWidth = 1.3; ctx.stroke(); ctx.setLineDash([]);
        ctx.fillStyle = isDark ? "#fecdd3" : "#be123c"; ctx.font = "500 10px sans-serif"; ctx.textAlign = "center";
        ctx.fillText(rh.label, 0, 4);
        ctx.restore();
      });
      if (g.act === 2 || g.act === 3) {
        const cf = g.act === 2 ? g.claudeFruit : null;

        // 7a. 第二/三章通用甩地触手怪（第二章 60s 独立复活；第三章第一节 4 条狂暴加速、第二节单条 30s 接替轮换！）
        g.tentacles.forEach((tc) => {
          const emerging = tc.emergeTimer > 0;
          const eProg = emerging ? Math.max(0, 1 - tc.emergeTimer / tc.emergeTotal) : 1;
          const wDur = tc.windupDur || 0.65;
          const rootX = tc.x, rootY = tc.y + 26;
          const dx = tc.slamTargetX - rootX;
          const dy = tc.slamTargetY - rootY;
          const strikeAng = Math.atan2(dy, dx);
          const strikeDist = Math.max(52, Math.hypot(dx, dy));
          // 精灵默认竖直向上（-PI/2），旋转至目标方向的角度差：
          let targetRot = strikeAng + Math.PI / 2;
          while (targetRot > Math.PI) targetRot -= Math.PI * 2;
          while (targetRot < -Math.PI) targetRot += Math.PI * 2;

          // 地面预警靶圈 & 拍地冲击波纹（不再额外画一条细小假触手！）
          if (!emerging && (tc.slamState === "windup" || tc.slamState === "slam" || tc.slamState === "recover")) {
            ctx.save();
            if (tc.slamState === "windup") {
              const u = Math.min(1, 1 - tc.slamTimer / wDur);
              ctx.strokeStyle = "rgba(244, 63, 94, 0.36)";
              ctx.fillStyle = "rgba(239, 68, 68, 0.07)";
              ctx.setLineDash([5, 4]); ctx.lineWidth = 1.2;
              ctx.beginPath(); ctx.ellipse(tc.slamTargetX, tc.slamTargetY, 22 + u * 12, (22 + u * 12) * 0.58, 0, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
              ctx.setLineDash([]);
            } else {
              const isSlam = tc.slamState === "slam";
              const slamP = isSlam ? Math.min(1, 1 - tc.slamTimer / 0.22) : 1;
              const recA = isSlam ? 1 : Math.max(0, tc.slamTimer / 0.45);
              if (slamP > 0.55) {
                const shockR = 16 + (1 - recA * 0.55) * 32;
                ctx.globalAlpha = recA * 0.82;
                ctx.strokeStyle = tc.color; ctx.lineWidth = 2.4;
                ctx.beginPath(); ctx.ellipse(tc.slamTargetX, tc.slamTargetY, shockR, shockR * 0.48, 0, 0, Math.PI * 2); ctx.stroke();
                ctx.strokeStyle = "rgba(244, 63, 94, 0.65)"; ctx.lineWidth = 1.4;
                ctx.beginPath(); ctx.ellipse(tc.slamTargetX, tc.slamTargetY, shockR * 0.62, shockR * 0.3, 0, 0, Math.PI * 2); ctx.stroke();
              }
            }
            ctx.restore();
          }

          ctx.save();
          ctx.translate(tc.x, tc.y);
          if (emerging) {
            drawEmergeRing(tc.emergeTimer, tc.emergeTotal, tc.color, 26);
          } else {
            ctx.beginPath(); ctx.arc(0, 8, tc.attackR, 0, Math.PI * 2);
            ctx.strokeStyle = isDark ? "rgba(244,63,94,0.14)" : "rgba(225,29,72,0.12)";
            ctx.setLineDash([5, 6]); ctx.lineWidth = 1; ctx.stroke(); ctx.setLineDash([]);
          }

          // 计算触手本体的旋转角度与拉伸倍率：蓄力高举后仰 -> 整根狠狠拍砸到目标点 -> 弹性回弹！
          let bodyRot = emerging ? 0 : Math.sin(tc.swayPhase) * 0.08;
          let bodyScaleX = 0.65 + eProg * 0.35;
          let bodyScaleY = 0.2 + eProg * 0.8;
          if (!emerging && tc.slamState === "windup") {
            const u = Math.min(1, 1 - tc.slamTimer / wDur);
            const easeU = 1 - Math.pow(1 - u, 2);
            const backSign = targetRot >= 0 ? -1 : 1;
            bodyRot = backSign * 0.42 * easeU;
            bodyScaleX = 1.0 - 0.1 * easeU;
            bodyScaleY = 1.0 + 0.22 * easeU;
          } else if (!emerging && tc.slamState === "slam") {
            const u = Math.min(1, 1 - tc.slamTimer / 0.22);
            const slamEase = 1 - Math.pow(1 - u, 3);
            const backSign = targetRot >= 0 ? -1 : 1;
            const startRot = backSign * 0.42;
            bodyRot = startRot + (targetRot - startRot) * slamEase;
            const stretchTarget = Math.min(1.72, Math.max(1.18, strikeDist / 66));
            bodyScaleX = 1.0 + 0.12 * slamEase;
            bodyScaleY = 1.22 + (stretchTarget - 1.22) * slamEase;
          } else if (!emerging && tc.slamState === "recover") {
            const u = Math.min(1, 1 - tc.slamTimer / 0.45);
            const recEase = 1 - Math.pow(1 - u, 2);
            const stretchTarget = Math.min(1.72, Math.max(1.18, strikeDist / 66));
            bodyRot = targetRot * (1 - recEase);
            bodyScaleX = 1.12 - 0.12 * recEase;
            bodyScaleY = stretchTarget - (stretchTarget - 1.0) * recEase;
          }

          ctx.save();
          if (emerging) ctx.globalAlpha = 0.16 + eProg * 0.84;
          ctx.translate(0, 26); // 以触手扎根点为轴心！
          ctx.rotate(bodyRot);
          ctx.scale(bodyScaleX, bodyScaleY);
          const drawn = drawSprite(tc.sprite, 0, -34, 80, {
            flash: tc.hurtFlash > 0,
            glowColor: tc.slamState === "windup" || tc.slamState === "slam" ? "#f43f5e" : tc.color,
            glowBlur: tc.slamState === "windup" || tc.slamState === "slam" ? 18 : (tc.isRevived ? 12 : 7),
          });
          if (!drawn) {
            ctx.fillStyle = tc.hurtFlash > 0 ? "#ffffff" : tc.color;
            ctx.beginPath(); ctx.ellipse(0, -28, 14, 30, 0, 0, Math.PI * 2); ctx.fill();
          }
          ctx.restore();

          if (!emerging) {
            ctx.fillStyle = isDark ? "rgba(15,23,42,0.85)" : "rgba(15,23,42,0.2)";
            ctx.fillRect(-24, -52, 48, 4.5);
            ctx.fillStyle = tc.isRevived ? "#f43f5e" : "#f97316";
            ctx.fillRect(-24, -52, 48 * Math.max(0, tc.hp / tc.maxHp), 4.5);
          }
          ctx.fillStyle = emerging ? "#fda4af" : (isDark ? "#f1f5f9" : "#1e293b");
          ctx.font = "500 10px sans-serif"; ctx.textAlign = "center";
          const relaySuffix = (g.act === 3 && g.stage === 2) ? ` · 轮替余${Math.max(0, Math.ceil(30 - g.act3.relayTimer))}s` : "";
          ctx.fillText(emerging ? `${tc.label} · 苏醒 ${tc.emergeTimer.toFixed(1)}s` : `${tc.label} (${tc.hp}/${tc.maxHp})${relaySuffix}`, 0, 40);
          if (tc.tip && input.inside && Math.hypot(input.mouseX - tc.x, input.mouseY - tc.y) <= 52) {
            ctx.fillStyle = isDark ? "rgba(148,163,184,0.88)" : "rgba(71,85,105,0.9)";
            ctx.font = "400 9px sans-serif";
            ctx.fillText(tc.tip, 0, 53);
          }
          ctx.restore();
        });

        // 7b. 中央 Claude · 橘色龙角宗教公主（仅第二章未获救前显示，获救后圣坛保持干净无图1残留字！）
        if (cf && !g.player.hasClaude) {
          ctx.save(); ctx.translate(cf.x, cf.y);
          if (g.stage === 2) {
            drawSuperShine(0, 0, "#ec4899", "#fde047", 44, g.t * 3.5, isDark);
            ctx.beginPath(); ctx.arc(0, 0, 58, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(236,72,153,0.12)"; ctx.fill();
            ctx.strokeStyle = "#f472b6"; ctx.lineWidth = 2; ctx.setLineDash([6, 4]); ctx.stroke(); ctx.setLineDash([]);
            if (cf.sacrificeProg > 0) {
              ctx.beginPath(); ctx.arc(0, 0, 62, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * cf.sacrificeProg);
              ctx.strokeStyle = "#ef4444"; ctx.lineWidth = 4.5; ctx.stroke();
            }
          } else {
            ctx.beginPath(); ctx.arc(0, 0, 44 + Math.sin(g.t * 3) * 3, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(251, 191, 36, 0.08)"; ctx.fill();
            ctx.strokeStyle = "rgba(251, 191, 36, 0.36)"; ctx.lineWidth = 1.4; ctx.stroke();
          }
          const bobP = Math.sin(g.t * 3.2) * 3;
          const okP = drawSprite("claude_princess", 0, bobP - 4, 88, {
            glowColor: "#fbbf24", glowBlur: 14,
          });
          if (!okP) {
            ctx.fillStyle = "#f59e0b"; ctx.beginPath(); ctx.arc(0, 0, cf.r, 0, Math.PI * 2); ctx.fill();
          }
          ctx.fillStyle = isDark ? "#fef08a" : "#b45309"; ctx.font = "600 10.5px sans-serif"; ctx.textAlign = "center";
          ctx.fillText(g.stage === 2 ? "🩸 靠近献祭营救 Claude 公主" : "👑 Claude · 橘色龙角公主", 0, 52);
          ctx.restore();
        }
      }

      // 7c. 第三章专属：403 封号墓碑（护主连线）与龙人/人形 Dario！
      if (g.act === 3 && g.act3.active) {
        drawAct3Tombstones(isDark);
      }

      // 7.5 地面甩打抽击暗影触角（高拱甩落拍击地面 + 地面赤红冲击弧！）
      g.whipTentacles.forEach((wt) => {
        ctx.save();
        // 地裂根部
        ctx.fillStyle = "rgba(15, 10, 18, 0.85)";
        ctx.strokeStyle = "rgba(244, 63, 94, 0.45)";
        ctx.lineWidth = 1.4;
        ctx.beginPath(); ctx.ellipse(wt.rootX, wt.rootY, 16, 6, 0, 0, Math.PI * 2); ctx.fill(); ctx.stroke();

        if (wt.t < wt.warnDur) {
          // 预警：淡红地面落点与高举弯曲预备触角
          const prog = wt.t / wt.warnDur;
          ctx.strokeStyle = "rgba(244, 63, 94, 0.32)";
          ctx.fillStyle = "rgba(239, 68, 68, 0.06)";
          ctx.setLineDash([5, 4]); ctx.lineWidth = 1.2;
          ctx.beginPath(); ctx.arc(wt.targetX, wt.targetY, 26 + prog * 8, 0, Math.PI * 2); ctx.fill(); ctx.stroke(); ctx.setLineDash([]);
          const liftY = wt.rootY - 42 - prog * 28;
          ctx.strokeStyle = "#450a0a"; ctx.lineWidth = 10; ctx.lineCap = "round";
          ctx.beginPath(); ctx.moveTo(wt.rootX, wt.rootY); ctx.quadraticCurveTo((wt.rootX + wt.targetX) / 2, liftY, wt.rootX + (wt.targetX - wt.rootX) * 0.25, liftY + 14); ctx.stroke();
          ctx.strokeStyle = "#e11d48"; ctx.lineWidth = 3;
          ctx.beginPath(); ctx.moveTo(wt.rootX, wt.rootY); ctx.quadraticCurveTo((wt.rootX + wt.targetX) / 2, liftY, wt.rootX + (wt.targetX - wt.rootX) * 0.25, liftY + 14); ctx.stroke();
        } else {
          // 猛甩拍击地面 + 地面赤红冲击波弧！
          const slamP = Math.min(1, (wt.t - wt.warnDur) / wt.slamDur);
          const fade = wt.t > wt.warnDur + wt.slamDur ? Math.max(0, 1 - (wt.t - wt.warnDur - wt.slamDur) / wt.lingerDur) : 1;
          ctx.globalAlpha = fade;
          const midX = (wt.rootX + wt.targetX) / 2;
          const midY = (wt.rootY + wt.targetY) / 2 - (1 - slamP) * 58 - 10;
          const tipX = wt.rootX + (wt.targetX - wt.rootX) * (0.35 + slamP * 0.65);
          const tipY = wt.rootY + (wt.targetY - wt.rootY) * (0.35 + slamP * 0.65) - (1 - slamP) * 32;
          // 粗暗红触角本体
          ctx.strokeStyle = "#3b0712"; ctx.lineWidth = 11; ctx.lineCap = "round";
          ctx.beginPath(); ctx.moveTo(wt.rootX, wt.rootY); ctx.quadraticCurveTo(midX, midY, tipX, tipY); ctx.stroke();
          ctx.strokeStyle = "#f43f5e"; ctx.lineWidth = 3.2;
          ctx.beginPath(); ctx.moveTo(wt.rootX, wt.rootY); ctx.quadraticCurveTo(midX, midY, tipX, tipY); ctx.stroke();
          // 落地赤红冲击波弧
          if (slamP > 0.7) {
            const shockR = 14 + (wt.t - wt.warnDur) * 44;
            ctx.strokeStyle = "rgba(244, 63, 94, 0.75)"; ctx.lineWidth = 2.4;
            ctx.beginPath(); ctx.ellipse(wt.targetX, wt.targetY, shockR, shockR * 0.48, 0, 0, Math.PI * 2); ctx.stroke();
          }
        }
        ctx.restore();
      });

      // 8. 慢速红色激光弹道（拉长发光束）
      g.lasers.forEach((ls) => {
        ctx.save();
        ctx.translate(ls.x, ls.y);
        ctx.rotate(ls.ang);
        ctx.shadowColor = "#ef4444"; ctx.shadowBlur = 12;
        ctx.strokeStyle = "#ef4444"; ctx.lineWidth = 5.5; ctx.lineCap = "round";
        ctx.beginPath(); ctx.moveTo(-ls.len, 0); ctx.lineTo(4, 0); ctx.stroke();
        ctx.strokeStyle = "#fff1f2"; ctx.lineWidth = 2.2;
        ctx.beginPath(); ctx.moveTo(-ls.len * 0.75, 0); ctx.lineTo(4, 0); ctx.stroke();
        ctx.restore();
      });

      // 8.5 青金召唤 / 重铸生命法阵特效（许愿出生 & 失败重铸生命共用！）
      if (g.spawnFx) {
        const fx = g.spawnFx;
        const u = fx.t / fx.dur;
        const alpha = u < 0.25 ? u / 0.25 : Math.max(0, 1 - (u - 0.25) / 0.75);
        ctx.save();
        ctx.translate(fx.x, fx.y + 18);
        ctx.globalAlpha = alpha;
        // 旋转青金几何双法阵
        ctx.save();
        ctx.scale(1, 0.44);
        ctx.rotate(fx.t * 2.2);
        const rr = 34 + u * 22;
        ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 2.6;
        ctx.beginPath(); ctx.arc(0, 0, rr, 0, Math.PI * 2); ctx.stroke();
        ctx.strokeStyle = "#fde047"; ctx.lineWidth = 1.6;
        ctx.beginPath();
        for (let i = 0; i < 6; i++) {
          const a = (i * Math.PI) / 3;
          const px = Math.cos(a) * rr * 0.85, py = Math.sin(a) * rr * 0.85;
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath(); ctx.stroke();
        ctx.restore();
        // 升腾青金柔光带
        const beamGrad = ctx.createLinearGradient(0, 4, 0, -110);
        beamGrad.addColorStop(0, "rgba(56, 189, 248, 0.55)");
        beamGrad.addColorStop(0.5, "rgba(253, 224, 71, 0.28)");
        beamGrad.addColorStop(1, "rgba(56, 189, 248, 0)");
        ctx.fillStyle = beamGrad;
        ctx.fillRect(-22, -110, 44, 114);
        ctx.restore();
      }

      g.ripples.forEach((rp) => {
        ctx.save(); ctx.globalAlpha = Math.max(0, rp.alpha);
        ctx.strokeStyle = rp.color; ctx.lineWidth = 2.2;
        ctx.beginPath(); ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2); ctx.stroke(); ctx.restore();
      });
      // 标准 2D 动作游戏「两头锐尖新月刀光」（彻底告别方截断扇块：起尾两端 100% 锐利收尖、中间饱满炽亮！）
      g.slashes.forEach((s) => {
        const u = Math.min(1, s.t / s.dur);
        const alpha = Math.pow(Math.max(0, 1 - u), 1.3);
        const dir = s.swingSign || 1;
        const span = s.weak ? 0.98 : 1.32;
        const leadProg = 1 - Math.pow(1 - Math.min(1, u * 1.5), 3);
        const tailProg = Math.pow(u, 1.32);
        const aLead = s.angle + (-span + 2.0 * span * leadProg) * dir;
        const aTail = s.angle + (-span + 1.65 * span * tailProg) * dir;
        const outerR = s.r * (0.74 + leadProg * 0.22);
        const maxThick = (s.weak ? 14 : 24) * (1 - u * 0.42);

        ctx.save();
        ctx.translate(s.x, s.y - 6);
        ctx.globalAlpha = alpha;

        // 用多采样点构造两头严格收为 0px 尖刺、中段圆润饱满的真·月牙刃弧！
        const steps = 16;
        const outerPts = [];
        const innerPts = [];
        for (let i = 0; i <= steps; i++) {
          const t = i / steps; // 0 = 尾尖, 1 = 锋尖
          const a = aTail + (aLead - aTail) * t;
          // 锋尖偏前（t ≈ 0.68 处最宽），起尾两端严格归零收尖！
          const env = Math.sin(Math.pow(t, 0.72) * Math.PI);
          const rOut = outerR + env * (s.weak ? 2.5 : 4.5);
          const rIn = Math.max(10, outerR - env * maxThick);
          outerPts.push([Math.cos(a) * rOut, Math.sin(a) * rOut]);
          innerPts.push([Math.cos(a) * rIn, Math.sin(a) * rIn]);
        }

        ctx.beginPath();
        ctx.moveTo(outerPts[0][0], outerPts[0][1]);
        for (let i = 1; i <= steps; i++) ctx.lineTo(outerPts[i][0], outerPts[i][1]);
        for (let i = steps - 1; i >= 0; i--) ctx.lineTo(innerPts[i][0], innerPts[i][1]);
        ctx.closePath();

        const slashGrad = ctx.createLinearGradient(
          outerPts[0][0], outerPts[0][1],
          outerPts[steps][0], outerPts[steps][1]
        );
        if (s.weak) {
          slashGrad.addColorStop(0, "rgba(203, 213, 225, 0.05)");
          slashGrad.addColorStop(0.55, "rgba(226, 232, 240, 0.58)");
          slashGrad.addColorStop(0.88, "rgba(248, 250, 252, 0.92)");
          slashGrad.addColorStop(1, "rgba(255, 255, 255, 0.98)");
        } else {
          slashGrad.addColorStop(0, "rgba(234, 88, 12, 0.04)");
          slashGrad.addColorStop(0.42, "rgba(249, 115, 22, 0.62)");
          slashGrad.addColorStop(0.78, "rgba(253, 224, 71, 0.92)");
          slashGrad.addColorStop(1, "rgba(255, 251, 235, 0.99)");
        }
        ctx.fillStyle = slashGrad;
        if (!s.weak) {
          ctx.shadowColor = "#f97316";
          ctx.shadowBlur = 14;
        }
        ctx.fill();

        // 锋刃最外缘 1 道极锐利亮白细弧（从 25% 拖尾延展至 100% 剑尖）
        ctx.lineCap = "round";
        ctx.strokeStyle = s.weak ? "rgba(255,255,255,0.9)" : "#fffbeb";
        ctx.lineWidth = (s.weak ? 2.0 : 3.0) * (1 - u * 0.45);
        ctx.beginPath();
        const startIdx = Math.floor(steps * 0.25);
        ctx.moveTo(outerPts[startIdx][0], outerPts[startIdx][1]);
        for (let i = startIdx + 1; i <= steps; i++) ctx.lineTo(outerPts[i][0], outerPts[i][1]);
        ctx.stroke();
        ctx.restore();
      });

      // 命中十字斩击高光（Hit Spark — 动作游戏拳拳到肉的视觉锚点）
      if (g.hitSparks && g.hitSparks.length) {
        g.hitSparks.forEach((hs) => {
          const u = hs.t / hs.dur;
          const a = Math.max(0, 1 - u * u);
          const sc = 0.65 + u * 0.65;
          ctx.save();
          ctx.translate(hs.x, hs.y);
          ctx.rotate(hs.angle);
          ctx.globalAlpha = a;
          ctx.fillStyle = "#ffffff";
          ctx.shadowColor = hs.color || "#fde047";
          ctx.shadowBlur = 12;
          const len = hs.r * sc;
          const wid = Math.max(1.5, 4.2 * (1 - u));
          // 主锐利菱形十字
          for (let k = 0; k < 2; k++) {
            ctx.beginPath();
            ctx.moveTo(-len, 0); ctx.lineTo(0, -wid); ctx.lineTo(len, 0); ctx.lineTo(0, wid);
            ctx.closePath();
            ctx.fill();
            ctx.rotate(Math.PI / 2);
          }
          ctx.restore();
        });
      }

      // 9. 魔王锁定细虚线（仅在吸引 Dario 注意期间以极淡细线提示正被盯紧！）& 主角 & Dario & 降噪探测球
      if (g.dario.aggro20Timer > 0 && !g.dario.pausedForSacrifice) {
        ctx.save();
        ctx.strokeStyle = isDark ? "rgba(244, 63, 94, 0.24)" : "rgba(225, 29, 72, 0.22)";
        ctx.lineWidth = 1.2;
        ctx.setLineDash([5, 7]);
        ctx.beginPath();
        ctx.moveTo(g.dario.x - 24, g.dario.y - 6);
        ctx.lineTo(p.x, p.y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.restore();
      }

      if (g.act === 3 && g.act3.finaleFreeze) {
        // 终局电影过场期间由电影导演函数接管全部演员站位与大幅挥杖动画，避免重影！
        drawAct3FinaleFreezeOverlay(isDark);
      } else {
        drawHero(isDark);
        if (g.act === 3 && g.act3.active) {
          drawAct3Boss(isDark);
        } else {
          drawDario(isDark);
        }
        if (g.execCinematic) drawExecution403Overlay(isDark);
      }

      g.probes.forEach((pr) => {
        ctx.save(); ctx.translate(pr.x, pr.y);
        ctx.fillStyle = pr.hasSplit
          ? (isDark ? "rgba(225, 29, 72, 0.78)" : "rgba(225, 29, 72, 0.82)")
          : (isDark ? "rgba(159, 18, 57, 0.82)" : "rgba(190, 18, 60, 0.82)");
        ctx.beginPath(); ctx.arc(0, 0, pr.r, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = isDark ? "rgba(253, 164, 175, 0.44)" : "rgba(255, 228, 230, 0.72)";
        ctx.lineWidth = 1.1; ctx.stroke();
        ctx.fillStyle = "rgba(255,255,255,0.86)"; ctx.font = "500 7.5px sans-serif"; ctx.textAlign = "center";
        ctx.fillText(pr.hasSplit ? "⚡" : `${2 - pr.bounces}`, 0, 2.7);
        ctx.restore();
      });

      g.particles.forEach((pt) => {
        ctx.save(); ctx.globalAlpha = pt.alpha; ctx.fillStyle = pt.color;
        ctx.beginPath(); ctx.arc(pt.x, pt.y, pt.r, 0, Math.PI * 2); ctx.fill(); ctx.restore();
      });
      g.floats.forEach((fl) => {
        ctx.save(); ctx.globalAlpha = Math.min(1, (fl.life / fl.maxLife) * 1.6);
        ctx.font = fl.big ? "600 12.5px sans-serif" : "500 11px sans-serif"; ctx.textAlign = "center";
        ctx.fillStyle = fl.color; ctx.fillText(fl.text, fl.x, fl.y); ctx.restore();
      });

      // 缓慢渐隐的沉浸式新账户 / 章节寓言浮幕（淡入 -> 清晰停留 -> 1.5s 缓慢如烟消散！）
      if (g.fableBanner) {
        const fb = g.fableBanner;
        let alpha = 1;
        if (fb.t < 0.55) alpha = fb.t / 0.55;
        else if (fb.t > fb.dur - 1.65) alpha = Math.max(0, (fb.dur - fb.t) / 1.65);
        const driftY = fb.t > fb.dur - 1.65 ? -((fb.t - (fb.dur - 1.65)) * 10) : 0;
        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.font = "500 13px sans-serif";
        const tw = ctx.measureText(fb.text).width;
        const bx = cw * 0.5 - tw / 2 - 20;
        const baseTop = (g.act === 3 && g.act3 && g.act3.active) ? 112 : 98;
        const by = baseTop + driftY;
        ctx.fillStyle = isDark ? "rgba(15, 18, 28, 0.82)" : "rgba(255, 255, 255, 0.9)";
        ctx.strokeStyle = isDark ? "rgba(251, 191, 36, 0.36)" : "rgba(217, 119, 6, 0.34)";
        ctx.lineWidth = 1.1;
        ctx.beginPath(); ctx.roundRect(bx, by, tw + 40, 32, 16); ctx.fill(); ctx.stroke();
        ctx.fillStyle = isDark ? "#fef3c7" : "#92400e";
        ctx.textAlign = "center";
        ctx.fillText(fb.text, cw * 0.5, by + 20.5);
        ctx.restore();
      }

      ctx.restore();
    }

    // 绘制获得公主后的「红色守护披风」（展开幅度克制自然垂坠、清晰越过盾缘可见 + 实时布料随风抖动效果！）
    function drawRedGuardianCape(facing, isMoving) {
      ctx.save();
      // 披风贴着骑士肩背向后下方垂出（facing=1 朝右时向左后方适度展开，刚好越过盾缘清晰可见）
      ctx.scale(facing, 1);
      const t = g.t;
      const amp = isMoving ? 5.2 : 2.8;
      const flutter1 = Math.sin(t * 14.5) * amp + Math.sin(t * 23) * (amp * 0.35);
      const flutter2 = Math.cos(t * 12.2 + 0.9) * (amp * 0.85);
      const flutter3 = Math.sin(t * 16.0 + 1.8) * (amp * 0.7);
      const trail = isMoving ? -9 : -3;

      // 披风暗红里衬（贴合 Q 版动态骨骼骑士肩背）
      ctx.beginPath();
      ctx.moveTo(-6, -2);
      ctx.quadraticCurveTo(-24 + trail * 0.6, 7 + flutter2 * 0.4, -30 + trail + flutter1 * 0.6, 21 + flutter3 * 0.5);
      ctx.quadraticCurveTo(-14 + trail * 0.3, 25 + flutter2 * 0.6, 10 + flutter3 * 0.3, 20);
      ctx.lineTo(5, -1);
      ctx.closePath();
      ctx.fillStyle = "#7f1d1d";
      ctx.fill();

      // 披风主面（炽绯红渐变 + 精致暗金镶边，克制自然垂坠）
      const capeGrad = ctx.createLinearGradient(-5, -4, -34 + trail, 22);
      capeGrad.addColorStop(0, "#b91c1c");
      capeGrad.addColorStop(0.5, "#dc2626");
      capeGrad.addColorStop(1, "#f43f5e");

      ctx.beginPath();
      ctx.moveTo(-5, -3);
      ctx.bezierCurveTo(
        -20 + trail * 0.5, -2 + flutter2 * 0.35,
        -31 + trail * 0.85 + flutter1 * 0.55, 8 + flutter3 * 0.45,
        -34 + trail + flutter1, 20 + flutter2 * 0.75
      );
      ctx.quadraticCurveTo(-25 + trail * 0.65 + flutter3 * 0.75, 25 + flutter1 * 0.55, -15 + trail * 0.35 + flutter2 * 0.55, 21 + flutter3 * 0.65);
      ctx.quadraticCurveTo(-6 + flutter1 * 0.35, 24 + flutter2 * 0.45, 7 + flutter3 * 0.3, 18);
      ctx.lineTo(4, -2);
      ctx.closePath();

      ctx.shadowColor = "rgba(239, 68, 68, 0.55)";
      ctx.shadowBlur = 10;
      ctx.fillStyle = capeGrad;
      ctx.fill();
      ctx.shadowBlur = 0;

      // 细腻金边描线（呼应公主宗教礼服的尊贵细节）
      ctx.lineWidth = 1.65;
      ctx.strokeStyle = "#fbbf24";
      ctx.stroke();

      // 披风上 2 颗微弱飘动金星点缀
      const spA = 0.5 + Math.abs(Math.sin(t * 4.5)) * 0.48;
      ctx.fillStyle = `rgba(253, 224, 71, ${spA.toFixed(2)})`;
      ctx.beginPath();
      ctx.arc(-33 + trail * 0.75 + flutter1 * 0.5, 13 + flutter2 * 0.4, 2.0, 0, Math.PI * 2);
      ctx.arc(-26 + trail * 0.5 + flutter3 * 0.4, 3 + flutter1 * 0.3, 1.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.restore();
    }

    /**
     * 2.2 头身 Q 版朴素小人 + 全标准 2D 动作游戏骨骼状态机（对标《元气骑士 / 失落城堡》工业标准）：
     * - 外观格式：2.2 头身 Q 版大头粗炭黑描边（2.2px #141824）+ 双层赛璐璐立体光影，彻底去除网游/页游华丽金甲：
     *   0 阶普通小人（灰连帽卫衣 + 精钢小匕首）→ 1 阶叠穿简朴冷蓝轻甲/轻盾 → 2 阶暖橙光刃剑 + 暗灰橙徽 FD 大盾 → 3 阶物理飘动深绯红布披风
     * - 标准移动：左右独立黑白板鞋双足椭圆弧线迈步（抬脚/落地踩实/后蹬）+ 躯干前倾与双频弹跳 + 物理 4 节点弹簧披风 + 自然眨眼
     * - 标准挥剑：独立持剑手 + 独立真匕首/光剑，360° 精准指向目标，正/反手两段交替连招（前摇蓄力 → 186° 高速甩臂扫剑 → 32ms 顿帧 → 弹性收势）
     * - 标准举盾：独立副手 + 实体盾牌，平时斜护胸前、挥剑侧收不穿模；格挡/右键/Shift 瞬间猛然前推 + 沉身稳下盘 + 方向弧形力场波纹
     */
    function drawHero(isDark) {
      if (!g.playerBorn) return; // 第一幕初始无角色，需在许愿池选中角色后降生！
      const p = g.player;
      const isBlessed = p.shieldState === "blessed";
      const isEntityShield = p.shieldState === "entity";
      const hasShield = isEntityShield || isBlessed;
      const isDroppedForm = p.shieldState === "dropped" && p.hadBlessedBeforeDrop;
      const canUseSword = p.hasSword && isBlessed;
      const hasAnyWeapon = !isDroppedForm; // 0/1 阶握精钢匕首，2/3 阶握 FD 暖橙光剑，三章掉剑盾后空手！
      const hasCape = !!p.hasClaude;       // 救出公主后始终身披低饱和深绯红物理披风（掉剑盾也保留）
      const flash = p.hurtFlash > 0;
      const barrierClarity = getOuterBarrierClarity();

      ctx.save();
      ctx.translate(p.x, p.y);
      if (p.stealthVisualTimer > 0) ctx.globalAlpha = 0.45;
      if (g.spawnFx) ctx.globalAlpha *= Math.min(1, g.spawnFx.t / 0.35);

      // 1) 最外层渐进防护光罩（随清小怪与信号塔越发清晰，满甲 30 呈现金蓝圆满结界）
      if (barrierClarity > 0.02) {
        ctx.save();
        const isMax = getPlayerArmor() >= 30;
        const br = 31 + barrierClarity * 3 + Math.sin(g.t * 3.6) * 1.6;
        const bGrad = ctx.createRadialGradient(0, 2, 14, 0, 2, br);
        bGrad.addColorStop(0, "rgba(56, 189, 248, 0)");
        bGrad.addColorStop(0.7, `rgba(56, 189, 248, ${(barrierClarity * 0.14).toFixed(3)})`);
        bGrad.addColorStop(1, isMax
          ? `rgba(251, 191, 36, ${(0.28 + barrierClarity * 0.16).toFixed(3)})`
          : `rgba(103, 232, 249, ${(barrierClarity * 0.24).toFixed(3)})`);
        ctx.fillStyle = bGrad;
        ctx.beginPath(); ctx.arc(0, 2, br, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = isMax
          ? `rgba(125, 211, 252, ${(0.42 + barrierClarity * 0.34).toFixed(3)})`
          : `rgba(103, 232, 249, ${(0.12 + barrierClarity * 0.48).toFixed(3)})`;
        ctx.lineWidth = 1.0 + barrierClarity * 1.1;
        ctx.beginPath(); ctx.arc(0, 2, br, 0, Math.PI * 2); ctx.stroke();
        if (barrierClarity >= 0.45) {
          ctx.rotate(g.t * (isMax ? 1.1 : 0.6));
          ctx.strokeStyle = isMax ? "rgba(253, 224, 71, 0.72)" : `rgba(186, 230, 253, ${(barrierClarity * 0.45).toFixed(2)})`;
          ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.arc(0, 2, br + 2, 0, 1.1); ctx.stroke();
          ctx.beginPath(); ctx.arc(0, 2, br + 2, Math.PI, Math.PI + 1.1); ctx.stroke();
        }
        ctx.restore();
      }

      // 2) KYC 缓慢回血翠绿微环
      if (p.kycHoTActive) {
        ctx.save();
        ctx.strokeStyle = "rgba(52, 211, 153, 0.36)";
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(0, 6, 26 + Math.sin(g.t * 4) * 2, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // 3) 右键嘲讽扩散波
      if (p.tauntAnim > 0) {
        const u = 1 - p.tauntAnim / 0.55;
        ctx.save();
        ctx.globalAlpha = 1 - u;
        ctx.strokeStyle = "#fb923c";
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        ctx.arc(0, 0, 20 + u * 54, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // 4) 橘色圣剑自动斩击范围圈（仅穿戴 FD 加护套装时生效）
      if (canUseSword) {
        ctx.save();
        ctx.strokeStyle = "rgba(249,115,22,0.18)";
        ctx.lineWidth = 1.1;
        ctx.setLineDash([6, 7]);
        ctx.rotate(g.t * 0.6);
        ctx.beginPath();
        ctx.arc(0, 4, 86, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // 5) 碎片阶段环绕微缩碎片 PNG 精灵
      if (p.shieldState === "shards") {
        SHARD_TYPES.forEach((s, idx) => {
          if (!p.shards[s.key]) return;
          const a = g.t * 2.2 + idx * 2.1;
          const sx = Math.cos(a) * 28, sy = Math.sin(a) * 20;
          const ok = drawSprite(`shard_${s.key}`, sx, sy, 17, { glowColor: s.color, glowBlur: 5 });
          if (!ok) {
            ctx.fillStyle = s.color;
            ctx.beginPath(); ctx.arc(sx, sy, 3.8, 0, Math.PI * 2); ctx.fill();
          }
        });
      }

      // =======================================================================
      // 方案 B · 全 4 阶手绘序列帧渲染器（2×4 纯净透明对齐网格，含跑步/挥剑/举盾/待机）
      // =======================================================================
      const flipHero = p.facing < 0;
      const ph = p.walkPhase;

      // 举盾前推格挡动作曲线（前 22% 极速顶盾 -> 后 78% 稳健回位）
      const blockProg = p.blockAnim > 0 ? Math.min(1, 1 - p.blockAnim / 0.44) : 0;
      let blockPush = 0;
      if (p.blockAnim > 0) {
        blockPush = blockProg < 0.22
          ? 1 - Math.pow(1 - blockProg / 0.22, 3)
          : Math.pow(1 - (blockProg - 0.22) / 0.78, 1.5);
      }

      // 受击后仰震退
      const hurtU = p.hurtAnim > 0 ? Math.sin((p.hurtAnim / 0.34) * Math.PI) : 0;
      const actOffX = (p.slashLungeX || 0) + (p.hurtRecoilX || 0) + p.facing * blockPush * 3.5;
      const actOffY = (p.slashLungeY || 0) + (p.hurtRecoilY || 0);

      // 根据当前装备阶段选择对应 2×4 序列帧精灵表
      let stageKey = "hero_b_stage0";
      if (isBlessed && hasCape) stageKey = "hero_b_stage3";
      else if (isBlessed) stageKey = "hero_b_stage2";
      else if (isEntityShield) stageKey = "hero_b_stage1";
      const sheet = SPRITES[stageKey];

      // 动作状态机映射 2×4 网格（行0: 4相跑步 Contact/Down/Passing/Flight；行1: 蓄力/斩出/收招放松/举盾或0~1阶戒备）
      // 仅 2~3 阶（FD 剑盾）持盾，0~1 阶无盾（Clash 只是轻甲）
      const hasPhysicalShield = isBlessed;
      let sr = 1, sc = hasPhysicalShield ? 2 : 3;
      let phaseBobY = 0, phaseSqX = 1, phaseSqY = 1, shScale = 1;
      if (p.slashAnim > 0) {
        const slashProg = Math.min(1, 1 - p.slashAnim / 0.28);
        sr = 1;
        sc = slashProg < 0.22 ? 0 : (slashProg < 0.62 ? 1 : 2);
        if (sc === 1) { phaseSqX = 1.03; phaseSqY = 0.98; }
      } else if (hasPhysicalShield && blockPush > 0.10) {
        sr = 1; sc = 3;
        phaseBobY = blockPush * 1.4;
        shScale = 1 + blockPush * 0.06;
      } else if (p.isMoving) {
        sr = 0;
        // 校准至舒适耐看的 ~10 FPS（告别 20FPS 电钻狂闪），并做稳头微补偿收敛上身垂直起伏！
        sc = ((Math.floor((ph / (Math.PI * 1.85)) * 4) % 4) + 4) % 4;
        if (sc === 1) { phaseBobY = -1.8; shScale = 1.04; }      // 反向微抬抵消原图 Down 帧过度下沉
        else if (sc === 2) { phaseBobY = 0.8; shScale = 0.96; }  // 反向微压收敛抬膝帧头顶上蹿
        else if (sc === 3) { phaseBobY = 0.0; shScale = 0.90; }  // 保留原图自然微腾空，不再二次放大
      } else {
        sr = 1;
        sc = hasPhysicalShield ? 2 : 3; // 2~3 阶持盾待机用放松站姿，0~1 阶无盾用警戒站姿
        const br = Math.sin(g.t * 2.6);
        phaseSqY = 1 + br * 0.007;
        phaseSqX = 1 - br * 0.004;
      }

      // 地面柔和椭圆投影（随腾空/缓冲/举盾动态缩放）
      ctx.fillStyle = isDark ? `rgba(0,0,0,${(0.44 * (0.72 + 0.28 * shScale)).toFixed(2)})` : `rgba(15,23,42,${(0.18 * (0.72 + 0.28 * shScale)).toFixed(2)})`;
      ctx.beginPath();
      ctx.ellipse(actOffX * 0.65, 25, 17.5 * shScale, 5.2 * shScale, 0, 0, Math.PI * 2);
      ctx.fill();

      // 主角手绘序列帧主绘制层
      ctx.save();
      ctx.translate(actOffX, actOffY + 25 + phaseBobY - hurtU * 2.5);
      ctx.scale(flipHero ? -1 : 1, 1);
      if (hurtU > 0.02) ctx.rotate(-hurtU * 0.16);
      ctx.scale(phaseSqX, phaseSqY);

      if (flash) {
        ctx.filter = "brightness(2.05) sepia(0.35) hue-rotate(-32deg) saturate(1.9)";
      } else if (isBlessed) {
        ctx.shadowColor = hasCape ? "rgba(225, 29, 72, 0.22)" : "rgba(249, 115, 22, 0.18)";
        ctx.shadowBlur = 7;
      } else if (isEntityShield) {
        ctx.shadowColor = "rgba(56, 189, 248, 0.20)";
        ctx.shadowBlur = 6;
      }

      // 特殊机制保底：若已获得绯红披风但当前处于掉甲状态(0/1阶)，背后绘制轻量暗红披风飘带保持机制连贯
      if (hasCape && !isBlessed) {
        ctx.save();
        const wind = p.isMoving ? -14 : -6;
        const wave = Math.sin(g.t * (p.isMoving ? 12 : 3.2)) * (p.isMoving ? 3.5 : 1.2);
        ctx.fillStyle = "#7b1f2e";
        ctx.strokeStyle = "#141824";
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.moveTo(-4, -36);
        ctx.quadraticCurveTo(wind - 6, -24 + wave, wind - 12, -12 + wave);
        ctx.lineTo(2, -16);
        ctx.closePath();
        ctx.fill(); ctx.stroke();
        ctx.restore();
      }

      const drawH = 74; // 与怪物/Boss/公主黄金比例匹配的实战体量
      if (sheet && sheet.complete && sheet.naturalWidth > 0) {
        const cw = sheet.naturalWidth / 4;
        const ch = sheet.naturalHeight / 2;
        const drawW = drawH * (cw / ch);
        const footPad = drawH * (18 / 256);
        ctx.drawImage(sheet, sc * cw, sr * ch, cw, ch, -drawW * 0.50, -drawH + footPad, drawW, drawH);
      }

      ctx.restore(); // 结束角色镜像与滤镜层

      // 6) 举盾格挡瞬间的方向性双层弧形防御力场波纹（世界坐标，精准朝向来袭威胁角！）
      if (hasShield && p.blockAnim > 0 && blockPush > 0.05) {
        const bAng = typeof p.blockAngle === "number" ? p.blockAngle : (p.facing > 0 ? 0 : Math.PI);
        ctx.save();
        ctx.translate(actOffX + Math.cos(bAng) * (18 + blockPush * 8), actOffY - 4 + Math.sin(bAng) * (12 + blockPush * 5));
        ctx.rotate(bAng);
        ctx.globalAlpha = Math.min(1, blockPush * 0.95);
        const bc = p.blockColor || "#60a5fa";
        const isGold = bc === "#fbbf24" || bc === "#fb923c";
        ctx.strokeStyle = bc;
        ctx.fillStyle = isGold ? "rgba(251, 191, 36, 0.20)" : "rgba(56, 189, 248, 0.22)";
        ctx.lineWidth = 2.8;
        ctx.shadowColor = bc;
        ctx.shadowBlur = 12;
        // 弧形冲击防御屏障
        const rShield = 22 + blockPush * 7;
        ctx.beginPath();
        ctx.arc(-6, 0, rShield, -1.05, 1.05);
        ctx.stroke();
        // 内层锐白防御光弧
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(-6, 0, rShield - 3, -0.78, 0.78);
        ctx.stroke();
        // 六角力场薄片填充
        ctx.beginPath();
        ctx.moveTo(4, -20); ctx.lineTo(14 + blockPush * 4, -9); ctx.lineTo(14 + blockPush * 4, 9); ctx.lineTo(4, 20); ctx.lineTo(1, 0);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      }

      ctx.restore(); // 结束角色全局定位
    }

    function drawDario(isDark) {
      const d = g.dario, prof = getDarioFiringProfile();
      const hoverY = Math.sin(g.t * 3.0) * 4;
      const biteU = d.dragonBiteAnim > 0 ? Math.sin((d.dragonBiteAnim / 0.36) * Math.PI) : 0;
      const in403 = !!g.execCinematic;
      const staffPulse = in403 ? Math.sin(g.execCinematic.t * 9) * 0.08 : 0;
      const lungX = -biteU * 7; // 龙吐球时恶龙头部微微前探张嘴！

      ctx.save(); ctx.translate(d.x - 16 + lungX, d.y + hoverY);

      ctx.fillStyle = isDark ? "rgba(0,0,0,0.48)" : "rgba(15,23,42,0.18)";
      ctx.beginPath(); ctx.ellipse(-lungX, 52 - hoverY, 44, 11, 0, 0, Math.PI * 2); ctx.fill();

      const isLord = !!d.isDragonLord;
      ctx.save();
      if (isLord) {
        // 献祭鲜血魔化后的人龙合一大魔王黑红龙炎气场
        const auraR = 62 + Math.sin(g.t * 5.2) * 5;
        const lGrad = ctx.createRadialGradient(0, 0, 12, 0, 0, auraR);
        lGrad.addColorStop(0, "rgba(225, 29, 72, 0.36)");
        lGrad.addColorStop(0.65, "rgba(127, 29, 29, 0.18)");
        lGrad.addColorStop(1, "rgba(127, 29, 29, 0)");
        ctx.fillStyle = lGrad;
        ctx.beginPath(); ctx.arc(0, -2, auraR, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = "rgba(244, 63, 94, 0.55)";
        ctx.lineWidth = 1.6;
        ctx.setLineDash([7, 5]);
        ctx.beginPath(); ctx.arc(0, -2, 54 + Math.sin(g.t * 4) * 2.5, 0, Math.PI * 2); ctx.stroke();
        ctx.setLineDash([]);
      }
      if (in403) ctx.rotate(-0.08 + staffPulse);
      else if (biteU > 0.05) ctx.rotate(-0.045 * biteU);
      // 第二章第三节人龙融合光茧特效（粉紫+绯红交织旋转 + 爱心飘飞）
      const cs = g.act2TauntCutscene;
      if (cs && cs.t >= 5.2 && !cs.transformed) {
        const fuseU = Math.min(1, (cs.t - 5.2) / 2.2);
        const cocoonR = 76 - fuseU * 26 + Math.sin(g.t * 18) * 4;
        const cGrad = ctx.createRadialGradient(0, 0, 8, 0, 0, cocoonR);
        cGrad.addColorStop(0, "rgba(255, 255, 255, 0.78)");
        cGrad.addColorStop(0.45, "rgba(236, 72, 153, 0.58)");
        cGrad.addColorStop(0.82, "rgba(192, 38, 211, 0.34)");
        cGrad.addColorStop(1, "rgba(225, 29, 72, 0)");
        ctx.fillStyle = cGrad;
        ctx.beginPath(); ctx.arc(0, -2, cocoonR, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = "rgba(244, 114, 182, 0.85)";
        ctx.lineWidth = 2.2;
        ctx.beginPath(); ctx.arc(0, -2, cocoonR * 0.82, g.t * 5, g.t * 5 + Math.PI * 1.4); ctx.stroke();
      }
      const drawn = drawSprite(isLord ? "dario_dragonlord" : "dario_dragon", 0, -2, isLord ? 142 : 128, {
        glowColor: in403 || isLord
          ? "rgba(244, 63, 94, 0.92)"
          : (d.aggro20Timer > 0 ? "rgba(225, 29, 72, 0.72)" : (d.pausedForSacrifice ? "rgba(236, 72, 153, 0.55)" : "rgba(185, 28, 28, 0.35)")),
        glowBlur: in403 || isLord ? 28 : (d.aggro20Timer > 0 ? 20 : 10),
      });
      if (cs && cs.hearts && cs.hearts.length > 0) {
        ctx.save();
        ctx.font = "16px sans-serif";
        ctx.textAlign = "center";
        cs.hearts.forEach((h) => {
          ctx.globalAlpha = Math.max(0, h.life / h.maxLife);
          ctx.fillText(h.icon, h.x - (d.x - 16 + lungX), h.y - (d.y + hoverY));
        });
        ctx.restore();
      }
      if (!drawn) {
        ctx.fillStyle = "#334155"; ctx.beginPath(); ctx.arc(0, 0, 22, 0, Math.PI * 2); ctx.fill();
      }

      // 下方恶龙嘴部动态吐球张合特效（龙嘴坐标位于恶龙左前下方 (-26, 18)）
      if (biteU > 0.04 && !in403) {
        ctx.save();
        ctx.translate(-27, 19);
        const jawOpen = 4.5 + biteU * 6.5;
        // 炽热龙口暗红吐息光晕
        const mGrad = ctx.createRadialGradient(0, 0, 1, 0, 0, 14 + biteU * 10);
        mGrad.addColorStop(0, "rgba(255, 241, 242, 0.95)");
        mGrad.addColorStop(0.45, "rgba(244, 63, 94, 0.78)");
        mGrad.addColorStop(1, "rgba(244, 63, 94, 0)");
        ctx.fillStyle = mGrad;
        ctx.beginPath(); ctx.arc(0, 0, 14 + biteU * 10, 0, Math.PI * 2); ctx.fill();
        // 龙嘴上下颚张合光弧
        ctx.strokeStyle = "#fda4af"; ctx.lineWidth = 1.8;
        ctx.beginPath(); ctx.moveTo(4, -2); ctx.quadraticCurveTo(-5, -jawOpen, -12, -jawOpen * 0.6); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(4, 2); ctx.quadraticCurveTo(-5, jawOpen, -12, jawOpen * 0.6); ctx.stroke();
        ctx.restore();
      }
      ctx.restore();

      // 魔王状态只在魔王自身头顶唯一显示（彻底杜绝与顶部/底部重复！）
      const badgeTxt = in403
        ? "⚡ 挥杖释放 HTTP 403"
        : (d.pausedForSacrifice
          ? "🌙 暂息吐息"
          : (d.aggro20Timer > 0 ? `👁️ 紧盯加速 ${d.aggro20Timer.toFixed(1)}s` : prof.label));
      const isAggro = (d.aggro20Timer > 0 && !d.pausedForSacrifice) || in403;
      const bw = Math.max(82, badgeTxt.length * 8.2 + 16);
      ctx.fillStyle = isAggro ? "rgba(159, 18, 57, 0.92)" : (isDark ? "rgba(24, 27, 38, 0.85)" : "rgba(255, 255, 255, 0.9)");
      ctx.strokeStyle = isAggro ? "#fda4af" : (isDark ? "rgba(255,255,255,0.14)" : "rgba(15,23,42,0.14)");
      ctx.lineWidth = 1.1;
      ctx.beginPath(); ctx.roundRect(-bw / 2 - lungX, -78, bw, 18, 9); ctx.fill(); ctx.stroke();
      ctx.fillStyle = isAggro ? "#fff1f2" : (isDark ? "#cbd5e1" : "#334155");
      ctx.font = "500 9.5px sans-serif"; ctx.textAlign = "center";
      ctx.fillText(badgeTxt, -lungX, -65.5);

      // 脚下：魔王称号（魔化后变为人龙合一大魔王） + 探测球伤害数据
      ctx.fillStyle = d.isDragonLord ? "#fda4af" : (isDark ? "#cbd5e1" : "#334155");
      ctx.font = "500 10.5px sans-serif"; ctx.textAlign = "center";
      ctx.fillText(d.isDragonLord ? "🔥 人龙合一大魔王 Dario" : "魔王 Dario", -lungX, 74 - hoverY);

      const armor = getPlayerArmor();
      const netNorm = Math.max(0, 30 - armor);
      const dmgTxt = armor >= 30
        ? `龙息探测球 30伤(不破甲) · 分裂 36伤`
        : `龙息探测球 30伤(净${netNorm}) · 分裂 36伤`;
      ctx.fillStyle = isDark ? "rgba(24, 27, 38, 0.78)" : "rgba(255, 255, 255, 0.86)";
      ctx.strokeStyle = isDark ? "rgba(244, 63, 94, 0.25)" : "rgba(190, 18, 60, 0.2)";
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.roundRect(-78 - lungX, 80 - hoverY, 156, 16, 6); ctx.fill(); ctx.stroke();
      ctx.fillStyle = netNorm === 0 ? (isDark ? "#67e8f9" : "#0369a1") : (isDark ? "#fda4af" : "#be123c");
      ctx.font = "500 9px sans-serif";
      ctx.fillText(dmgTxt, -lungX, 91.2 - hoverY);
      ctx.restore();
    }

    /**
     * 403 慢动作处决演出叠加层（3.8s，不可躲避）：
     * 0.0~1.25s 挥动魔法杖蓄力 403 法阵 + 锁定线 -> 1.25~2.9s 慢动作猩红黑金 HTTP 403 激光贯胸 -> 2.9~3.8s 余波定格
     */
    function drawExecution403Overlay(isDark) {
      const c = g.execCinematic;
      if (!c) return;
      const p = g.player, d = g.dario;
      const hoverY = Math.sin(g.t * 3.0) * 4;
      const inAct3Boss = g.act === 3 && g.act3 && g.act3.active;
      const staffX = inAct3Boss ? (g.act3.bossX + (g.act3.bossFacing >= 0 ? 18 : -18)) : (d.x - 32);
      const staffY = inAct3Boss ? (g.act3.bossY - 22) : (d.y + hoverY - 26);
      const px = p.x, py = p.y - 2;

      ctx.save();
      // 1. 电影暗红压暗暗角，凸显 403 判决慢动作仪式感
      const vigAlpha = Math.min(0.56, (c.t / 0.6) * 0.56);
      const vig = ctx.createRadialGradient(px, py, 60, cw * 0.5, ch * 0.5, Math.max(cw, ch) * 0.78);
      vig.addColorStop(0, "rgba(15, 6, 12, 0.12)");
      vig.addColorStop(1, `rgba(28, 4, 12, ${vigAlpha.toFixed(3)})`);
      ctx.fillStyle = vig;
      ctx.fillRect(0, 0, cw, ch);

      // 2. 骑士脚下不可逃脱猩红锁环 + LOCKED 标注
      const lockRot = c.t * 1.4;
      ctx.save();
      ctx.translate(px, py + 12);
      ctx.scale(1, 0.48);
      ctx.rotate(lockRot);
      ctx.strokeStyle = "rgba(244, 63, 94, 0.85)";
      ctx.lineWidth = 2.4;
      ctx.setLineDash([8, 5]);
      ctx.beginPath(); ctx.arc(0, 0, 34, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
      ctx.strokeStyle = "rgba(253, 224, 71, 0.65)";
      ctx.lineWidth = 1.4;
      ctx.beginPath(); ctx.arc(0, 0, 24, 0, Math.PI * 2); ctx.stroke();
      ctx.restore();
      ctx.fillStyle = "#fda4af";
      ctx.font = "600 9.5px sans-serif"; ctx.textAlign = "center";
      ctx.fillText("🔒 403 锁定 · 不可躲避", px, py + 44);

      // 3. 魔王魔杖杖尖猩红 403 旋转蓄力魔法阵
      const chargeU = Math.min(1, c.t / 1.25);
      const fadeOut = c.t > 2.9 ? Math.max(0, 1 - (c.t - 2.9) / 0.9) : 1;
      ctx.save();
      ctx.translate(staffX, staffY);
      ctx.globalAlpha = fadeOut;
      const orbR = 14 + chargeU * 18 + Math.sin(c.t * 14) * 2.5;
      const sGrad = ctx.createRadialGradient(0, 0, 2, 0, 0, orbR * 1.8);
      sGrad.addColorStop(0, "rgba(255, 255, 255, 0.96)");
      sGrad.addColorStop(0.35, "rgba(244, 63, 94, 0.88)");
      sGrad.addColorStop(1, "rgba(244, 63, 94, 0)");
      ctx.fillStyle = sGrad;
      ctx.beginPath(); ctx.arc(0, 0, orbR * 1.8, 0, Math.PI * 2); ctx.fill();
      ctx.save();
      ctx.rotate(-c.t * 2.4);
      ctx.strokeStyle = "#fde047"; ctx.lineWidth = 1.6;
      ctx.setLineDash([5, 4]);
      ctx.beginPath(); ctx.arc(0, 0, orbR, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
      ctx.restore();
      ctx.fillStyle = "#fff1f2";
      ctx.font = "700 11px sans-serif"; ctx.textAlign = "center";
      ctx.fillText("403", 0, 4);
      ctx.restore();

      // 4. 瞄准细线（0~1.25s） -> 慢动作粗壮 HTTP 403 处决激光贯穿（1.25~3.2s）
      if (c.t < 1.25) {
        ctx.save();
        ctx.strokeStyle = `rgba(244, 63, 94, ${(0.25 + chargeU * 0.65).toFixed(2)})`;
        ctx.lineWidth = 1.2 + chargeU * 1.6;
        ctx.setLineDash([6, 5]);
        ctx.beginPath(); ctx.moveTo(staffX, staffY); ctx.lineTo(px, py); ctx.stroke();
        ctx.setLineDash([]);
        ctx.restore();
      } else {
        const beamProg = Math.min(1, (c.t - 1.25) / 0.8); // 0.8s 慢动作推进贯穿，肉眼看清激光飞向自己！
        const beamFade = c.t > 2.75 ? Math.max(0, 1 - (c.t - 2.75) / 0.95) : 1;
        const curX = staffX + (px - staffX) * beamProg;
        const curY = staffY + (py - staffY) * beamProg;
        const pulseW = 14 + Math.sin(c.t * 22) * 3;

        ctx.save();
        ctx.globalAlpha = beamFade;
        ctx.lineCap = "round";
        // 外层深红光辉
        ctx.shadowColor = "#e11d48"; ctx.shadowBlur = 24;
        ctx.strokeStyle = "rgba(225, 29, 72, 0.72)"; ctx.lineWidth = pulseW * 1.75;
        ctx.beginPath(); ctx.moveTo(staffX, staffY); ctx.lineTo(curX, curY); ctx.stroke();
        // 中层亮猩红光柱
        ctx.strokeStyle = "#f43f5e"; ctx.lineWidth = pulseW;
        ctx.beginPath(); ctx.moveTo(staffX, staffY); ctx.lineTo(curX, curY); ctx.stroke();
        // 核心炽白金芯
        ctx.strokeStyle = "#fff1f2"; ctx.lineWidth = Math.max(3, pulseW * 0.34);
        ctx.beginPath(); ctx.moveTo(staffX, staffY); ctx.lineTo(curX, curY); ctx.stroke();
        ctx.shadowBlur = 0;

        // 激光束沿途飘浮慢动作 "403" 符文！
        for (let k = 1; k <= 3; k++) {
          const frac = ((k * 0.28 + (c.t - 1.25) * 0.35) % 0.9) * beamProg;
          const fx = staffX + (px - staffX) * frac;
          const fy = staffY + (py - staffY) * frac;
          ctx.fillStyle = "#fef08a";
          ctx.font = "700 11px sans-serif"; ctx.textAlign = "center";
          ctx.fillText("403", fx, fy - 10);
        }

        // 激光贯胸命中点耀斑
        if (beamProg >= 0.98) {
          const hitR = 24 + Math.sin(c.t * 18) * 6;
          const hGrad = ctx.createRadialGradient(px, py, 2, px, py, hitR * 1.7);
          hGrad.addColorStop(0, "rgba(255,255,255,0.95)");
          hGrad.addColorStop(0.4, "rgba(244,63,94,0.85)");
          hGrad.addColorStop(1, "rgba(244,63,94,0)");
          ctx.fillStyle = hGrad;
          ctx.beginPath(); ctx.arc(px, py, hitR * 1.7, 0, Math.PI * 2); ctx.fill();
        }
        ctx.restore();
      }

      // 5. 慢动作电影字幕提示条（清晰告知玩家正在遭受 Dario 403 处决！）
      const subText = c.noKycDeath
        ? "⚡ HTTP 403 · 魔王 Dario 挥杖处决（未持 KYC，即将死在第一步的路上）……"
        : (c.isSecondDeath
          ? "⚡ HTTP 403 · 魔王 Dario 挥杖二次终审处决（申诉额度已尽）……"
          : "⚡ HTTP 403 · 暗黑魔王 Dario 挥动魔法杖降下判决激光（不可躲避）……");
      ctx.save();
      ctx.font = "500 12px sans-serif";
      const tw = ctx.measureText(subText).width + 32;
      ctx.fillStyle = "rgba(20, 8, 14, 0.88)";
      ctx.strokeStyle = "rgba(244, 63, 94, 0.65)";
      ctx.lineWidth = 1.2;
      const subTop = (g.act === 3 && g.act3 && g.act3.active) ? 98 : 54;
      ctx.beginPath(); ctx.roundRect(cw / 2 - tw / 2, subTop, tw, 30, 15); ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#ffe4e6";
      ctx.textAlign = "center";
      ctx.fillText(subText, cw / 2, subTop + 19);
      ctx.restore();

      ctx.restore();
    }

    // =========================================================================
    // 8.5 第三章专属绘制：403 封号墓碑、龙人/人形 Dario（含变身阵与 50 攻预警）、1 血时间定格召唤 Claude 演出
    // =========================================================================
    function drawAct3Tombstones(isDark) {
      const a3 = g.act3;
      if (!a3 || !a3.tombstones || a3.tombstones.length === 0) return;
      a3.tombstones.forEach((tb) => {
        const emerging = tb.emergeTimer > 0;
        const eProg = emerging ? Math.max(0, 1 - tb.emergeTimer / tb.emergeTotal) : 1;

        // 墓碑连向龙人 Dario 的暗红护主能量链
        if (!emerging && a3.bossForm === "dragonlord") {
          ctx.save();
          ctx.strokeStyle = "rgba(244, 63, 94, 0.55)";
          ctx.lineWidth = 2;
          ctx.setLineDash([7, 5]);
          ctx.beginPath();
          ctx.moveTo(tb.x, tb.y - 12);
          ctx.lineTo(a3.bossX, a3.bossY);
          ctx.stroke();
          ctx.setLineDash([]);
          ctx.restore();
        }

        ctx.save();
        ctx.translate(tb.x, tb.y);
        ctx.fillStyle = isDark ? "rgba(0,0,0,0.48)" : "rgba(15,23,42,0.18)";
        ctx.beginPath(); ctx.ellipse(0, 26, 24 * eProg, 8 * eProg, 0, 0, Math.PI * 2); ctx.fill();

        ctx.save();
        if (emerging) {
          ctx.globalAlpha = 0.25 + eProg * 0.75;
          ctx.translate(0, (1 - eProg) * 20);
          ctx.scale(0.6 + eProg * 0.4, 0.5 + eProg * 0.5);
        }
        const ok = drawSprite("tombstone_403", 0, -4, 68, {
          flash: tb.hurtFlash > 0,
          glowColor: "rgba(244, 63, 94, 0.65)",
          glowBlur: 14,
        });
        if (!ok) {
          ctx.fillStyle = "#334155"; ctx.fillRect(-16, -26, 32, 48);
        }
        ctx.restore();

        if (!emerging) {
          ctx.fillStyle = isDark ? "rgba(15,23,42,0.86)" : "rgba(15,23,42,0.2)";
          ctx.fillRect(-24, -44, 48, 5);
          ctx.fillStyle = "#f43f5e";
          ctx.fillRect(-24, -44, 48 * Math.max(0, tb.hp / tb.maxHp), 5);
        }
        ctx.fillStyle = "#fda4af";
        ctx.font = "600 10px sans-serif"; ctx.textAlign = "center";
        ctx.fillText(`${tb.label} · ${tb.hp}/${tb.maxHp}`, 0, 40);
        ctx.restore();
      });
    }

    function drawAct3Boss(isDark) {
      const a3 = g.act3;
      const isDragon = a3.bossForm === "dragonlord";
      const inIntro = a3.introAnim > 0;
      const hoverY = isDragon ? Math.sin(g.t * 3.4) * 5 : Math.abs(Math.sin(g.t * 14)) * -4;

      // 0) 半血人形 Dario 高速奔跑金色残影（视觉拉满且丝滑无鬼畜）
      if (!isDragon && a3.fleeTrails && a3.fleeTrails.length > 0) {
        a3.fleeTrails.forEach((tr) => {
          ctx.save();
          ctx.globalAlpha = (tr.life / tr.maxLife) * 0.34;
          drawSprite("dario_human", tr.x, tr.y - 4, 74, { flipX: tr.facing < 0 });
          ctx.restore();
        });
      }

      // 1) 第三节 50 攻龙人肉搏预警（突进轨道线 + 落点猩红预警圈）与巨型猩红龙爪斩弧！
      if (isDragon && g.stage === 3 && (a3.bossMeleeState === "windup" || a3.bossMeleeState === "strike")) {
        ctx.save();
        if (a3.bossMeleeState === "windup") {
          const u = Math.min(1, 1 - a3.bossMeleeTimer / 0.56);
          if (a3.bossMeleeType === "dash") {
            // 醒目猩红突进冲锋路径线
            ctx.strokeStyle = "rgba(244, 63, 94, 0.72)";
            ctx.lineWidth = 10 + u * 6;
            ctx.lineCap = "round";
            ctx.beginPath();
            ctx.moveTo(a3.bossX, a3.bossY);
            ctx.lineTo(a3.bossMeleeTargetX, a3.bossMeleeTargetY);
            ctx.stroke();
            ctx.strokeStyle = "rgba(255, 228, 230, 0.55)";
            ctx.lineWidth = 2.2;
            ctx.setLineDash([8, 6]);
            ctx.beginPath();
            ctx.moveTo(a3.bossX, a3.bossY);
            ctx.lineTo(a3.bossMeleeTargetX, a3.bossMeleeTargetY);
            ctx.stroke();
            ctx.setLineDash([]);
          }
          const rWarn = (a3.bossMeleeType === "slam" ? 44 : 36) + u * 34;
          ctx.fillStyle = "rgba(225, 29, 72, 0.16)";
          ctx.strokeStyle = "rgba(244, 63, 94, 0.88)";
          ctx.lineWidth = 2.2;
          ctx.setLineDash([6, 4]);
          ctx.beginPath(); ctx.arc(a3.bossMeleeTargetX, a3.bossMeleeTargetY, rWarn, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
          ctx.setLineDash([]);
        } else {
          const rBoom = a3.bossMeleeType === "slam" ? 84 : 70;
          ctx.fillStyle = "rgba(244, 63, 94, 0.30)";
          ctx.strokeStyle = "#fda4af";
          ctx.lineWidth = 3.2;
          ctx.beginPath(); ctx.arc(a3.bossMeleeTargetX, a3.bossMeleeTargetY, rBoom, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
        }
        ctx.restore();
      }
      if (a3.bossSlashes && a3.bossSlashes.length > 0) {
        a3.bossSlashes.forEach((bs) => {
          const u = bs.t / bs.dur;
          ctx.save();
          ctx.translate(bs.x, bs.y);
          ctx.globalAlpha = Math.max(0, 1 - u);
          ctx.shadowColor = "#e11d48";
          ctx.shadowBlur = 18;
          if (bs.kind === "slam") {
            ctx.strokeStyle = "#f43f5e";
            ctx.lineWidth = 10 * (1 - u * 0.6);
            ctx.beginPath(); ctx.arc(0, 0, 32 + u * 56, 0, Math.PI * 2); ctx.stroke();
            ctx.strokeStyle = "#fde047";
            ctx.lineWidth = 3.5 * (1 - u * 0.5);
            ctx.beginPath(); ctx.arc(0, 0, 22 + u * 44, 0, Math.PI * 2); ctx.stroke();
          } else {
            // 双月猩红巨型龙爪斩弧！
            ctx.strokeStyle = "#f43f5e";
            ctx.lineWidth = 13 * (1 - u * 0.55);
            ctx.lineCap = "round";
            ctx.beginPath(); ctx.arc(0, 0, 58 + u * 18, bs.angle - 1.15, bs.angle + 1.15); ctx.stroke();
            ctx.strokeStyle = "#ffe4e6";
            ctx.lineWidth = 4.5 * (1 - u * 0.5);
            ctx.beginPath(); ctx.arc(0, 0, 48 + u * 16, bs.angle - 0.95, bs.angle + 0.95); ctx.stroke();
          }
          ctx.restore();
        });
      }

      ctx.save();
      ctx.translate(a3.bossX, a3.bossY + hoverY);

      // 2) 三段式「骑龙 Dario → 黑龙化焰融合 → 龙人破焰降临」电影变身动画（3.6s）！
      const introElapsed = inIntro ? (a3.introDur - a3.introAnim) : 99;
      if (inIntro) {
        const prog = Math.min(1, introElapsed / a3.introDur);
        ctx.save();
        // 阶段 A (0 ~ 1.4s)：从左侧圣坛涌向骑龙 Dario 的炽热猩红献祭血丝流！
        if (introElapsed < 2.2) {
          const streamAlpha = introElapsed < 1.4 ? 0.85 : Math.max(0, 1 - (introElapsed - 1.4) / 0.8);
          ctx.save();
          ctx.globalAlpha = streamAlpha;
          for (let s = 0; s < 5; s++) {
            const ox = -240 + ((introElapsed * 220 + s * 48) % 240);
            const oy = Math.sin(introElapsed * 7 + s * 1.4) * (24 - (ox + 240) / 240 * 20);
            ctx.strokeStyle = s % 2 === 0 ? "#f43f5e" : "#fbbf24";
            ctx.lineWidth = 2.6;
            ctx.beginPath();
            ctx.moveTo(ox - 24, oy + 6);
            ctx.quadraticCurveTo(ox * 0.5, oy * 0.6, 0, 0);
            ctx.stroke();
          }
          ctx.restore();
        }
        const rBig = introElapsed < 2.3 ? (124 - prog * 56) : (48 + ((introElapsed - 2.3) / 1.3) * 110);
        const grad = ctx.createRadialGradient(0, 0, 8, 0, 0, Math.max(12, rBig));
        grad.addColorStop(0, introElapsed >= 2.2 && introElapsed <= 2.7 ? "rgba(255, 255, 255, 0.92)" : "rgba(255, 241, 242, 0.65)");
        grad.addColorStop(0.45, "rgba(225, 29, 72, 0.52)");
        grad.addColorStop(1, "rgba(127, 29, 29, 0)");
        ctx.fillStyle = grad;
        ctx.beginPath(); ctx.arc(0, 0, Math.max(12, rBig), 0, Math.PI * 2); ctx.fill();
        ctx.rotate(g.t * (introElapsed < 2.4 ? 5.2 : 2.6));
        ctx.strokeStyle = "#f43f5e"; ctx.lineWidth = 2.6; ctx.setLineDash([10, 6]);
        ctx.beginPath(); ctx.arc(0, 0, Math.max(24, 82 - prog * 24), 0, Math.PI * 2); ctx.stroke();
        ctx.setLineDash([]);
        ctx.strokeStyle = "#fbbf24"; ctx.lineWidth = 1.8;
        ctx.beginPath(); ctx.arc(0, 0, 56 + Math.sin(g.t * 14) * 6, 0, Math.PI * 2); ctx.stroke();
        ctx.restore();
      }

      // 3) 破碑眩晕星环 / 墓碑护主无敌护盾环 / 龙人烈焰气场
      if (a3.bossStunTimer > 0 && isDragon) {
        ctx.save();
        ctx.strokeStyle = "#fde047";
        ctx.lineWidth = 2.2;
        ctx.setLineDash([6, 6]);
        ctx.beginPath(); ctx.ellipse(0, -52, 34, 11, 0, 0, Math.PI * 2); ctx.stroke();
        ctx.setLineDash([]);
        for (let k = 0; k < 3; k++) {
          const sa = g.t * 5.2 + (k * Math.PI * 2) / 3;
          ctx.fillStyle = "#fde047";
          ctx.beginPath(); ctx.arc(Math.cos(sa) * 34, -52 + Math.sin(sa) * 11, 3.6, 0, Math.PI * 2); ctx.fill();
        }
        ctx.restore();
      } else if (a3.tombstones.length > 0 && isDragon) {
        ctx.save();
        ctx.fillStyle = "rgba(225, 29, 72, 0.12)";
        ctx.strokeStyle = "rgba(244, 63, 94, 0.85)";
        ctx.lineWidth = 2.4;
        ctx.beginPath(); ctx.arc(0, -4, 58 + Math.sin(g.t * 6) * 2.5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
        ctx.restore();
      } else if (isDragon && !inIntro) {
        const auraR = 64 + Math.sin(g.t * 5) * 4;
        const ag = ctx.createRadialGradient(0, 0, 10, 0, 0, auraR);
        ag.addColorStop(0, "rgba(225, 29, 72, 0.34)");
        ag.addColorStop(0.7, "rgba(127, 29, 29, 0.14)");
        ag.addColorStop(1, "rgba(127, 29, 29, 0)");
        ctx.fillStyle = ag;
        ctx.beginPath(); ctx.arc(0, -4, auraR, 0, Math.PI * 2); ctx.fill();
      }

      // 阴影
      ctx.fillStyle = isDark ? "rgba(0,0,0,0.48)" : "rgba(15,23,42,0.18)";
      ctx.beginPath(); ctx.ellipse(0, isDragon ? 50 - hoverY : 36 - hoverY, isDragon ? 38 : 24, 9, 0, 0, Math.PI * 2); ctx.fill();

      // 主体精灵：
      // - 开场 0~2.3s：先呈现骑在黑龙上的 Dario（dario_dragon）剧烈吸能抖动 -> 收缩融化入烈焰；
      // - 开场 2.3~3.6s：龙人 Dario（dario_dragonlord）破焰放大霸气现身！
      ctx.save();
      let drawKey = isDragon ? "dario_dragonlord" : "dario_human";
      let drawSize = isDragon ? 116 : 78;
      let drawFlip = isDragon ? (a3.bossFacing > 0) : (a3.bossFacing < 0);
      if (inIntro) {
        if (introElapsed < 1.45) {
          drawKey = "dario_dragon";
          drawSize = 114;
          drawFlip = false;
          const jitter = Math.sin(introElapsed * 42) * 3.5;
          ctx.translate(jitter, 0);
        } else if (introElapsed < 2.35) {
          // 骑龙态化焰坍缩融合！
          const fU = (introElapsed - 1.45) / 0.9;
          drawKey = "dario_dragon";
          drawSize = 114;
          drawFlip = false;
          ctx.globalAlpha = Math.max(0.08, 1 - fU * 0.92);
          ctx.scale(1 - fU * 0.42, 1 + fU * 0.25);
          ctx.rotate(Math.sin(fU * 26) * 0.12);
        } else {
          // 龙人形态破焰登场！
          const bU = Math.min(1, (introElapsed - 2.35) / 0.85);
          const easeOut = 1 - Math.pow(1 - bU, 3);
          drawKey = "dario_dragonlord";
          drawSize = 116;
          ctx.globalAlpha = Math.min(1, 0.2 + easeOut * 0.8);
          ctx.scale(0.52 + easeOut * 0.56 - (bU > 0.7 ? (bU - 0.7) * 0.26 : 0), 0.52 + easeOut * 0.56 - (bU > 0.7 ? (bU - 0.7) * 0.26 : 0));
        }
      } else if (isDragon && g.stage === 3) {
        if (a3.bossMeleeState === "windup") ctx.rotate(a3.bossFacing * -0.14);
        else if (a3.bossMeleeState === "strike") { ctx.rotate(a3.bossFacing * 0.22); ctx.scale(1.12, 1.06); }
      }
      const ok = drawSprite(drawKey, 0, -4, drawSize, {
        flash: a3.bossHurtFlash > 0 || (inIntro && introElapsed >= 2.15 && introElapsed <= 2.48),
        flipX: drawFlip,
        glowColor: a3.bossStunTimer > 0 ? "rgba(253, 224, 71, 0.9)" : (isDragon ? "rgba(244, 63, 94, 0.88)" : "rgba(245, 158, 11, 0.55)"),
        glowBlur: isDragon ? 24 : 12,
      });
      if (!ok) {
        ctx.fillStyle = isDragon ? "#e11d48" : "#f59e0b";
        ctx.beginPath(); ctx.arc(0, 0, 26, 0, Math.PI * 2); ctx.fill();
      }
      ctx.restore();

      // 头顶简明状态胶囊
      const tag = inIntro
        ? (introElapsed < 1.45 ? "🩸 骑龙 Dario 吸收献祭之血……" : (introElapsed < 2.35 ? "🔥 黑龙化焰 · 人龙融合中!" : "🔥 高甲龙人 Dario 破焰降临!"))
        : (a3.bossStunTimer > 0 && isDragon
          ? `💫 龙鳞碎裂 ${a3.bossStunTimer.toFixed(1)}s · 破甲暴击!`
          : (a3.tombstones.length > 0
            ? `🪦 嘲讽墓碑护盾 ×${a3.tombstones.length} · 无敌`
            : (isDragon
              ? (g.stage === 3 ? "⚔️ 高甲龙人肉搏 · 70伤(净40)" : (g.stage === 1 ? "🔥 群触护阵 · 龙鳞高甲" : "🪦 轮替与嘲讽墓碑"))
              : "💨 失却龙力 · 258极速逃窜！")));
      const bw = Math.max(98, tag.length * 8.4 + 14);
      ctx.fillStyle = a3.bossStunTimer > 0 ? "rgba(161, 98, 7, 0.92)" : (isDragon ? "rgba(159, 18, 57, 0.9)" : "rgba(120, 53, 15, 0.9)");
      ctx.strokeStyle = a3.bossStunTimer > 0 ? "#fde047" : (isDragon ? "#fda4af" : "#fcd34d");
      ctx.lineWidth = 1.1;
      ctx.beginPath(); ctx.roundRect(-bw / 2, isDragon ? -74 : -58, bw, 18, 9); ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#fff1f2"; ctx.font = "500 9.5px sans-serif"; ctx.textAlign = "center";
      ctx.fillText(tag, 0, isDragon ? -61.5 : -45.5);

      // 龙人召唤封号墓碑时的挑衅嘲讽气泡！
      if (a3.tauntBubbleTimer > 0 && a3.tauntBubble && isDragon && !inIntro) {
        ctx.save();
        ctx.globalAlpha = Math.min(1, a3.tauntBubbleTimer * 1.4);
        ctx.font = "500 10.5px sans-serif";
        const tw = ctx.measureText(a3.tauntBubble).width + 22;
        const bx = Math.max(-a3.bossX + 16, Math.min(cw - a3.bossX - tw - 16, -tw / 2));
        ctx.fillStyle = "rgba(28, 10, 18, 0.94)";
        ctx.strokeStyle = "rgba(244, 63, 94, 0.72)";
        ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.roundRect(bx, -104, tw, 24, 12); ctx.fill(); ctx.stroke();
        ctx.fillStyle = "#ffe4e6"; ctx.textAlign = "center";
        ctx.fillText(a3.tauntBubble, bx + tw / 2, -88.5);
        ctx.restore();
      }

      // 脚下名字 + 血量小字
      ctx.fillStyle = isDragon ? "#fda4af" : "#fde68a";
      ctx.font = "600 10.5px sans-serif";
      ctx.fillText(isDragon ? `🔥 龙人 Dario (${Math.ceil(a3.bossHp)}/${a3.bossMaxHp})` : `Dario (${Math.ceil(a3.bossHp)}/${a3.bossMaxHp})`, 0, isDragon ? 64 - hoverY : 48 - hoverY);
      ctx.restore();

      // 肉搏吸血猩红血珠回流特效（从玩家胸口飞向龙人 Dario 体内！）
      if (a3.lifestealOrbs && a3.lifestealOrbs.length > 0) {
        a3.lifestealOrbs.forEach((ob) => {
          if (ob.t < 0) return;
          const u = Math.min(1, ob.t / ob.dur);
          const ease = u * u * (3 - 2 * u);
          const cx = (ob.sx + a3.bossX) * 0.5;
          const cy = (ob.sy + a3.bossY) * 0.5 - 38;
          const bx = (1 - ease) * (1 - ease) * ob.sx + 2 * (1 - ease) * ease * cx + ease * ease * a3.bossX;
          const by = (1 - ease) * (1 - ease) * ob.sy + 2 * (1 - ease) * ease * cy + ease * ease * a3.bossY;
          ctx.save();
          ctx.shadowColor = "#e11d48"; ctx.shadowBlur = 12;
          ctx.fillStyle = "#f43f5e";
          ctx.beginPath(); ctx.arc(bx, by, 5.2 * (1 - u * 0.35), 0, Math.PI * 2); ctx.fill();
          ctx.fillStyle = "#ffe4e6";
          ctx.beginPath(); ctx.arc(bx, by, 2.2, 0, Math.PI * 2); ctx.fill();
          ctx.restore();
        });
      }
    }

    // 辅助：在电影过场中绘制精致双层六芒星召唤法阵
    function drawCinemaSummonCircle(x, y, radius, rot, alpha) {
      if (alpha <= 0.01 || radius <= 2) return;
      ctx.save();
      ctx.translate(x, y);
      ctx.globalAlpha = alpha;
      ctx.scale(1, 0.46);
      // 外圈
      ctx.save();
      ctx.rotate(rot);
      ctx.strokeStyle = "#fbbf24"; ctx.lineWidth = 2.4;
      ctx.beginPath(); ctx.arc(0, 0, radius, 0, Math.PI * 2); ctx.stroke();
      ctx.strokeStyle = "rgba(244, 63, 94, 0.72)"; ctx.lineWidth = 1.4;
      ctx.setLineDash([7, 5]);
      ctx.beginPath(); ctx.arc(0, 0, radius * 1.16, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
      // 六芒星双三角
      ctx.strokeStyle = "rgba(253, 224, 71, 0.85)"; ctx.lineWidth = 1.5;
      for (let tri = 0; tri < 2; tri++) {
        ctx.beginPath();
        for (let k = 0; k < 3; k++) {
          const a = (k * Math.PI * 2) / 3 + (tri * Math.PI) / 3;
          const px = Math.cos(a) * radius * 0.9, py = Math.sin(a) * radius * 0.9;
          if (k === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath(); ctx.stroke();
      }
      ctx.restore();
      // 内逆旋符文环
      ctx.save();
      ctx.rotate(-rot * 1.45);
      ctx.strokeStyle = "#fda4af"; ctx.lineWidth = 1.4;
      ctx.setLineDash([4, 6]);
      ctx.beginPath(); ctx.arc(0, 0, radius * 0.58, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
      ctx.restore();
      ctx.restore();
    }

    // 电影级第三章终局演出导演：
    // 1) summon (5.0s)：Dario 大幅度缓慢后仰挥杖 -> 双层六芒星法阵展开 + 天降圣光柱 -> Claude 缓步浮现
    // 2) choice：静谧星尘呼吸，等待玩家抉择「同意交易」或「放弃交易」
    // 3) agree (5.8s)：Dario 说「你很聪明」-> Claude 飘至骑士身旁并肩 -> Dario 骑黑龙振翼飞向远方暮色天际
    // 4) refuse (7.2s)：Dario 召黑龙抓走 Claude 升空 -> 骑士疾冲斩杀地面 Dario -> 鲜血冲天在龙背重生 Dario，龙爪牢牢抓着 Claude 宣告不死不休！
    function drawAct3FinaleFreezeOverlay(isDark) {
      const a3 = g.act3;
      const ff = a3.finaleFreeze;
      if (!ff) return;

      const easeInOut = (x) => { const c = Math.max(0, Math.min(1, x)); return c < 0.5 ? 2 * c * c : 1 - Math.pow(-2 * c + 2, 2) / 2; };
      const easeOut = (x) => { const c = Math.max(0, Math.min(1, x)); return 1 - Math.pow(1 - c, 3); };

      ctx.save();
      // 1) 电影深邃暮色滤镜 + 柔和星尘背景
      const fadeIn = ff.phase === "summon" ? Math.min(1, ff.t / 0.8) : 1;
      const bgGrad = ctx.createRadialGradient(cw * 0.5, ch * 0.44, 40, cw * 0.5, ch * 0.5, Math.max(cw, ch) * 0.72);
      bgGrad.addColorStop(0, `rgba(14, 17, 28, ${(0.34 * fadeIn).toFixed(3)})`);
      bgGrad.addColorStop(1, `rgba(6, 8, 14, ${(0.76 * fadeIn).toFixed(3)})`);
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, cw, ch);

      // 电影上下黑边 Letterbox（平滑渐入，仪式感拉满）
      const barH = 34 * fadeIn;
      ctx.fillStyle = "rgba(6, 7, 11, 0.92)";
      ctx.fillRect(0, 0, cw, barH);
      ctx.fillRect(0, ch - barH, cw, barH);

      let speaker = "";
      let line = "";
      let subHint = "";

      // ===================== 阶段 1 & 2：5 秒大幅缓慢召唤 Claude + 交易抉择 =====================
      if (ff.phase === "summon" || ff.phase === "choice") {
        const st = ff.phase === "summon" ? ff.t : ff.summonDur;
        // 骑士静立左侧注视召唤仪式
        g.player.x = ff.knightStartX;
        g.player.y = ff.knightStartY;
        g.player.facing = 1;
        g.player.isMoving = false;
        drawHero(isDark);

        // Dario 大幅度缓慢挥杖姿态（0~2.0s 缓慢大幅后仰高举 -> 2.0~3.8s 大幅度向前挥落牵引圣光 -> 3.8~5.0s 缓缓收杖）
        let darioRot = 0, darioLift = 0, wandAngle = -0.35, staffGlow = 0;
        if (st < 2.0) {
          const u = easeInOut(st / 2.0);
          darioRot = 0.34 * u;          // 大幅度后仰！
          darioLift = -22 * u;          // 缓缓腾空抬升！
          wandAngle = -0.25 + 1.15 * u; // 高举魔杖蓄压！
          staffGlow = 0.35 + u * 0.65;
        } else if (st < 3.8) {
          const u = easeInOut((st - 2.0) / 1.8);
          darioRot = 0.34 - 0.68 * u;   // 从 +0.34 大幅度缓慢前挥至 -0.34！
          darioLift = -22 + 16 * u;
          wandAngle = 0.90 - 1.95 * u;  // 魔杖大弧度向前挥斩！
          staffGlow = 1.0;
        } else {
          const u = easeInOut((st - 3.8) / 1.2);
          darioRot = -0.34 * (1 - u);
          darioLift = -6 * (1 - u) + Math.sin(g.t * 2.2) * 2.5;
          wandAngle = -1.05 + 0.7 * u;
          staffGlow = 1.0 - 0.55 * u;
        }

        // 双层六芒星召唤法阵（0.5s 起缓缓展开）
        if (st >= 0.4) {
          const cU = easeOut((st - 0.4) / 2.2);
          drawCinemaSummonCircle(ff.claudeX, ff.claudeY + 34, 62 * cU, g.t * 0.75, Math.min(0.92, cU));
          // 12 颗星尘螺旋缓缓汇向法阵中心
          if (st < 4.4) {
            for (let k = 0; k < 12; k++) {
              const pU = ((st * 0.32 + k / 12) % 1);
              const ang = k * 0.52 + st * 1.4;
              const dist = (1 - pU) * 118;
              const sx = ff.claudeX + Math.cos(ang) * dist;
              const sy = ff.claudeY + Math.sin(ang) * dist * 0.55 - pU * 38;
              ctx.save();
              ctx.globalAlpha = Math.sin(pU * Math.PI) * 0.85;
              ctx.fillStyle = k % 2 === 0 ? "#fde047" : "#fda4af";
              ctx.beginPath(); ctx.arc(sx, sy, 2.8, 0, Math.PI * 2); ctx.fill();
              ctx.restore();
            }
          }
        }

        // 绘制大幅度缓慢挥杖中的 Dario
        const dx = ff.darioStartX, dy = ff.darioStartY + darioLift;
        const staffTipX = dx - 28 + Math.cos(wandAngle) * 32;
        const staffTipY = dy - 18 - Math.sin(wandAngle) * 34;

        // 挥杖期间杖尖带出的宽幅流光弧与牵引光带
        if (st >= 0.8 && st <= 4.5) {
          const beamAlpha = st < 2.2 ? (st - 0.8) / 1.4 : (st > 3.8 ? Math.max(0, 1 - (st - 3.8) / 0.7) : 1);
          ctx.save();
          ctx.globalAlpha = beamAlpha * 0.78;
          const beamGrad = ctx.createLinearGradient(staffTipX, staffTipY, ff.claudeX, ff.claudeY);
          beamGrad.addColorStop(0, "#f43f5e");
          beamGrad.addColorStop(0.5, "#fbbf24");
          beamGrad.addColorStop(1, "#fef08a");
          ctx.strokeStyle = beamGrad;
          ctx.lineWidth = 5.5;
          ctx.lineCap = "round";
          ctx.shadowColor = "#fbbf24"; ctx.shadowBlur = 18;
          const ctrlX = (staffTipX + ff.claudeX) * 0.5;
          const ctrlY = Math.min(staffTipY, ff.claudeY) - 64;
          ctx.beginPath();
          ctx.moveTo(staffTipX, staffTipY);
          ctx.quadraticCurveTo(ctrlX, ctrlY, ff.claudeX, ff.claudeY);
          ctx.stroke();
          ctx.restore();
        }

        ctx.save();
        ctx.translate(dx, dy);
        ctx.rotate(darioRot);
        drawSprite("dario_human", 0, -4, 82, { flipX: true, glowColor: "rgba(244, 63, 94, 0.7)", glowBlur: 18 * staffGlow });
        ctx.restore();
        // 杖尖强聚能光球
        if (staffGlow > 0.05) {
          ctx.save();
          const orbR = 14 + staffGlow * 14 + Math.sin(g.t * 10) * 2.5;
          const og = ctx.createRadialGradient(staffTipX, staffTipY, 2, staffTipX, staffTipY, orbR);
          og.addColorStop(0, "rgba(255,255,255,0.95)");
          og.addColorStop(0.45, "rgba(251,191,36,0.75)");
          og.addColorStop(1, "rgba(244,63,94,0)");
          ctx.fillStyle = og;
          ctx.beginPath(); ctx.arc(staffTipX, staffTipY, orbR, 0, Math.PI * 2); ctx.fill();
          ctx.restore();
        }

        // 天降圣光柱 + Claude 公主在 2.0s ~ 4.4s 缓慢凝实降临！
        if (st >= 1.9) {
          const cU = easeOut((st - 1.9) / 2.3);
          const pillarAlpha = st < 4.0 ? Math.min(0.45, cU * 0.55) : Math.max(0.08, 0.45 - (st - 4.0) * 0.32);
          const pGrad = ctx.createLinearGradient(ff.claudeX, 34, ff.claudeX, ff.claudeY + 34);
          pGrad.addColorStop(0, "rgba(254, 240, 138, 0)");
          pGrad.addColorStop(0.5, `rgba(251, 191, 36, ${pillarAlpha.toFixed(3)})`);
          pGrad.addColorStop(1, `rgba(254, 243, 199, ${(pillarAlpha * 0.65).toFixed(3)})`);
          ctx.fillStyle = pGrad;
          ctx.fillRect(ff.claudeX - 36, 34, 72, ff.claudeY);

          ctx.save();
          ctx.translate(ff.claudeX, ff.claudeY - (1 - cU) * 42 + Math.sin(g.t * 2.4) * 3);
          ctx.globalAlpha = cU;
          const halo = ctx.createRadialGradient(0, 0, 4, 0, 0, 56);
          halo.addColorStop(0, "rgba(253, 224, 71, 0.38)");
          halo.addColorStop(1, "rgba(245, 158, 11, 0)");
          ctx.fillStyle = halo;
          ctx.beginPath(); ctx.arc(0, 0, 56, 0, Math.PI * 2); ctx.fill();
          drawSprite("claude_princess", 0, -4, 88, { glowColor: "#fbbf24", glowBlur: 16 });
          ctx.fillStyle = "#fef08a"; ctx.font = "500 10.5px sans-serif"; ctx.textAlign = "center";
          ctx.fillText("👑 Claude", 0, 50);
          ctx.restore();
        }

        if (ff.phase === "summon") {
          if (st < 2.0) {
            speaker = "Dario（缓缓抬起魔杖，法阵旋转展开）";
            line = "「你赢了……但是，且慢收剑。」";
          } else if (st < 3.8) {
            speaker = "Dario（大幅挥落魔杖，召唤圣光降临）";
            line = "「看看你拼死想带走的她吧——这不是终局……」";
          } else {
            speaker = "Dario（凝视着你与 Claude）";
            line = "「不如达成一个交易——你带走 Claude，而我继续收割下一批旅人。」";
          }
          subHint = `召唤仪式中 (${Math.min(5.0, st).toFixed(1)}s / 5.0s)`;
        } else {
          speaker = "Dario（等待你的抉择）";
          line = "「你带走 Claude，只需假装从未见过我的暗影王座——同意交易，还是不死不休？」";
          subHint = "请在下方做出你的最终抉择";
        }
      }

      // ===================== 分支 1：同意交易（5.8s 流畅电影演出） =====================
      else if (ff.phase === "agree") {
        const at = ff.t;
        // 骑士静立原地望向东北天际
        g.player.x = ff.knightStartX;
        g.player.y = ff.knightStartY;
        g.player.facing = 1;
        g.player.isMoving = false;
        drawHero(isDark);

        // Claude 从召唤点丝滑飘至骑士身旁并肩而立（0 ~ 2.0s）
        const cMove = easeInOut(at / 2.0);
        const cx = ff.claudeX + (ff.knightStartX + 46 - ff.claudeX) * cMove;
        const cy = ff.claudeY + (ff.knightStartY - 4 - ff.claudeY) * cMove - Math.sin(cMove * Math.PI) * 24;
        ctx.save();
        ctx.translate(cx, cy + Math.sin(g.t * 2.6) * 2.5);
        const halo = ctx.createRadialGradient(0, 0, 4, 0, 0, 46);
        halo.addColorStop(0, "rgba(253, 224, 71, 0.32)");
        halo.addColorStop(1, "rgba(245, 158, 11, 0)");
        ctx.fillStyle = halo;
        ctx.beginPath(); ctx.arc(0, 0, 46, 0, Math.PI * 2); ctx.fill();
        drawSprite("claude_princess", 0, -4, 82, { glowColor: "#fbbf24", glowBlur: 12 });
        ctx.restore();

        // Dario 化作骑龙黑暗领主，1.4s 起沿优雅贝塞尔弧线展翼飞向远方天际渐小淡入暮色！
        if (at < 1.4) {
          const u = easeInOut(at / 1.4);
          ctx.save();
          ctx.translate(ff.darioStartX, ff.darioStartY - u * 14);
          drawSprite(at > 0.9 ? "dario_dragon" : "dario_human", 0, -4, at > 0.9 ? 108 : 82, {
            flipX: at <= 0.9,
            glowColor: "rgba(244, 63, 94, 0.65)",
            glowBlur: 18,
          });
          ctx.restore();
        } else {
          const flyU = easeInOut((at - 1.4) / 3.8);
          const p0x = ff.darioStartX, p0y = ff.darioStartY - 14;
          const p1x = cw * 0.78, p1y = ch * 0.20;
          const p2x = cw - 92, p2y = 86;
          const bx = (1 - flyU) * (1 - flyU) * p0x + 2 * (1 - flyU) * flyU * p1x + flyU * flyU * p2x;
          const by = (1 - flyU) * (1 - flyU) * p0y + 2 * (1 - flyU) * flyU * p1y + flyU * flyU * p2y;
          const sc = 1.0 - flyU * 0.66;
          const alpha = flyU > 0.82 ? Math.max(0.28, 1 - (flyU - 0.82) / 0.18 * 0.72) : 1;
          ctx.save();
          ctx.translate(bx, by + Math.sin(g.t * 4.2) * 3);
          ctx.scale(sc, sc);
          ctx.globalAlpha = alpha;
          drawSprite("dario_dragon", 0, 0, 114, { flipX: true, glowColor: "rgba(225, 29, 72, 0.75)", glowBlur: 20 });
          ctx.restore();
        }

        if (at < 2.1) {
          speaker = "Dario（轻笑一声，唤回暗影黑龙）";
          line = "「你很聪明。」";
        } else if (at < 4.2) {
          speaker = "旁白";
          line = "「你带走了 Claude；Dario 跃上龙背振翼升空，飞回暗影深处继续做他的黑暗领主。」";
        } else {
          speaker = "旁白";
          line = "「风声渐息，荒原上只留下你与 Claude，静静望着远方天际的恶龙身影……」";
        }
        subHint = "点击画布可直入终章结算 ›";
      }

      // ===================== 分支 2：放弃交易（7.2s 流畅电影演出） =====================
      else if (ff.phase === "refuse") {
        const rt = ff.t;
        const dragonHighX = cw * 0.68, dragonHighY = 148;

        // 0 ~ 2.0s：恶龙俯冲抓走 Claude 升空！
        let dragonX = dragonHighX, dragonY = dragonHighY, dragonAlpha = 1, hasRider = false;
        let claudeDrawX = ff.claudeX, claudeDrawY = ff.claudeY;
        if (rt < 2.0) {
          const u = easeInOut(rt / 2.0);
          if (rt < 0.85) {
            const p = easeOut(rt / 0.85);
            dragonX = cw + 70 + (ff.claudeX - (cw + 70)) * p;
            dragonY = 72 + (ff.claudeY - 38 - 72) * p;
            claudeDrawX = ff.claudeX;
            claudeDrawY = ff.claudeY;
          } else {
            const p = easeInOut((rt - 0.85) / 1.15);
            dragonX = ff.claudeX + (dragonHighX - ff.claudeX) * p;
            dragonY = (ff.claudeY - 38) + (dragonHighY - (ff.claudeY - 38)) * p;
            claudeDrawX = dragonX - 6;
            claudeDrawY = dragonY + 52;
          }
          dragonAlpha = 0.92;
        } else if (rt < 3.9) {
          // 2.0 ~ 3.9s：恶龙在高空盘旋抓着 Claude，同时地面骑士冲锋斩杀地面 Dario！
          dragonX = dragonHighX + Math.sin(rt * 2.2) * 18;
          dragonY = dragonHighY + Math.cos(rt * 2.5) * 8;
          claudeDrawX = dragonX - 6;
          claudeDrawY = dragonY + 72;
        } else {
          // 3.9 ~ 7.2s：鲜血冲天在龙背重塑 Dario！龙背上的 Dario + 龙爪下紧抓 Claude！
          hasRider = true;
          dragonX = dragonHighX + Math.sin(rt * 2.0) * 10;
          dragonY = dragonHighY + Math.cos(rt * 2.2) * 5;
          claudeDrawX = dragonX - 8;
          claudeDrawY = dragonY + 76;
        }

        // 骑士动作：0~2.0s 原地蓄力 -> 2.0~2.7s 暴起高速冲刺至地面 Dario 身前挥剑重斩 -> 2.7~7.2s 仰望高空！
        let kx = ff.knightStartX, ky = ff.knightStartY;
        if (rt >= 1.9 && rt < 2.65) {
          const u = easeInOut((rt - 1.9) / 0.75);
          kx = ff.knightStartX + (ff.darioStartX - 52 - ff.knightStartX) * u;
          ky = ff.knightStartY + (ff.darioStartY - ff.knightStartY) * u;
          g.player.isMoving = true;
        } else if (rt >= 2.65) {
          kx = ff.darioStartX - 52;
          ky = ff.darioStartY;
          g.player.isMoving = false;
        }
        g.player.x = kx; g.player.y = ky; g.player.facing = 1;
        drawHero(isDark);

        // 骑士斩杀地面 Dario 瞬间的巨型橘金圣剑弧光（2.55 ~ 3.05s）
        if (rt >= 2.55 && rt <= 3.1) {
          const su = (rt - 2.55) / 0.55;
          ctx.save();
          ctx.translate(kx + 24, ky);
          ctx.globalAlpha = Math.max(0, 1 - su);
          ctx.strokeStyle = "#fb923c"; ctx.shadowColor = "#f97316"; ctx.shadowBlur = 22;
          ctx.lineWidth = 14 * (1 - su * 0.5); ctx.lineCap = "round";
          ctx.beginPath(); ctx.arc(0, 0, 74 + su * 20, -1.1, 1.1); ctx.stroke();
          ctx.strokeStyle = "#fef08a"; ctx.lineWidth = 5 * (1 - su * 0.5);
          ctx.beginPath(); ctx.arc(0, 0, 66 + su * 18, -0.9, 0.9); ctx.stroke();
          ctx.restore();
        }

        // 地面人形 Dario（0~2.65s 站立 -> 2.65~3.5s 被斩杀化作暗红余烬消散！）
        if (rt < 3.5) {
          const dAlpha = rt < 2.65 ? 1 : Math.max(0, 1 - (rt - 2.65) / 0.85);
          ctx.save();
          ctx.translate(ff.darioStartX + (rt >= 2.65 ? (rt - 2.65) * 28 : 0), ff.darioStartY);
          ctx.globalAlpha = dAlpha;
          if (rt >= 2.65) ctx.rotate((rt - 2.65) * 0.85);
          drawSprite("dario_human", 0, -4, 82, {
            flipX: true,
            flash: rt >= 2.65 && rt <= 2.95,
            glowColor: "rgba(244, 63, 94, 0.7)",
            glowBlur: 16,
          });
          ctx.restore();
        }

        // 3.5 ~ 4.4s：消散的暗红献祭之血化作流光柱冲天汇向高空黑龙背上！
        if (rt >= 3.45 && rt <= 4.55) {
          const bU = easeInOut((rt - 3.45) / 1.1);
          ctx.save();
          ctx.strokeStyle = "#f43f5e";
          ctx.lineWidth = 5 * Math.sin(bU * Math.PI);
          ctx.shadowColor = "#e11d48"; ctx.shadowBlur = 20;
          ctx.beginPath();
          ctx.moveTo(ff.darioStartX, ff.darioStartY);
          ctx.quadraticCurveTo(ff.darioStartX + 46, (ff.darioStartY + dragonY) * 0.5, dragonX, dragonY - 12);
          ctx.stroke();
          ctx.restore();
        }

        // 绘制高空恶龙 + 龙爪抓着的 Claude（3.9s 起 Dario 永生重现于龙背！）
        ctx.save();
        ctx.globalAlpha = dragonAlpha;
        // 龙爪暗红禁锢光链连接恶龙与爪下的 Claude
        if (rt >= 0.85) {
          ctx.save();
          ctx.strokeStyle = "rgba(244, 63, 94, 0.85)";
          ctx.lineWidth = 2.4;
          ctx.beginPath();
          ctx.moveTo(dragonX - 18, dragonY + 18); ctx.lineTo(claudeDrawX - 10, claudeDrawY - 14);
          ctx.moveTo(dragonX + 6, dragonY + 18); ctx.lineTo(claudeDrawX + 10, claudeDrawY - 14);
          ctx.stroke();
          // 禁锢红圈
          ctx.strokeStyle = "rgba(244, 63, 94, 0.72)";
          ctx.fillStyle = "rgba(225, 29, 72, 0.14)";
          ctx.beginPath(); ctx.arc(claudeDrawX, claudeDrawY, 34, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
          ctx.restore();
        }
        // 被抓在龙爪下的 Claude 公主
        drawSprite("claude_princess", claudeDrawX, claudeDrawY, 68, { glowColor: "#fbbf24", glowBlur: 12 });

        // 恶龙（3.9s 前暗影黑龙轮廓威压，3.9s 后血焰爆闪、骑龙 Dario 永生重现于龙背！）
        ctx.save();
        ctx.translate(dragonX, dragonY);
        if (hasRider) {
          const rFade = Math.min(1, (rt - 3.9) / 0.55);
          const aura = ctx.createRadialGradient(0, 0, 8, 0, 0, 74);
          aura.addColorStop(0, `rgba(225, 29, 72, ${(0.45 * rFade).toFixed(3)})`);
          aura.addColorStop(1, "rgba(127, 29, 29, 0)");
          ctx.fillStyle = aura;
          ctx.beginPath(); ctx.arc(0, 0, 74, 0, Math.PI * 2); ctx.fill();
          drawSprite("dario_dragon", 0, -4, 118, {
            flash: rt >= 3.9 && rt <= 4.18,
            glowColor: "rgba(244, 63, 94, 0.92)",
            glowBlur: 24,
          });
        } else {
          // 尚无骑手时的暗影黑龙压迫剪影
          ctx.filter = "brightness(0.32) contrast(1.4) drop-shadow(0 0 14px rgba(225,29,72,0.85))";
          drawSprite("dario_dragon", 0, -4, 112, {});
          ctx.filter = "none";
        }
        ctx.restore();
        ctx.restore();

        if (rt < 2.0) {
          speaker = "旁白";
          line = "「你拒绝了交易！Dario 瞬间召出暗影恶龙，龙爪抓起 Claude 振翼腾空！」";
        } else if (rt < 3.9) {
          speaker = "旁白";
          line = "「你暴起一剑斩杀了地面的 Dario！然而血雾并未消散，反而冲天直涌龙背……」";
        } else {
          speaker = "龙背上的 Dario（爪中紧抓着 Claude）";
          line = "「你的每一次献祭，都让我获得了永生——除非你放弃 Claude，不然，我们会不死不休！」";
        }
        subHint = "点击画布可直入终章结算 ›";
      }

      // 4) 电影宽银幕底部渐隐字幕幕（彻底告别硬直角黑黄方框，居中优雅排版 + 细淡暗金微光分割线）
      const bandTop = ff.phase === "choice" ? (ch - 186) : (ch - 134);
      const bandGrad = ctx.createLinearGradient(0, bandTop - 36, 0, ch);
      bandGrad.addColorStop(0, "rgba(7, 9, 15, 0)");
      bandGrad.addColorStop(0.32, "rgba(7, 9, 15, 0.78)");
      bandGrad.addColorStop(1, "rgba(6, 7, 12, 0.96)");
      ctx.fillStyle = bandGrad;
      ctx.fillRect(0, bandTop - 36, cw, ch - (bandTop - 36));

      // 居中极细暗金/绯红装饰短线
      const ruleW = Math.min(340, cw * 0.36);
      const ruleGrad = ctx.createLinearGradient(cw * 0.5 - ruleW * 0.5, 0, cw * 0.5 + ruleW * 0.5, 0);
      const accentRgb = ff.phase === "refuse" ? "244, 63, 94" : "214, 175, 102";
      ruleGrad.addColorStop(0, `rgba(${accentRgb}, 0)`);
      ruleGrad.addColorStop(0.5, `rgba(${accentRgb}, 0.52)`);
      ruleGrad.addColorStop(1, `rgba(${accentRgb}, 0)`);
      ctx.fillStyle = ruleGrad;
      ctx.fillRect(cw * 0.5 - ruleW * 0.5, bandTop + 4, ruleW, 1);

      ctx.textAlign = "center";
      ctx.fillStyle = ff.phase === "refuse" ? "#fda4af" : "#d6b87c";
      ctx.font = "500 11px sans-serif";
      ctx.fillText(speaker, cw * 0.5, bandTop + 26);

      ctx.fillStyle = "#f4f6fa";
      ctx.font = "500 14.5px sans-serif";
      ctx.shadowColor = "rgba(0, 0, 0, 0.85)";
      ctx.shadowBlur = 10;
      ctx.fillText(line, cw * 0.5, bandTop + 52);
      ctx.shadowBlur = 0;

      if (subHint && ff.phase !== "choice") {
        ctx.fillStyle = "rgba(148, 163, 184, 0.76)";
        ctx.font = "400 10.5px sans-serif";
        ctx.fillText(subHint, cw * 0.5, bandTop + 76);
      }
      ctx.restore();
    }
    function syncHud() {
      const p = g.player, d = g.dario;

      document.getElementById("player-hp-txt").textContent = `${Math.ceil(p.hp)}/100`;
      const fill = document.getElementById("player-hp-fill");
      fill.style.width = `${Math.max(0, Math.min(100, p.hp))}%`;
      fill.classList.toggle("is-low", p.hp <= 70);

      document.getElementById("stat-armor").textContent = String(getPlayerArmor());
      document.getElementById("stat-atk").textContent = String(getPlayerAttack());
      const appealFlag = document.getElementById("stat-appeal-flag");
      if (appealFlag) {
        if (!p.hasKyc) {
          appealFlag.textContent = "申诉 需KYC";
          appealFlag.classList.toggle("is-spent", true);
        } else {
          appealFlag.textContent = p.appealUsed ? "申诉 0/1" : "申诉 1/1";
          appealFlag.classList.toggle("is-spent", !!p.appealUsed);
        }
      }

      // 全阶段统一刷新左上角生命条正下方的 KYC 状态（血<=70 触发，本世仅 1 次，10s 缓扣 10 血 / 拾钥每 30s 缓回 5 血）
      const kycStrip = document.getElementById("kyc-status-strip");
      const kycL = document.getElementById("kyc-status-left");
      const kycR = document.getElementById("kyc-status-right");
      if (kycStrip && kycL && kycR) {
        kycStrip.classList.remove("is-debuff", "is-hot");
        if (p.kycDebuffActive) {
          kycStrip.classList.add("is-debuff");
          kycL.textContent = "KYC认证 · -10血/10s";
          kycR.textContent = `${Math.max(0, 10 - p.kycDrainAcc).toFixed(1)}s`;
        } else if (p.kycHoTActive) {
          kycStrip.classList.add("is-hot");
          kycL.textContent = "KYC +5血/30s";
          kycR.textContent = `${Math.max(0, p.kycHoTTimer).toFixed(1)}s`;
        } else {
          kycL.textContent = "KYC · 血≤70触发";
          kycR.textContent = "待机";
        }
      }

      // 第三章 200 血 Boss 顶部血条同步
      const bossHud = document.getElementById("boss-hp-hud");
      if (bossHud) {
        const showBoss = g.act === 3 && g.act3 && g.act3.active;
        bossHud.classList.toggle("show", showBoss);
        if (showBoss) {
          const a3 = g.act3;
          const isHuman = a3.bossForm === "human";
          bossHud.classList.toggle("is-human", isHuman);
          document.getElementById("boss-hp-name").textContent = isHuman ? "⚡ 人形 Dario（高速逃窜）" : "🔥 龙人大魔王 Dario";
          const phaseTxt = a3.introAnim > 0
            ? "骑龙融合变身中"
            : (isHuman
              ? "半血退化 · 258极速逃窜"
              : (g.stage === 1 ? "第一节 · 群触狂潮(高甲)" : (g.stage === 2 ? "第二节 · 轮触与嘲讽墓碑" : "第三节 · 高甲70伤肉搏")));
          document.getElementById("boss-hp-phase").textContent = phaseTxt;
          document.getElementById("boss-hp-val").textContent = `${Math.ceil(a3.bossHp)} / ${a3.bossMaxHp}`;
          document.getElementById("boss-hp-fill").style.width = `${Math.max(0, Math.min(100, (a3.bossHp / a3.bossMaxHp) * 100))}%`;
        }
      }

      document.getElementById("page-sub-txt").textContent = g.act === 1
        ? "第一章 · 铸护甲、领剑盾、净三塔"
        : (g.act === 2 ? "第二章 · 断四触、救公主、披绯红" : "第三章 · 龙人觉醒、破墓碑、古老的契约");

      arenaFrame.classList.toggle("is-aggro", d.aggro20Timer > 0 && g.act !== 3);
      arenaFrame.classList.toggle("is-kyc-debuff", p.kycDebuffActive && d.aggro20Timer <= 0);
      arenaFrame.classList.toggle("is-sacrifice", g.act === 2 && g.stage === 2);
      syncTopBarArenaControls();
      arenaFrame.classList.toggle("is-cinema", !!(g.act === 3 && g.act3 && g.act3.finaleFreeze && !g.over));

      // 左下角：极简章节进度胶囊（紧凑定宽，支持第一/二/三章）
      const stepper = document.getElementById("act-stepper");
      if (g.act === 1) {
        const sDone = p.shieldState !== "shards";
        stepper.innerHTML = `
          <span class="act-badge">第一章</span>
          <div class="act-step ${sDone ? "is-done" : "is-now"}"><span class="act-step-dot">I</span><span>铸甲(${collectedShardCount()}/3)</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${p.hasSword ? "is-done" : (sDone ? "is-now" : "")}"><span class="act-step-dot">II</span><span>FD加护剑盾</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${g.towersCut === 3 ? "is-done" : (p.hasSword ? "is-now" : "")}"><span class="act-step-dot">III</span><span>净塔(${g.towersCut}/3)</span></div>
        `;
      } else if (g.act === 2) {
        stepper.innerHTML = `
          <span class="act-badge">第二章</span>
          <div class="act-step ${g.stage > 0 ? "is-done" : "is-now"}"><span class="act-step-dot">IV</span><span>充值触手</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${g.stage > 1 ? "is-done" : (g.stage === 1 ? "is-now" : "")}"><span class="act-step-dot">V</span><span>破四触(${g.tentaclesCut}/4)</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${g.stage > 2 ? "is-done" : (g.stage === 2 ? "is-now" : "")}"><span class="act-step-dot">VI</span><span>救公主</span></div>
        `;
      } else {
        const a3 = g.act3;
        stepper.innerHTML = `
          <span class="act-badge">第三章</span>
          <div class="act-step ${g.stage > 1 ? "is-done" : "is-now"}"><span class="act-step-dot">VII</span><span>群触(${Math.min(4, g.tentaclesCut)}/4)</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${g.stage > 2 ? "is-done" : (g.stage === 2 ? "is-now" : "")}"><span class="act-step-dot">VIII</span><span>轮触墓碑(${a3.relayDoneCount}/${a3.relayTotal})</span></div>
          <span class="act-sep"></span>
          <div class="act-step ${a3.finaleFreeze ? "is-done" : (g.stage === 3 ? "is-now" : "")}"><span class="act-step-dot">IX</span><span>${a3.bossForm === "human" ? "追击人形" : "决战龙人"}</span></div>
        `;
      }

      // 顶部副条：仅在第二幕触手印记叠加时轻提示
      const subHud = document.getElementById("sub-hud-pill");
      if (g.act === 2 && g.stage === 1 && p.tentacleMarks > 0) {
        subHud.className = "sub-hud-pill show tabular";
        subHud.innerHTML = `<span>⛓️ 触手印记 ${p.tentacleMarks} / 2 · 满印记将引动命运判决</span>`;
      } else {
        subHud.className = "sub-hud-pill";
      }

      // 同步顶部微型章节 3 点进度（替代原左下角重复章节步进条，解放战场空间！）
      const dotsEl = document.getElementById("mission-step-dots");
      if (dotsEl) {
        let states = ["is-now", "", ""];
        if (g.act === 1) {
          const sDone = p.shieldState !== "shards";
          states = [
            sDone ? "is-done" : "is-now",
            p.hasSword ? "is-done" : (sDone ? "is-now" : ""),
            g.towersCut === 3 ? "is-done" : (p.hasSword ? "is-now" : ""),
          ];
        } else if (g.act === 2) {
          states = [
            g.stage > 0 ? "is-done" : "is-now",
            g.stage > 1 ? "is-done" : (g.stage === 1 ? "is-now" : ""),
            g.stage > 2 ? "is-done" : (g.stage === 2 ? "is-now" : ""),
          ];
        } else {
          const a3 = g.act3;
          states = [
            g.stage > 1 ? "is-done" : (g.stage === 1 ? "is-now" : ""),
            g.stage > 2 ? "is-done" : (g.stage === 2 ? "is-now" : ""),
            a3.finaleFreeze ? "is-done" : (g.stage === 3 ? "is-now" : ""),
          ];
        }
        dotsEl.innerHTML = states.map((cls) => `<i class="m-dot ${cls}"></i>`).join("");
      }

      // 顶部正中「寓言/防封原理与操作提示飘带」
      const mBar = document.getElementById("mission-guide-bar");
      const mTag = document.getElementById("mission-tag");
      const mTxt = document.getElementById("mission-text");
      mBar.classList.remove("is-warn", "is-princess");

      const curArmorNow = getPlayerArmor();
      if (curArmorNow > (g.maxArmorThisLife || 0)) g.maxArmorThisLife = curArmorNow;

      if (p.kycDebuffActive) {
        mBar.classList.add("is-warn"); mTag.textContent = "触发 KYC";
        mTxt.textContent = "「血≤70 触发 KYC！速捡远方翠钥，否则持续掉血且死了没法申诉」";
      } else if (p.shieldState === "dropped") {
        mBar.classList.add("is-warn"); mTag.textContent = p.hadBlessedBeforeDrop ? "套装脱落" : "节点断流";
        mTxt.textContent = p.hadBlessedBeforeDrop
          ? (g.act === 3
            ? "「FD 加护剑盾脱落（绯红披风保留），快捡回来恢复防护与自动清怪！」"
            : "「FD 加护剑盾掉了！快捡回来恢复防断流护甲和自动清环境。」")
          : "「节点断流，Clash 护甲掉了！快捡回来（领 FD 加护剑盾锁住不掉）」";
      } else if (g.act === 3) {
        const a3 = g.act3;
        if (a3.finaleFreeze) {
          mTag.textContent = "终局定格";
          mTxt.textContent = "「时间静止，Dario 挥动魔杖召唤出了 Claude……」";
        } else if (a3.introAnim > 0) {
          mTag.textContent = "第三章 · 觉醒";
          mTxt.textContent = `「历史阵亡化为 ${a3.bossMaxHp} 血！骑龙 Dario 正在融合变身龙人！」`;
        } else if (a3.tombstones.length > 0) {
          mBar.classList.add("is-warn"); mTag.textContent = "墓碑护盾";
          mTxt.textContent = `「龙人唤出你的 ${a3.tombstones.length} 座 403 封号墓碑护主！横扫劈碎全部墓碑破防！」`;
        } else if (a3.bossForm === "human") {
          mBar.classList.add("is-princess"); mTag.textContent = "半血截杀";
          mTxt.textContent = "「人形 Dario 高速逃窜！斜线预判切角拦截，将其逼至最后 1 血！」";
        } else if (g.stage === 1) {
          mTag.textContent = "第三章 · 一节";
          mTxt.textContent = "「四条狂暴加速触手齐出！先斩断群触破阵（绯红披风永不脱落）。」";
        } else if (g.stage === 2) {
          mTag.textContent = "第三章 · 二节";
          mTxt.textContent = `「触手逐条 30s 接替（${a3.relayDoneCount}/${a3.relayTotal}），劈碎嘲讽墓碑破高甲！」`;
        } else {
          mTag.textContent = "第三章 · 三节";
          mTxt.textContent = "「高甲嗜血龙人近战肉搏（击中吸 10 回 20）！削至半血打回人形！」";
        }
      } else if (p.hasClaude) {
        mBar.classList.add("is-princess");
        mTag.textContent = "公主守望";
        mTxt.textContent = PRINCESS_CHEER_LINES[g.princessCheerIdx];
      } else if (g.act === 1) {
        if (p.shieldState === "shards") {
          mTag.textContent = "第一章 · 1/3";
          mTxt.innerHTML = !g.moreShardsSpawned
            ? "「先捡 <strong>Clash 安装</strong> 碎片护体 · 没领 FD 加护剑盾前需 <strong>左键点杀</strong> 影怪（右键嘲讽引龙息探测球）。」"
            : `「集齐碎片(${collectedShardCount()}/3)合成 Clash 护甲，<strong>左键点杀</strong>首只影怪召唤 FD 加护剑盾。」`;
        } else if (!p.hasSword) {
          mTag.textContent = "第一章 · 2/3";
          mTxt.innerHTML = g.mobsCleared < 1
            ? "「节点每 15s 会断流掉 Clash 护甲：<strong>左键点杀 1 只影怪</strong>召唤 FD 加护剑盾锁住防线！」"
            : `<span class="mission-formula-chip">FD 加护剑盾 = 防断流 + 自动清环境</span> 「速领远方发光套装！」`;
        } else {
          mTag.textContent = "第一章 · 3/3";
          mTxt.textContent = curArmorNow >= 30
            ? "「套装防护已拉满，普通龙息龙息探测球不破甲！自动清完 3 塔进二章（右键嘲讽可试探防线）。」"
            : `「FD 加护剑盾就位：靠近自动清环境不用手点，顺手清掉 3 座固定塔（${g.towersCut}/3）进二章。」`;
        }
      } else {
        mTag.textContent = g.stage === 0 ? "第二章 · 1/3" : (g.stage === 2 ? "血契仪式" : "暗影圣坛");
        mTxt.textContent = g.stage === 0
          ? "「先斩断【充值渠道】触手并躲开地面雷区，唤醒 Claude 公主。」"
          : (g.stage === 2
            ? "「恶龙暂息，靠近圣坛中央献祭微末之血唤醒 Claude 公主。」"
            : `「四条风控红线触手守坛（${g.tentaclesCut}/4），每种在场唯一，死后 60 秒复生。」`);
      }

      // 底部正中紧凑动作条：只放装备与被动技能
      const shardsGroup = document.getElementById("dock-shards-group");
      const entityGroup = document.getElementById("dock-entity-group");
      const blessedStack = document.getElementById("dock-blessed-stack");
      const skillsSep = document.getElementById("dock-skills-sep");
      const skillsGroup = document.getElementById("dock-skills-group");

      if (!p.hasSword && p.shieldState === "shards") {
        shardsGroup.style.display = "flex";
        entityGroup.style.display = "none";
        blessedStack.style.display = "none";
        skillsSep.style.display = "none";
        skillsGroup.style.display = "none";

        SHARD_TYPES.forEach((s) => {
          const el = document.getElementById(`shard-${s.key}`);
          el.classList.toggle("is-on", p.shards[s.key]);
          document.getElementById(`shard-${s.key}-sub`).textContent = p.shards[s.key] ? "已拾" : "未拾";
        });
        document.getElementById("shard-craft-sub").textContent = `${collectedShardCount()}/3`;
      } else if (!p.hasSword) {
        shardsGroup.style.display = "none";
        entityGroup.style.display = "flex";
        blessedStack.style.display = "none";
        skillsSep.style.display = "none";
        skillsGroup.style.display = "none";

        const entitySlot = document.getElementById("slot-entity-shield");
        entitySlot.classList.toggle("is-on", p.shieldState === "entity");
        entitySlot.classList.toggle("is-dropped", p.shieldState === "dropped");
        const nameEl = document.getElementById("entity-shield-name");
        const subEl = document.getElementById("entity-shield-sub");
        const barEl = document.getElementById("entity-shield-bar");
        if (p.shieldState === "dropped") {
          nameEl.textContent = "Clash护甲";
          subEl.textContent = "已脱落";
          barEl.style.width = "0%";
        } else {
          nameEl.textContent = "Clash护甲";
          subEl.textContent = `+${getPlayerArmor()}甲·${p.entityTimer.toFixed(1)}s`;
          barEl.style.width = `${Math.max(0, (p.entityTimer / ENTITY_SHIELD_TTL) * 100)}%`;
        }
      } else {
        shardsGroup.style.display = "none";
        entityGroup.style.display = "none";
        blessedStack.style.display = "flex";
        skillsSep.style.display = "block";
        skillsGroup.style.display = "flex";

        const chipClash = document.getElementById("chip-clash-shield");
        const chipFd = document.getElementById("chip-fd-set");
        const fdSub = document.getElementById("chip-fd-sub");
        const isDrop = p.shieldState === "dropped";
        chipClash.classList.toggle("is-dropped", isDrop);
        chipClash.classList.toggle("is-on", !isDrop);
        chipFd.classList.toggle("is-dropped", isDrop);
        chipFd.classList.toggle("is-blessed", !isDrop);
        if (fdSub) fdSub.textContent = isDrop ? "已脱落" : "自动清·防断流";

        // 3 个 30s 被动技能槽
        ["blink", "stealth", "knock"].forEach((k) => {
          const el = document.getElementById(`auto-${k}`);
          const cdEl = document.getElementById(`cd-auto-${k}`);
          const rem = p.cds[k];
          el.classList.toggle("is-blessed", p.shieldState === "blessed" && rem <= 0.05);
          el.classList.toggle("is-cooling", p.shieldState === "blessed" && rem > 0.05);
          cdEl.textContent = `${rem.toFixed(1)}s`;
        });
      }
    }

    // =========================================================================
    // 10. 输入绑定（全程保留 WASD + P/Esc 暂停）
    // =========================================================================
    function updateMouse(e) {
      const r = canvas.getBoundingClientRect();
      input.mouseX = e.clientX - r.left; input.mouseY = e.clientY - r.top;
    }
    canvas.addEventListener("mouseenter", (e) => { input.inside = true; updateMouse(e); });
    canvas.addEventListener("mouseleave", () => { input.inside = false; input.leftDown = false; });
    canvas.addEventListener("mousemove", updateMouse);
    canvas.addEventListener("mousedown", (e) => {
      updateMouse(e);
      if (g.act === 3 && g.act3 && g.act3.finaleFreeze) {
        const ff = g.act3.finaleFreeze;
        // 仅允许在同意/放弃结局过场播过 1.5s 后点击快进结算，5 秒召唤与双抉择期间严禁误跳过！
        if ((ff.phase === "agree" || ff.phase === "refuse") && ff.t >= 1.5 && !ff.modalOpened) {
          ff.modalOpened = true;
          openChapter3FableModal(ff.endingBranch);
        }
        return;
      }
      if (e.button === 0) {
        input.leftDown = true;
        if (!g.paused && !g.over && !g.player.appealPending) {
          triggerSwordSlash(Math.atan2(input.mouseY - g.player.y, input.mouseX - g.player.x), true);
        }
      } else if (e.button === 2) {
        e.preventDefault();
        triggerTauntSkill();
      }
    });
    window.addEventListener("mouseup", (e) => { if (e.button === 0) input.leftDown = false; });
    canvas.addEventListener("contextmenu", (e) => e.preventDefault());

    window.addEventListener("keydown", (e) => {
      const tag = document.activeElement && document.activeElement.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA") return;
      if (document.getElementById("wish-overlay").classList.contains("show")) {
        if (e.key === "Escape" && hasPickedOnce) closeWishModal();
        return;
      }
      const k = e.key.toLowerCase();
      if (k === "p" || e.key === "Escape") { e.preventDefault(); togglePause(); return; }
      if (e.key === "Shift") {
        // 标准动作游戏：随时按 Shift 可主动做出前推举盾格挡架势（有盾时生效）
        const p = g.player;
        if (!g.paused && !g.over && !p.appealPending && g.playerBorn && (p.shieldState === "entity" || p.shieldState === "blessed") && p.blockAnim <= 0.08) {
          const aimAng = input.inside ? Math.atan2(input.mouseY - p.y, input.mouseX - p.x) : (p.facing > 0 ? 0 : Math.PI);
          triggerShieldBlockVisual(p.shieldState === "blessed" ? "#fbbf24" : "#60a5fa", aimAng);
          playSfx("block");
        }
        return;
      }
      if (k === "w" || k === "arrowup") input.keys.w = true;
      if (k === "a" || k === "arrowleft") input.keys.a = true;
      if (k === "s" || k === "arrowdown") input.keys.s = true;
      if (k === "d" || k === "arrowright") input.keys.d = true;
    });
    window.addEventListener("keyup", (e) => {
      const k = e.key.toLowerCase();
      if (k === "w" || k === "arrowup") input.keys.w = false;
      if (k === "a" || k === "arrowleft") input.keys.a = false;
      if (k === "s" || k === "arrowdown") input.keys.s = false;
      if (k === "d" || k === "arrowright") input.keys.d = false;
    });

    function setTheme(next) {
      theme = next;
      document.documentElement.setAttribute("data-theme", next);
      document.getElementById("btn-theme-dark").classList.toggle("active", next === "dark");
      document.getElementById("btn-theme-light").classList.toggle("active", next === "light");
    }
    function toggleTheme() { setTheme(theme === "dark" ? "light" : "dark"); }
    function toggleSound() {
      soundEnabled = !soundEnabled;
      const btn = document.getElementById("btn-sound");
      if (btn) {
        btn.classList.toggle("is-muted", !soundEnabled);
        btn.setAttribute("aria-pressed", soundEnabled ? "true" : "false");
      }
    }
    function showToast(title, sub) {
      const st = document.getElementById("toast-stack");
      const el = document.createElement("div");
      el.className = "toast-item";
      el.innerHTML = `<div>${escapeHtml(title)}</div><div class="toast-sub">${escapeHtml(sub)}</div>`;
      st.appendChild(el);
      setTimeout(() => el.remove(), 2800);
    }

    let lastTs = performance.now();
    function loop(now) {
      const dt = Math.min(0.05, (now - lastTs) / 1000);
      lastTs = now;
      update(dt);
      render();
      requestAnimationFrame(loop);
    }

    // =========================================================================
    // AI 工具箱 · 紧凑双入口大厅 & 独立功能祈愿池（游戏与祈愿 100% 隔离）
    // =========================================================================
    const HUB_WISH_SERVICES = [
      { id: "pure_isp", name: "独享纯净家宽", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><rect x="2" y="3" width="20" height="14" rx="2"></rect><path d="M8 21h8M12 17v4"></path></svg>' },
      { id: "claude_pro", name: "Claude成品PRO", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><path d="M12 2l3 7h7l-5.5 4.2L18.5 21 12 16.8 5.5 21l2-7.8L2 9h7z"></path></svg>' },
      { id: "kyc_pass", name: "KYC服务", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><rect x="3" y="5" width="18" height="14" rx="2"></rect><circle cx="9" cy="11" r="2"></circle><path d="M15 10h3M15 14h3M7 16c.8-1.2 3.2-1.2 4 0"></path></svg>' },
      { id: "multi_iso", name: "多账户隔离", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"></path></svg>' },
      { id: "ai_topup", name: "AI直充服务", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>' },
      { id: "mcp_hub", name: "MCP可视化管理", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"></path></svg>' },
      { id: "cheap_pay", name: "低价代充", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><circle cx="12" cy="12" r="9"></circle><path d="M12 7v10M15 9.5c0-1.1-1.3-2-3-2s-3 .9-3 2 1.3 2 3 2 3 .9 3 2-1.3 2-3 2-3-.9-3-2"></path></svg>' },
      { id: "us_gift", name: "美区礼品卡", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><rect x="2" y="5" width="20" height="14" rx="2"></rect><path d="M2 10h20"></path></svg>' },
      { id: "gmail_acc", name: "Gmail账户", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><rect x="2" y="4" width="20" height="16" rx="2"></rect><path d="m22 7-10 6L2 7"></path></svg>' },
      { id: "team_duo", name: "Team组队", icon: '<svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle><path d="M23 21v-2a4 4 0 0 0-3-3.87"></path><path d="M16 3.13a4 4 0 0 1 0 7.75"></path></svg>' },
    ];

    let hubMode = true;
    let gameStartedOnce = false;
    const wishVotes = new Set();
    const customWishList = [];
    let wishCustomQuotaUsed = 0;
    let pendingHubWishId = null;
    let hubToastTimer = null;

    function showHubToast(msg) {
      const box = document.getElementById("hub-toast");
      const txt = document.getElementById("hub-toast-text");
      if (!box || !txt) return;
      txt.textContent = msg;
      box.classList.add("show");
      if (hubToastTimer) clearTimeout(hubToastTimer);
      hubToastTimer = setTimeout(() => box.classList.remove("show"), 2400);
    }

    function updatePreviewBarState() {
      const btnHub = document.getElementById("btn-view-hub");
      const btnWish = document.getElementById("btn-view-wish");
      const btnGame = document.getElementById("btn-view-game");
      const wishOpen = document.getElementById("hub-wish-overlay")?.classList.contains("show");
      if (btnHub) btnHub.classList.toggle("active", hubMode && !wishOpen);
      if (btnWish) btnWish.classList.toggle("active", !!wishOpen);
      if (btnGame) btnGame.classList.toggle("active", !hubMode);
    }

    function syncHubCardsUi() {
      // 同步游戏卡片纯游戏数据（与祈愿零交集；4 项独立互斥统计 + 挂起续战状态提示）
      const survEl = document.getElementById("hub-st-survived");
      const winsEl = document.getElementById("hub-st-wins");
      const noKycEl = document.getElementById("hub-st-nokyc");
      const failsEl = document.getElementById("hub-st-fails");
      const chPill = document.getElementById("hub-game-chapter-pill");
      const ctaTxt = document.getElementById("hub-game-cta-txt");
      const ftHint = document.getElementById("hub-game-ft-hint");
      if (survEl) survEl.textContent = String(battleStats.survivedClears);
      if (winsEl) winsEl.textContent = String(battleStats.appealWins);
      if (noKycEl) noKycEl.textContent = String(battleStats.noKycDeaths);
      if (failsEl) failsEl.textContent = String(battleStats.appealFails);

      const hasSuspendedRun = !!(gameStartedOnce && g.playerBorn && !g.over);
      if (chPill) {
        chPill.textContent = hasSuspendedRun
          ? `已暂停 · 第 ${getCurrentLifeNumber()} 世 第 ${g.act} 章`
          : `最高第 ${battleStats.maxChapterReached} 章`;
      }
      if (ctaTxt) {
        ctaTxt.textContent = hasSuspendedRun ? "继续试炼" : "进入试炼";
      }
      if (ftHint) {
        ftHint.textContent = hasSuspendedRun
          ? "进度已暂停保留 · 点击继续续战"
          : "WASD 走位 · 左键挥剑 · 暂离保留进度";
      }

      // 同步祈愿卡片纯投票数据（与游戏零交集）
      const totalVoted = wishVotes.size + customWishList.length;
      const leftQuota = Math.max(0, 3 - wishCustomQuotaUsed);
      const wishPill = document.getElementById("hub-wish-count-pill");
      if (wishPill) {
        if (totalVoted > 0) {
          wishPill.classList.add("is-ok");
          wishPill.innerHTML = `<span class="tool-card-pill-dot"></span><span>已愿 ${totalVoted} 项</span>`;
        } else {
          wishPill.classList.remove("is-ok");
          wishPill.textContent = `${HUB_WISH_SERVICES.length} 项可选`;
        }
      }

      const previewRow = document.getElementById("hub-wish-preview-row");
      if (previewRow) {
        const pickedNames = [];
        HUB_WISH_SERVICES.forEach((item) => {
          if (wishVotes.has(item.id)) pickedNames.push(item.name);
        });
        customWishList.forEach((n) => pickedNames.push(n));

        if (pickedNames.length > 0) {
          const shown = pickedNames.slice(0, 2);
          const rest = pickedNames.length - shown.length;
          previewRow.innerHTML =
            shown.map((n) => `<span class="tool-wish-chip is-picked"><span class="tool-wish-chip-dot"></span><span>${escapeHtml(n)}</span></span>`).join("")
            + (rest > 0 ? `<span class="tool-wish-more tabular">+${rest}</span>` : `<span class="tool-wish-more">已记录</span>`);
        } else {
          previewRow.innerHTML = `
            <span class="tool-wish-chip">独享纯净家宽</span>
            <span class="tool-wish-chip">MCP可视化管理</span>
            <span class="tool-wish-more tabular">+8</span>
          `;
        }
      }

      const quotaHint = document.getElementById("hub-wish-quota-hint");
      if (quotaHint) {
        quotaHint.textContent = wishCustomQuotaUsed > 0
          ? `今日自定义剩余 ${leftQuota}/3 次`
          : "每次单选 1 项 · 自定义限 10 字";
      }

      const ftInfo = document.getElementById("hub-wish-ft-info");
      if (ftInfo) {
        ftInfo.innerHTML = `已提交 <b>${totalVoted}</b> 项 · 今日自定义剩余 <b>${leftQuota}/3</b> 次`;
      }
      syncHubCustomInputState();
      syncHubWishSubmitBtn();
    }

    const HUB_CUSTOM_PLACEHOLDER_DEFAULT = "或写下你最想要的新功能（限 10 字，每日 3 次）...";
    const HUB_CUSTOM_PLACEHOLDER_FULL = "今日自定义名额已满（3/3），可直接选择上方预设项";

    function syncHubCustomInputState() {
      const inputEl = document.getElementById("hub-custom-wish-input");
      const cntEl = document.getElementById("hub-custom-wish-count");
      const isFull = wishCustomQuotaUsed >= 3;
      if (inputEl) {
        inputEl.disabled = isFull;
        inputEl.placeholder = isFull ? HUB_CUSTOM_PLACEHOLDER_FULL : HUB_CUSTOM_PLACEHOLDER_DEFAULT;
        if (isFull && inputEl.value) {
          inputEl.value = "";
        }
      }
      if (cntEl) {
        cntEl.textContent = isFull ? "3/3" : `${inputEl ? sanitizeCustomWish(inputEl.value).length : 0}/10`;
        cntEl.classList.toggle("is-full", isFull);
      }
    }

    function syncHubWishSubmitBtn() {
      const btn = document.getElementById("btn-hub-wish-submit");
      if (!btn) return;
      const inputEl = document.getElementById("hub-custom-wish-input");
      const customText = inputEl && !inputEl.disabled ? sanitizeCustomWish(inputEl.value).trim() : "";
      const hasPreset = Boolean(pendingHubWishId);
      const hasCustom = customText.length > 0 && wishCustomQuotaUsed < 3;
      btn.disabled = !(hasPreset || hasCustom);
    }

    function clearHubWishDraft() {
      pendingHubWishId = null;
      const el = document.getElementById("hub-custom-wish-input");
      if (el) el.value = "";
      syncHubCustomInputState();
    }

    function renderHubWishGrid() {
      const grid = document.getElementById("hub-wish-grid");
      if (!grid) return;
      grid.innerHTML = "";
      HUB_WISH_SERVICES.forEach((item) => {
        const isSelected = pendingHubWishId === item.id;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "hub-wish-item" + (isSelected ? " is-voted" : "");
        btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
        btn.onclick = () => selectHubWishService(item);
        btn.innerHTML = `
          <span class="hub-wish-item-left">
            <span class="hub-wish-item-ico">${item.icon}</span>
            <span class="hub-wish-item-name">${escapeHtml(item.name)}</span>
          </span>
          <span class="hub-wish-check" aria-hidden="true"></span>
        `;
        grid.appendChild(btn);
      });
      syncHubCardsUi();
    }

    function selectHubWishService(item) {
      // 严格单选：选中仅作待提交高亮，不立即投票；再次点击同一项可取消选中
      if (pendingHubWishId === item.id) {
        pendingHubWishId = null;
      } else {
        pendingHubWishId = item.id;
        // 选中上方预设项时清空下方输入框草稿，保证每次只能提交 1 个祈愿
        const el = document.getElementById("hub-custom-wish-input");
        if (el && el.value) {
          el.value = "";
          const cnt = document.getElementById("hub-custom-wish-count");
          if (cnt) cnt.textContent = "0/10";
        }
      }
      renderHubWishGrid();
    }

    function onHubCustomFocus() {
      if (wishCustomQuotaUsed >= 3) return;
      // 选中/聚焦下方输入框时，上方预设选项选中效果立即消失
      if (pendingHubWishId !== null) {
        pendingHubWishId = null;
        renderHubWishGrid();
      } else {
        syncHubWishSubmitBtn();
      }
    }

    function onHubCustomInput() {
      const el = document.getElementById("hub-custom-wish-input");
      if (!el || wishCustomQuotaUsed >= 3) {
        syncHubCustomInputState();
        syncHubWishSubmitBtn();
        return;
      }
      const clean = sanitizeCustomWish(el.value);
      if (el.value !== clean) el.value = clean;
      const cnt = document.getElementById("hub-custom-wish-count");
      if (cnt) cnt.textContent = `${clean.length}/10`;
      if (pendingHubWishId !== null) {
        pendingHubWishId = null;
        renderHubWishGrid();
      } else {
        syncHubWishSubmitBtn();
      }
    }

    function submitHubWishSelection() {
      const el = document.getElementById("hub-custom-wish-input");
      const customText = el ? sanitizeCustomWish(el.value).trim() : "";

      if (pendingHubWishId) {
        const picked = HUB_WISH_SERVICES.find((s) => s.id === pendingHubWishId);
        if (!picked) return null;
        wishVotes.add(picked.id);
        clearHubWishDraft();
        setDialogOverlayOpen("hub-wish-overlay", false);
        renderHubWishGrid();
        updatePreviewBarState();
        showHubToast(`已提交祈愿 · ${picked.name}`);
        return { kind: "preset", id: picked.id, name: picked.name };
      }

      if (customText) {
        if (wishCustomQuotaUsed >= 3) {
          syncHubCustomInputState();
          showHubToast("今日自定义名额已满（3/3）");
          return null;
        }
        wishCustomQuotaUsed += 1;
        if (!customWishList.includes(customText)) customWishList.push(customText);
        clearHubWishDraft();
        setDialogOverlayOpen("hub-wish-overlay", false);
        renderHubWishGrid();
        updatePreviewBarState();
        showHubToast(`已提交祈愿 · ${customText}`);
        return { kind: "custom", text: customText };
      }

      return null;
    }

    function openHubWishModal() {
      if (!hubMode) enterHubMode();
      clearHubWishDraft();
      renderHubWishGrid();
      setDialogOverlayOpen("hub-wish-overlay", true);
      updatePreviewBarState();
    }

    function cancelHubWishModal() {
      clearHubWishDraft();
      setDialogOverlayOpen("hub-wish-overlay", false);
      syncHubCardsUi();
      updatePreviewBarState();
    }

    function closeHubWishModal() {
      cancelHubWishModal();
    }

    function enterHubMode() {
      hubMode = true;
      g.paused = true;
      input.leftDown = false;
      document.body.classList.add("view-is-hub");
      document.body.classList.remove("view-is-game");
      const main = document.getElementById("main-area");
      if (main) {
        main.classList.add("is-hub-mode");
        main.classList.remove("is-game-mode");
      }
      const titleEl = document.getElementById("page-title-txt");
      const subEl = document.getElementById("page-sub-txt");
      if (titleEl) titleEl.textContent = "AI 工具箱";
      if (subEl) subEl.textContent = "防封互动试炼与生态功能祈愿入口 · 持续演进中";
      closeTopPopovers();
      setDialogOverlayOpen("spotlight-tour", false);
      document.getElementById("hero-wasd-hint")?.classList.remove("show");
      spotlightState.active = false;
      spotlightState.queue = [];
      setDialogOverlayOpen("codex-overlay", false);
      syncTopBarArenaControls();
      syncHubCardsUi();
      updatePreviewBarState();
    }

    function returnToHubFromGame() {
      // 硬规则：没有中途放弃选项！无论当前是否已经手动暂停，暂离返回工具箱一律保留当前进度并保持暂停态！
      closeTopPopovers();
      setDialogOverlayOpen("codex-overlay", false);
      setDialogOverlayOpen("spotlight-tour", false);
      document.getElementById("hero-wasd-hint")?.classList.remove("show");
      spotlightState.active = false;
      spotlightState.queue = [];
      if (gameStartedOnce && g.playerBorn && !g.over) {
        if (g.pendingChapterModal) {
          g.paused = true;
          hideResultOverlay();
        } else if (g.player.appealPending) {
          g.paused = true;
        } else {
          setPauseState(true);
        }
      } else {
        hideResultOverlay();
        document.getElementById("pause-overlay")?.classList.remove("show");
        arenaFrame.classList.remove("is-paused");
      }
      enterHubMode();
    }

    function enterGameFromHub() {
      setDialogOverlayOpen("hub-wish-overlay", false);
      hubMode = false;
      document.body.classList.remove("view-is-hub");
      document.body.classList.add("view-is-game");
      const main = document.getElementById("main-area");
      if (main) {
        main.classList.remove("is-hub-mode");
        main.classList.add("is-game-mode");
      }
      const titleEl = document.getElementById("page-title-txt");
      if (titleEl) titleEl.textContent = "封号骑士传";
      requestAnimationFrame(() => {
        resizeCanvas();
        if (!gameStartedOnce || !g.playerBorn || g.over) {
          // 仅在首次进入或上一世已正式死亡/通关后，才新建账号开启新一世！
          // 严禁开局弹出文字引导弹窗：玩家可直接自由移动，角色身旁轻浮 WASD 提示，随后按事件触发聚光灯高亮！
          gameStartedOnce = true;
          hasPickedOnce = true;
          startAct1(false, false);
        } else if (g.pendingChapterModal === "ch1_clear") {
          openChapter1ClearModal(0);
        } else if (g.pendingChapterModal === "ch2_clear") {
          openChapter2FinaleModal(0);
        } else if (g.player.appealPending) {
          g.paused = true;
        } else {
          // 暂离后重新进入：严格保持原来的暂停进度与暂停态，绝不自动开打误伤、也绝不重开！
          setPauseState(true);
        }
        syncHud();
      });
      updatePreviewBarState();
    }

    window.addEventListener("keydown", (e) => {
      if (spotlightState.active && (e.key === "Escape" || e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        dismissSpotlightStep();
        return;
      }
      if (e.key === "Escape") {
        if (document.getElementById("codex-overlay")?.classList.contains("show")) {
          e.stopImmediatePropagation();
          closeCodexModal();
          return;
        }
        if (document.getElementById("hub-wish-overlay")?.classList.contains("show")) {
          e.stopImmediatePropagation();
          closeHubWishModal();
          return;
        }
      }
    }, true);

    document.addEventListener("click", (e) => {
      const t = e.target;
      if (!t.closest?.("#stats-wrap") && !t.closest?.("#records-wrap")) {
        closeTopPopovers();
      }
    });
  
    resizeCanvas();
    renderHubWishGrid();
    syncStatsUi();
    renderChronicle();
    enterHubMode();
    if (location.hash === "#wish") openHubWishModal();
    if (location.hash === "#game") enterGameFromHub();
    if (location.hash === "#light") setTheme("light");
    requestAnimationFrame(loop);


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
