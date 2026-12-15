import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = process.cwd();
const GAME_JS_PATH = path.join(ROOT, "public", "aitools-game", "game.js");
const INDEX_HTML_PATH = path.join(ROOT, "public", "aitools-game", "index.html");
const GAME_JS_SOURCE = fs.readFileSync(GAME_JS_PATH, "utf8");
const INDEX_HTML_SOURCE = fs.readFileSync(INDEX_HTML_PATH, "utf8");
const HTML_ELEMENT_SPECS = (() => {
  const specs = new Map();
  const re = /<([a-z0-9-]+)\b[^>]*\bid="([^"]+)"/gi;
  let m;
  while ((m = re.exec(INDEX_HTML_SOURCE)) !== null) {
    specs.set(m[2], m[1].toLowerCase());
  }
  return specs;
})();
const STORAGE_KEY = "fd_aitools_game_state_v1";

/**
 * 极简 DOM 元素桩（零外部依赖，支持 classList / attributes / children / value / disabled / canvas 2D ctx）
 */
class MockClassList {
  constructor(owner) {
    this._owner = owner;
    this._set = new Set();
  }
  add(...names) {
    names.forEach((n) => {
      if (n) this._set.add(String(n));
    });
  }
  remove(...names) {
    names.forEach((n) => this._set.delete(String(n)));
  }
  toggle(name, force) {
    const key = String(name);
    if (force === undefined) {
      if (this._set.has(key)) {
        this._set.delete(key);
        return false;
      }
      this._set.add(key);
      return true;
    }
    if (force) {
      this._set.add(key);
      return true;
    }
    this._set.delete(key);
    return false;
  }
  contains(name) {
    return this._set.has(String(name));
  }
}

function createNoopCanvasContext() {
  const noop = () => {};
  const grad = { addColorStop: noop };
  return new Proxy(
    {
      canvas: { width: 960, height: 540 },
      measureText: (txt) => ({ width: String(txt || "").length * 8 }),
      createLinearGradient: () => grad,
      createRadialGradient: () => grad,
      getImageData: () => ({ data: new Uint8ClampedArray(16) }),
      save: noop,
      restore: noop,
      clearRect: noop,
      fillRect: noop,
      strokeRect: noop,
      beginPath: noop,
      closePath: noop,
      moveTo: noop,
      lineTo: noop,
      arc: noop,
      ellipse: noop,
      rect: noop,
      roundRect: noop,
      fill: noop,
      stroke: noop,
      clip: noop,
      translate: noop,
      rotate: noop,
      scale: noop,
      setTransform: noop,
      drawImage: noop,
      fillText: noop,
      strokeText: noop,
      setLineDash: noop,
    },
    {
      get(target, prop) {
        if (prop in target) return target[prop];
        return noop;
      },
      set(target, prop, val) {
        target[prop] = val;
        return true;
      },
    }
  );
}

class MockElement {
  constructor(tagName = "div", id = "") {
    this.tagName = String(tagName).toUpperCase();
    this.id = id;
    this.className = "";
    this.classList = new MockClassList(this);
    this.style = {};
    this.dataset = {};
    this.attributes = new Map();
    this.children = [];
    this.parentElement = null;
    this.textContent = "";
    this.innerHTML = "";
    this.value = "";
    this.placeholder = "";
    this.disabled = false;
    this.type = "";
    this.width = 960;
    this.height = 540;
    this.clientWidth = 960;
    this.clientHeight = 540;
    this.onclick = null;
    this._listeners = new Map();
    this._ctx2d = null;
  }
  setAttribute(k, v) {
    this.attributes.set(String(k), String(v));
  }
  getAttribute(k) {
    return this.attributes.has(String(k)) ? this.attributes.get(String(k)) : null;
  }
  removeAttribute(k) {
    this.attributes.delete(String(k));
  }
  appendChild(child) {
    if (child && typeof child === "object") {
      child.parentElement = this;
      this.children.push(child);
    }
    return child;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }
  getBoundingClientRect() {
    return { left: 0, top: 0, right: 960, bottom: 540, width: 960, height: 540 };
  }
  getContext(type) {
    if (type === "2d") {
      if (!this._ctx2d) this._ctx2d = createNoopCanvasContext();
      return this._ctx2d;
    }
    return null;
  }
  closest() {
    return null;
  }
  focus() {}
  blur() {}
  querySelector() {
    return null;
  }
  querySelectorAll() {
    return [];
  }
}

/**
 * 加载真实构建产物 public/aitools-game/game.js 到隔离 vm 沙箱
 */
function loadRealGameRuntime(options = {}) {
  const origin = options.origin ?? "http://127.0.0.1:1420";
  const hosted = options.hosted ?? true;
  const storageMap = options.storageMap ?? new Map();
  let setItemCount = 0;

  const localStorage = {
    getItem(key) {
      return storageMap.has(String(key)) ? storageMap.get(String(key)) : null;
    },
    setItem(key, value) {
      setItemCount += 1;
      storageMap.set(String(key), String(value));
    },
    removeItem(key) {
      storageMap.delete(String(key));
    },
    clear() {
      storageMap.clear();
    },
  };

  const elements = new Map();
  for (const [id, tag] of HTML_ELEMENT_SPECS.entries()) {
    elements.set(id, new MockElement(tag, id));
  }
  const submitBtn = elements.get("btn-hub-wish-submit");
  assert.ok(submitBtn, "index.html 必须包含 #btn-hub-wish-submit");
  submitBtn.textContent = "提交祈愿";
  submitBtn.disabled = true;

  const docListeners = new Map();
  const docEl = new MockElement("html");
  docEl.setAttribute("data-theme", "dark");
  const bodyEl = new MockElement("body");

  const document = {
    documentElement: docEl,
    body: bodyEl,
    getElementById(id) {
      return elements.get(id) ?? null;
    },
    createElement(tag) {
      return new MockElement(tag);
    },
    querySelector() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = docListeners.get(type);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
  };

  const winListeners = new Map();
  const postedMessages = [];
  const fakeParent = {
    postMessage(payload, targetOrigin) {
      postedMessages.push({
        payload: JSON.parse(JSON.stringify(payload)),
        targetOrigin,
      });
    },
  };

  // 可控定时器队列：允许测试精准触发客户端超时，不引入真实 sleep 等待
  let nextTimerId = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms = 0) => {
    const id = nextTimerId++;
    timers.set(id, { fn, ms });
    return id;
  };
  const fakeClearTimeout = (id) => {
    timers.delete(id);
  };

  const windowObj = {
    document,
    localStorage,
    location: { origin, hash: "", search: "" },
    devicePixelRatio: 1,
    innerWidth: 1280,
    innerHeight: 800,
    __FD_INITIAL_THEME: "dark",
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = winListeners.get(type);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    requestAnimationFrame() {
      return 1;
    },
    cancelAnimationFrame() {},
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    postMessage(payload, targetOrigin) {
      postedMessages.push({
        payload: JSON.parse(JSON.stringify(payload)),
        targetOrigin,
      });
    },
  };
  windowObj.window = windowObj;
  windowObj.self = windowObj;
  windowObj.parent = hosted ? fakeParent : windowObj;

  class MockImage {
    constructor() {
      this.complete = false;
      this.naturalWidth = 0;
      this.naturalHeight = 0;
      this._src = "";
    }
    set src(v) {
      this._src = String(v);
    }
    get src() {
      return this._src;
    }
  }

  const sandbox = {
    window: windowObj,
    self: windowObj,
    document,
    localStorage,
    location: windowObj.location,
    Element: MockElement,
    HTMLElement: MockElement,
    Image: MockImage,
    AudioContext: undefined,
    webkitAudioContext: undefined,
    requestAnimationFrame: windowObj.requestAnimationFrame,
    cancelAnimationFrame: windowObj.cancelAnimationFrame,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    setInterval: windowObj.setInterval,
    clearInterval: windowObj.clearInterval,
    performance: { now: () => 0 },
    navigator: { userAgent: "node-vm-test" },
    console,
    Math,
    Date,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    RegExp,
    Error,
    Promise,
    parseInt,
    parseFloat,
    isNaN,
    isFinite,
    URLSearchParams,
    crypto: globalThis.crypto,
  };

  const ctx = vm.createContext(sandbox);
  vm.runInContext(GAME_JS_SOURCE, ctx, { filename: "public/aitools-game/game.js" });

  // 清空启动阶段产生的统计持久化计数，方便单测精准断言每次祈愿行为的落盘次数
  const resetStorageWriteCount = () => {
    setItemCount = 0;
  };
  resetStorageWriteCount();

  const getWishPosts = () =>
    postedMessages.filter((m) => m.payload && m.payload.type === "fd-wishlist-submit");

  const dispatchHostMessage = (data, opts = {}) => {
    const ev = {
      source: "source" in opts ? opts.source : fakeParent,
      origin: "origin" in opts ? opts.origin : origin,
      data,
    };
    const handlers = winListeners.get("message") ?? [];
    for (const fn of handlers) {
      fn(ev);
    }
  };

  const readState = () =>
    JSON.parse(
      vm.runInContext(
        `JSON.stringify({
          wishVotes: Array.from(wishVotes),
          customWishList: [...customWishList],
          wishCustomQuotaUsed,
          pendingHubWishId,
        })`,
        ctx
      )
    );

  const readPersisted = () => {
    const raw = storageMap.get(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  };

  const triggerPendingTimeoutsByMs = (targetMs) => {
    const matched = [];
    for (const [id, item] of timers.entries()) {
      if (item.ms === targetMs) matched.push([id, item]);
    }
    for (const [id, item] of matched) {
      timers.delete(id);
      item.fn();
    }
    return matched.length;
  };

  return {
    ctx,
    window: windowObj,
    document,
    elements,
    storageMap,
    fakeParent,
    postedMessages,
    getWishPosts,
    dispatchHostMessage,
    readState,
    readPersisted,
    getStorageWriteCount: () => setItemCount,
    resetStorageWriteCount,
    triggerPendingTimeoutsByMs,
    run: (code) => vm.runInContext(code, ctx),
  };
}

test("预设票回执闭环：提交中绝不扣额/落盘，仅收到 ok===true 后入账且幂等持久化 1 次", () => {
  const rt = loadRealGameRuntime();

  rt.run(`
    openHubWishModal();
    selectHubWishService(HUB_WISH_SERVICES.find((s) => s.id === "claude_pro"));
  `);
  rt.resetStorageWriteCount();

  const ret = rt.run("submitHubWishSelection()");
  assert.equal(ret.kind, "preset");
  assert.equal(ret.pending, true);
  assert.ok(ret.requestId.startsWith("wish-"));

  // 提交在途：未入账、未落盘、按钮禁用并展示提交中状态
  const inFlight = rt.readState();
  assert.deepEqual(inFlight.wishVotes, []);
  assert.equal(rt.getStorageWriteCount(), 0);
  assert.equal(rt.elements.get("btn-hub-wish-submit").disabled, true);
  assert.equal(rt.elements.get("btn-hub-wish-submit").textContent, "正在提交祈愿…");
  assert.equal(rt.elements.get("hub-wish-ft-info").textContent, "正在提交祈愿…");

  const posts = rt.getWishPosts();
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].payload, {
    type: "fd-wishlist-submit",
    requestId: ret.requestId,
    selectedItems: ["Claude成品PRO"],
    customWishes: [],
  });

  // 注入同源父窗口 ok: true 回执
  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: ret.requestId, ok: true });

  const afterOk = rt.readState();
  assert.deepEqual(afterOk.wishVotes, ["claude_pro"]);
  assert.equal(afterOk.pendingHubWishId, null);
  assert.equal(rt.getStorageWriteCount(), 1);
  assert.deepEqual(rt.readPersisted().wishVotes, ["claude_pro"]);
  assert.match(rt.elements.get("hub-toast-text").textContent, /已提交祈愿/);
  assert.equal(rt.elements.get("hub-wish-overlay").classList.contains("show"), false);

  // 重复投递同一 requestId 的 ok: true 回执：必须幂等丢弃，不再落盘
  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: ret.requestId, ok: true });
  assert.equal(rt.getStorageWriteCount(), 1);
  assert.deepEqual(rt.readState().wishVotes, ["claude_pro"]);
});

test("自定义票云端拒绝（ok: false）：绝不扣额、保留草稿、展示失败提示并可立即重试成功", () => {
  const rt = loadRealGameRuntime();

  rt.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "一键云备份";
    onHubCustomInput();
  `);
  rt.resetStorageWriteCount();

  const first = rt.run("submitHubWishSelection()");
  assert.equal(first.kind, "custom");
  assert.equal(first.text, "一键云备份");
  assert.equal(first.pending, true);

  // 在途不扣额不落盘
  assert.equal(rt.readState().wishCustomQuotaUsed, 0);
  assert.deepEqual(rt.readState().customWishList, []);
  assert.equal(rt.getStorageWriteCount(), 0);

  // 收到云端拒绝回执 ok: false
  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: first.requestId, ok: false });

  const afterFail = rt.readState();
  assert.equal(afterFail.wishCustomQuotaUsed, 0);
  assert.deepEqual(afterFail.customWishList, []);
  assert.equal(rt.getStorageWriteCount(), 0);
  assert.equal(rt.elements.get("hub-custom-wish-input").value, "一键云备份");
  assert.equal(rt.elements.get("hub-custom-wish-input").disabled, false);
  assert.equal(rt.elements.get("btn-hub-wish-submit").disabled, false);
  assert.equal(rt.elements.get("btn-hub-wish-submit").textContent, "提交祈愿");
  assert.equal(
    rt.elements.get("hub-wish-ft-info").textContent,
    "提交失败，未扣减今日次数，请检查代理或网络后重试"
  );
  assert.equal(rt.elements.get("hub-wish-overlay").classList.contains("show"), true);

  // 保留草稿下直接再次提交重试并成功
  const retry = rt.run("submitHubWishSelection()");
  assert.equal(retry.kind, "custom");
  assert.notEqual(retry.requestId, first.requestId);
  assert.equal(rt.getWishPosts().length, 2);

  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: retry.requestId, ok: true });

  const afterRetryOk = rt.readState();
  assert.equal(afterRetryOk.wishCustomQuotaUsed, 1);
  assert.deepEqual(afterRetryOk.customWishList, ["一键云备份"]);
  assert.equal(rt.elements.get("hub-custom-wish-input").value, "");
  assert.equal(rt.getStorageWriteCount(), 1);
  assert.equal(rt.readPersisted().wishCustomQuotaUsed, 1);
  assert.deepEqual(rt.readPersisted().customWishList, ["一键云备份"]);
});

test("重复点击防重入：在途连点多次只发出 1 条 postMessage 且绝不提前扣额", () => {
  const rt = loadRealGameRuntime();

  rt.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "节点测速导出";
    onHubCustomInput();
  `);
  rt.resetStorageWriteCount();

  const r1 = rt.run("submitHubWishSelection()");
  const r2 = rt.run("submitHubWishSelection()");
  const r3 = rt.run("submitHubWishSelection()");

  assert.ok(r1 && r1.pending === true);
  assert.equal(r2, null);
  assert.equal(r3, null);
  assert.equal(rt.getWishPosts().length, 1);
  assert.equal(rt.readState().wishCustomQuotaUsed, 0);
  assert.equal(rt.getStorageWriteCount(), 0);
});

test("安全校验、乱序/迟到 requestId 与客户端超时回滚防护", () => {
  const rt = loadRealGameRuntime();

  rt.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "代理故障自愈";
    onHubCustomInput();
  `);
  rt.resetStorageWriteCount();

  const req1 = rt.run("submitHubWishSelection()");

  // 1) 非父窗口伪造 source -> 丢弃
  rt.dispatchHostMessage(
    { type: "fd-wishlist-ack", requestId: req1.requestId, ok: true },
    { source: {} }
  );
  // 2) 跨源 origin -> 丢弃
  rt.dispatchHostMessage(
    { type: "fd-wishlist-ack", requestId: req1.requestId, ok: true },
    { origin: "https://evil.example" }
  );
  // 3) 错误 requestId -> 丢弃
  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: "wish-999", ok: true });

  assert.equal(rt.readState().wishCustomQuotaUsed, 0);
  assert.deepEqual(rt.readState().customWishList, []);
  assert.equal(rt.getStorageWriteCount(), 0);

  // 4) 触发 12000ms 客户端超时保护 -> 自动回滚，不扣额、保留草稿、可重试
  const fired = rt.triggerPendingTimeoutsByMs(12000);
  assert.equal(fired, 1);
  assert.equal(rt.readState().wishCustomQuotaUsed, 0);
  assert.equal(rt.elements.get("hub-custom-wish-input").value, "代理故障自愈");
  assert.equal(rt.elements.get("btn-hub-wish-submit").disabled, false);
  assert.equal(
    rt.elements.get("hub-wish-ft-info").textContent,
    "提交失败，未扣减今日次数，请检查代理或网络后重试"
  );

  // 5) 发起第二次重试 req2，此时 req1 迟到到达 ok: true -> 绝不能误结算 req2
  const req2 = rt.run("submitHubWishSelection()");
  assert.notEqual(req2.requestId, req1.requestId);

  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: req1.requestId, ok: true });
  assert.equal(rt.readState().wishCustomQuotaUsed, 0);
  assert.deepEqual(rt.readState().customWishList, []);
  assert.equal(rt.elements.get("btn-hub-wish-submit").disabled, true);

  // 6) req2 正常 ok: true 到达 -> 仅入账 1 次；之后重复到达 req2 ok: true 也不再重复扣额
  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: req2.requestId, ok: true });
  assert.equal(rt.readState().wishCustomQuotaUsed, 1);
  assert.deepEqual(rt.readState().customWishList, ["代理故障自愈"]);

  rt.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: req2.requestId, ok: true });
  assert.equal(rt.readState().wishCustomQuotaUsed, 1);
  assert.equal(rt.getStorageWriteCount(), 1);
});

test("模拟重载后状态读取与持久化完全一致（仅包含已获 ok===true 确认的祈愿）", () => {
  const sharedStorage = new Map();
  const rt1 = loadRealGameRuntime({ storageMap: sharedStorage });

  // 提交 1 条成功的预设票
  rt1.run(`
    openHubWishModal();
    selectHubWishService(HUB_WISH_SERVICES.find((s) => s.id === "mcp_hub"));
  `);
  const rPreset = rt1.run("submitHubWishSelection()");
  rt1.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: rPreset.requestId, ok: true });

  // 提交 1 条成功的自定义票
  rt1.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "多端同步配置";
    onHubCustomInput();
  `);
  const rCustomOk = rt1.run("submitHubWishSelection()");
  rt1.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: rCustomOk.requestId, ok: true });

  // 提交 1 条被拒绝的自定义票（绝不能进入持久化）
  rt1.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "不应落盘的草稿";
    onHubCustomInput();
  `);
  const rCustomFail = rt1.run("submitHubWishSelection()");
  rt1.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: rCustomFail.requestId, ok: false });

  // 新建隔离沙箱模拟页面刷新/重启，读取同一 localStorage
  const rt2 = loadRealGameRuntime({ storageMap: sharedStorage });
  const reloaded = rt2.readState();
  assert.deepEqual(reloaded.wishVotes, ["mcp_hub"]);
  assert.deepEqual(reloaded.customWishList, ["多端同步配置"]);
  assert.equal(reloaded.wishCustomQuotaUsed, 1);
  assert.equal(reloaded.customWishList.includes("不应落盘的草稿"), false);
});

test("离线独立预览（window.parent === window）保持本地直写体验，不卡死在等待父窗口回执", () => {
  const rt = loadRealGameRuntime({ hosted: false });
  rt.run(`
    openHubWishModal();
    selectHubWishService(HUB_WISH_SERVICES.find((s) => s.id === "team_duo"));
  `);
  const res = rt.run("submitHubWishSelection()");
  assert.equal(res.kind, "preset");
  assert.equal(res.id, "team_duo");
  assert.deepEqual(rt.readState().wishVotes, ["team_duo"]);
  assert.deepEqual(rt.readPersisted().wishVotes, ["team_duo"]);
});

test("跨 iframe 重载串单防护：旧文档迟到回执绝不能误结算新文档待确认祈愿", () => {
  const sharedStorage = new Map();
  const rtA = loadRealGameRuntime({ storageMap: sharedStorage });

  // 实例 A 提交 draftA（尚未收到宿主回执）
  rtA.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "草稿A-旧文档";
    onHubCustomInput();
  `);
  rtA.resetStorageWriteCount();
  const resA = rtA.run("submitHubWishSelection()");
  assert.equal(resA.kind, "custom");
  assert.equal(resA.pending, true);
  const reqA = resA.requestId;
  assert.ok(reqA.startsWith("wish-"));

  // 模拟仅 iframe 重载而宿主仍在，共享同一 localStorage 创建新实例 B
  const rtB = loadRealGameRuntime({ storageMap: sharedStorage });
  rtB.run(`
    openHubWishModal();
    document.getElementById("hub-custom-wish-input").value = "草稿B-新文档";
    onHubCustomInput();
  `);
  rtB.resetStorageWriteCount();
  const resB = rtB.run("submitHubWishSelection()");
  assert.equal(resB.kind, "custom");
  assert.equal(resB.pending, true);
  const reqB = resB.requestId;
  assert.ok(reqB.startsWith("wish-"));
  assert.notEqual(reqB, reqA, "重载后的新文档实例必须生成完全不同的 requestId");

  // 向实例 B 依次投递来自 A 的 ok: true 与 ok: false 同源回执，均必须被静默丢弃
  rtB.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: reqA, ok: true });
  assert.equal(rtB.readState().wishCustomQuotaUsed, 0);
  assert.deepEqual(rtB.readState().customWishList, []);
  assert.equal(rtB.getStorageWriteCount(), 0);
  assert.equal(rtB.readPersisted()?.wishCustomQuotaUsed ?? 0, 0);
  assert.equal(rtB.elements.get("btn-hub-wish-submit").disabled, true);
  assert.equal(rtB.elements.get("btn-hub-wish-submit").textContent, "正在提交祈愿…");

  rtB.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: reqA, ok: false });
  assert.equal(rtB.readState().wishCustomQuotaUsed, 0);
  assert.deepEqual(rtB.readState().customWishList, []);
  assert.equal(rtB.getStorageWriteCount(), 0);
  assert.equal(rtB.readPersisted()?.wishCustomQuotaUsed ?? 0, 0);
  assert.equal(rtB.elements.get("btn-hub-wish-submit").disabled, true);
  assert.equal(rtB.elements.get("btn-hub-wish-submit").textContent, "正在提交祈愿…");

  // 仅当实例 B 收到匹配自身 reqB 的 ok: true 回执时，draftB 才正式入账且仅扣额 1 次
  rtB.dispatchHostMessage({ type: "fd-wishlist-ack", requestId: reqB, ok: true });
  assert.equal(rtB.readState().wishCustomQuotaUsed, 1);
  assert.deepEqual(rtB.readState().customWishList, ["草稿B-新文档"]);
  assert.equal(rtB.getStorageWriteCount(), 1);
  assert.equal(rtB.readPersisted().wishCustomQuotaUsed, 1);
  assert.deepEqual(rtB.readPersisted().customWishList, ["草稿B-新文档"]);
});
