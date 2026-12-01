import fs from "node:fs";
import path from "node:path";
import { cleanup, render, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AiToolsPage } from "@/pages/AiToolsPage";
import { HudCard } from "@/components/HudCard";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("v0.4.9 AI 工具箱 CSP 免疫、防闪黑、祈愿池映射与 UI 标准契约", () => {
  const root = process.cwd();
  const gameHtmlPath = path.join(root, "public/aitools-game/index.html");
  const gameJsPath = path.join(root, "public/aitools-game/game.js");
  const themeInitJsPath = path.join(root, "public/aitools-game/theme-init.js");

  it("生产产物零内联 script、零内联事件属性，彻底免疫 Tauri 2 CSP 自动 hash 封杀", () => {
    const html = fs.readFileSync(gameHtmlPath, "utf8");
    const gameJs = fs.readFileSync(gameJsPath, "utf8");
    const themeInitJs = fs.readFileSync(themeInitJsPath, "utf8");

    // 1) 外置脚本存在且无内联 <script>
    expect(html).toContain('<script src="./theme-init.js"></script>');
    expect(html).toContain('<script src="./game.js"></script>');
    const inlineScripts = html.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) ?? [];
    expect(inlineScripts).toHaveLength(0);

    // 2) 零内联 onclick/oninput/onkeydown
    expect(html.match(/\bon(click|input|keydown|change|submit)\s*=/gi) ?? []).toHaveLength(0);
    expect(gameJs.match(/\bon(click|input|keydown)\s*="/gi) ?? []).toHaveLength(0);

    // 3) 入口卡片绑定了白名单 data-fd-click 动作
    expect(html).toContain('data-fd-click="enterGameFromHub()"');
    expect(html).toContain('data-fd-click="openHubWishModal()"');

    // 4) 首帧主题防闪黑：无硬编码 data-theme="dark"，theme-init.js 存在
    expect(html).not.toMatch(/<html[^>]*data-theme="dark"/i);
    expect(themeInitJs).toContain("__FD_INITIAL_THEME");
  });

  it("祈愿池严格单选 + 仅点击提交祈愿才生效并上报中文名 + 聚焦输入框清除选中 + 任何情况均可取消", () => {
    const html = fs.readFileSync(gameHtmlPath, "utf8");
    const gameJs = fs.readFileSync(gameJsPath, "utf8");
    const bridgeSection = gameJs.slice(gameJs.indexOf("setupProductionRuntime"));

    expect(bridgeSection).not.toContain("WISH_HEROES");
    expect(bridgeSection).toContain("HUB_WISH_SERVICES");
    expect(bridgeSection).toContain("found.name");
    expect(bridgeSection).toContain("patchedSubmitHubWishSelection");
    expect(bridgeSection).toContain("emitSingleWishToHost");
    expect(bridgeSection).toContain("wishCustomQuotaUsed");
    expect(bridgeSection).toContain("wishCustomQuotaDate");

    // 弹窗存在「取消祈愿」与默认禁用的「提交祈愿」，且输入框绑定 onHubCustomFocus 互斥清选
    expect(html).toContain('id="btn-hub-wish-cancel"');
    expect(html).toContain("取消祈愿");
    expect(html).toContain('id="btn-hub-wish-submit"');
    expect(html).toContain("提交祈愿");
    expect(html).toContain('data-fd-focus="onHubCustomFocus()"');
    expect(html.match(/\bonfocus\s*=/gi) ?? []).toHaveLength(0);
  });

  it("AI 工具箱生产样式强制清除 preview-stage 缝隙并严格对齐全站 58px 页头与 14px/12px 边距", () => {
    const html = fs.readFileSync(gameHtmlPath, "utf8");
    expect(html).toContain(".preview-stage {");
    expect(html).toContain("padding: 0 !important;");
    expect(html).toContain("height: 58px !important;");
    expect(html).toContain("padding: 14px 12px 20px !important;");
    expect(html).toContain("bottom: 66px !important;");
  });

  it("AiToolsPage 携带当前主题加载、切走隐藏不卸载且回传 fd-wishlist-ack 回执", async () => {
    document.documentElement.setAttribute("data-theme", "light");
    const submitSpy = vi.spyOn(ipc, "submitWishlistVote").mockResolvedValue(true);

    const { rerender, getByTestId } = render(<AiToolsPage visible={true} />);
    const section = getByTestId("ai-tools-page");
    const iframe = section.querySelector("iframe") as HTMLIFrameElement;
    expect(iframe).toBeTruthy();
    expect(iframe.getAttribute("src")).toBe("/aitools-game/index.html?theme=light");

    const postMsgSpy = vi.fn();
    Object.defineProperty(iframe, "contentWindow", {
      value: { postMessage: postMsgSpy },
      configurable: true,
    });

    // 模拟子 iframe 发来祈愿投票
    window.dispatchEvent(
      new MessageEvent("message", {
        source: iframe.contentWindow,
        data: {
          type: "fd-wishlist-submit",
          requestId: "wish-1",
          selectedItems: ["独享纯净家宽", "MCP可视化管理"],
          customWishes: ["支持自定义出口归属"],
        },
      })
    );

    await waitFor(() => {
      expect(submitSpy).toHaveBeenCalledWith(
        ["独享纯净家宽", "MCP可视化管理"],
        ["支持自定义出口归属"]
      );
      expect(postMsgSpy).toHaveBeenCalledWith(
        { type: "fd-wishlist-ack", ok: true, requestId: "wish-1" },
        window.location.origin
      );
    });

    // 切走时隐藏而不卸载，且通知 fd-visibility: false
    rerender(<AiToolsPage visible={false} />);
    expect(section.style.display).toBe("none");
    expect(postMsgSpy).toHaveBeenCalledWith(
      { type: "fd-visibility", visible: false },
      window.location.origin
    );
  });

  it("HudCard 圆形悬浮球在离线态显示简洁短文案「离线」避免被 88px 球宽截断", () => {
    const { getByTestId } = render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: true, theme: "light" }}
        initialSnapshot={{ ...FALLBACK_SNAPSHOT, clashOnline: false, killSwitchActive: false }}
      />
    );
    const hero = getByTestId("hud-node-hero");
    expect(hero.textContent).toContain("离线");
    expect(hero.textContent).not.toContain("代理离线");
  });
});
