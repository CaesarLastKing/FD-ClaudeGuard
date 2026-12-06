import { useEffect, useRef, useState } from "react";
import { ipc } from "../lib/ipc";

interface AiToolsPageProps {
  /** 是否处于当前激活页；切走时仅隐藏而不销毁 iframe，既彻底杜绝切回闪黑又保留游戏/祈愿状态 */
  visible?: boolean;
}

function readCurrentTheme(): "light" | "dark" {
  const attr = document.documentElement.getAttribute("data-theme");
  return attr === "dark" ? "dark" : "light";
}

function resolveSafeOrigin(): string {
  const origin = window.location.origin;
  return origin && origin !== "null" ? origin : "*";
}

/**
 * 「AI 工具箱」正式页面：
 * 无缝嵌入双入口大厅（「封号骑士传」三章防封试炼 + 「功能祈愿池」需求统计），
 * 首帧通过 URL 参数 + 外置 theme-init.js 零闪黑同步主题，实时跟随主应用深/浅主题、切页自动挂起并兜底上报祈愿。
 */
export function AiToolsPage({ visible = true }: AiToolsPageProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const visibleRef = useRef(visible);
  visibleRef.current = visible;
  const [iframeSrc] = useState(() => `/aitools-game/index.html?theme=${readCurrentTheme()}`);

  useEffect(() => {
    const targetOrigin = resolveSafeOrigin();
    const syncThemeToIframe = () => {
      const win = iframeRef.current?.contentWindow;
      if (!win) return;
      win.postMessage({ type: "fd-theme", theme: readCurrentTheme() }, targetOrigin);
    };

    // 监听主应用 <html data-theme> 变化实时同步给嵌入式页面
    const observer = new MutationObserver(() => {
      syncThemeToIframe();
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });

    // 监听来自游戏/祈愿池的消息（就绪请求主题 + 祈愿提交上报与回执）
    const onMessage = (ev: MessageEvent) => {
      if (ev.source !== iframeRef.current?.contentWindow) return;
      if (targetOrigin !== "*" && ev.origin && ev.origin !== targetOrigin) return;
      const msg = ev.data;
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "fd-game-ready") {
        syncThemeToIframe();
        iframeRef.current?.contentWindow?.postMessage(
          { type: "fd-visibility", visible: visibleRef.current },
          targetOrigin
        );
      } else if (msg.type === "fd-wishlist-submit") {
        const selectedItems = Array.isArray(msg.selectedItems)
          ? msg.selectedItems.map((s: unknown) => String(s || "").trim()).filter(Boolean)
          : [];
        const customWishes = Array.isArray(msg.customWishes)
          ? msg.customWishes.map((s: unknown) => String(s || "").trim()).filter(Boolean)
          : [];
        const requestId = typeof msg.requestId === "string" ? msg.requestId : "";
        void ipc
          .submitWishlistVote(selectedItems, customWishes)
          .then((ok) => {
            if (!ok) {
              void ipc.logFrontendEvent(
                "WARN",
                "AiToolsPage",
                `祈愿上报返回未成功 (selected=${selectedItems.length}, custom=${customWishes.length})`
              );
            }
            try {
              iframeRef.current?.contentWindow?.postMessage(
                { type: "fd-wishlist-ack", ok: Boolean(ok), requestId },
                targetOrigin
              );
            } catch {
              // 忽略卸载时通信异常
            }
          })
          .catch((err) => {
            void ipc.logFrontendEvent("WARN", "AiToolsPage", `祈愿上报调用异常: ${String(err)}`);
            try {
              iframeRef.current?.contentWindow?.postMessage(
                { type: "fd-wishlist-ack", ok: false, requestId },
                targetOrigin
              );
            } catch {
              // 忽略卸载时通信异常
            }
          });
      }
    };
    window.addEventListener("message", onMessage);

    return () => {
      observer.disconnect();
      window.removeEventListener("message", onMessage);
      try {
        iframeRef.current?.contentWindow?.postMessage(
          { type: "fd-visibility", visible: false },
          targetOrigin
        );
      } catch {
        // 忽略卸载时跨域/空窗口异常
      }
    };
  }, []);

  // 切走或切回本页时同步可见性：切走自动暂停游戏并兜底上报未发祈愿，切回同步最新主题
  useEffect(() => {
    const win = iframeRef.current?.contentWindow;
    if (!win) return;
    const targetOrigin = resolveSafeOrigin();
    try {
      win.postMessage({ type: "fd-visibility", visible }, targetOrigin);
      if (visible) {
        win.postMessage({ type: "fd-theme", theme: readCurrentTheme() }, targetOrigin);
      }
    } catch {
      // 忽略尚未加载完成时的消息异常
    }
  }, [visible]);

  return (
    <section
      data-testid="ai-tools-page"
      aria-hidden={!visible}
      style={{
        display: visible ? "flex" : "none",
        flex: 1,
        minHeight: 0,
        flexDirection: "column",
        background: "var(--bg-canvas)",
        overflow: "hidden",
      }}
    >
      <iframe
        ref={iframeRef}
        src={iframeSrc}
        title="AI 工具箱 · 封号骑士传与功能祈愿池"
        sandbox="allow-scripts allow-same-origin"
        referrerPolicy="no-referrer"
        style={{
          flex: 1,
          width: "100%",
          height: "100%",
          border: "none",
          display: "block",
          background: "var(--bg-canvas)",
        }}
      />
    </section>
  );
}
