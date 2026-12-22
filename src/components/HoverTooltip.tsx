import { useCallback, useLayoutEffect, useRef, useState, type MouseEvent } from "react";

export interface HoverTipState {
  text: string;
  x: number;
  y: number;
  placeBelow: boolean;
  maxHeight: number;
  anchorCenterX?: number;
  anchorTop?: number;
  anchorBottom?: number;
}

interface TooltipLayout {
  left: number;
  top: number;
  maxHeight: number;
}

const VIEWPORT_PAD = 8;
const FALLBACK_TIP_WIDTH = 288;
const MIN_TIP_HEIGHT = 48;

/**
 * 基于气泡实测宽高与视口边界计算安全坐标：
 * - 水平方向夹紧在 [pad, vw - width - pad]，彻底消除右侧裁切与 translate(-50%) 偏移溢出
 * - 垂直方向按优先朝向放置，放不下时自动翻转或夹紧并用 maxHeight 保护
 */
function computeTooltipLayout(
  tip: HoverTipState,
  measuredWidth: number,
  measuredHeight: number,
  vw: number,
  vh: number
): TooltipLayout {
  const safeVw = Number.isFinite(vw) && vw > 0 ? vw : 1024;
  const safeVh = Number.isFinite(vh) && vh > 0 ? vh : 768;
  const maxViewportW = Math.max(MIN_TIP_HEIGHT, safeVw - VIEWPORT_PAD * 2);
  const maxViewportH = Math.max(MIN_TIP_HEIGHT, Math.floor(safeVh - VIEWPORT_PAD * 2));
  const width =
    measuredWidth > 0 ? Math.min(measuredWidth, maxViewportW) : Math.min(FALLBACK_TIP_WIDTH, maxViewportW);

  const anchorCenterX = typeof tip.anchorCenterX === "number" ? tip.anchorCenterX : tip.x;
  const maxLeft = Math.max(VIEWPORT_PAD, safeVw - width - VIEWPORT_PAD);
  const left = Math.max(VIEWPORT_PAD, Math.min(maxLeft, Math.round(anchorCenterX - width / 2)));

  const anchorTop =
    typeof tip.anchorTop === "number"
      ? tip.anchorTop
      : tip.placeBelow
      ? tip.y - VIEWPORT_PAD
      : tip.y + VIEWPORT_PAD;
  const anchorBottom =
    typeof tip.anchorBottom === "number"
      ? tip.anchorBottom
      : tip.placeBelow
      ? tip.y - VIEWPORT_PAD
      : tip.y + VIEWPORT_PAD;

  const availAbove = Math.max(0, anchorTop - VIEWPORT_PAD * 2);
  const availBelow = Math.max(0, safeVh - anchorBottom - VIEWPORT_PAD * 2);

  if (measuredHeight > 0) {
    const effH = Math.min(measuredHeight, maxViewportH);
    const fitsBelow = anchorBottom + VIEWPORT_PAD + effH <= safeVh - VIEWPORT_PAD;
    const fitsAbove = anchorTop - VIEWPORT_PAD - effH >= VIEWPORT_PAD;

    let useBelow = tip.placeBelow;
    if (tip.placeBelow && !fitsBelow && (fitsAbove || availAbove > availBelow)) {
      useBelow = false;
    } else if (!tip.placeBelow && !fitsAbove && (fitsBelow || availBelow > availAbove)) {
      useBelow = true;
    }

    if (!fitsBelow && !fitsAbove) {
      return { left, top: VIEWPORT_PAD, maxHeight: maxViewportH };
    }

    const rawTop = useBelow ? anchorBottom + VIEWPORT_PAD : anchorTop - VIEWPORT_PAD - effH;
    const maxTop = Math.max(VIEWPORT_PAD, safeVh - effH - VIEWPORT_PAD);
    const top = Math.max(VIEWPORT_PAD, Math.min(maxTop, Math.round(rawTop)));
    const maxHeight = Math.max(
      MIN_TIP_HEIGHT,
      Math.min(maxViewportH, Math.floor(safeVh - top - VIEWPORT_PAD))
    );
    return { left, top, maxHeight };
  }

  // jsdom 或首帧无布局尺寸时的优雅回退
  let useBelow = tip.placeBelow;
  if (useBelow && availBelow < MIN_TIP_HEIGHT && availAbove > availBelow) {
    useBelow = false;
  } else if (!useBelow && availAbove < MIN_TIP_HEIGHT && availBelow > availAbove) {
    useBelow = true;
  }

  const tightViewport = availAbove < 120 && availBelow < 120;
  const rawTop = tightViewport
    ? VIEWPORT_PAD
    : useBelow
    ? anchorBottom + VIEWPORT_PAD
    : Math.max(VIEWPORT_PAD, anchorTop - VIEWPORT_PAD - Math.min(72, availAbove));
  const maxTop = Math.max(VIEWPORT_PAD, safeVh - VIEWPORT_PAD);
  const top = Math.max(VIEWPORT_PAD, Math.min(maxTop, Math.round(rawTop)));
  const availAtPos = Math.floor(safeVh - top - VIEWPORT_PAD);
  const fallbackCap = tip.maxHeight > 0 ? Math.min(maxViewportH, tip.maxHeight) : maxViewportH;
  const maxHeight = Math.max(
    MIN_TIP_HEIGHT,
    Math.min(maxViewportH, tightViewport ? fallbackCap : Math.min(fallbackCap, Math.max(MIN_TIP_HEIGHT, availAtPos)))
  );
  return { left, top, maxHeight };
}

/**
 * 0ms 即时浮现解释气泡 Hook
 * - 记录触发元素锚点矩形，交由 HoverTooltip 结合真实渲染宽高动态定位与防裁切
 * - 滚动或移出时立即隐藏
 */
export function useHoverTooltip() {
  const [tip, setTip] = useState<HoverTipState | null>(null);

  const showTip = useCallback((e: MouseEvent<HTMLElement>, text: string) => {
    if (!text) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const anchorCenterX = rect.left + rect.width / 2;
    const spaceAbove = rect.top - VIEWPORT_PAD * 2;
    const spaceBelow = vh - rect.bottom - VIEWPORT_PAD * 2;
    const placeBelow = rect.top < 220 && spaceBelow > spaceAbove;
    const maxSafeHeight = Math.max(MIN_TIP_HEIGHT, Math.floor(vh - VIEWPORT_PAD * 2));
    const clampedX = Math.max(
      VIEWPORT_PAD,
      Math.min(Math.max(VIEWPORT_PAD, vw - FALLBACK_TIP_WIDTH - VIEWPORT_PAD), anchorCenterX)
    );
    const rawY = placeBelow ? rect.bottom + VIEWPORT_PAD : rect.top - VIEWPORT_PAD;
    const clampedY = Math.max(VIEWPORT_PAD, Math.min(Math.max(VIEWPORT_PAD, vh - VIEWPORT_PAD), rawY));
    setTip({
      text,
      x: clampedX,
      y: clampedY,
      placeBelow,
      maxHeight: maxSafeHeight,
      anchorCenterX,
      anchorTop: rect.top,
      anchorBottom: rect.bottom,
    });
  }, []);

  const hideTip = useCallback(() => {
    setTip(null);
  }, []);

  return { tip, showTip, hideTip };
}

interface HoverTooltipProps {
  tip: HoverTipState | null;
  testId?: string;
}

/**
 * 固定定位 0ms 悬停解释气泡层（实测真实宽高防右边界裁切与矮视口静默截断）
 */
export function HoverTooltip({ tip, testId = "node-hover-tooltip" }: HoverTooltipProps) {
  const tipRef = useRef<HTMLDivElement | null>(null);
  const [measuredLayout, setMeasuredLayout] = useState<{ tip: HoverTipState; layout: TooltipLayout } | null>(
    null
  );

  useLayoutEffect(() => {
    if (!tip || !tipRef.current) {
      setMeasuredLayout(null);
      return;
    }
    const rect = tipRef.current.getBoundingClientRect();
    const next = computeTooltipLayout(tip, rect.width, rect.height, window.innerWidth, window.innerHeight);
    setMeasuredLayout({ tip, layout: next });
  }, [tip]);

  if (!tip) return null;

  const layout =
    measuredLayout && measuredLayout.tip === tip
      ? measuredLayout.layout
      : computeTooltipLayout(tip, 0, 0, window.innerWidth, window.innerHeight);

  return (
    <div
      ref={tipRef}
      role="tooltip"
      data-testid={testId}
      className="fd-hover-tooltip"
      style={{
        left: layout.left,
        top: layout.top,
        maxHeight: layout.maxHeight,
        overflow: "hidden",
        overflowWrap: "anywhere",
      }}
    >
      {tip.text}
    </div>
  );
}
