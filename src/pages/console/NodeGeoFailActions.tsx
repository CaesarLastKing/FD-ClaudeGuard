import { Loader2, RefreshCw } from "lucide-react";
import { isNodeGeoRetestPrimary } from "@/pages/console/consoleHelpers";
import type { PreflightItem } from "@/types/guard";

interface NodeGeoFailActionsProps {
  item: PreflightItem;
  checking: boolean;
  fixing: boolean;
  verifyingAgy?: boolean;
  onRetestPrimary: () => void;
  onRetestSecondary: () => void;
  onGotoNodes: () => void;
}

/**
 * 控制台「出口节点真实可达性 (node_geo)」未通过时的行动按钮组：
 * - 超时/不可达/探测失败：主蓝首选「重新实测当前节点」，次选「前往节点流量更换节点」
 * - 明确禁区落地/CF 403 拉黑/高危 IP/代理离线：主蓝首选「前往更换节点」，次选保留「重新实测当前节点」
 */
export function NodeGeoFailActions({
  item,
  checking,
  fixing,
  verifyingAgy = false,
  onRetestPrimary,
  onRetestSecondary,
  onGotoNodes,
}: NodeGeoFailActionsProps) {
  const navDisabled = fixing || checking;
  const retestDisabled = fixing || checking || verifyingAgy;
  const retestBusy = checking || verifyingAgy;
  const retestText = checking
    ? "正在实测当前节点..."
    : verifyingAgy
    ? "正在验 AGY..."
    : "重新实测当前节点";
  if (isNodeGeoRetestPrimary(item)) {
    return (
      <>
        <button
          type="button"
          data-testid="btn-node-geo-retest-primary"
          className="guard-btn guard-btn-primary"
          disabled={retestDisabled}
          style={{ width: "100%" }}
          onClick={onRetestPrimary}
        >
          {retestBusy ? (
            <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
          ) : (
            <RefreshCw size={13} strokeWidth={1.6} />
          )}
          <span>{retestText}</span>
        </button>
        <button
          type="button"
          data-testid="btn-node-geo-goto-nodes"
          className="guard-btn guard-btn-flat"
          disabled={navDisabled}
          style={{ width: "100%" }}
          onClick={onGotoNodes}
        >
          <span>前往「节点流量」查看与切换节点 →</span>
        </button>
      </>
    );
  }

  return (
    <>
      <button
        type="button"
        data-testid="btn-node-geo-goto-nodes"
        className="guard-btn guard-btn-primary"
        disabled={navDisabled}
        style={{ width: "100%" }}
        onClick={onGotoNodes}
      >
        <span>{item.fixLabel}</span>
      </button>
      <button
        type="button"
        data-testid="btn-node-geo-retest-secondary"
        className="guard-btn guard-btn-flat"
        disabled={retestDisabled}
        style={{ width: "100%" }}
        onClick={onRetestSecondary}
      >
        {retestBusy ? (
          <Loader2 size={12.5} strokeWidth={1.85} className="guard-spin" />
        ) : (
          <RefreshCw size={12.5} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
        )}
        <span>{retestText}</span>
      </button>
    </>
  );
}
