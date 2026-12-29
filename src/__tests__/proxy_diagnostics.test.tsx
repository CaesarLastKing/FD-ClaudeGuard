import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ProxyDiagnostics } from "@/components/settings/ProxyDiagnostics";
import { ipc } from "@/lib/ipc";
import type { ProxyReport } from "@/types/proxyProfile";

vi.mock("@/lib/ipc", () => ({
  isTauriRuntime: () => true,
  ipc: { inspectProxyProfile: vi.fn(), safeLaunchClaude: vi.fn() },
}));

const baseReport: ProxyReport = {
  checks: [],
  ruleMode: null,
  ruleCount: null,
  activeConnectionCount: null,
  claudeRoutes: null,
};

describe("备用代理检测", () => {
  it("分别传入代理端口与控制端口，并在鉴权失败时清空密钥", async () => {
    vi.mocked(ipc.inspectProxyProfile).mockResolvedValueOnce({
      ...baseReport,
      checks: [{ target: "/configs", outcome: "controller_auth_failed", durationMs: 4, httpStatus: 401 }],
    });
    render(<ProxyDiagnostics />);

    const secret = String(crypto.randomUUID());
    fireEvent.change(screen.getByLabelText("HTTP 或混合端口"), { target: { value: "7890" } });
    fireEvent.change(screen.getByLabelText("本机控制端口"), { target: { value: "9090" } });
    const secretField = screen.getByLabelText("控制接口密钥");
    fireEvent.change(secretField, { target: { value: secret } });
    fireEvent.click(screen.getByRole("button", { name: "检测代理" }));

    expect(ipc.inspectProxyProfile).toHaveBeenCalledWith({
      kind: "flClash", proxyPort: 7890, controllerPort: 9090, controllerSecret: secret,
    });
    expect(secretField).toHaveValue("");
    expect(await screen.findByText(/控制接口鉴权失败.*HTTP 401/)).toBeVisible();
  });

  it("自定义代理只展示经代理连通性，编辑地址时清除旧结果", async () => {
    vi.mocked(ipc.inspectProxyProfile).mockResolvedValueOnce({
      ...baseReport,
      checks: [{ target: "claude.ai", outcome: "ok", durationMs: 3, httpStatus: 200 }],
    });
    render(<ProxyDiagnostics />);
    fireEvent.change(screen.getByLabelText("代理类型"), { target: { value: "custom" } });
    const address = screen.getByLabelText("代理地址");
    fireEvent.change(address, { target: { value: "socks5://127.0.0.1:1080" } });
    fireEvent.click(screen.getByRole("button", { name: "检测代理" }));

    expect(await screen.findByText("claude.ai")).toBeVisible();
    expect(screen.getByText(/节点与分流规则无法验证/)).toBeVisible();
    expect(screen.queryByText("Claude 域名连接")).not.toBeInTheDocument();
    fireEvent.change(address, { target: { value: "http://127.0.0.1:7890" } });
    expect(screen.queryByText("claude.ai")).not.toBeInTheDocument();
  });

  it("检查备用代理的启动条件会把选定代理传给安全启动命令", async () => {
    vi.mocked(ipc.safeLaunchClaude).mockRejectedValueOnce("Windows 出站隔离尚未就绪，Claude 启动已阻止。");
    render(<ProxyDiagnostics />);
    fireEvent.change(screen.getByLabelText("代理类型"), { target: { value: "custom" } });
    fireEvent.change(screen.getByLabelText("代理地址"), { target: { value: "http://127.0.0.1:7890" } });
    fireEvent.click(screen.getByRole("button", { name: "检查启动条件" }));
    expect(ipc.safeLaunchClaude).toHaveBeenCalledWith({ kind: "custom", address: "http://127.0.0.1:7890" });
    expect(await screen.findByText(/出站隔离尚未就绪/)).toBeVisible();
  });
});
