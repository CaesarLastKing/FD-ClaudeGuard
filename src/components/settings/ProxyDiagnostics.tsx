import { useState, type FormEvent } from "react";
import { ipc, isTauriRuntime } from "@/lib/ipc";
import type { ProxyOutcome, ProxyProfile, ProxyReport } from "@/types/proxyProfile";
import "./proxyDiagnostics.css";

const outcomeLabel: Record<ProxyOutcome, string> = {
  ok: "通过",
  invalid_address: "请填写 HTTP 或 SOCKS5 的 IP 地址和端口",
  invalid_ports: "代理端口和控制端口必须不同",
  invalid_secret: "控制接口密钥格式无效",
  not_ready: "无法初始化探测",
  timeout: "请求超时",
  io_error: "连接失败",
  proxy_auth_required: "代理要求鉴权",
  controller_auth_failed: "控制接口鉴权失败，请检查密钥",
  controller_unprotected: "控制接口未启用鉴权，请在 FlClash 设置密钥",
  http_error: "HTTP 请求失败",
  parse_error: "接口响应格式无效",
  proxy_port_mismatch: "端口与控制接口报告的 HTTP 或混合端口不符",
};

const targetLabel: Record<string, string> = {
  proxy: "代理配置",
  "/configs": "FlClash 控制接口",
  "/rules": "分流规则",
  "/connections": "连接列表",
};

export function ProxyDiagnostics() {
  const [kind, setKind] = useState<"flClash" | "custom">("flClash");
  const [proxyPort, setProxyPort] = useState("");
  const [controllerPort, setControllerPort] = useState("");
  const [secret, setSecret] = useState("");
  const [address, setAddress] = useState("");
  const [pending, setPending] = useState(false);
  const [report, setReport] = useState<ProxyReport | null>(null);
  const [error, setError] = useState("");

  function clearResult() {
    setReport(null);
    setError("");
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null;
    const checkLaunch = submitter?.value === "check-launch";
    clearResult();
    if (!isTauriRuntime()) {
      setError("请在 Windows 桌面应用中运行检测。");
      return;
    }
    setPending(true);
    const profile: ProxyProfile = kind === "flClash"
      ? { kind, proxyPort: Number(proxyPort), controllerPort: Number(controllerPort), controllerSecret: secret }
      : { kind, address };
    setSecret("");
    try {
      if (checkLaunch) {
        setError(await ipc.safeLaunchClaude(profile));
      } else {
        setReport(await ipc.inspectProxyProfile(profile));
      }
    } catch (failure) {
      setError(checkLaunch && typeof failure === "string" ? failure : "检测未完成，请重试。");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="proxy-diagnostics" aria-labelledby="proxy-diagnostics-title">
      <header className="s-sec-hd">
        <span className="s-sec-title" id="proxy-diagnostics-title">备用代理检测</span>
      </header>
      <p className="s-row-desc">备用代理的 Windows 出站隔离待验证。控制台安全启动使用 Clash Verge Rev。</p>
      <form onSubmit={submit}>
        <fieldset disabled={pending} className="proxy-diagnostics-fields">
          <label>
            代理类型
            <select value={kind} onChange={(event) => {
              setKind(event.target.value === "flClash" ? "flClash" : "custom");
              setSecret("");
              clearResult();
            }}>
              <option value="flClash">FlClash</option>
              <option value="custom">自定义 HTTP / SOCKS5</option>
            </select>
          </label>
          {kind === "flClash" ? (
            <>
              <label>
                HTTP 或混合端口
                <input type="number" min={1} max={65535} required value={proxyPort}
                  onChange={(event) => { setProxyPort(event.target.value); clearResult(); }} />
              </label>
              <label>
                本机控制端口
                <input type="number" min={1} max={65535} required value={controllerPort}
                  onChange={(event) => { setControllerPort(event.target.value); clearResult(); }} />
              </label>
              <label>
                控制接口密钥
                <input type="password" autoComplete="off" required maxLength={1024} value={secret}
                  onChange={(event) => { setSecret(event.target.value); clearResult(); }} />
              </label>
            </>
          ) : (
            <label>
              代理地址
              <input required autoComplete="off" spellCheck={false} value={address}
                placeholder="socks5://127.0.0.1:1080"
                onChange={(event) => { setAddress(event.target.value); clearResult(); }} />
            </label>
          )}
          <button type="submit" className="s-sec-link-btn">{pending ? "检测中…" : "检测代理"}</button>
          <button type="submit" value="check-launch" className="s-sec-link-btn">检查启动条件</button>
        </fieldset>
      </form>
      {kind === "flClash" ? (
        <p className="s-row-desc">在 FlClash 启用外部控制器，绑定 127.0.0.1 并设置密钥。</p>
      ) : (
        <p className="s-row-desc">仅验证经代理连通性，节点与分流规则无法验证。</p>
      )}
      <div aria-live="polite">
        {error && <p className="s-row-desc">{error}</p>}
        {report && (
          <ul className="proxy-diagnostics-results">
            {report.checks.map((check) => (
              <li key={check.target}>
                <span>{targetLabel[check.target] ?? check.target}</span>
                <span>{outcomeLabel[check.outcome]} · {check.durationMs} ms
                  {check.httpStatus !== null && ` · HTTP ${check.httpStatus}`}</span>
              </li>
            ))}
            {report.ruleMode !== null && <li><span>规则模式</span><span>{report.ruleMode ? "已启用" : "未启用"}</span></li>}
            {report.ruleCount !== null && <li><span>已读取规则</span><span>{report.ruleCount} 条</span></li>}
            {report.activeConnectionCount !== null && <li><span>活动连接</span><span>{report.activeConnectionCount} 条</span></li>}
            {report.claudeRoutes && (
              <li>
                <span>Claude 域名连接</span>
                <span>{formatRoutes(report.claudeRoutes)}</span>
              </li>
            )}
          </ul>
        )}
      </div>
    </section>
  );
}

function formatRoutes(routes: NonNullable<ProxyReport["claudeRoutes"]>) {
  const { direct, other, unknown } = routes;
  if (!direct && !other && !unknown) return "未观察到匹配连接";
  return `DIRECT ${direct} · 其他出口 ${other} · 未知 ${unknown}`;
}
