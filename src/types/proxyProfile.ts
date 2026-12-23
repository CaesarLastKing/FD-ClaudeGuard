export type ProxyProfile =
  | { kind: "flClash"; proxyPort: number; controllerPort: number; controllerSecret: string }
  | { kind: "custom"; address: string };

export type ProxyOutcome =
  | "ok" | "invalid_address" | "invalid_ports" | "invalid_secret" | "not_ready"
  | "timeout" | "io_error" | "proxy_auth_required" | "controller_auth_failed"
  | "controller_unprotected"
  | "http_error" | "parse_error" | "proxy_port_mismatch";

export interface ProxyReport {
  checks: {
    target: string;
    outcome: ProxyOutcome;
    durationMs: number;
    httpStatus: number | null;
  }[];
  ruleMode: boolean | null;
  ruleCount: number | null;
  activeConnectionCount: number | null;
  claudeRoutes: { direct: number; other: number; unknown: number } | null;
}
