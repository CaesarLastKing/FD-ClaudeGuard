//! 熔断第 2 层「并发掐断全部 Claude 活跃连接」（自 mod.rs 迁出以守住函数体积红线，逻辑不变，仅补失败留痕）。

use super::{get_live_claude_connections_on, obs};
use crate::mihomo::{discover_endpoint, mihomo_request};

/// 返回成功关闭的连接数；无 Mihomo 端点时返回 0 并记 `conn_close_skipped`。
pub(super) async fn close_all_claude_conns() -> usize {
    let mut closed = 0usize;
    if let Some(ep) = discover_endpoint().await {
        let conns = get_live_claude_connections_on(&ep).await;
        let mut set = tokio::task::JoinSet::new();
        for c in conns {
            // P1-9：跳过空 id 与已被 REJECT 拦截的连接，并用 JoinSet 并发关闭缩短止血延迟
            let chain_up = c.chain.to_ascii_uppercase();
            if c.id.trim().is_empty() || chain_up.contains("REJECT") {
                continue;
            }
            let ep_c = ep.clone();
            let id_c = c.id;
            set.spawn(async move {
                let path = format!("/connections/{}", urlencoding::encode(&id_c));
                match mihomo_request(&ep_c, "DELETE", &path, None).await {
                    Ok((status, _)) if (200..300).contains(&status) => true,
                    Ok((status, _)) => {
                        obs::failure("killswitch", "conn_close_failed", "http_status", "", None, format!("HTTP {status}"));
                        false
                    }
                    Err(e) => {
                        obs::swallow("killswitch", "conn_close_failed", obs::classify(&e.to_string()), &e);
                        false
                    }
                }
            });
        }
        while let Some(res) = set.join_next().await {
            match res {
                Ok(true) => closed += 1,
                Ok(false) => {} // 失败原因已在任务内留痕
                Err(e) => obs::join_failed("killswitch", "conn_close_join", &e),
            }
        }
    } else {
        obs::failure("killswitch", "conn_close_skipped", "not_ready", "", None, "未发现 Mihomo 端点，跳过掐连接（仅靠进程急杀与防火墙）");
    }
    closed
}
