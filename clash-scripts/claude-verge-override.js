/**
 * FD Claude Guard — Clash Verge Rev 全局扩展覆写脚本标准模板（// FD-CLAUDE-GUARD-SCHEMA: v7）
 * 1. 创建固定手动策略组 Claude-Fixed，剔除禁区节点且放行 🇨🇳台湾 与国内运营商海外专线合规节点
 * 2. 优先级铁律：Claude 核心安全策略置顶第一顺位；其后依次覆盖 ChatGPT/OpenAI/Codex、AGY（遥测拦截+QUIC禁流+核心域）与 Google 全系，并保留 Binance-Proxy 与原主组零冲突
 * 3. 关闭内核与 DNS IPv6，加固 Fake-IP 与安全版 Mihomo 嗅探反制 DoH，严禁向无 fallback 订阅强注海外 DoH fallback
 */

// === FD-CLAUDE-GUARD:BLOCKED-REGION:BEGIN ===
const BLOCKED_REGION_RE = /(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$))/i;
const BLOCKED_CITY_OR_FLAG_RE = /(🇨🇳|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus)/i;
const BLOCKED_EXCLUDE_FILTER = "(?i)(香港|Hong\\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\\d|澳\\d|俄\\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$)|(?-i:(?:^|[^A-Za-z])BY(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])CU(?:$|[^A-Za-z49\\s_-]|[\\s_-]+(?:$|[^49Vv]))|(?:^|[^A-Za-z\\s_-]|(?:^|[^Ss]|(?:^|[^Uu]|[A-Za-z][Uu])[Ss])[\\s_-])MO(?:[^A-Za-z]|$)))";
const TAIWAN_SAFE_RE = /(台湾|臺灣|Taiwan|🇹🇼)/i;
const CARRIER_PREFIX_RE = /(中国移动|中國移動|中国联通|中國聯通|中国电信|中國電信|中国广电|中國廣電|CU(?:\s|-)?(?:9929|4837|VIP))/gi;
const SAFE_OVERSEAS_HINT_RE = /(新加坡|Singapore|🇸🇬|美国|美國|United\s*States|USA|🇺🇸|日本|Japan|🇯🇵|台湾|臺灣|Taiwan|🇹🇼|韩国|韓國|Korea|🇰🇷|英国|英國|United\s*Kingdom|🇬🇧|德国|德國|Germany|🇩🇪|澳大利亚|澳大利亞|澳洲|Australia|🇦🇺|加拿大|Canada|🇨🇦|法国|法國|France|🇫🇷|荷兰|荷蘭|Netherlands|🇳🇱|印度|India|🇮🇳|泰国|泰國|Thailand|🇹🇭|马来|馬來|Malaysia|🇲🇾|越南|Vietnam|🇻🇳|印尼|Indonesia|🇮🇩|菲律宾|菲律賓|Philippines|🇵🇭|(?:^|[^a-z])(SG|US|JP|TW|KR|GB|UK|DE|AU|CA|FR|NL|IN|TH|MY|VN|ID|PH)(?:[^a-z]|$))/i;
const BLOCKED_HARD_CONFLICT_RE = /(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国大陆|中國大陸|国内|回国|回國|China\s*Mainland|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$))/i;
const BLOCKED_UPPER_AMBIG_ISO_RE = /(?:^|[^A-Za-z])(BY|CU|MO)(?:[^A-Za-z]|$)/;
function isBlockedClaudeNodeName(name) {
  if (typeof name !== "string" || !name) return false;
  if (BLOCKED_HARD_CONFLICT_RE.test(name)) return true;
  if (TAIWAN_SAFE_RE.test(name)) return false;
  const cleaned = name.replace(CARRIER_PREFIX_RE, "");
  const hasOverseas = SAFE_OVERSEAS_HINT_RE.test(cleaned);
  if (/直连/.test(cleaned) && !hasOverseas) return true;
  if (BLOCKED_CITY_OR_FLAG_RE.test(cleaned)) return true;
  // 排除 US-MO（美国密苏里）与 CU9929/4837（已清洗）、小写 powered by 等误杀，仅拦截独立大写禁区 ISO 码
  const cleanedNoUsState = cleaned.replace(/\bUS[-_\s]?MO\b/gi, "US");
  if (BLOCKED_UPPER_AMBIG_ISO_RE.test(cleanedNoUsState) && !hasOverseas) return true;
  if (/(?:^|[^a-z])CN2(?:[^a-z]|$)/i.test(cleaned) && !hasOverseas) return true;
  if (cleaned !== name && hasOverseas && !BLOCKED_REGION_RE.test(cleaned)) {
    return false;
  }
  return BLOCKED_REGION_RE.test(name);
}
// === FD-CLAUDE-GUARD:BLOCKED-REGION:END ===

// === FD-CLAUDE-GUARD:CLAUDE-RULES:BEGIN ===
const CLAUDE_RULES = [
  // 【第 1 优先级 · Claude 绝对安全层】ND-01 精准禁用 Claude 主站/API、KYC 与客户端进程的 QUIC (UDP 443)
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.ai)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.org)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claudeusercontent.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,clau.de)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.gg)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,servd-anthropic-website.b-cdn.net)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,withpersona.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,persona.co)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  // 可选增强域 QUIC (UDP 443) 禁用（随安全策略开关同步启用/移除）
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,challenges.cloudflare.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,hcaptcha.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,hcaptcha.net)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.network)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripecdn.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,link.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,accounts.google.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oauth2.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,appleid.apple.com)),REJECT",
  // 第 3 层防回传：精准限定仅拦截 Claude 关联进程的第三方遥测域（绝不全局误伤浏览器 Sentry/Datadog/Intercom，亦不拦 statsig.anthropic.com）
  "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,Claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,claude.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
  "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
  // Claude 官方全家桶 & KYC 核验域强制锁死 Claude-Fixed
  "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed",
  "DOMAIN-SUFFIX,anthropic.ai,Claude-Fixed",
  "DOMAIN-SUFFIX,claude.ai,Claude-Fixed",
  "DOMAIN-SUFFIX,claude.com,Claude-Fixed",
  "DOMAIN-SUFFIX,claudeusercontent.com,Claude-Fixed",
  "DOMAIN-SUFFIX,anthropic.org,Claude-Fixed",
  "DOMAIN-SUFFIX,clau.de,Claude-Fixed",
  "DOMAIN-SUFFIX,claude.gg,Claude-Fixed",
  "DOMAIN-SUFFIX,servd-anthropic-website.b-cdn.net,Claude-Fixed",
  "DOMAIN-SUFFIX,withpersona.com,Claude-Fixed",
  "DOMAIN-SUFFIX,persona.co,Claude-Fixed",
  // Cloudflare / hCaptcha 人机盾、Stripe 支付 & Google/Apple OAuth 登录同源（防跨节点双 IP 串线；可在「系统设置 → 安全策略」中按需关闭）
  "DOMAIN-SUFFIX,challenges.cloudflare.com,Claude-Fixed",
  "DOMAIN-SUFFIX,hcaptcha.com,Claude-Fixed",
  "DOMAIN-SUFFIX,hcaptcha.net,Claude-Fixed",
  "DOMAIN-SUFFIX,stripe.com,Claude-Fixed",
  "DOMAIN-SUFFIX,stripe.network,Claude-Fixed",
  "DOMAIN-SUFFIX,stripecdn.com,Claude-Fixed",
  "DOMAIN-SUFFIX,link.com,Claude-Fixed",
  "DOMAIN-SUFFIX,accounts.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,oauth2.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,appleid.apple.com,Claude-Fixed",
  // 出口 IP 合规监测域名强制走 Claude-Fixed（保证体检与实际 Claude 出口 100% 同源）
  "DOMAIN-SUFFIX,ip-api.com,Claude-Fixed",
  "DOMAIN-SUFFIX,ipapi.is,Claude-Fixed",
  "DOMAIN-SUFFIX,ipinfo.io,Claude-Fixed",
  // Anthropic 官方直属 ASN IP 段兜底（反制浏览器开启 DoH + Cloudflare TLS ECH 剥离域名穿透 Sniffer）
  "IP-CIDR,160.79.104.0/23,Claude-Fixed,no-resolve",
  "IP-CIDR6,2607:6bc0::/48,Claude-Fixed,no-resolve",
  // 企业 SSO (WorkOS) & 公共 WebRTC STUN 端口强制锁入 Claude-Fixed（防掉入下方 DIRECT 暴露真实本地公网 IP，且兼容 Persona KYC 视频核验）
  "DOMAIN-SUFFIX,workos.com,Claude-Fixed",
  "DOMAIN-SUFFIX,authkit.app,Claude-Fixed",
  "AND,((NETWORK,UDP),(DST-PORT,3478)),Claude-Fixed",
  "AND,((NETWORK,UDP),(DST-PORT,5349)),Claude-Fixed",
  "AND,((NETWORK,UDP),(DST-PORT,19302)),Claude-Fixed",
  // 本机回环保护（置于所有进程级兜底之前，防止 Claude/MCP/OAuth 本地回调与 AGY 本地 LSP IPC 被进程规则误代理）
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",
  // Claude 进程级兜底锁死（覆盖 Claude、Cowork 后台服务与官方 Chrome 桥接宿主，不锁 node.exe 亦不锁本工具自身以免劫持直连/对时探针）
  "PROCESS-NAME,Claude.exe,Claude-Fixed",
  "PROCESS-NAME,claude.exe,Claude-Fixed",
  "PROCESS-NAME,chrome-native-host.exe,Claude-Fixed",
  "PROCESS-NAME,cowork-svc.exe,Claude-Fixed",
  // 【第 1.5 优先级 · ChatGPT / OpenAI / Codex】QUIC 禁流 + 核心域 + 进程兜底（置于 Claude 安全层与回环保护之后）
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,openai.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chatgpt.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaistatic.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oaiusercontent.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,chat.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sora.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,ChatGPT.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chatgpt.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,codex.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Codex.exe)),REJECT",
  "DOMAIN-SUFFIX,openai.com,Claude-Fixed",
  "DOMAIN-SUFFIX,chatgpt.com,Claude-Fixed",
  "DOMAIN-SUFFIX,oaistatic.com,Claude-Fixed",
  "DOMAIN-SUFFIX,oaiusercontent.com,Claude-Fixed",
  "DOMAIN-SUFFIX,chat.com,Claude-Fixed",
  "DOMAIN-SUFFIX,sora.com,Claude-Fixed",
  "PROCESS-NAME,ChatGPT.exe,Claude-Fixed",
  "PROCESS-NAME,chatgpt.exe,Claude-Fixed",
  "PROCESS-NAME,codex.exe,Claude-Fixed",
  "PROCESS-NAME,Codex.exe,Claude-Fixed",
  // 【第 2 优先级 · AGY 精准遥测拦截】严格仅限 AGY 进程，不误伤 Claude 与浏览器正常 Google 服务
  "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
  "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,antigravity.exe)),REJECT",
  "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,agy.exe)),REJECT",
  "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,language_server.exe)),REJECT",
  "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
  "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
  "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,antigravity.exe)),REJECT",
  "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,agy.exe)),REJECT",
  "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,language_server.exe)),REJECT",
  "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
  "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
  "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,antigravity.exe)),REJECT",
  "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,agy.exe)),REJECT",
  "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,language_server.exe)),REJECT",
  "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
  // 【第 2.5 优先级 · Google / AGY QUIC (UDP 443) 禁流】强制回落 TCP/TLS 1.3，与 Rust agy_quic_rules.rs 1:1 同步
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,aicode.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,generativelanguage.googleapis.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,gemini.google.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,aistudio.google.com)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Antigravity.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,antigravity.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Gemini.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,gemini.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,language_server.exe)),REJECT",
  "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
  // 【第 3 优先级 · Google 防漏直连覆写 + AGY / Google AI + Google 全系 & YouTube & 开发者云生态】统一并入 Claude-Fixed
  "DOMAIN-SUFFIX,mtalk.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,dl.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,dl.l.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,lens.l.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,stun.l.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,services.googleapis.cn,Claude-Fixed",
  "DOMAIN-SUFFIX,googletraveladservices.com,Claude-Fixed",
  "DOMAIN-SUFFIX,antigravity.google,Claude-Fixed",
  "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,aicode.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,generativelanguage.googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,aistudio.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gemini.google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,ai.google.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,ai.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,deepmind.google,Claude-Fixed",
  "DOMAIN-SUFFIX,deepmind.com,Claude-Fixed",
  "DOMAIN-SUFFIX,google.com,Claude-Fixed",
  "DOMAIN-SUFFIX,google.com.hk,Claude-Fixed",
  "DOMAIN-SUFFIX,google.co.jp,Claude-Fixed",
  "DOMAIN-SUFFIX,google.co.uk,Claude-Fixed",
  "DOMAIN-SUFFIX,googleapis.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gstatic.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gstatic.cn,Claude-Fixed",
  "DOMAIN-SUFFIX,googleusercontent.com,Claude-Fixed",
  "DOMAIN-SUFFIX,ggpht.com,Claude-Fixed",
  "DOMAIN-SUFFIX,ggpht.cn,Claude-Fixed",
  "DOMAIN-SUFFIX,goog,Claude-Fixed",
  "DOMAIN-SUFFIX,withgoogle.com,Claude-Fixed",
  "DOMAIN-SUFFIX,g.cn,Claude-Fixed",
  "DOMAIN-SUFFIX,g.co,Claude-Fixed",
  "DOMAIN-SUFFIX,goo.gl,Claude-Fixed",
  "DOMAIN-SUFFIX,1e100.net,Claude-Fixed",
  "DOMAIN-SUFFIX,265.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt0.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt1.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt2.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt3.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt5.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt6.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt9.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gvt10.com,Claude-Fixed",
  "DOMAIN-SUFFIX,gmail.com,Claude-Fixed",
  "DOMAIN-SUFFIX,googlemail.com,Claude-Fixed",
  "DOMAIN-SUFFIX,youtube.com,Claude-Fixed",
  "DOMAIN-SUFFIX,youtu.be,Claude-Fixed",
  "DOMAIN-SUFFIX,ytimg.com,Claude-Fixed",
  "DOMAIN-SUFFIX,googlevideo.com,Claude-Fixed",
  "DOMAIN-SUFFIX,chrome.com,Claude-Fixed",
  "DOMAIN-SUFFIX,chromium.org,Claude-Fixed",
  "DOMAIN-SUFFIX,android.com,Claude-Fixed",
  "DOMAIN-SUFFIX,recaptcha.net,Claude-Fixed",
  "DOMAIN-SUFFIX,blogger.com,Claude-Fixed",
  "DOMAIN-SUFFIX,blogspot.com,Claude-Fixed",
  "DOMAIN-SUFFIX,google.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,web.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,web.app,Claude-Fixed",
  "DOMAIN-SUFFIX,run.app,Claude-Fixed",
  "DOMAIN-SUFFIX,go.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,dart.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,flutter.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,pub.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,pkg.dev,Claude-Fixed",
  "DOMAIN-SUFFIX,gcr.io,Claude-Fixed",
  "DOMAIN-SUFFIX,firebase.com,Claude-Fixed",
  "DOMAIN-SUFFIX,firebaseapp.com,Claude-Fixed",
  "DOMAIN-SUFFIX,firebaseio.com,Claude-Fixed",
  "DOMAIN-SUFFIX,cloudfunctions.net,Claude-Fixed",
  "DOMAIN-SUFFIX,kaggle.com,Claude-Fixed",
  // 【第 4 优先级 · AGY 进程兜底】（本机回环已在 Claude 进程规则前放行，防止 AGY 本地 LSP IPC 被误代理）
  "PROCESS-NAME,Antigravity.exe,Claude-Fixed",
  "PROCESS-NAME,antigravity.exe,Claude-Fixed",
  "PROCESS-NAME,agy.exe,Claude-Fixed",
  "PROCESS-NAME,language_server.exe,Claude-Fixed",
  "PROCESS-NAME,language_server_windows_x64.exe,Claude-Fixed"
];
// === FD-CLAUDE-GUARD:CLAUDE-RULES:END ===

function main(config) {
  config = config || {};
  config.ipv6 = false;
  // 保障 DNS Fake-IP 防泄漏开启并关闭 DNS IPv6（保留用户原有 nameserver / fallback / fake-ip-filter）
  config.dns = config.dns && typeof config.dns === "object" ? config.dns : {};
  config.dns.enable = true;
  config.dns.ipv6 = false;
  config.dns["enhanced-mode"] = "fake-ip";
  if (!config.dns["fake-ip-range"]) config.dns["fake-ip-range"] = "198.18.0.1/16";
  if (!Array.isArray(config.dns.nameserver) || config.dns.nameserver.length === 0) {
    config.dns.nameserver = ["223.5.5.5", "119.29.29.29"];
  }
  // 严禁强行给原本无 fallback 的订阅注入海外 DoH fallback（否则会激活机场原有 fallback-filter 导致节点域名解析死锁）；
  // 若原订阅本身配置了 fallback 或开启了 respect-rules 但缺少 proxy-server-nameserver，自动补齐国内直连 DNS 解析节点域名防止鸡生蛋死锁。
  if ((Array.isArray(config.dns.fallback) && config.dns.fallback.length > 0) || config.dns["respect-rules"] === true) {
    if (!Array.isArray(config.dns["proxy-server-nameserver"]) || config.dns["proxy-server-nameserver"].length === 0) {
      config.dns["proxy-server-nameserver"] = ["223.5.5.5", "119.29.29.29"];
    }
  }
  // 若原订阅本身已配置 dns.fallback-filter，补充 Google 核心后缀确保不走国内 DNS 污染（绝不凭空创建 fallback）
  if (config.dns["fallback-filter"] && typeof config.dns["fallback-filter"] === "object") {
    if (!Array.isArray(config.dns["fallback-filter"].domain)) config.dns["fallback-filter"].domain = [];
    for (const d of ["+.goog", "+.googleapis.com", "+.gstatic.com", "+.gstatic.cn"]) {
      if (!config.dns["fallback-filter"].domain.includes(d)) config.dns["fallback-filter"].domain.push(d);
    }
  }
  config.dns["fake-ip-filter-mode"] = "blacklist";
  if (!Array.isArray(config.dns["fake-ip-filter"]) || config.dns["fake-ip-filter"].length === 0) {
    config.dns["fake-ip-filter"] = ["*.lan", "*.local", "localhost.ptlogin2.qq.com", "time.windows.com", "time.nist.gov", "ntp.*.com"];
  } else {
    // R2-P1-6 + v7：彻底清洗订阅中可能绕过 Fake-IP 的通配符、stun.* 以及 Claude/KYC/支付/OAuth/GPT/Google/AGY/探针域
    const isUnsafeFakeIpBypass = (item) => {
      if (typeof item !== "string") return false;
      const low = item.trim().toLowerCase();
      if (
        low === "*" || low === "+" || low === "+.*" || low === "*.*" ||
        low === "+.com" || low === "*.com" || low === "+.ai" || low === "*.ai" || low === "+.net" || low === "*.net" ||
        low === "+.org" || low === "*.org" || low === "+.de" || low === "*.de" || low === "+.gg" || low === "*.gg" ||
        low === "+.co" || low === "*.co" || low === "+.io" || low === "*.io" || low === "+.goog" || low === "*.goog" ||
        low === "+.google.com" || low === "*.google.com" || low === "+.googleapis.com" || low === "*.googleapis.com" ||
        low === "+.googleapis.cn" || low === "*.googleapis.cn" || low === "+.gstatic.com" || low === "*.gstatic.com" ||
        low === "+.gstatic.cn" || low === "*.gstatic.cn" || low === "+.l.google.com" || low === "*.l.google.com" ||
        low === "+.apple.com" || low === "*.apple.com" ||
        low === "geosite:google" || low === "geosite:youtube" || low === "geosite:apple" ||
        low === "geosite:category-ai-!cn" || low === "geosite:openai" ||
        low.startsWith("geosite:geolocation-!cn") || low.startsWith("rule-set:") || low.includes("stun.")
      ) return true;
      return (
        low.includes("claude") || low.includes("anthropic") || low.includes("clau.de") ||
        low.includes("openai") || low.includes("chatgpt") || low.includes("oaistatic") ||
        low.includes("oaiusercontent") || low.includes("sora.com") || low === "chat.com" || low.endsWith(".chat.com") ||
        low.includes("withpersona") || low.includes("persona.co") || low.includes("hcaptcha") ||
        low.includes("stripe") || low.includes("cloudflare") || low.includes("link.com") || low.includes("b-cdn.net") ||
        low.includes("ip-api") || low.includes("ipapi") || low.includes("ipinfo") ||
        low.includes("accounts.google.com") || low.includes("oauth2.googleapis.com") || low.includes("appleid.apple.com") ||
        low.includes("mtalk.google.com") || low.includes("dl.google.com") || low.includes("dl.l.google.com") ||
        low.includes("lens.l.google.com") || low.includes("services.googleapis.cn") || low.includes("gstatic.com") ||
        low.includes("gstatic.cn") || low.includes("antigravity.google") || low.includes("youtube.com") || low.includes("googlevideo.com")
      );
    };
    config.dns["fake-ip-filter"] = config.dns["fake-ip-filter"].filter((item) => !isUnsafeFakeIpBypass(item));
  }
  // 默认开启安全版 Mihomo 域名嗅探（反制浏览器 DoH 剥离域名上下文，强制清洗跳过列表并确保 TLS 443 启用）
  config.sniffer = config.sniffer && typeof config.sniffer === "object" ? config.sniffer : {};
  config.sniffer.enable = true;
  config.sniffer["force-dns-mapping"] = true;
  config.sniffer["parse-pure-ip"] = true;
  if (typeof config.sniffer["override-destination"] !== "boolean") {
    config.sniffer["override-destination"] = false;
  }
  config.sniffer.sniff = config.sniffer.sniff && typeof config.sniffer.sniff === "object" ? config.sniffer.sniff : {};
  if (!config.sniffer.sniff.HTTP || !Array.isArray(config.sniffer.sniff.HTTP.ports) || config.sniffer.sniff.HTTP.ports.length === 0) {
    config.sniffer.sniff.HTTP = { ports: [80, "8080-8880"] };
  }
  if (!config.sniffer.sniff.TLS || !Array.isArray(config.sniffer.sniff.TLS.ports) || !config.sniffer.sniff.TLS.ports.some((p) => String(p) === "443")) {
    const prevPorts = config.sniffer.sniff.TLS && Array.isArray(config.sniffer.sniff.TLS.ports) ? config.sniffer.sniff.TLS.ports : [];
    config.sniffer.sniff.TLS = { ports: Array.from(new Set([443, 8443, ...prevPorts])) };
  }
  if (!Array.isArray(config.sniffer["skip-domain"]) || config.sniffer["skip-domain"].length === 0) {
    config.sniffer["skip-domain"] = ["Mijia Cloud", "+.push.apple.com", "+.lan", "+.local"];
  } else {
    config.sniffer["skip-domain"] = config.sniffer["skip-domain"].filter((item) => {
      if (typeof item !== "string") return true;
      const low = item.trim().toLowerCase();
      return !(
        low === "*" || low === "+" || low === "+.*" || low === "*.*" ||
        low === "+.com" || low === "*.com" || low === "+.ai" || low === "*.ai" || low === "+.net" || low === "*.net" ||
        low === "+.org" || low === "*.org" || low === "+.de" || low === "*.de" || low === "+.gg" || low === "*.gg" ||
        low === "+.co" || low === "*.co" || low === "+.io" || low === "*.io" || low === "+.goog" || low === "*.goog" ||
        low === "+.google.com" || low === "*.google.com" || low === "+.googleapis.com" || low === "*.googleapis.com" ||
        low === "+.googleapis.cn" || low === "*.googleapis.cn" || low === "+.gstatic.com" || low === "*.gstatic.com" ||
        low === "+.gstatic.cn" || low === "*.gstatic.cn" || low === "+.l.google.com" || low === "*.l.google.com" ||
        low === "+.apple.com" || low === "*.apple.com" || low.startsWith("geosite:") || low.startsWith("rule-set:") ||
        low.includes("claude") || low.includes("anthropic") || low.includes("clau.de") ||
        low.includes("openai") || low.includes("chatgpt") || low.includes("oaistatic") ||
        low.includes("oaiusercontent") || low.includes("sora.com") || low === "chat.com" || low.endsWith(".chat.com") ||
        low.includes("withpersona") || low.includes("persona.co") || low.includes("stripe") || low.includes("hcaptcha") ||
        low.includes("cloudflare") || low.includes("link.com") || low.includes("b-cdn.net") ||
        low.includes("ip-api") || low.includes("ipapi") || low.includes("ipinfo") ||
        low.includes("accounts.google.com") || low.includes("oauth2.googleapis.com") || low.includes("appleid.apple.com") ||
        low.includes("mtalk.google.com") || low.includes("dl.google.com") || low.includes("lens.l.google.com") ||
        low.includes("services.googleapis.cn") || low.includes("antigravity.google")
      );
    });
  }
  // 若机场订阅关闭了进程匹配，恢复为 strict 以确保 PROCESS-NAME 规则生效
  if (typeof config["find-process-mode"] === "string" && config["find-process-mode"].toLowerCase() === "off") {
    config["find-process-mode"] = "strict";
  }
  // === FD-CLAUDE-GUARD:TUN-HARDEN:BEGIN ===
  const ALLOW_TUN_ROUTE_EXCLUDE = false;
  const isSafePrivateOrReservedCidr = (cidr) => {
    if (typeof cidr !== "string") return false;
    const trimmed = cidr.trim();
    if (!trimmed) return true;
    const slashParts = trimmed.split("/");
    if (slashParts.length > 2) return false;
    const ip = slashParts[0].trim().toLowerCase();
    const hasPrefix = slashParts.length === 2;
    if (hasPrefix && !/^\d{1,3}$/.test(slashParts[1].trim())) return false;
    const rawPrefix = hasPrefix ? Number(slashParts[1].trim()) : null;
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
      if (a > 255 || b > 255 || c > 255 || d > 255) return false;
      const prefix = rawPrefix === null ? 32 : rawPrefix;
      if (prefix > 32) return false;
      return (
        (a === 10 && prefix >= 8) ||
        (a === 127 && prefix >= 8) ||
        (a === 169 && b === 254 && prefix >= 16) ||
        (a === 172 && b >= 16 && b <= 31 && prefix >= 12) ||
        (a === 192 && b === 168 && prefix >= 16) ||
        (a === 100 && b >= 64 && b <= 127 && prefix >= 10) ||
        (a === 198 && (b === 18 || b === 19) && prefix >= 15) ||
        (a >= 224 && prefix >= 4)
      );
    }
    if (ip.includes(":")) {
      const prefix = rawPrefix === null ? 128 : rawPrefix;
      if (prefix > 128 || !/^[0-9a-f:.]+$/.test(ip)) return false;
      if (ip === "::1") return prefix === 128;
      const firstColon = ip.indexOf(":");
      const firstSeg = firstColon > 0 ? ip.slice(0, firstColon) : "";
      if (!/^[0-9a-f]{1,4}$/.test(firstSeg)) return false;
      const seg0 = parseInt(firstSeg, 16);
      return (
        ((seg0 & 0xfe00) === 0xfc00 && prefix >= 7) ||
        ((seg0 & 0xffc0) === 0xfe80 && prefix >= 10) ||
        ((seg0 & 0xff00) === 0xff00 && prefix >= 8)
      );
    }
    return false;
  };
  if (config.tun && typeof config.tun === "object") {
    if (!ALLOW_TUN_ROUTE_EXCLUDE) {
      config.tun["strict-route"] = true;
      for (const k of ["route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address"]) {
        if (Array.isArray(config.tun[k])) {
          config.tun[k] = config.tun[k].filter((c) => isSafePrivateOrReservedCidr(c));
        }
      }
    }
    if (Array.isArray(config.tun["exclude-package"]) && config.tun["exclude-package"].length > 0) {
      config.tun["exclude-package"] = [];
    }
    const curHijack = Array.isArray(config.tun["dns-hijack"]) ? config.tun["dns-hijack"] : [];
    const mergedHijack = Array.from(new Set([...curHijack, "any:53", "tcp://any:53"]));
    config.tun["dns-hijack"] = mergedHijack;
  }
  // === FD-CLAUDE-GUARD:TUN-HARDEN:END ===
  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  const safeNodes = proxies
    .map((p) => p && p.name)
    .filter((name) => typeof name === "string" && !isBlockedClaudeNodeName(name));
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"]).filter((k) => typeof k === "string" && k.length > 0)
      : [];
  config["proxy-groups"] = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const existingIdx = config["proxy-groups"].findIndex((g) => g && g.name === "Claude-Fixed");
  const claudeGroup = {
    name: "Claude-Fixed",
    type: "select"
  };
  if (safeNodes.length > 0) {
    claudeGroup.proxies = safeNodes;
    if (providerNames.length > 0) {
      claudeGroup.use = providerNames;
      claudeGroup["exclude-filter"] = BLOCKED_EXCLUDE_FILTER;
    }
  } else if (providerNames.length > 0) {
    claudeGroup.use = providerNames;
    claudeGroup["exclude-filter"] = BLOCKED_EXCLUDE_FILTER;
  } else {
    // Fail-Closed：若订阅中无任何合规海外节点，宁可 REJECT 断网也绝不回退 DIRECT 裸奔
    claudeGroup.proxies = ["REJECT"];
  }

  if (existingIdx >= 0) {
    config["proxy-groups"][existingIdx] = claudeGroup;
  } else {
    config["proxy-groups"].unshift(claudeGroup);
  }

  // 与 Rust split_clash_rule_target_span 1:1 镜像：按 Mihomo 语法精准改写规则目标策略组（完整兼容 ,no-resolve / 尾空格 / 逻辑规则）
  const rewriteRuleTargetGroup = (rule, fromGroup, toGroup) => {
    if (typeof rule !== "string") return rule;
    const topCommas = [];
    let depth = 0;
    for (let i = 0; i < rule.length; i++) {
      const ch = rule[i];
      if (ch === "(") depth++;
      else if (ch === ")") depth = Math.max(0, depth - 1);
      else if (ch === "," && depth === 0) topCommas.push(i);
    }
    if (topCommas.length === 0) return rule;
    const firstType = rule.slice(0, topCommas[0]).trim().toUpperCase();
    let segStart;
    let segEnd;
    if (firstType === "MATCH") {
      segStart = topCommas[0] + 1;
      segEnd = topCommas.length >= 2 ? topCommas[1] : rule.length;
    } else if (topCommas.length >= 2) {
      segStart = topCommas[1] + 1;
      segEnd = topCommas.length >= 3 ? topCommas[2] : rule.length;
    } else {
      return rule;
    }
    const rawSeg = rule.slice(segStart, segEnd);
    const trimmed = rawSeg.trim();
    if (trimmed.toLowerCase() !== fromGroup.toLowerCase()) return rule;
    const leadLen = rawSeg.length - rawSeg.trimStart().length;
    const actualStart = segStart + leadLen;
    const actualEnd = actualStart + trimmed.length;
    return rule.slice(0, actualStart) + toGroup + rule.slice(actualEnd);
  };

  const ruleReferencesGroup = (rule, groupName) => {
    if (typeof rule !== "string") return false;
    return rewriteRuleTargetGroup(rule, groupName, "__FD_GROUP_SENTINEL__") !== rule;
  };

  // 仅清理原订阅中与 Google 防漏直连 7 域冲突的旧规则（如原订阅前置 DIRECT），保留机场原有代理分流与全部 Binance-Proxy 规则以保障可逆撤回
  const managedKeys = new Set([
    "domain,mtalk.google.com", "domain-suffix,mtalk.google.com", "domain,dl.google.com", "domain-suffix,dl.google.com",
    "domain,dl.l.google.com", "domain-suffix,dl.l.google.com", "domain,lens.l.google.com", "domain-suffix,lens.l.google.com",
    "domain,stun.l.google.com", "domain-suffix,stun.l.google.com", "domain,services.googleapis.cn", "domain-suffix,services.googleapis.cn",
    "domain,googletraveladservices.com", "domain-suffix,googletraveladservices.com"
  ]);

  const oldRules = Array.isArray(config.rules) ? config.rules : [];
  const seen = new Set(CLAUDE_RULES);
  const keptOld = [];
  for (const r of oldRules) {
    if (typeof r !== "string") {
      keptOld.push(r);
      continue;
    }
    const normalized = rewriteRuleTargetGroup(r, "Google-Fixed", "Claude-Fixed");
    if (seen.has(normalized)) continue;
    const parts = normalized.split(",");
    const target = parts.length >= 3 ? parts[2].trim().toLowerCase() : "";
    // 严格保留 Binance-Proxy 策略组所有规则零改动
    if (target === "binance-proxy" || ruleReferencesGroup(normalized, "Binance-Proxy")) {
      seen.add(normalized);
      keptOld.push(normalized);
      continue;
    }
    if (!normalized.startsWith("AND,") && parts.length >= 3) {
      const ruleKey = parts[0].trim().toLowerCase() + "," + parts[1].trim().toLowerCase();
      if (managedKeys.has(ruleKey)) {
        continue;
      }
    }
    seen.add(normalized);
    keptOld.push(normalized);
  }
  config.rules = [...CLAUDE_RULES, ...keptOld];

  // 先完成规则改写，再平滑并入/清理冗余的旧 Google-Fixed 组（仅当无其他组且无残余规则引用时才移除，绝不触发 Mihomo 配置崩溃）
  const googleGroupIdx = config["proxy-groups"].findIndex((g) => g && typeof g.name === "string" && g.name.toLowerCase() === "google-fixed");
  if (googleGroupIdx >= 0) {
    const googleGroupName = config["proxy-groups"][googleGroupIdx].name;
    const referencedByOtherGroup = config["proxy-groups"].some(
      (g, idx) =>
        idx !== googleGroupIdx &&
        g &&
        Array.isArray(g.proxies) &&
        g.proxies.some((p) => typeof p === "string" && p.toLowerCase() === googleGroupName.toLowerCase())
    );
    const referencedByRule = config.rules.some((r) => ruleReferencesGroup(r, googleGroupName));
    if (referencedByOtherGroup || referencedByRule) {
      config["proxy-groups"][googleGroupIdx] = {
        name: googleGroupName,
        type: "select",
        proxies: ["Claude-Fixed"]
      };
    } else {
      config["proxy-groups"].splice(googleGroupIdx, 1);
    }
  }

  return config;
}
