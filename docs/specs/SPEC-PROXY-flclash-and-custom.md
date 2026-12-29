# FlClash 与自定义代理兼容

## 当前支持

| 入口 | Clash Verge Rev | FlClash / 自定义代理 |
| :--- | :--- | :--- |
| 安全启动命令 | 无备用代理参数时使用现有 Clash Verge Rev 预检与 Desktop 启动链 | 「检查启动条件」使用同一启动命令，按选定代理重做预检。出站策略覆盖尚未就绪时阻止启动 |
| Desktop 安装形态 | 现有传统安装与 MSIX 解析及降权激活 | 待验证传统安装、MSIX 和 Desktop 内置 Code 进程 |
| 独立 Claude Code、IDE 和 Orca | 现有流程识别与监测 | 待验证独立进程、宿主进程和子进程。无备用代理启动入口 |
| 备用代理检测 | 使用既有 Clash Verge 检测 | 设置的「版本更新」页提供只读检测 |

FlClash 需要在本机启用 Mihomo 外部控制器，配置强密钥并绑定 `127.0.0.1`。填写 HTTP 或混合代理端口，以及独立的控制端口。应用先检查控制端口要求鉴权，再发送 Bearer 密钥并读取 `/configs`、`/rules` 和 `/connections`。密钥随提交清空输入框，无配置保存、日志字段或回传。检测展示规则模式、规则数及活动连接中访问 Claude 域名的出口。出口依据是控制器连接快照中的链首名称。静态规则读取和连接快照仅覆盖控制器能看到的流量。

自定义代理接受带端口的 IPv4 / IPv6 字面地址，如 `http://127.0.0.1:7890` 或 `socks5://[::1]:1080`。当前支持无认证代理。连接探测通过 HTTP CONNECT 或 SOCKS5 发给选定代理。SOCKS5 探测由代理解析目的域名。自定义模式的节点、规则和流量分配未知。

## Windows 启动验收

- 在放行任何 Claude 进程之前建立系统级出站策略，关闭代理后保持策略。检测失败、策略安装失败、相关进程已运行或无法确认进程覆盖时阻止启动。
- 当前隔离夹具调用项目内的 WFP 应用过滤实现。该实现按完整路径匹配应用标识，限制 TCP 到唯一指定 IP 和端口，同时阻止其他地址族及协议。动态会话关闭时规则由 BFE 清理，仍需设计实际 Claude 进程跨 Guard 退出的保护生命周期。
- Windows 现有入口经 Explorer 降权或从应用包激活，单独验证传参、代理设置继承、子进程和既有实例复用。TCP 同时覆盖 IPv4、IPv6 和双栈映射。测试 UDP、QUIC、Windows DNS Client 代解析、应用内 DoH 和外部浏览器跳转。进程路径过滤只约束对应进程的套接字。
- 两种新模式分别验证代理下线前无法启动、运行中关闭代理后独立目标收不到流量，以及 Guard 异常退出时仍无直连。结合系统拒绝证据和可控目标接收计数，记下模拟探针与真实客户端各自覆盖范围。
- 用隔离配置对原 Clash Verge Rev 做预检和 Desktop 启动的回归验收。使用已打开的真实 Mihomo 时仅做只读验证，不修改规则或清理连接。保护真实 Claude 用户配置和登录状态。

外部协议依据见 [Mihomo API](https://wiki.metacubex.one/en/api/) 和 [Mihomo 配置文档](https://wiki.metacubex.one/en/config/general/)。Windows 按应用授权连接的层及边界见 [Microsoft ALE 文档](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)。
