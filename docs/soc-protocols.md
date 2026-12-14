# SOC 网络协议识别

在「网络检测 → 原始日志」选择来源、完整源 IP、时间范围及可选的 IP 协议。协议筛选会在服务器上先于分页生效。选择「未识别」可复核未知编号及 IP 版本冲突。事件抽屉的「证据」页也显示协议。来源状态分别给出最近一批的采集问题、累计计数与历史覆盖限制，历史缺口不会随恢复而消失。

## 如何解读

- **协议名称或编号**来自已接收内核日志的 `observed_protocol`。例如 `PROTO=17` 显示为 UDP，原始编号保留在同一栏。IP 协议、封装与 IPv6 扩展头共支持 21 个标签。遇到 GRE、ESP 或 IPv6 分片头时仅标注可见外层，不猜测内层载荷。
- **服务线索**按传输协议与目的端口生成。TCP 只对带初始 SYN 特征且未见 ACK、RST、FIN 的已解析报文给出提示。UDP 不借用 TCP 的端口表，DHCP 还要求 IP 版本相符。缺端口、分片、头部截断或可见性受 IPv6 扩展头影响时保留协议，隐藏服务推测。未知协议不会靠端口补全。即使出现「目的端口推测 SSH」，也不能确认应用、连接、登录或攻击成功。
- **证据强度**取决于原始日志。数字别名不会补出缺失的 TCP 标志，空标志与标志未知分别展示。旧记录中的 `protocol=OTHER` 和 `unsupported_protocol` 描述采集端的解析范围，仍供原有检测器和重放使用。新解读不更改已签收批次、事件散列、历史告警、评分或响应策略。早期被解析器拒收的原始报文无法从散列恢复。

标签和端口线索分别参照 [IANA IP 协议号表](https://www.iana.org/assignments/protocol-numbers/) 和 [IANA 服务端口登记表](https://www.iana.org/assignments/service-names-port-numbers/)。运行时使用本地映射，无需查询外部平台。

## API 和兼容性

登录后的 `GET /api/network/events`、`GET /api/network/events/search` 和 `GET /api/network/incidents/{identity}/evidence` 响应增加顶层 `classifier_version` 与 `protocols`。通过 `protocols[item.event_id]` 取当前解读。`items` 内的证据字段及批次接口保持原样。

| 字段 | 含义 |
|---|---|
| `transport` | 识别出的 IP 协议或扩展头名称，无法判定时为 `unknown` |
| `basis` | `observed` 为日志名称，`number` 为登记表编号，`unknown` 为无法判定 |
| `tcp_signal` | TCP 控制位形态，包括 `syn`、`syn_ack`、`conflicting`、`empty` 和 `unavailable` 等 |
| `service_hint`、`hint_basis` | 有提示时依据为 `destination_port`，无提示时两者均为 null |
| `reason` | 解释冲突或证据不足，如 `family_mismatch`、`insufficient_header` |

搜索可传 `protocol=TCP`、`protocol=ICMPv6` 或其他规范标签，省略即查全部。传服务名、任意编号或未知筛选值会返回 422。原有来源、精确源 IP、最多七天及资源预算保持不变。带筛选的游标绑定协议和分类器版本，改变筛选条件需从第一页开始。

## 可复现回归

在仓库根目录执行以下命令。

```sh
PYTHONPATH=backend python -m app.evaluation.network_protocols
python -m pytest backend/tests/test_network_classify.py backend/tests/test_network_search*.py
```

`synthetic-kernel-protocol-v1` 使用 54 条人工标注的 IPv4 / IPv6 合成内核日志，经现有解析器和事件序列化后比较旧展示与新分类。45 条有明确协议标签，9 条应保留未知。旧展示正确识别 16/45，新分类正确识别 45/45，9 条未知均未被强行归类。按本组规则预期给出 8 条端口线索，实测命中 8 条，额外提示 0 条。

这是固定样本的回归结果。样本有意覆盖数字别名、控制位冲突、传输层头不完整及协议与 IP 版本矛盾等边界。结果不能用于估计生产协议分布、应用识别准确率、告警误报率或攻击检出率。
