# 隔离协作接口 v1

使用 [升级手册](team-migration.md) 所述的合成专库。调用 `app.team.api.create_team_app(site, enabled=True)` 明确创建独立 ASGI 应用。未传 `True` 会抛出 `collaboration_disabled`。代码不自动启动服务，不读取原控制台配置。单人应用未注册下述团队接口。角色和来源规则见 [协作手册](team-collaboration.md)。

## 通用约束

- 浏览器入口为 `GET /`。`GET /investigate` 需要案件读取权限。除调查台外，本页表格只写资源名，统一加前缀 `/api/team/`。
- 只接受指定 HTTPS 主机，不接受查询串或 Authorization。登录也需要同源 Origin。POST 使用 UTF-8 JSON 对象、`Content-Type: application/json`、`X-RiskOps-CSRF`。登录的防伪头值是固定字符串 `login`，其他 POST 均取自已登录会话。`Sec-Fetch-Site` 若存在只接受 same-origin 或 none。不要将令牌、账号或筛选条件放在 URL 中。
- 参数严格匹配，拒绝多余字段、重复键和错误类型。应用层 JSON 上限 16 KiB，外层流式接收上限 1 MiB。所有响应禁止缓存。`确认` 列为“是”时，另传当前人员的 `passphrase` 字段。确认只对本次请求生效。身份、角色和范围由服务端计算。
- 时间戳使用 UTC Unix 秒，调查请求另按带时区 ISO 时间。申请、会话公开编号和 `idem` 为 32 位小写十六进制，应用层每个新操作独立生成随机幂等键。事件和计划摘要为 64 位小写十六进制。严禁将 Cookie、确认口令、CSRF、预览票据和审计内容写入访问日志。

## 身份和全局设置

| 方法与资源 | JSON 字段 | 确认 | 结果 |
|---|---|---|---|
| POST `login` | `name, passphrase` | 登录 | 设置新 Cookie，返回 `csrf`。已有本浏览器会话被替换 |
| GET `me` | 无 | 否 | 用户名、角色、可见来源、权限、公开会话列表、当前 csrf |
| POST `logout` | `{}` | 否 | 撤销当前会话、清 Cookie |
| POST `sessions/revoke` | `sid` | 是 | 只撤销本人的指定会话 |
| POST `passphrase` | `new_passphrase` | 是 | 改密，撤销本人全部会话 |
| GET `accounts` | 无 | 否 | 全域管理员取得 `name, role, sources, epoch, enabled` 列表 |
| POST `accounts` | 上述五项，`epoch` 取当前值 | 是 | 仅改他人。角色、范围或状态变化递增版本，撤销该人会话，使在办申请失效 |
| GET `budget` | 无 | 否 | 管理员查看归档账本和区间。无历史时为 `no_archive`，始终 `paid=false` |
| GET `settings` | 无 | 否 | 管理员查看 `history, version` 等。固定离线，无自动响应 |
| POST `settings` | `history, version` | 是 | 只切换 AI 历史可见性并更新版本，令在办申请失效 |

用户名须符合 `^[a-z][a-z0-9_.-]{1,47}$` 并避开保留及历史行为人名称。角色为 `viewer / analyst / approver / admin / auditor`。`sources` 为非空无重复的已登记 `通道/来源` 数组。管理员必须具有全部来源。账号只能在离线建库时预置。

## 调查和复核

沿用 [调查接口](investigation.md) 中的 `GET /api/soc`、`POST /api/soc/search` 和 `POST /api/soc/case`。使用本会话认证和防伪头，`pilot=false`。显示的是可见的合成归档；团队应用没有模型提交入口。原始 HTTP 不支持检索。

- `POST /api/soc/review` 由有权查看全部关联来源的分析员提交 `incident_id, version, state, note, passphrase`。`state` 可选 `acknowledged`、`resolved` 或 `pending`，转换还须符合原处置规则。仅 SSH 可写。`note` 限 1–300 字。提交后重新读取案件版本。
- `POST /api/team/cases/export` 由分析员或审计员提交 `incident_id, version, passphrase`。仅导出该 SSH 案件的去敏摘要、复核序号、时间和状态变化。原始日志、完整意见和账号不在该响应中。
- 最新任务引用必须能在当前授权范围内核实。旧可信上下文没有可验证的来源授权时拒绝绑定，`restricted_history` 需由有权人员核对。不同来源不能借同名 ID 或合并别名相互授权。

## 申请、审批和证据

| 方法与资源 | JSON 字段 | 确认 | 返回要点 |
|---|---|---|---|
| POST `plans/preview` | `incident_id, version, label, reason, ttl`，可选 `replaces` | 否 | `proposal, plan_hash, issued, ticket, confirm_before` |
| POST `plans/submit` | 完整预览输入和 `issued, ticket, idem` | 是 | 待审申请、计划摘要及版本。同键同内容重试返回原记录的当前视图 |
| POST `plans/list` | `{}` 或上一页的 `after` | 否 | `items, after`，最多 25 项，按申请插入顺序倒排 |
| POST `plans/read` | `id` | 否 | 在授权范围内读单个申请及最新状态 |
| POST `plans/decide` | `id, action, version, plan_hash, reason, idem` | 是 | 申请新状态、版本和原因，包含模拟核验或恢复标记 |
| POST `audit/trace` | `id` | 否 | 审计员查看 `plan, events, complete_chain=false`，仅限授权流程摘录 |
| POST `audit/export` | 除确认字段外为空 | 是 | 全域审计员导出 `{"events": [...]}`，包含本次导出事件 |
| GET `audit/anchor` | 无 | 否 | 全域审计员独立取得 `format, count, head` |

申请前，当前版本要有证据和新的人工已知晓记录。预览 `version` 为案件摘要，`label` 为 `watch` 或 `priority`，`reason` 为 `follow_up` 或 `verify_coverage`，`ttl` 为 60–3,600 秒。`replaces` 只能指向本人同案的活动申请。有效期从预览签发开始计算，提交须早于 `confirm_before`，最多 90 秒。票据限原会话一次使用。一个案件同一时刻最多一份在办计划。修订建立新申请，旧申请 `invalidated`。

决策的 `version` 为申请整数版本，`plan_hash` 来自服务端当前申请。合法组合如下。

| action | reason | 主体与结果 |
|---|---|---|
| `approve` | `checked` | 独立审批员，待审转 `approved`，不启动模拟 |
| `reject` | `insufficient` 或 `conditions_changed` | 独立审批员，待审转 `rejected` |
| `revoke` | `withdrawn` 或 `conditions_changed` | 申请人撤回或实际批准者撤销，转 `revoked` |
| `simulate` | `manual_test` | 仅原申请人、已批准且仍有效。只写模拟表，终态为 `verified` 或 `rolled_back` |

状态自 `pending` 开始。时限、证据、人员权限、策略版本或设置变化时，服务端在变更或下次读取、决策时记录 `expired` 或 `invalidated`。不依赖后台轮询。超时不确定时先查申请。原幂等键同内容可跨会话核对，响应标明 `replayed`。模拟重复请求返回 409。相同键更换内容会被拒绝。游标绑定会话与权限，重启、超时或切换人员后需从首屏重查。

业务错误返回 `{"code": "…"}`。401 需重新验证，403 拒绝操作，404 资源不可见或不存在，409 状态冲突、过期或证据变化，415 要求 JSON，422 输入有误，429 限流，503 访问、存储或完整性验证失败。外层格式与大小限制还可能返回 400 或 413。调查台分组状态需逐组读取，即使 HTTP 为 200。写入失败禁止盲目重试。

独立验证要求另行可信保存的同一链头。先导出再获取链头，期间若有新事件，重新取得一致组合。校验工具验证结构、唯一事件编号、哈希链、数量与末端摘要，拒绝重复键及超过 64 MiB 的导出。它无安装密钥，不能证明同时被替换的一对文件真实。保管人、独立通道、分段导出和异地锚点须另行落实。
