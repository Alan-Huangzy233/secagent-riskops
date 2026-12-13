# 多人协作隔离验收

本地单租户，默认关闭。用途是让不同人员在合成副本上独立复核、申请、决策、模拟及取证。没有监听器、采集路由、后台任务、真实付款和主机执行能力。旧试点的 Basic 登录、来源令牌和控制入口仍单独使用。两个应用不共享 Cookie、数据库、操作签名密钥或授权。

## 复现

在独立副本根目录、Python 3.12 虚拟环境中运行。安装时只需公开软件依赖，可提前在受控环境准备。以下验收过程不需要任何线上配置或模型密钥。

```sh
python -m pip install -e '.[dev,ai]'
export PYTHONPATH="$PWD/backend"
python -c 'import app; print(app.__file__)'
EVIDENCE="$(mktemp -d)"
python scripts/rehearse_team.py --evidence "$EVIDENCE/run"
python scripts/verify_team_audit.py "$EVIDENCE/run/audit.json" --anchor "$EVIDENCE/run/anchor.json"
python -m pytest -q --tb=short backend/tests/test_team_{identity,scope,joint,migration,flow,decisions,audit,rehearsal}.py
python scripts/benchmark_team_audit.py
```

仅运行应用工厂需要 `.[team]` 额外依赖，端到端命令另需开发依赖。`--evidence` 接受一个尚不存在的新目录，保存去敏后的合成审计链、链头及摘要。不要把实际审计数据放到仓库中。完整演练先在账号创建处中断，再重试升级并检查重复升级、干净副本封存和有处置副本的回退拒绝。旧授权和历史记录只读。脚本创建 8 个独立的临时身份，认证材料每次随机生成，运行结束后移除临时数据库。登录、申请、审批和审计均经过实际 ASGI 接口。第三方提供商、现场服务和真实响应的调用数均为 0。

正常输出应包含 `chain_verified=true`、`success=verified`、`failure=restored`、`external_actions=0`。6 条申请含已过期、撤销、驳回、失效、模拟成功和模拟回滚各 1 条。3 条曾获批准，其中 1 条因复核改变而失效。两个状态转换得到拒绝响应时仍会保存失效或过期状态。单次演练中记录 68 条链上事件，后续增加审计点可能改变数量。

在 [浏览器准备](investigation.md) 完成后，运行 `python scripts/browser_acceptance.py --junit "$EVIDENCE/browser.xml"`。门禁逐项要求原 12 个用例、调查台和协作台各 3 个宽度，并核对新增的联合续页、分权交班、费用、分组阅读与盲审流程。独立运行时清单须完全一致。对全量 JUnit 使用 `--check-only` 时允许其他测试同时存在，但不得有遗漏、重复的必验项或任何失败、跳过。固定 Playwright 1.56.1 和 Chromium 141.0.7390.37，无头浏览器请求仅经进程内路由进入测试客户端。未装浏览器时单独运行 pytest 可能跳过浏览器用例，不能作为通过该门禁的依据。

## 操作路径

1. 在 `/` 使用独立人员身份登录。分析员进入统一调查，按时间、来源或最近研判找到 SSH 案件。核对规则、证据、缺口、接收时间、合并关系和历史意见。归档 AI 结果只供参考。
2. 选择“已知晓”，填写复核意见，重新输入本账号密码并保存。旧单人确认不能直接用作多人审批依据。若已是旧版已知晓状态，先在副本中按实际判断重开，再保留新的复核记录。
3. 点击“前往协作台申请审批”。选择标签、原因，核对预览中的对象、前后标签、来源、规则、证据、复核人、策略与有效期。界面申请有效期 15 分钟，预览最多 90 秒。确认只绑定这一份计划和当前会话。
4. 审批员使用独立会话打开记录，点击“查看案件依据”，独立复核并选择批准或驳回。保存决定后不运行模拟。申请人可以撤回或修订，批准者可以撤销自己的批准。修订会使原计划失效，需重新决策。
5. 获批后由原申请人在有效期内刷新并点击“手动模拟”，重新确认。仅在 `team_simulation` 中把指定案件的演练标签变更为跟踪或优先复核。系统重新读取验证，失败恢复并核对原标记。没有 shell、网络、消息、计费或主机动作。
6. 审计员查看案件时间线。受限范围仅返回当前获准的流程摘录。全域审计员可以重新确认后导出完整链，另行保管并核对链头。退出登录或凭证变更后重新认证。请求超时先刷新记录，按原申请编号和幂等键核实，无需重复执行。

## 角色与资源矩阵

每个身份在当前版本只有一个角色。数据授权为完整的 `通道/来源` 集合，例如 `ssh/east`。相同来源名在不同通道互不授予权限。全域指显式覆盖迁移时全部登记项。不存在隐含通配授权。

| 操作 | 只读人员 | 分析员 | 审批员 | 管理员 | 审计员 |
|---|---|---|---|---|---|
| 本人会话列表、退出、撤销本人其他会话、改密 | 本人 | 本人 | 本人 | 本人 | 本人 |
| 告警列表、精确搜索、案件与证据、可见的历史 AI 结果 | 范围内 | 范围内 | 范围内 | 无 | 范围内 |
| 脱敏 SSH 案件摘要导出 | 无 | 范围内 | 无 | 无 | 范围内 |
| SSH 人工复核与重开 | 无 | 范围内 | 无 | 无 | 无 |
| 申请、修订、撤回、手动模拟 | 无 | 本人且在范围内 | 无 | 无 | 无 |
| 审批列表和明细 | 无 | 范围内 | 范围内 | 无 | 范围内 |
| 批准、驳回、撤销已批决定 | 无 | 无 | 范围内，禁止自批，撤销限本人批准 | 无 | 无 |
| 成员停用、恢复、角色及范围更新 | 无 | 无 | 无 | 全域，仅其他人 | 无 |
| 预算快照、归档可见性设置 | 无 | 无 | 无 | 全域 | 无 |
| 按流程审计 | 无 | 无 | 无 | 无 | 范围内 |
| 全链导出和独立链头 | 无 | 无 | 无 | 无 | 全域 |
| 启用付费、改额度、真实执行、修改原试点库 | 无 | 无 | 无 | 无 | 无 |

服务端每次重查角色与来源。多来源 SSH 案件要求覆盖主来源、别名和所有参与证据。关联展示要求映射与观察的来源都有权查看。HTTP 还核对来源所属服务。审批翻页指针限原会话和短时窗口，翻页期间新增项保留在新一轮首屏。角色或范围变化撤销本人全部会话，相关待审和已批准申请立即失效。管理员不能改变自己。管理员能为他人分配角色，生产前仍需独立审批身份管理权限。

## 认证设计与剩余限制

- 使用 [argon2-cffi 的 PasswordHasher](https://argon2-cffi.readthedocs.io/en/stable/api.html)，新身份以独立随机盐保存 Argon2id 校验值。内存 19,456 KiB、迭代 2 次、并行度 1，参数参考 [OWASP 密码存储指南](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)。本机同进程最多 2 个昂贵运算同时进行。单因素长度下限参考 [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)，本实现接受正规化后 15 至 256 字符，拒绝极简重复、控制字符、复用当前密码及迁移时的重复口令。上线前另需泄露口令库比对、硬件压测、身份找回和多因素方案。
- 服务器仅存随机 256 位会话令牌的带密钥摘要和签名状态。`__Host-riskops-team` 设置 Secure、HttpOnly、SameSite=Strict、Path=/，无 Domain。空闲 15 分钟、总长 8 小时，单人最多 8 个并存会话。登录、确认分别按账号和分钟计数，最多 6 次连续未通过，另有全局分钟上限 240 次尝试。限流状态跨应用重启保留。参见 [OWASP 会话管理](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)。
- 只接受指定 HTTPS 主机。POST 限同源 JSON、校验 Origin 与 Fetch Metadata，拒绝重复关键头、模糊 Cookie 和跨站请求。登录后所有写入和查询 POST 要求独立会话绑定的 `X-RiskOps-CSRF`。敏感操作重新验密，写事务内再读取角色、认证版本、会话和对象。设计参考 [请求防伪](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)、[资源授权](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) 与 [交易授权](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) 指南。未评定标准符合性。
- 仅验证单机私有目录、独立密钥和小组协作。没有在线注册、跨组织隔离、联合身份、邮件邀请、密码重置、自助建号、分布式限流和密钥托管。可信时钟、独立 TLS 终止、可恢复的私有密钥、管理员独立审查、异地不可变锚点和大规模并发尚需维护者验收。不接受反向代理伪造的协议、来源或主机信息。

接口与错误码见 [协作 API](team-api.md)。数据兼容、密钥和封存步骤见 [升级和恢复](team-migration.md)。生产处置权限没有随本候选授予。
