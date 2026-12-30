# 隔离恢复手册

以下范围为原试点与采集组件。独立协作专库另见 [v1 升级、检查与封存](team-migration.md)。它绑定安装密钥、策略版本和本机文件身份，不能作为试点备用库。若已新增审批、复核或费用，不允许直接用更早快照覆盖。网络检索的可丢弃投影应在核验原数据后另行重建，见 [调查台说明](investigation.md)。

## 恢复单位与版本

| 组件 | 依赖与验收 |
|---|---|
| SSH 遥测 | 增量建表，保留 events、event_receipts、batches、incident_evidence、incident_rules、incident_triage_log、通知收发箱。以实际表、索引和 schema SHA-256 识别版本。event_totals 可重新派生。 |
| SSH 采集 | pending 版本 1，状态保存游标和确认时间。状态与待发文件先于数据库快照捕获。只允许游标落后，禁止游标领先。不带数据库单独放回状态时，状态不得早于保留期加一天：更早日志的回执已清除，会被当作新日志再次计数；此时不放回状态，采集器从最近十分钟重新开始。原待发数据优先用原批号重放。 |
| 网络采集 | 批次、回执、状态和 pending 版本 1，状态绑定来源、配置摘要和 profile revision。保留原有效配置的受控备份，包中只携带映射摘要和公开 profile。 |
| 网络存储 | application_id 0x4E455431、user_version 2、network_meta 的 schema_version 2、生产者标识、检查点、通知版本与控制台导入位置一致。固定两边 WAL 读快照前持有全部本地采集锁。释放写锁后开始备份，完成网络库复制就释放其读事务。 |
| HTTP | 使用单独的 HTTP 恢复组、采集世代、控制台和 HTTP 通知检查点，不能与网络恢复组合并成一个原子组。已有独立 HTTP 组测试。若同一控制台连续参与两组，须停写或核对两个时间点之间的增量，不能从两包任取一个控制台快照。 |
| 联合案件 | 专用 v2 快照与清单成对保管。核对 producer、资产映射、scope、limits、目录起点、版本、摘要和世代。restore_store 产生新查询世代，先进入待复核，再用恢复后的原库执行发现和刷新，确认内容摘要。两来源不是同一跨库事务。 |
| 联合案件簿 | 网络库所在目录中若有 `joint-book.sqlite`，恢复包会自动附带为组件 `joint-book`，无需写入配置。与同一包的网络库和登录库一起放回，属主为服务账户，权限 0600，不需要任何命令；下一轮核对会对照两来源并重读有变化的案件。步骤见 [The book of the joint cases](#the-book-of-the-joint-cases)。 |
| AI 队列与共享账本 | SSH 队列为费用所有者，联合共享队列标识 joint-shared-budget-v1。核对 ai_meta、ai_jobs、ai_attempts、ai_calls、ai_audit。所有者绑定包含路径、设备、inode、别名摘要、上限与周期版本，终身为 1、按月为 2。仅复制文件不会继承原身份。 |
| 审计 | 核对事件数量、尾摘要及完整前缀，再独立运行 first_break。AI 审计是有序行，另查连续序号与事务持久性，不将其宣称为独立签名链。保留人工状态变化和原审核人。 |

恢复包清单版本 1。签名密钥、解密材料、配置与包分开保管，真实恢复必须先验来源、签名、密文摘要与目标空间。演练用工作进程新建的私有目录，状态文件与 SQLite 副本在写入前限定属主权限。摘要不符的镜像不交给 SQLite。快照、状态目录和目标必须彼此分离，禁止在原位置覆盖。

## 最小复现

在隔离开发仓库、Python 3.12 与开发依赖下执行。演练脚本无输入路径，使用本地函数代替 SSH、网络和模型服务，运行结束清除自己的合成目录。网络与 SSH 均模拟“已提交但回复丢失”。

```sh
export PYTHONPATH="$PWD/backend"
python scripts/rehearse_recovery.py
python -m pytest -q backend/tests/test_recovery_exercise.py backend/tests/test_network_recovery.py backend/tests/test_http_recovery.py backend/tests/test_joint_case_migration.py backend/tests/test_ai_shared_budget_recovery.py
```

1. 冻结写入与消费，先复制 SSH 状态，锁定网络采集组并固定控制台与网络的两份读快照。联合案件、审计、费用所有者和队列在各自写入暂停期间复制。快照不是整机时间点。多机恢复用各组可验证的最早边界估算可能丢失的时间段。
2. 在新目录核验摘要、SQLite 完整性、表行数、检查点、同一生产者的通知进度与原 pending。锁争用须中止并保留上一份有效包。遇到世代错配、损坏、缺文件或游标领先，封存组并拒绝发布。演练用另一个结构正确但未导入通知的旧控制台证明组合校验有效。
3. 仅用原待发批次重放。核对两个游标、来源计数、历史缺口、未确认工作与去重率。联合案件先重新发现再刷新，检查原始来源处置不变。真实维护须标记恢复时间及可能缺失区间，禁止当作完整覆盖。
4. 单独核对原费用所有者与尝试编号。逐笔对齐账本记录、已计费回执、供应商对账单和未结算金额。账本身份不同、缺失、当周限额不清或未知扣款时保持付费暂停，禁止改绑定、移除预留、重发、初始化新池。只有原身份仍可信且金额一致时，演练才对原所有者执行已付费回执的本地恢复。新设备如何重新绑定、保护未结清费用与谁批准恢复由维护者另行决定。
5. 独立核验审计链和外保的尾摘要、AI 审计前缀、人工状态和版本。恢复失败停止切换，保留新旧实例及全部增量，退回最近经过验证的成套副本。新增确认、审批、处置或费用发生后不可直接覆盖旧快照。

## 合成演练结果

本轮隔离磁盘测量的恢复点为 2026-10-15 12:00:00 UTC，模拟故障时刻为 12:01:30 UTC。模拟时钟与机器实测耗时分开。潜在损失 90 秒，刻意在快照外写入的 1 条 SSH 事件未进入恢复副本。八个组件的复制、校验、待发重放与联合案件再验证实测 786.115 毫秒，含本地费用核对共 1,013.566 毫秒。此时间排除生成快照、远程传输、解密和人工审批，不能作为生产恢复承诺。

| 指标 | 恢复结果 |
|---|---|
| SSH | 3 条事件、3 条回执、1 批，人工处置日志 1 行 |
| 网络 | 10 条事件、10 条回执、1 批，1 条通知 |
| 重放 | 2 份 pending、2 个检查点通过，重复事件 0/13、重复通知 0/1 |
| 案件 | 联合版本 1，重新发现和刷新后摘要不变，已通过复核 |
| 审计 | 样本链 3 项通过，AI 审计 8 行恢复后新增至 12 行，前缀一致、编号连续 |
| 费用 | 虚构账本 2 次尝试，已结算 12 微美元，1 笔保留 20 微美元，重复计费 0。真实调用、费用、预留均 0 |
| 故障 | 写入中断回滚，竞争写锁被拒绝，截断快照、异代通知组及账本副本均拒绝。原所有者仍在的分支恢复已付费回执，不重发未知任务 |

本演练直接测试备份库、真实 SQLite 和恢复机制，加密包与 HTTP 由专项测试覆盖。远端保管确认、整机重建、实机恢复耗时、密钥轮换和真实账户对账均待授权。

## The book of the joint cases

A package with a `network_recovery` group takes [the book](joint-refresh.md#the-book) along
if `joint-book.sqlite` lies in the folder of the network database. It is the component
`joint-book` in `manifest.json`, and the configuration of the package needs no entry for it. It
is copied last, after the network and the login database. The refresh job does not write
meanwhile, because the package job holds the maintenance lock. Without a book nothing changes.
The earlier store of the joint cases is in the package only if the configuration names it.

To put the book back:

1. Stop the API and the refresh timer, and wait until the refresh service has ended.
2. Move the present `joint-book.sqlite` away together with its `-wal` and `-shm` files. Another
   main file beside an old `-wal` file would be damaged.
3. Put the file of the package in its place, owned by the service account and with mode 0600.
   If the network and login databases are put back as well, take all three from the same
   package.
4. Start the API and the timer again. No other command is needed. The next runs compare the
   book with both sources and read again what differs. Cases whose network record is missing
   keep their versions.

If the structure of the book is damaged, the build fails, as with any database, and the message
names it. Put back the book of the last good package. If there is none, move the damaged files
away: the next run begins a new book from the earlier store, and only the versions in between
are gone.

The build does not notice a wrong byte inside a saved text. Such a text is never shown: whoever
opens this version in the console gets the error `joint_store_corrupt`, and all other versions
stay readable. An older package can still have the good text.

## Prune before the build

The recovery package service prunes only after a successful build. While the backup node
is away, unconfirmed packages pile up. Once a build fails for lack of space, that prune
never runs again, so every later build fails too, even after the node has fetched and
confirmed everything.

The optional drop-in `deploy/systemd/recovery-package-prune-first.conf.example` runs the
same prune, with the same lock and options, before the build as well. It still removes
only confirmed packages and always keeps the newest two. If it fails, the build starts
anyway.

1. Compare it with the installed unit (`systemctl cat
   secagent-riskops-recovery-package.service`). If another drop-in runs
   `recovery_package.py` from another directory than `current`, put that path, and any stricter
   prune options, into this file too. Otherwise a different version deletes the packages.
2. Install it as `10-prune-first.conf` in
   `/etc/systemd/system/secagent-riskops-recovery-package.service.d/`. Added
   `ExecStartPre=` lines run in the order of the file names, and the prune has to come
   before any other step that needs space.
3. Run `systemd-analyze verify` on the unit, then `systemctl daemon-reload`.

It cannot make room while nothing is confirmed. The console reports that case; see
[off-site copies](console-notifications.md#off-site-copies).

A build that is killed leaves its hidden folder `.incoming-rp-…` in the store. That folder
holds a whole capture, and no later build can use it. `prune` deletes such a folder once
nothing has changed in it for six hours, and lists it in its report under `leftovers`. Without
the drop-in above this happens only after the next successful build, and that build may fail for
lack of just this room.

## Download on the backup node

`scripts/pull_recovery_packages.py` is a single file that needs Python 3.8 or later and ssh.
The node runs it once a day, after the control node has built its package:

```sh
cd <directory> && python3 pull_recovery_packages.py --target <ssh-destination> --destination .
```

- A package is fetched in parts of 16 MiB over up to eight connections (`--connections`).
  On a line that loses packets every single connection is slow, so several carry far more.
  One connection goes ahead, and the others follow when data flows.
- What has arrived stays in `.rp-….parts`, and the progress beside it in `.rp-….parts.json`.
  After a broken line, a stopped run or a restart of the node the download goes on from
  there. Both disappear when the package is complete. To begin a package again, delete both.
- While nothing arrives, the run keeps trying for 23 hours (`--patience`, in minutes) with
  pauses of up to five minutes. A refused key or a changed host key ends it at once, because
  repeated attempts could get the node banned.
- Only one run works in a directory. A second one ends with `another run is still at work
  here`. The first one asks for the list again when it is done, so it misses nothing.
- The complete file is read back from the disk and compared with its SHA-256 before the
  package is published and confirmed. If they differ, all of it is thrown away, and the next
  run begins again.
- A package that cannot be verified is reported, and the next one is tried. The exit code is
  1 when anything has failed. The report goes to standard output, the progress to standard
  error. The last line of the progress says in words how the run has ended.

The control node must understand requests for a part (`fetch <backup-id> <file> <offset>
<length>`, see `scripts/backup_export.py`). An older one is asked for the whole file over a
single connection, as earlier versions of this program did. What arrived in that way is not
lost either once the control node has been updated.

### Old packages on the backup node

Without a rule every package stays, and the disk of the node fills up. The option `--keep N`
removes old packages at the beginning of a run, before it fetches new ones:

```sh
cd <directory> && python3 pull_recovery_packages.py --target <ssh-destination> --destination . --keep 30
```

These packages stay:

- the newest N (at least 3),
- all that the control node still offers; they would only be fetched again,
- all that somebody has to look at, because a file is missing or cannot be read, or because
  the name or the time of the folder lies in the future. Such a package counts as no copy.
  Every run names it and ends with the exit code 1.

The N places are given in turn to the newest package by name and to the one that came last,
by the clock of the node. As long as packages come in the order of their names, these are the
newest N. A wrong clock on the node or on the control node spoils only one of the two orders,
and so about half of the places.

The rest is old. The oldest go first, two in 20 hours at most. So no mistake empties the node
at once. Somebody who has taken over the control node can offer any number of new packages,
but needs about N/2 days until the last good copy is gone. Choose N at least three times as
large as the number of days in which you would notice that.

Nothing goes while the control node does not answer or offers nothing at all. Before anything
goes, the newest package is read back from the disk. If it is damaged, nothing goes in that
run, and the report names it. Move this copy away on the same day and start the program again:
it is fetched anew as long as the control node offers it. The next runs read back only the
package that is the newest then. For all others they look at missing files and at the size.

The disk needs room for N + 2 packages at least. Packages that somebody has to look at and
unfinished ones (`.rp-….parts`) need room besides. After a pause of the node several wait, and
it catches up as fast as there is room and old ones go. With room for only one more than N it
goes on, but stays behind.

The report names what was removed under `removed` and what somebody has to look at under
`look_at`. `removed.log` in the same directory gets a line for each package that goes. The
program reads its own pace from these lines, so nothing goes when it may not write them. On a
disk that stays full after a removal one package goes in each run, and the report says so. If
a removal is cut off, the next run finishes it, also without the option.

`--show-old` together with `--keep N` says for every package whether it would go now, or later
because of the two in 20 hours, and why it stays otherwise. It fetches, confirms and removes
nothing. Look at that once before the option goes into the daily job.

If packages seem to come from the future, look at the clock of the node first. If it is
behind, set it right and delete nothing. A good copy whose folder has a wrong time is put
right with `touch <folder>`. Only if the name itself is wrong, delete the package on the
control node first and then on the node, or it is fetched again.

Use a directory of its own for each control node. In a shared one their packages would push
each other out.

Any other rule on the node must leave every package in place that the control node still
offers (its two newest, and all that are not confirmed).
