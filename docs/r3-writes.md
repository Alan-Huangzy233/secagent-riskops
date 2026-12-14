# Batch latency and recovery · 持续写入与回退

The optional SSH batch writer keeps one idle SQLite handle for a bounded
store lifetime. Each operation still opens and closes its own private
connection, checks the database file identities and commits synchronously.
Keep the default writer until timing, recovery and workload evidence support
a separate opt-in decision. Do not point these tests at a service directory.

## 生命周期

默认 `TelemetryStore(path)` 不保留额外连接。新行为仅适用于显式选用 `batch_writes=True` 的采集器。HTTP、网络和只读证据路径没有增加开关。以下示例在新临时目录演练两次空批调用及关闭后用默认写入器重读。使用 Python 3.12 和项目开发依赖。

```bash
set -euo pipefail
umask 077
PYTHONPATH="$PWD/backend" python -B - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from app.telemetry.store import TelemetryStore
with TemporaryDirectory() as lab:
    path = Path(lab) / "sample.sqlite"
    with TelemetryStore(path, batch_writes=True) as db:
        ack = db.ingest("demo", "synthetic", "first", [])
        assert ack["durable"] and not ack["replayed_batch"]
        assert db.ingest("demo", "synthetic", "first", [])["replayed_batch"]
    with TelemetryStore(path) as plain:
        assert not plain.batch_writes
        assert plain.ingest("demo", "synthetic", "first", [])["replayed_batch"]
PY
```

- 空闲连接只读，不留活动查询或长期快照。每个读写调用的业务连接仍独立。写入用 `BEGIN IMMEDIATE`、WAL 和 `synchronous=FULL`，外键开启，锁等待上限为 30 秒。提交成功后才可确认。连接级自动检查点保持 1,000 帧。没有后台代提交或异步确认。
- 空闲连接可避免每次短提交后都关闭数据库的最后一个连接。代价是持续占用连接、内存和 WAL 文件。长读者可能使 WAL 长时间增长。正常关闭会承担排空成本。只有长生命周期对照可以回答持续写的表现。若每次只写一批，需要单看 `single`。
- 仅在同一批内复用相同消息、标识符和单元名的解析，最多 32 个键，每条缓存消息长度至多 1,024 个字符。每条输入仍验证字段并计算内容摘要。事件与回执按不超过 32 行的参数页写入，按实际 SQLite 上限缩小。每页核对实际行数。空批、部分重复、同批冲突、旧回执、采集缺口和回滚保留独立检查。
- 只在持有写锁且来源已存在的新批次上合并来源元数据更新。汇总触发器、清理标记与采集状态仍在同一事务维护。原正式对照中的无触发器副本仅用于定位，不能用于服务。
- 在每个进程内建立自己的窗口。不要把打开的对象传过进程边界。先停止调用并等待读写结束，再执行 `close()` 或退出 `with`。使用期间关闭会报错。关闭可重复调用，关闭后的业务调用会被拒绝。显式关闭便于观察排空成本。
- 要求单一、受控的本地数据库路径。不要搬动、替换、硬链接、清理或单独复制主文件及其 `-wal`、`-shm`。入口、提交前和返回前检查文件身份只覆盖观测到的变化，无法取代目录隔离或与备份程序的协调。SQLite 文件完整性通过仍可能缺少已确认的业务写入。

## 出错与回退

1. 未取得成功回执时，保留原批次标识、原事件内容与待发游标。提交后返回前也可能发生异常。禁止以新的批次标识掩盖同一请求的未知结果。
2. 文件身份异常时先隔离写入并核对权威副本、独立回执与日志。确认权威副本后用同一批次和内容重投。内容冲突须人工核清。保留历史回执，即便原文已按保留策略过期。
3. 回退只切回默认构造器或先前兼容代码。在结束全部调用并关闭窗口后打开同一权威库。禁止将旧快照覆盖新事务。使用在线一致性备份或按既有受控停写流程备份。将恢复内容置于另一个私有目录，按[恢复演练](r2-recovery.md)核对已确认写入、游标、账本、审批和链头。
4. `python -IB scripts/r3_snapshots.py` 只创建独立临时库，核验长读、提交前后、原文过期、旧快照拒绝及重投。该例只知道自己生成的回执边界。真实备份的新鲜度必须从外部可信记录确定。

## 正式门槛与补充测试

正式基准继续使用[原始三方工具](r2-writes.md)。将 `RC` 指向未经修改的 `18726ce` 完整干净归档，`BASE` 指向 `bd26fc6` 完整干净归档，`CANDIDATE` 指向本次干净的候选源码。三者均为绝对目录。使用可持久化的独立磁盘临时目录。不要和浏览器、全量测试、长稳或其他计时任务并跑。不要改变主机挂载、同步或时钟设置。每次使用新目录，保留所有失败。

正式比较中每轮预载 50,000 条、3 个来源和相同的持久化设置。固定种子 64731，主组每批新增 20 条，每轮 201 对，另有空批、200 条和重复事件每轮各 21 对。每个窗口共 3 轮、2,376 个测量样本。锁内执行 P50 相对原候选改善的三轮中位数至少 15%，总写 P95 和来源读 P50 相对回退的三轮中位数分别不超过 10%。逐个删除任意一轮，任一结论翻转即为 `unconfirmed`。各组必须完成对账且差异为零。退出码为零只表明运行与对账成功。检查 `summary.json` 内的 `decision`，分别报告两次测量。

```bash
set -euo pipefail
umask 077
cd "$CANDIDATE"
lab="$(mktemp -d)"
export TMPDIR="$lab"
for run in a b
do
  python -IB scripts/r2_writes.py --rc "$RC" --candidate "$CANDIDATE" --output "$lab/write-$run"
  python -IB scripts/r2_writes.py --rc "$RC" --candidate "$CANDIDATE" --verify "$lab/write-$run"
done
```

原工具在每对调用后观测被动检查点。补充实验不做逐笔检查点探测。它在同一数据和计时定义下对比 `bd26fc6` 的默认与旧批写，以及本版显式批写。`continuous` 每轮打开后连续执行 201 批，`burst` 每 8 批重新打开，`single` 每批打开再关闭。每轮最后都关闭并复核重开状态。每个配置单独保存 1,809 个样本。

```bash
set -euo pipefail
umask 077
cd "$CANDIDATE"
lab="$(mktemp -d)"
export TMPDIR="$lab"
for profile in continuous burst single
do
  for seed in 326773 986213
  do
    place="$lab/$profile-$seed"
    python -IB scripts/r3_stream.py --base "$BASE" --candidate "$CANDIDATE" --profile "$profile" --seed "$seed" --output "$place"
    python -IB scripts/r3_stream.py --base "$BASE" --candidate "$CANDIDATE" --verify "$place"
  done
done
```

- `total` 计写入调用到确认。`charged` 将打开计入每个窗口的首批，将关闭计入末批。单批时两项均计入同一批。`span` 还包含并发读结束、同步和调度等经过时间。`decisions` 列出不同计法的判断，优先读 `default_charged` 和 `batch_charged`。
- 短生命周期和连续运行各自计分。计时只能说明给定磁盘、数据和并发读下的表现。负值表示相对回退指标降低。锁内执行改善的正值表示变快。原工具的判据保持独立。

## 持续运行

[原 90 分钟实钟演练](r2-soak.md)仍单独执行。追加的窗口演练每 15 秒处理一批并读取，24 个周期各 60 次，每次把合成业务时间推进 30 分钟。它核对长读快照、WAL 释放、备份、过期回执、提交前退出、提交后未取得回执、确认后退出和旧版本重投。完整经过时间至少 6 小时，合成业务日期共推进 30 日。一次中断的残段不能与其他运行相加。

```bash
set -euo pipefail
umask 077
cd "$CANDIDATE"
lab="$(mktemp -d)"
export TMPDIR="$lab"
python -IB scripts/r3_age.py --base "$BASE" --candidate "$CANDIDATE" --output "$lab/age"
python -IB scripts/r3_age.py --base "$BASE" --candidate "$CANDIDATE" --verify "$lab/age"
```

仅验证工作流时，创建窗口演练可加 `--compressed`，两类写入基准可加 `--smoke`，复验时不加。压缩演练不计时长。任何进程中断演练都不能证明突然断电、整机灾难恢复或生产可用性。

## English operational summary

Create an opt-in store per process and keep it for the lifetime of a bounded
collection job. Drain active callers before closing the store. Preserve the
authoritative database and both companions until a supported backup or
coordinated stop has completed. If the acknowledgement is lost, reconcile
the authoritative copy first, then replay the same input under the same ID.
Reopen the current database with the default constructor to revert.

Measure two complete independent windows with the original reference,
then measure repeated use and the cost of closing the last handle separately.
An unstable comparison stays unconfirmed. Compressed exercises and smoke
measurements do not qualify. All examples here are local synthetic exercises.
