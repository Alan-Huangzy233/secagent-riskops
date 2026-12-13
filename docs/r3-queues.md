# Review backlog experiments · 高召回复核与排队

Use [the isolated desk](r3-review.md) for the interactive exercise. These
offline experiments measure the cost of preserving individual decisions at
different volumes and hours. They use only built-in synthetic releases.
None dispatches a reviewer, suppresses a candidate or changes a detector.

## 快速比较

在源码根目录运行。所有日期、人员和到达均为合成数据。增加名额和改变工作时段是两个不同的假设。

```bash
python -IB scripts/r3_capacity.py demo --profile handover --daily 14 --morning 2 --afternoon 2
python -IB scripts/r3_appointments.py demo --shape evening --daily 7
```

第一条用独立开发样本比较两段人手和排空情况。`--morning` 与 `--afternoon` 各取 1 至 4 人。第二条比较两人每天各 4 次、时间固定的方案。两条都可加 `--json`。这两组输入只有到达时间，不能从中推断检测召回。

## 保持原比较基准

沿用[混合流规则](r2-mixed.md)的匹配准则和人工任务边界。每组由三条不同种子的 30 日队列组成，每流 3,000 个活动单元。每个分区均有 1% 和 5% 两种合成基率，开发与留出使用不同时间、节点、身份与投递节律。原候选和扩展候选各自对照。扩展带来的额外未匹配复核不能从量中剔除。

- 到达取最后一份必需证据持久接收后的可用时间。按到达和不透明标识确定先后。每件独立保留 900 秒，完成时间至多晚于可用时刻 8 小时即为按时。每人每 UTC 日最多 4 件。
- 固定班为 06、10、14、18 点各有两次并行开工。弹性班在相同两人、日总量最多 8 件、相同最早开工和最晚完成范围内，按队列顺序在第一个可用时点处理。每次估算排至队列清空，保留第 30 天后才到达的任务。
- 每组总量相加，瞬时峰值取各独立流最大值。先计算同一秒的全部到达，再扣除开工。等待仅计入队到开工。P95 在全部单件等待排序中取第 `ceil(0.95 n)` 个。积压积分等于等待秒数之和。严格按时命中按可归属的独立正例去重。误复核按需要单独判定的未匹配项计数。
- 已过截止的任务仍须完成。同一到场时点始终有人工作时，仅换顺序无法减少已到未开工总数。允许不公平地推迟超时项所得的及时数量上界仅作诊断。
- 原比较要求扩展组弹性班逐单不晚于固定班，不能漏项、增大峰值、增加超时、增大等待 P95 或减少按时严格命中。5% 留出组合的超时和等待 P95 要严格降低。另有覆盖与负载假设，须对照各自原分母。

| 实验 | 检验的问题 | 条件和代价 |
| --- | --- | --- |
| V3 | 同日同人同工作量，班内机动能否提前处理 | 需要白天连续可用。限次换序、错峰和理论上界分列 |
| V4 | 日合计仍限 8 件，加一位夜班能否减少超时 | 一位额外人员在 18:15 至次日 06:00 覆盖。另列全天两段分班、日总量放宽到 12、缺席和双流合并 |
| V5 | 两人分班基础上，下午班早到 30 分钟能否减少超时 | 原人、原日、原顺序不变。逐项核对相对分班没有推迟，同时报告相对日间弹性受损项。另列提前 0、15、45、60、120 分钟 |
| 容量 | 加人后什么配置能按时完成 | 上下午各 1 至 4 人，共 16 种。最低人数只对给定样本、窗口、上限和顺序成立。合并流仅按一套人手算容量 |
| 到场 | 将固定到场分散至全天能否减少超时 | 每三小时一次对照每六小时连续两次。144 种起始组合只用开发集选择。须列出原本按时而改后超时的任务 |
| 提前通知 | 至少提前三小时决定是否安排一名同事在零点支援 | 只用决定时已可见且原定当日处理的工作。对照每夜到场、按需整小时与按需短窗。全队上限不变 |
| 零点 | 每人增加半小时可用窗口，日总量不变 | 在 UTC 00:00、00:15 开工，保留原人、原日、每人每日 4 件。可能出现很短的跨日间隔。另列由第三人集中支援一小时，全队每天仍限 8 件 |

零点与固定到场实验的匿名样本各自独立，日均 7 件时按 4 种形态各 3 个种子合计。零点比较以日间弹性为参照，固定到场比较以固定班为参照。5% 等档位只适用于 V3 至 V5 混合流。可用窗口之间的最短间隔与实际模拟任务之间的间隔分开统计。跨日工作间隔只是一种负担指标，还要另行确认休息和人力安排。

## 完整混合流复测

使用 Python 3.12 和项目开发依赖。在单独的私有磁盘目录运行。脚本需要全新输出位置，自动隔离预测与计分。每个版本先对开发集完成接入、计分与核对，再加载留出。不要将输出打包进公开仓库。

```bash
set -euo pipefail
umask 077
lab="$(mktemp -d)"
export TMPDIR="$lab"
for version in queue duty overlap
do
  case "$version" in
    queue) generator=r3_inputs ;;
    duty) generator=r3_duty_inputs ;;
    overlap) generator=r3_overlap_inputs ;;
  esac
  python -IB "scripts/$generator.py" --output "$lab/$version-input"
  for part in development holdout
  do
    settings=(--split "$part" --frozen "$lab/$version-input" --output "$lab/$version-$part")
    if [[ "$part" == holdout ]]
    then
      settings+=(--development "$lab/$version-development")
    fi
    for step in predict score verify
    do
      python -IB "scripts/r3_$version.py" "${settings[@]}" "--$step"
    done
  done
done
```

只在同一版本预测中断后使用原输出与 `--predict --resume`。保留首败和未封存记录。脚本拒绝不一致的输入、已变化的代码和不匹配的前序分区。计分后重跑只用于验证可复现性，不能恢复样本的未知状态。

## 独立到达与容量

以下 Bash 命令只使用已登记的内置时间序列。`series.json.gz` 保存每一项开始时刻与人员编号，`report.json` 保存汇总，`seal.json` 绑定输入、代码、前序分区和结果摘要。手动验证时必须保留同一开发集输出。

```bash
set -euo pipefail
umask 077
lab="$(mktemp -d)"
for mode in capacity appointments early
do
  program=(python -IB "scripts/r3_$mode.py")
  if [[ "$mode" != early ]]
  then
    program+=(study)
  fi
  for part in development holdout
  do
    args=(--split "$part" --output "$lab/$mode-$part")
    if [[ "$part" == holdout ]]
    then
      args+=(--development "$lab/$mode-development")
    fi
    "${program[@]}" "${args[@]}"
    "${program[@]}" "${args[@]}" --verify
  done
done
```

`--verify` 校验新生成的记录。指标是否改善应以逐项报告和各自预设的判据为准。恢复个人估算以前的界面，只需撤下该独立选项。上述脚本不写入业务系统。

## 提前通知与待命时间

下面的命令比较一名合格同事能否在零点短时支援。它只读内置合成到达时刻，无账号查询、真实通知、排班变更或任务分派。需要事先另行确认实际值班、权属、休息、人员同意以及成本。

```bash
set -euo pipefail
umask 077
python -IB scripts/r3_notice.py demo --shape evening --daily 7 --hours 3
lab="$(mktemp -d)"
for part in development holdout
do
  args=(study --split "$part" --output "$lab/$part")
  if [[ "$part" == holdout ]]
  then
    args+=(--development "$lab/development")
  fi
  python -IB scripts/r3_notice.py "${args[@]}"
  python -IB scripts/r3_notice.py "${args[@]}" --verify
done
```

每件均保留日间机动的 UTC 日期与先后顺序。第三位复核员只替换同日的原名额。当日总计至多 8 件，每人至多 4 件，未使用的名额不能转至次日。各日能否支援由通知截止前已知的预约决定。提前三小时时，严格早于前一日 21:00 到达才可触发，恰好在 21:00 到达不算。主组每天平均 7 件，四种匿名节律各 3 条独立流。以下比较不使用检测标签。

| 方案 | 当日零点可开工的次数 | 额外覆盖的计量方式 |
| --- | --- | --- |
| `flex` | 0 | 仅原日间两人 |
| `relief` | 每天 4 次 | 00:00 至 01:00，闲置、首日及排空期均计入 |
| `hour_3` | 截止前已有当日预约时开放 4 次 | 每次出勤计一小时。窗口内尚有空位时，可继续处理较晚到达的工作 |
| `short_3` | 截止前的当日预约数与 4 取小值 | 相邻时点连续，每个 15 分钟。另报每次到场至少一小时的成本 |

查看 `report.json` 的 `primary` 与分组 `groups`。同时核对 `versus_flex` 和 `versus_relief` 的延后与新增超时。提前通知能减少待命，也可能损失原本可能按时完成的工作。`coverage_seconds` 包含尾期，`first_30_coverage_seconds` 只计前 30 日，`one_hour_minimum_seconds` 按每次至少一小时计。首日没有前序排队，可能夸大可节省的覆盖。如果其余每天都有符合条件的任务，账面上每条流少排的那一小时不能外推为常态节省。实际估算应先核对月初结转和跨月到达。每项仍在原日开工，因此日末积压不变。遇到长期需求超过日上限，须另看增加容量的实验。

## 预计超时时才追加支援

日均 10 件只靠两人各 4 件，若 300 件均在月内送达，月末至少有 60 件尚未开工。这个试算分别改变支援时间和日上限。保持 8 件的结果始终单列。

```bash
set -euo pipefail
umask 077
python -IB scripts/r3_standby.py demo --pattern wave --daily 10 --lead 3
lab="$(mktemp -d)"
for part in development holdout
do
  args=(study --split "$part" --output "$lab/$part")
  if [[ "$part" == holdout ]]
  then
    args+=(--development "$lab/development")
  fi
  python -IB scripts/r3_standby.py "${args[@]}"
  python -IB scripts/r3_standby.py "${args[@]}" --verify
done
```

准备一条保留原预约的日间队列。新件到达时，只能使用本件和之前腾出的预约、已预订支援的空位。先处理先到者，同秒保持输入顺序。开工时点相同时优先原日间预约。若预计完成时间超过到达后 8 小时，尝试预约一段更早的 60 分钟。新增时段必须严格早于现有可用时点，落在 15 分钟整点，最晚 23:00 开始。通知到开工的时间差必须严格超过参数值，未用位置到时作废。每位支援人员每天至多一段，两次之间从结束到开工至少 11 小时。这是模型假设，不能据此判断现实班次是否合适。

| 选项 | 到场人手 | 每日总上限 | 开工日期 |
| --- | --- | --- | --- |
| `flex` | 原两人 | 8 | 机动日班原预约 |
| `relief` | 加一位每日零点到场 1 小时 | 8 | 原日 |
| `keep_3` | 加一位，按需，提前超过 3 小时预约 | 8 | 原日 |
| `one_3` | 同上，可增加 4 件 | 12 | 可提前 |
| `two_3` | 加两位，可增加 8 件 | 16 | 可提前 |

同一支援方案另列提前 1、6 小时的结果。`series.json.gz` 中的 `visits` 依序记触发编号、人员、开始秒及原可用时点。`origin` 非负是原预约从零起算的下标，负值的绝对值是从 1 起算的支援序号。每日行按到达数、各人开工数、日末等待、支援次数排列。`report.json` 的 `by_daily` 对同一日均量 12 组的全部等待秒取最近秩，`groups` 分列 4 种节律。`verdict` 要求日均 10 件的 `one_3` 相对日间机动同时严格降低超时件数、总等待秒数、P95 和月末等待件数。单独核对所有方案相对日间机动的逐件延后及新增超时。检测真值不进入这里的合成试算。

`coverage_seconds` 计满所有约定小时，含空置和收尾。另列前 30 日使用、每天超出 8 件的总量、在日间可开工时段 06:00 至 18:00 之外收到的请求、履约后仍超时的触发件及最短间隔。对照的每夜到场直接按日计，不用通知。按需方案假设有合格同事全天能接到请求且一定能按约到场。待命时间、通勤和费用未计入。试算不影响既有排班，也不连接真实通知渠道。

## Interpreting the result

Keep the original fixed and flexible day schedules visible when changing shift
coverage. Count every independent review and the time to drain work beyond the
30-day window. A shorter wait can coexist with an unchanged month-end backlog.
For example, two reviewers with four places each cannot begin more than 240
reviews in 30 days. Changing their order cannot remove that limit. Report
additional personnel, out-of-hours starts, postponed items, new misses and gaps
between worked days next to any aggregate gain. A historical replay does not
establish a production arrival rate or analyst productivity.
