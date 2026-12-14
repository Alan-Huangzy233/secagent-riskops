# Review timing and individual workload · 个人复核时间与积压

## Run an isolated exercise

From the source root, use Python 3.12 with the project development dependencies.
The command uses an in-process test client and temporary synthetic databases.
It needs local process communication, opens no listener, contacts no model and
sends no notifications. It fails if a view changes a decision or an older
schedule survives the tested change of ownership.

```bash
python -IB scripts/r3_demo.py --include-r2
```

Use `--walk` for an interactive walkthrough or `--json` for a machine-readable
receipt. Omitting `--include-r2` runs only the new exercise. The original
[handoff, late evidence and weekly budget](r2-demo.md) commands still work.

## 核对演练结果

| 检查点 | 固定合成样本的期望结果 |
| --- | --- |
| 采集 | 2 个来源、6 次持久提交、新增 112 条。重投 40 条无新增 |
| 班内计划 | 27 件在办，25 件当前可处理。今天填 4 个名额，3 件可由越限转为按时 |
| 个人缺口 | 24 件在最佳条件下有机会赶上。即使先处理最早截止的案件，仍至少缺 21 个名额 |
| 支援试算 | 本人今天填 0 时，一名假设的合格同事提供 1、2、3、4 个名额，可分别挽回 1、2、3、3 件 |
| 连续操作 | 从第 20 件到第 21 件。只改动一案，经 5 次人工操作到版本 6。认领重试没有重复生效，接班、提交和独立复核分开 |
| 范围 | 权限较窄的账号看到不同集合。旧游标失效，源库摘要不变，没有外部处置或真实模型请求 |

演练通过只表明脚本内断言成立。耗时是测试程序的运行时间。真实复核耗时、可排班时间、节省工时和人员同意均需单独评估。

## 在隔离副本中使用

沿用[团队应用](team-collaboration.md)和[值班队列](r2-shifts.md)独立来源、会话和版本边界。先按原有流程建立带值班数据的演练副本。构造 `create_team_app(site, enabled=True, shifts=True, review_planning=True)` 才开放估算。关闭最后一个选项后，原值班列表继续可用。单人控制台没有新增入口。不要向旧迁移函数传递冲突的新源库来开启此功能。

1. 使用有相应权限的复核人员登录，按来源、状态、负责人或优先级缩小范围。打开个人估算，填入今天还可使用的 **0 至 4** 个名额。按 UTC 日计算。今天的名额过期后不会累积。
2. 先看“预计越限”。已逾期、最快也赶不上、等待中可能越限、预计按时和未知时限分别计数。等候起点取当前工作状态开始时刻。页面下部保留因归档、等待对方或没有可用操作而未排入的每一件。
3. 查看缺口及相应的风险项。下界只计入有已知时限、现在立刻取得首个工作时段还来得及的案件。在每个截止时刻前，以累计应办数减去本人的最多可完成数，取最大的正差。调整排序无法消除这部分缺口。它没有计算需要新增几名复核员。
4. 在第一屏查看当日换序或同事协助。这两种试算互相独立。换序至多比较今日 4 件的 24 种顺序，只有能挽回任务、原本按时的仍能按时且它们至多后移一位时才展示。无时限和无法挽回的项目保留原位。本人和同事的支援试算分别保持各自原顺序，逐件开工时间不得晚于个人原计划。只考虑当前可认领且尚无负责人的案件。支援试算会先排除双方已来不及开始的安排，在仍可执行的组合中先比较能多按时完成几件，再比较减少的累计等待和提前开工数。没有额外收益的档位可以省略。一个名额不可行时，两个名额仍可能有效。
5. 可直接跳到目标原序号，通过原详情页确认身份、来源、证据与操作。试算不查询其他成员的权限、日程或意愿，不能替代授权。原顺序、案件版本、责任人、审批和操作凭据保持不变。若要接班、提交或归档，仍须分别完成原有人工流程。可用时间失效、跨日、权限变化、证据更新或断网时，按页面提示重新登录或重新计算。

### 接口与边界

在已启用的团队应用内，具备复核或投票能力的人员可以使用 `POST /api/team/shifts/plan`。沿用既有 Origin、登录和防跨站请求校验。读取完整授权集合后才计算排列、缺口和最多 20 项的页面。`day_utc` 是从 Unix 纪元起的 UTC 日序号。`remaining_today` 是自报名额，`filters` 沿用队列过滤条件。`limit` 范围为 1 至 20。`cursor` 只能在相同范围、日期、名额、页面大小和会话中使用，最多 300 秒。时钟、可见内容或授权有变化可能更早失效。导航指针仅用于读取。所有变更继续使用原入口，并重新核对授权、版本、幂等与二次确认。

例如，本人今天没有余量，队列里两件可认领案件分别在 901 秒和 1,300 秒后截止。第一件只有在当前秒立即开始才来得及，试算不会把它当作还可操作的选择。第二件最晚可在 399 秒后开工。如果有一名同事能及时协助，可直接定位第二件。建议失效后请重新计算，所有案件仍在原列表。

个人页从 UTC 06:00 到 18:00 可开始工作，每件 900 秒，要求完成时间**严格早于**截止。固定时点对照为 06、10、14、18 点。换序和支援展示满足时限的最晚开始时刻，在其失效时撤下。若本人可用时段有中断，需重新估算。日后每天可用 4 个名额也是演练假设。页面给出的等待量、速度和支援收益不可视作现场承诺。

[合成队列实验](r3-queues.md)另按原基准在证据可用后 8 小时内完成，含边界。它不读取个人估算，不改变检测或筛选。两种时限的结果应分开报告。

### English reference

The optional `review_planning` flag requires an isolated, shift-enabled team
copy. Set today's remaining places to 0–4. The desk uses the current filtered,
authorized list, displays the maximum deficit before any known deadline and
keeps ineligible cases accessible. It never consults a colleague's calendar.
A same-day order change and a hypothetical colleague handling unclaimed work
are separate previews. Authorization, claim, handoff, submission and independent
review still occur through the original workflow. Disable the flag to withdraw
the preview. No migration is needed to revert this option.

The desk requires completion **before** the deadline. The offline queue study
retains its original inclusive eight-hour rule. A saved item in a synthetic
schedule is a modelled outcome. Actual staffing and observed review durations
are outside this experiment.
