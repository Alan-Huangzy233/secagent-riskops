# SecAgent RiskOps

[![CI](https://github.com/Alan-Huangzy233/secagent-riskops/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Alan-Huangzy233/secagent-riskops/actions/workflows/ci.yml) [![Public repository audit](https://github.com/Alan-Huangzy233/secagent-riskops/actions/workflows/public-repo-audit.yml/badge.svg?branch=main)](https://github.com/Alan-Huangzy233/secagent-riskops/actions/workflows/public-repo-audit.yml) [![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](./LICENSE)

**What it is:** a pipeline that reduces a stream of raw security alerts to a much smaller set of incidents worth an analyst's time, and reports how many real attacks it misses.

**Why:** small security teams drown in duplicate, low-value alerts. Aggressive grouping cuts the noise but can hide an attack, and most tools never say how often that happens.

## Review load and write latency

Run the combined synthetic exercise from a Python 3.12 development environment.

```bash
python -IB scripts/r3_demo.py --include-r2
```

The [personal schedule / 个人复核演练](docs/r3-review.md) follows a case
across pages, estimates the shortfall before upcoming deadlines and checks
manual handoff and independent review. Every case stays visible within its
authorized scope. Compare [queue pressure and coverage](docs/r3-queues.md)
using the same decisions and arrival times. Added coverage and actual service
time are measured separately.

The [optional batch writer and recovery guide](docs/r3-writes.md) explains
the SQLite connection lifetime, safe cutback and how to reproduce the original
paired comparison and the additional unprobed measurements. The batch writer
and review planning both default off. These commands use disposable local
fixtures and require no provider credentials.

## Offline shift exercise

With Python 3.12 and the development dependencies installed, run
`python -IB scripts/r2_demo.py` from this source tree. The
[walkthrough / 中文演练](docs/r2-demo.md) uses disposable records, two
analysts and an independent reviewer. It opens no listener. Add `--briefs`
to verify [local handoff files](docs/r2-briefs.md) and scoped bookmarks. The
[shared weekly owner](docs/r2-weekly.md) now blocks new paid requests without
verified authorization. Historical evaluation commands retain offline replay.

The [mixed-stream protocol and paired navigation exercise](docs/r2-mixed.md)
uses separate prediction and scoring passes. The [two-person review page](docs/r2-blind-ui.md)
accepts [versioned, signed packets](docs/r2-blind.md). Both reading groups
and blind review require explicit opt-in on a prepared, isolated team copy.

For offline durability checks, use the [cross-version recovery drills](docs/r2-recovery.md),
[detached read-only reconciliation](docs/r2-custody.md),
[90-minute synthetic load](docs/r2-soak.md) and [paired write comparison](docs/r2-writes.md).
The batch writer requires explicit opt-in. Run the timing comparison separately.

**Current work:** production AI triage and detection beyond SSH. See the
[production plan and active issues](./docs/production-plan.md). The
[configurable model evaluator](./docs/model-triage.md) supports OpenAI, DeepSeek,
Z.AI and compatible APIs with a shared evaluation budget. The
[evidence-aware SSH/HTTP benchmark](./docs/triage-evidence.md) checks typed claims
and noise recommendations on separate synthetic development/holdout scenarios.
The optional [manual review workflow](./docs/manual-ai-triage.md) adds summary
previews, durable jobs and human feedback to the telemetry console.
[Scheduled monitoring and SSH review](./docs/ai-monitoring.md) adds a shared
monthly and daily budget, key rotation and reversible closure of narrowly
authorized low-risk incidents. Automation is opt-in. A fresh
[three-model comparison](./docs/eval/triage-pilot-model-comparison.md) supports
Luna low as a pilot candidate; the workflow remains disabled by default.

## Offline review candidate

The [release checklist](./docs/release-candidate.md) separates local verification,
deployment and acceptance with real sources. Reproduce the [collector and AI
recovery checks](./docs/reliability-review.md), [storage measurements](./docs/collection-performance.md),
[recovery drill](./docs/offline-recovery.md) and [defensive replay](./docs/defensive-quality.md).
The published demo figures below use the original inputs and scoring protocol.

The [investigation workspace](./docs/investigation.md) adds grouped SSH, HTTP
case and network search, evidence, AI history and human review. For a local
two-person exercise, use the [isolated collaboration guide](./docs/team-collaboration.md),
[API](./docs/team-api.md) and [upgrade and cutback procedure](./docs/team-migration.md).
The separate application defaults off. It can only simulate a case label change.
It has no collector, provider, host or notification transport.

With Python 3.12 in an isolated environment, run the synthetic exercise with
the following commands. The exercise generates temporary identities and data.

```bash
python -m pip install -e '.[dev,ai]'
export PYTHONPATH="$PWD/backend"
python scripts/rehearse_team.py
```

<!-- generated:readme-results -->
**Results:** on a labelled synthetic week (seed 20261115), 32,458 raw alerts become **50 incidents surfaced (99.85 % fewer)**; **41 of 60 attacks are caught, miss rate 31.7 % (95 % CI 21.7 %–43.3 %)**, precision 0.82. Tuple dedup keeps 28,716 incidents and misses 96.7 % at the same bar. On real LANL authentication data the rules see only 4 of 74 red-team episodes. Model triage (`claude-opus-5`) then dismisses 5 of 7 false alarms on the synthetic week and 23 of 29 false alarms on LANL without dismissing a single attack, at about $0.025 per incident. The method, baselines and limits are in [EVALUATION.md](./EVALUATION.md).
<!-- /generated:readme-results -->

**Run it** (Docker, no API key):

```bash
git clone https://github.com/Alan-Huangzy233/secagent-riskops && cd secagent-riskops
docker compose up
```

Then open <http://127.0.0.1:8000/>.

## What the demo shows today

**In the browser** (<http://127.0.0.1:8000/> after `docker compose up`, or
`make install && make run` without Docker) the labelled synthetic week is
replayed:

- sshd log lines stream in, and the detection rules raise alerts;
- alerts merge into incidents, and each incident's score is built up reason by
  reason against the threshold;
- the 50 surfaced incidents appear as their last alert arrives.

Open an incident to see its raw log lines, the score breakdown, and Claude's
recorded verdict with the lines it cited. Then respond:

- the policy engine refuses the plan until it is approved;
- the approved plan runs on a lab copy of the host, is verified, and on web-02
  is rolled back automatically;
- the audit trail is shown and can be downloaded and verified.

The page ends with what was missed and why. Its numbers come from a snapshot
that CI rebuilds byte for byte; the buttons run the real policy engine and
executor. See [docs/web-demo.md](./docs/web-demo.md).

**In the terminal**, `make demo` (also run once by `docker compose up`) rebuilds one labelled synthetic day from its seed, checks it byte for
byte against the published manifest, raises alerts with the production rules,
reduces them, and ends with the before/after comparison against SIEM-style tuple
dedup, plus the reasons behind the highest-scoring incidents. It takes about ten
seconds. `make evaluate` runs the full seven-day evaluation behind the numbers
above.

`make safety` (or `docker compose run --rm safety`) takes two incidents Claude
escalated, both passwords guessed, from the recorded run and shows the safety
behaviours in under a second, with no API key:

- **Blank and ambiguous scopes are refused.** A blank scope, `*`, `*.internal`,
  `10.0.0.0/8` or a window of "end of November" each deny with a reason code.
  So do a plan with no approval and a plan edited after it was approved.
- **An approved change runs on a lab copy of the host and is checked there.**
  `harden_ssh_access` edits `sshd_config`, and the settings sshd would actually
  use are read back and shown before and after.
- **A failed check rolls the change back by itself.** On the second host a
  cloud-init drop-in still turns password logins on. Verification catches it,
  the file is restored byte for byte, and the restore is checked too.
- **One audit timeline.** The agent call, tool calls, policy decisions,
  approvals, execution, verification and rollback are exported as one
  hash-chained file. It is checked from the file alone, and changing the
  approver's name is caught. See [docs/safety-demo.md](./docs/safety-demo.md).

`make flow` runs the walking skeleton past the incident: a remediation plan is
drafted and an **independent policy engine denies execution** because no
approval exists; the hash-chained audit log is verified and the run is replayed
from retained evidence.

## How it works

```text
raw logs ─► detection rules ─► alerts ─► dedup ─► correlate ─► score ─► triage ─► incidents
                                                                         │
                                                        remediation plan ─► policy gate (fails closed)
```

- **Deterministic before AI.** Fixed rules turn logs into alerts; grouping and
  scoring are deterministic. Claude (`claude-opus-5`) then judges each surfaced
  incident from a dossier of the logs, never from the score. It can escalate,
  dismiss or abstain and cannot act. Every call is recorded, so the published
  results replay without an API key.
- **AI proposes, policy decides, executors act.** The policy engine
  (`backend/app/policy/engine.py`) is a fixed sequence of deny-first gates:
  blank or ambiguous scope, an unbound policy hash, an expired window, an
  unlisted actor or target, or a medium/high-risk action without an approval
  bound to the exact plan is refused with a stable reason code. A typed executor
  runs only after an ALLOW. Its result is verified by re-reading the target, and
  a failed verification is rolled back automatically.
- **Everything is auditable and replayable.** Evidence is content-addressed, the
  audit log is hash-chained, and a run can be replayed from retained evidence.

## Scope

| Implemented and tested | Planned, not implemented |
|---|---|
| Alert reduction: dedup, correlation, explainable score, measured in [EVALUATION.md](./EVALUATION.md) | Approval service with a second approver and authenticated approvers |
| Configurable model triage APIs with a shared budget; historical Claude results recorded and replayable ([guide](./docs/model-triage.md)) | Typed executors on real hosts (SSH, GitHub); only lab copies today |
| SSH/auth detection rules: burst, slow scan, multiple accounts, cross-source, success after failures | Web console (SOC inbox, approval queue); `frontend/` is a placeholder |
| Scan recognition from firewall logs: one row and one notice for each scan, with what every log can and cannot show; notices about first logins and unknown addresses ([guide](./docs/scan-detection.md)) | |
| HTTP request-pattern rules, opt-in durable collection, versioned/scored cases, console notifications and daily briefings ([guide](./docs/http-ingestion.md)), plus a [same-host recovery drill and console restore history](./docs/http-recovery.md) | HTTP real-source acceptance and remote/whole-host recovery |
| Evidence-grounded triage agent and skeptic gate | |
| Fail-closed policy engine that refuses blank and ambiguous scope; hash-bound scope; approvals bound to the plan hash | |
| Typed `harden_ssh_access` executor on lab copies: independent verification, automatic verified rollback | |
| Read-only web demo: replay of the synthetic week, incident detail, response on lab copies | |
| Hash-chained audit log, evidence vault, replay | GRC evidence and risk register (only a fixed control mapping exists) |
| Field pilot: persistent ingestion, read-only console, manual block/unblock with verification, encrypted off-host recovery packages | Knowledge base, external intelligence ingestion, authorized scanning, PostgreSQL |

The authenticated operator console includes a [traffic map](docs/traffic-map.md)
and [protocol evidence](docs/soc-protocols.md). The map uses local observations
and offline geolocation. [FOFA enrichment](docs/fofa-plan.md) is planned and
disabled. No map request contacts an intelligence provider.

The planned items are described in [ROADMAP.md](./ROADMAP.md) and the design
documents under `docs/`; they are design only. Exactly what exists in code is
listed in [docs/implementation-status.md](./docs/implementation-status.md).

## Field deployment

The SSH/auth detection rules also run in a small live pilot
(`app.live_api:app`, `backend/app/telemetry/`, `scripts/telemetry_collector.py`)
that polls restricted journal exports from authorized hosts. Data from that
deployment is private and is **never** used for published numbers, because
nobody else could re-check them. See [SSH detection rules](./docs/ssh-detection.md),
[manual blocking](./docs/manual-blocking.md) and the
[deployment guide](./deploy/README.md). Deployment credentials, addresses, logs
and databases stay outside this repository.
The pilot also has [console notifications and UTC daily briefings](docs/console-notifications.md),
with a durable local inbox, cooldown, retry and read state; external push is deferred.

## Safety boundaries

- Authorized environments only; it must not be used against systems without explicit permission.
- Blank or ambiguous scope fails closed (`SCOPE_EMPTY`, `SCOPE_AMBIGUOUS`); it never means unrestricted access.
- No unrestricted shell; actions are typed and policy-gated.
- Medium- and high-risk actions require an approval record bound to the exact plan. Today one operator
  approves; a second-approver rule is planned.

See [SECURITY.md](./SECURITY.md), [capability boundaries](./docs/capability-boundaries.md),
[autonomy levels](./docs/autonomy-levels.md) and the [threat model](./docs/threat-model.md).

## Repository layout

```text
backend/    pipeline, agents, policy engine, storage, workflow runtime, telemetry pilot, tests
scripts/    collector, backup and recovery tools, public-repository audit
deploy/     container image, example systemd units and the deployment guide
docs/       design documents; docs/process/ keeps the historical GitHub seeding scripts
examples/   sanitized sample inputs
frontend/   placeholder: the web console is planned, not implemented
```

## Documentation

- [Evaluation](./EVALUATION.md) · [Implementation status](./docs/implementation-status.md) · [Roadmap](./ROADMAP.md)
- [Project charter](./docs/project-charter.md) · [System architecture](./docs/system-architecture.md) · [Threat model](./docs/threat-model.md)
- [Agent integration boundary](./docs/agent-integration.md) · [Security policy](./SECURITY.md)

## Contributing

This is a single-maintainer project and pull requests are not being merged yet;
issues and feedback are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

Copyright (C) 2026 Alan-Huangzy233.

SecAgent RiskOps is free software licensed under the
[GNU Affero General Public License, version 3 only](./LICENSE)
(`AGPL-3.0-only`). You may redistribute and modify it under those terms.
It is provided without warranty; see the license for the full terms.

Commercial use is permitted. If you modify the program and let users interact
with that version over a network, section 13 requires you to prominently offer
those users access to the Corresponding Source for that version. Distribution
also carries the applicable source and notice obligations in the license.

Earlier revisions published under Apache-2.0 remain available under that
license; this change does not revoke those existing grants. Third-party
components and data retain their own licenses and attribution requirements,
including the separately obtained DB-IP Lite data under CC BY 4.0.
