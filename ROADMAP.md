# SecAgent RiskOps Roadmap

GitHub tracking index: [#170](https://github.com/Alan-Huangzy233/secagent-riskops/issues/170).

## Review capacity and collector latency

- The [isolated shift desk](docs/r3-review.md) estimates personal capacity,
  the minimum deadline shortfall and optional same-day assistance. Allocation
  and independent review remain manual. Validate actual review times, staffing
  and scope before treating [synthetic schedules](docs/r3-queues.md) as a plan.
- The [opt-in batch writer](docs/r3-writes.md) keeps a bounded connection
  open to reduce repeated close costs. Compare the original fixed reference,
  then the previous default and batch writers with opening and final drain
  included. Evaluate both isolated restarts and long-lived collectors. Confirm
  actual write tails, concurrent reads, storage headroom and recovery on
  representative hardware before any operational change.
- Keep service deployment, real-source validation, identity provisioning,
  independent audit custody and live automation as separate decisions.

## Local candidate reviewed 2026-12-12

The [candidate record](docs/release-candidate.md) tracks the five offline
increments and the remaining release decisions. The next operational gates are
controlled collector measurements, representative source and retention checks,
and independent cost and label review. Retain the existing single-operator
pilot until the separate [team exercise](docs/team-collaboration.md) has its
own identity, key management, recovery and production review. A second person
may approve a synthetic label change. No automatic response is enabled.

## Current focus: production triage and detection coverage

The maintainer has paused further demo work and moved development to the
independent telemetry pilot. Collection integrity, durable incident scoring,
console notifications and UTC daily briefings are implemented. Current position:

- The labelled three-model comparison and persistent AI jobs, budgets and
  evidence validation are implemented. [Opt-in monitoring](./docs/ai-monitoring.md)
  can schedule aggregate traffic summaries and bounded SSH case review.
  Production accuracy still requires labelled measurement.
- Expand detection in order: Web, network, then Linux host behavior. HTTP
  parser/rules and opt-in durable collection, continuous cases, scoring and
  console notifications are implemented ([guide](./docs/http-ingestion.md)).
  HTTP daily briefings, same-host recovery/history, isolated Nginx HTTPS and
  bounded workload acceptance are also implemented. No business website is
  currently available for real-source acceptance; keep #119 open for that gate.
- **Network foundation implemented; sustained acceptance remains (#120).**
  Reviewed passive sources feed [durable collection](./docs/network-ingestion.md),
  [TCP findings, versioned evidence, scores and console notices](./docs/network-analysis.md).
  Limited UDP observations and empty heartbeats do not imply full traffic coverage.
  [Enrollment guards and paired recovery](./docs/network-enrollment.md) are implemented;
  sustained operation, source-specific coverage and long-term receipt/capacity
  governance remain in #120 and [#152](https://github.com/Alan-Huangzy233/secagent-riskops/issues/152). Repository defaults
  remain opt-in.
- **Recognise scans and attempts to get in** ([#151](https://github.com/Alan-Huangzy233/secagent-riskops/issues/151),
  stage 1, the program of stage 2 and most of stage 4 implemented; [facts and stages](./docs/scan-detection.md)).
  The console shows scans, for example with nmap, and attempts to get in as such:
  1. *Console only, implemented.* One row and one notice for each scan, however long it goes
     on, notices about unknown addresses at SSH, and beside every result what the logs behind
     it cannot show.
  2. *An optional log rule with a limit for each sender*
     ([program and rule](./docs/scan-log-rule.md)). It only writes, and the number of lines
     for one scan stays bounded.
  3. *More kinds of sources*, for example the logs of offered services.
  4. *Memory and tuning.* Visitors that come back are told as a return, and known survey
     scanners are folded away. Planned: thresholds that are tested with recorded lines.

  No stage blocks anything by itself, and protected addresses are never proposed.
- **IP search and investigation pivots delivered** ([#145](https://github.com/Alan-Huangzy233/secagent-riskops/issues/145), PR #172).
  Visible SSH alert/log filters and network-to-SSH pivots work on desktop and mobile, including protected-address search and exact-IP paging.
  [HTTP incident lookup](./docs/http-search.md) adds exact connection-IP filtering
  with source/service scope. The offline [grouped investigation](docs/investigation.md)
  adds cross-type results. Raw HTTP log search remains open in #146.
- **SSH + network joint cases** ([#147](https://github.com/Alan-Huangzy233/secagent-riskops/issues/147)).
  The [offline evidence foundation](./docs/joint-evidence.md) defines explicit
  asset ownership, typed evidence, bounded time association and reproducible
  counterexamples. Explicit bounded readers now select a fixed network revision
  and retained SSH incident evidence. An independent derived store and explicit
  finite refresh of registered anchors preserve historical observations;
  unchanged network revisions are revisited for SSH-only late evidence. The
  [joint console](./docs/joint-console.md) adds validated optional mapping, bounded
  explicit discovery/update commands, derived-store recovery and a read-only
  paginated table. Optional [bounded continuous refresh](./docs/joint-refresh.md)
  adds resumable steps and full-round freshness indicators, with scheduling off
  by default. Scoped cross-type lookup ([#146](https://github.com/Alan-Huangzy233/secagent-riskops/issues/146)) can progress alongside it;
  manual joint AI review ([#148](https://github.com/Alan-Huangzy233/secagent-riskops/issues/148)) follows separately.
  [Scoped network log lookup](./docs/network-search.md) adds exact source-IP search
  within one configured network source and a bounded time range, with a separate
  raw-log console view. The candidate can query multiple authorized sources
  with per-group coverage and expiry. Production search budgets still need acceptance.
  The joint AI review's [offline evidence contract](./docs/joint-ai-contract.md) defines bounded
  aliased dossiers and revision-bound advisory checks. A saved-case adapter and
  local console preview now expose versioned summaries with explicit freshness
  and coverage limits. An optional [local manual workflow](./docs/joint-ai-workflow.md) now adds durable
  offline submission and history with stale-result checks. A separate
  [synthetic response replay](./docs/joint-ai-replay.md) qualifies fake and local
  recorded responses against exact dossiers, with separate proposed/accepted
  decisions and explicit free-text limitations. An optional local recording
  adapter now connects raw responses to the durable workflow, binding each job
  to an immutable recording snapshot. [Source-to-service synthetic qualification](./docs/joint-ai-replay.md#source-to-service-qualification)
  exercises positive associations and host, peer and time counterexamples through
  saved previews, manual API jobs and shared accounting with simulated HTTP.
  This remains separate from live model qualification. A [shared-budget queue foundation](./docs/joint-ai-budget.md)
  now binds separate joint jobs to an existing SSH allowance and recovers calls
  through the same ledger. An independent [HTTP transport foundation](./docs/joint-ai-transport.md)
  adds request binding, shared reservations and receipt-first response handling.
  The manual service and console now connect those interfaces in separately
  approved API mode, with explicit confirmation, shared limits and pause-safe
  history/recovery. Outgoing-field approval, live provider qualification,
  explanation review and explicit pilot approval remain before live joint use.
  The optional workflow remains disabled by default.
- [Defensive replay](docs/defensive-quality.md) adds frozen development and
  held-out families, an opt-in review queue and synthetic Linux evidence.
  Linux #121 retains the Web → network → Linux detection order. Source inventory
  can proceed alongside search/correlation. A missing business website or pending
  AI permission does not block already-authorized source engineering. Broader
  network rules ([#151](https://github.com/Alan-Huangzy233/secagent-riskops/issues/151)) need verified fields and benign examples.
- Automatic analysis ([#149](https://github.com/Alan-Huangzy233/secagent-riskops/issues/149)) and controlled automatic
  response ([#150](https://github.com/Alan-Huangzy233/secagent-riskops/issues/150)) have separate approval gates. The optional local policy
  can close authorized low-risk SSH incidents. Network enforcement remains manual.

The complete [known-work inventory](./docs/backlog.md) links every remaining
product/operations direction to an issue, including deferred recovery, GRC,
knowledge, authorized validation and finding-derived training labs. Historical
narrowed demo issues stay closed; their production follow-ups carry explicit
acceptance boundaries.
Acceptance criteria and active issues are in the
[production plan](./docs/production-plan.md). Aggregate and joint AI advice is advisory.
The opt-in SSH policy records reversible dispositions. Implementation and deployment remain separate,
with maintainer review before merge and release.

### SOC operator workflow

- Use the [traffic map](docs/traffic-map.md) to compare observation counts by
  monitored node, time and protocol. Keep unknown locations, collection gaps
  and sampling limits visible. Derive locations locally.
- Evaluate [protocol identification](docs/soc-protocols.md) against labelled
  records on every change. Keep transport evidence separate from port hints.
- Plan optional [FOFA asset context](docs/fofa-plan.md) under external
  intelligence. Begin with offline fixtures and an ownership check. A live
  connector needs separate review of the data sent to the provider.

## Demo baseline: `v0.3.0-demo` — further work paused

The runnable baseline below is preserved. Recording, a release tag/notes and an
independent timed walkthrough remain deferred in
[issue #105](https://github.com/Alan-Huangzy233/secagent-riskops/issues/105);
the demo milestone is not claimed fully released.

One claim, backed by numbers a third party can re-run: raw alerts are reduced to
a much smaller set of incidents, reported with episode-level precision, recall,
**miss rate**, baselines and cost. Method: [EVALUATION.md](./EVALUATION.md).

- Labelled synthetic alert generator (fixed seed) plus a public-dataset slice, and the log-to-alert rule set that feeds both
- Pure dedup / correlate / score stages with unit tests
- Baselines, metrics and `make evaluate` with byte-identical reruns
- Model-backed triage with an offline fallback; agreement, abstention, cost and latency
- Visible safety behaviours (`make safety`): execute-and-rollback on a lab copy, fail-closed scope, exported audit timeline; second-person approval deferred while there is one operator, whose approval is bound to the plan hash
- `docker compose up` with no API key

Nothing else below is in scope for this milestone. Not planned for it: real SIEM
integration, multi-tenancy, notifications, external intelligence collection,
GRC or knowledge UI, PostgreSQL.

## Status of every section below

| Section | Status |
|---|---|
| v0.1 Foundation | Implemented in the walking skeleton; persistence is SQLite, PostgreSQL is planned, not implemented |
| v0.1.5 Agent Workflow Runtime | Implemented in the walking skeleton |
| v0.1.6 External Intelligence Ingestion | Planned, not implemented (design only) |
| v0.1.7 Authorized Security Validation | Planned, not implemented (design only) |
| v0.1.8 Curated Knowledge Intake | Planned, not implemented (design only) |
| v0.1.9 Assessment Authorization and Rules of Engagement | Partly implemented: hash-bound scope, fail-closed policy gates, blank and ambiguous scope refused; the rest is planned |
| v0.2 AI SOC Inbox | Reduction pipeline implemented in the skeleton and measured under `v0.3.0-demo`; full product inbox planned; the independent SSH pilot has console notifications and UTC daily briefings |
| v0.2.4 Approval Service and Local Authentication | Partly implemented: one operator's approval, bound to the plan and scope hashes; approval requests, approver authentication and a second approver planned |
| v0.2.5 Web Console | Formal multi-user product console planned; a separate telemetry console with tables, cache, search and manual controls is implemented, alongside the read-only synthetic demo |
| v0.3 GRC Bridge | Planned, not implemented beyond a fixed control mapping; to be renumbered after `v0.3.0-demo` |
| v0.4 Controlled Remediation | Policy engine, ActionPlan and one typed executor (`harden_ssh_access`) on lab copies with independent verification and automatic, verified rollback; executors on real hosts planned |
| v0.5 Knowledge Loop | Planned, not implemented |
| v1.0 End-to-End Demo | Planned, not implemented |
| Finding-derived Training Labs (long term) | Exploratory, not implemented; depends on mature authorized validation/pentest, knowledge review and isolated training infrastructure |

> **Reading note.** Entries below are grouped by theme, not strict chronological
> order — the `v0.1.6`–`v0.1.9` sections are early increments that were appended
> after the `v0.2`–`v1.0` outline, not work that follows `v1.0`. For what is
> actually built versus still design-only, see
> [docs/implementation-status.md](./docs/implementation-status.md).
>
> **Delivered so far:** a runnable, tested end-to-end *walking skeleton* (`v0.2`
> foundations) that ingests sample alerts and carries them through triage →
> incident → GRC mapping → a policy-gated remediation plan, with replay.

## v0.1 Foundation

Remaining production work: [#156](https://github.com/Alan-Huangzy233/secagent-riskops/issues/156).

Goal: Establish the project structure, architecture, core schemas, evidence model, and audit trail.

Deliverables:
- Project charter
- System architecture
- Threat model
- Core data schemas
- PostgreSQL persistence *(moved to `v0.2.4`, where the approval and auth tables land)*
- Evidence and audit trace model

## v0.1.5 Agent Workflow Runtime

Remaining production work: [#156](https://github.com/Alan-Huangzy233/secagent-riskops/issues/156), [#157](https://github.com/Alan-Huangzy233/secagent-riskops/issues/157).

Goal: Build the Flow / Task / Step / ToolCall / Artifact runtime that powers SOC investigations, GRC mapping, remediation workflows, and knowledge review.

Deliverables:
- Flow / Task / Step / ToolCall / Artifact model
- Workflow state machine
- Agent activity timeline
- Memory model for SOC, GRC, and remediation
- Supervisor agent and stuck-state detection
- Evaluation and replay framework design

## v0.2 AI SOC Inbox

Remaining production work: [#146](https://github.com/Alan-Huangzy233/secagent-riskops/issues/146), [#147](https://github.com/Alan-Huangzy233/secagent-riskops/issues/147), [#148](https://github.com/Alan-Huangzy233/secagent-riskops/issues/148), [#155](https://github.com/Alan-Huangzy233/secagent-riskops/issues/155).

Goal: Reduce alert fatigue by normalizing, grouping, scoring, and triaging alerts.

Deliverables:
- Alert ingestion
- Deduplication and grouping
- Risk scoring
- AI triage agent
- Skeptic agent
- SOC Inbox UI *(moved to `v0.2.5 Web Console`)*
- Daily SOC briefing

## v0.2.4 Approval Service and Local Authentication

Remaining production work: [#73](https://github.com/Alan-Huangzy233/secagent-riskops/issues/73), [#158](https://github.com/Alan-Huangzy233/secagent-riskops/issues/158), [#154](https://github.com/Alan-Huangzy233/secagent-riskops/issues/154).

Goal: Give the fail-closed policy engine a counterpart that can actually grant
approval, with an authenticated identity behind every decision, and move
persistence to PostgreSQL before the new tables land.

Approval is not execution. An approval only lifts the policy `DENY` for a
specific plan; no executor is introduced in this milestone.

Deliverables:
- ApprovalRequest / ApprovalDecision schemas, bound to the ActionPlan canonical hash
- Approval state machine (`PENDING → APPROVED / REJECTED / EXPIRED / VOIDED`), single-direction terminal states
- Automatic request creation when the policy engine returns `APPROVAL_REQUIRED`
- Plan-hash rebinding: a changed plan voids outstanding approvals
- Local session authentication (argon2 password hashing, opaque server-side revocable sessions, httpOnly + SameSite cookies, CSRF protection)
- Role model (`viewer / analyst / approver / admin`) and role-based approval routing
- Risk-tiered self-approval rules (see below)
- Approval TTL and expiry sweep
- Approval API (`/auth/*`, `/approvals`, approve/reject)
- Existing endpoints moved behind authentication (`/health` excepted)
- Notification dispatch interface (reserved seam; no transport implemented)
- PostgreSQL persistence behind the existing Repository interface, with migrations
- Audit-chain and replay coverage for every approval state transition

### Approval routing and self-approval

Routing uses the `RiskLevel` already carried on every `ActionPlan`, so approval
requirements follow the action's blast radius rather than the requester's rank
alone.

| Requester role | `low` | `medium` | `high` |
| --- | --- | --- | --- |
| `analyst` | routes to approver/admin queue | routes to approver/admin queue | routes to approver/admin queue |
| `approver` / `admin` | self-approval allowed, flagged | self-approval allowed, flagged | separate approver required |

Self-approved decisions are recorded with `self_approved = true`, emitted as a
distinct audit event type rather than an ordinary approval, and highlighted in
the console so they can be filtered and reviewed after the fact.

High-risk actions always require a second person, whatever the requester's role.
This keeps routine work unblocked for small teams while preserving four-eyes
control on the paths where a compromised privileged account would do the most
damage.

### Notification seam

Routing a request into a role's queue is the only delivery mechanism in this
milestone. A `Notifier` interface is defined so email, Slack, or webhook
transports can be added later without touching approval logic; no transport is
implemented here.

### Scope boundary

This is single-tenant local authentication, not production identity. SSO/OIDC,
password reset, self-registration, and multi-tenancy are explicitly out of scope
and deferred to a later milestone.

## v0.2.5 Web Console

Remaining production work: [#159](https://github.com/Alan-Huangzy233/secagent-riskops/issues/159).

Goal: Replace the API-docs-only interface with a browser console for the
capabilities that already exist in the backend.

Deliverables:
- Vite + React + TypeScript scaffold with routing and server-state caching
- OpenAPI-generated TypeScript client types, with a CI drift check
- Local development proxy and a single-command `make dev` (backend + frontend)
- Login and session handling
- SOC Inbox (incident list) and incident detail with agent timeline
- Approval queue and decision screens, including self-approval highlighting
- Audit-chain viewer with integrity verification status
- Frontend CI job (typecheck, lint, build)

Pages for GRC controls, the risk register, and the knowledge base are owned by
the milestones that build their backends (`v0.3`, `v0.5`) rather than bundled
here, so no screen ships ahead of the capability behind it.

Out of scope: realtime push (polling first), mobile layouts, internationalization.

## v0.3 GRC Bridge

Remaining production work: [#160](https://github.com/Alan-Huangzy233/secagent-riskops/issues/160).

Goal: Convert confirmed findings and incidents into compliance evidence and risk register entries.

Deliverables:
- Control library
- Finding-to-control mapping
- Evidence package
- Risk register
- GRC report export

## v0.4 Controlled Remediation

Remaining production work: [#166](https://github.com/Alan-Huangzy233/secagent-riskops/issues/166), [#150](https://github.com/Alan-Huangzy233/secagent-riskops/issues/150).

Goal: Execute already-approved remediation actions with verification and rollback.

Approval and policy decision-making are no longer part of this milestone. The
fail-closed policy engine and the `ActionPlan` schema shipped with the walking
skeleton; approval moved to `v0.2.4`. What remains here is the execution layer —
the part that was always meant to come last.

Deliverables:
- ~~ActionPlan schema~~ *(delivered in the walking skeleton)*
- ~~Policy engine~~ *(delivered in the walking skeleton)*
- ~~Approval queue~~ *(moved to `v0.2.4` / `v0.2.5`)*
- Precondition, backup, verification, and rollback schemas
- GitHub adapter
- Linux SSH lab adapter
- Verifier and rollback manager

## v0.5 Knowledge Loop

Remaining production work: [#161](https://github.com/Alan-Huangzy233/secagent-riskops/issues/161).

Goal: Store validated detection, suppression, control mapping, and remediation knowledge for future reuse.

Deliverables:
- Knowledge item schema
- Candidate to reviewed to active workflow
- TTL and versioning
- Human feedback loop
- Detection tuning suggestions

## v1.0 End-to-End Demo

Remaining production work: [#167](https://github.com/Alan-Huangzy233/secagent-riskops/issues/167).

Goal: Demonstrate the full workflow from raw alerts to incident, GRC evidence, remediation, verification, and knowledge update.

Deliverables:
- Demo scenario and sanitized multi-source alert dataset
- Approval and execution carried through the demo flow
- Verification and rollback demonstrated, including a deliberate failure
- Knowledge loop closed: outcome promoted back into active knowledge
- End-to-end acceptance checks in CI

## v0.1.6 External Intelligence Ingestion

Remaining production work: [#162](https://github.com/Alan-Huangzy233/secagent-riskops/issues/162).

Goal: Build the source registry, connector, crawler-safety, raw document, extracted entity, and knowledge candidate foundation for external security intelligence enrichment.

Deliverables:
- External intelligence ingestion architecture
- Source Registry
- Raw Intelligence Document schema
- Extracted Entity schema
- Knowledge Candidate schema
- NVD and CISA KEV connector skeletons
- [FOFA context for verified, organization-owned assets](docs/fofa-plan.md)
- EPSS enrichment design
- ATT&CK enrichment design
- Crawler safety and governance policy
- External intelligence integration into risk scoring design

## v0.1.7 Authorized Security Validation

Remaining production work: [#165](https://github.com/Alan-Huangzy233/secagent-riskops/issues/165).

Goal: Build a safe, scoped, read-only validation layer that checks authorized targets and converts results into findings, evidence, risks, controls, and remediation plans.

Deliverables:
- Authorized Security Validation architecture
- AssessmentTarget schema
- AssessmentScope schema
- ValidationJob schema
- ValidationCheck schema
- Scanner orchestrator skeleton
- Safe service discovery checks
- Web security baseline checks
- External intelligence enrichment for validation findings
- No-exploit default policy

## v0.1.8 Curated Knowledge Intake

Remaining production work: [#163](https://github.com/Alan-Huangzy233/secagent-riskops/issues/163).

Goal: Build a secure manual upload, parsing, review, and promotion workflow for user-provided security documents, authorized lab writeups, advisories, rules, and remediation guidance.

Deliverables:
- UploadBatch, UploadedDocument, and DocumentChunk schemas
- Secure manual upload API
- Safe parser pipeline
- Defensive entity extraction
- Candidate preview and editing
- Manual review queue
- Malware, secret, PII, and prompt-injection screening
- Lab-writeup-to-defensive-knowledge transformation
- Deduplication and cross-source validation
- Public repository privacy and secret audit

## v0.1.9 Assessment Authorization and Rules of Engagement

Remaining production work: [#164](https://github.com/Alan-Huangzy233/secagent-riskops/issues/164).

Goal: Turn user-provided assessment scope and pentest constraints into an explicit, reviewable, versioned, and deterministically enforced authorization policy.

Deliverables:
- Authorization attestation and evidence-reference model
- Structured scope and Rules of Engagement form
- Optional natural-language scope input
- AI-assisted parsing with per-field confidence, conflicts, and unresolved questions
- Effective-policy preview and human confirmation flow
- Immutable AssessmentScopeVersion and approval binding
- Typed allow and deny target matchers
- Time window, rate, concurrency, crawl, credential, data-handling, and stop-condition controls
- Default-deny behavior for blank, ambiguous, expired, and unapproved scope
- Runtime checks for DNS, redirects, discovered services, credentials, and every target-facing tool call
- Scope extension, revocation, expiration, and emergency-stop workflows
- Stable policy decision reason codes and audit events

## Long-term direction: Finding-derived Training Labs

Remaining production work: [#168](https://github.com/Alan-Huangzy233/secagent-riskops/issues/168).

Explore turning selected, confirmed findings from authorized pentests into
sanitised, reproducible training environments for other users. This follows
mature assessment and knowledge workflows; it has no committed milestone/date.

- Reconstruct the failure mechanism with synthetic services and data; retain
  private provenance and separately review permission to distribute the lesson.
- Provide a vulnerable and repaired variant, learning objectives, expected
  evidence and verified grading, with human review before distribution.
- Support discovery, SOC detection/investigation, repair and retest practice;
  link lessons to GRC control gaps and training evidence without treating a lab
  result as proof of production remediation or compliance.
- Start with one manually authored internal exercise, then a small template
  library; admit external learners only after instance isolation, reset,
  access controls and resource limits are validated.

See [Finding-derived Training Labs](./docs/finding-derived-training-labs.md).
