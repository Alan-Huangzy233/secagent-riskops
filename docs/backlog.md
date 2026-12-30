# Known work and issue coverage

GitHub tracking index: [#170](https://github.com/Alan-Huangzy233/secagent-riskops/issues/170).

Reconciled 2026-10-24 against the current implementation, maintained-deployment
acceptance and prior roadmap decisions. This is the inventory of known unfinished
work, not a claim that every item is implemented or scheduled for immediate work.
The issue bodies carry deliverable checklists and dependencies. Private operating
inventories, credentials, addresses, raw logs and backup locations stay outside
public tracking.

## Offline candidate review, 2026-12-12

See [acceptance and issue drafts](release-candidate.md) for current evidence.
The additions below are local to the review candidate. Deployment and
real-source qualification each require their own decision.

## Delivery order

1. Delivered: visible exact-IP search in SSH alerts/logs and network→SSH pivots (#145).
2. Build SSH + network joint cases. The [offline foundation](joint-evidence.md)
   supplies typed association and bounded read-only source adapters with isolated
   acceptance. A separate derived store and explicit finite refresh of registered
   anchors are implemented. The [joint console](joint-console.md) adds optional
   mapping, explicit bounded discovery, recovery and a read-only paginated view.
   Optional bounded continuous refresh is implemented; scheduling remains opt-in.
   Search matches alone do not identify one actor or prove an attack chain.
3. Add manual AI review of those versioned joint dossiers. The saved-case adapter
   and local preview are implemented. The [local manual workflow](joint-ai-workflow.md)
   adds durable offline submission/history. [Synthetic response replay](joint-ai-replay.md)
   adds fake/local-recording contract qualification. An optional recording adapter
   connects exact saved responses to durable jobs. The [shared-budget foundation](joint-ai-budget.md)
   adds owner-bound accounting and interruption recovery at the queue layer.
   The independent [HTTP transport foundation](joint-ai-transport.md) adds exact
   request binding and receipt-first shared accounting. The manual service and
   console now add separately approved API mode with confirmation and pause-safe
   history/recovery. Outgoing-field approval, live provider qualification,
   explanation review and explicit pilot approval remain; the workflow defaults off.
4. Continue Linux host evidence after the network foundation. Source inventory
   can run alongside investigation work; a pending AI data/budget decision need
   not block already-authorized Linux engineering.
5. Qualify optional automatic analysis separately from policy-controlled
   automatic response. Formal product identity, approvals and real executors
   remain distinct later increments.

[Scoped network raw-log lookup](network-search.md) implements the first slice of
#146: exact source-IP search in one configured source and a bounded time window.
The [investigation workspace](investigation.md) adds grouped, scoped SSH, HTTP
case and network lookup. Raw HTTP and production index governance remain open.

Network sustained operation and storage/resource work run alongside these steps;
necessary reliability fixes take priority. HTTP real-source activation still
waits for a suitable business service. Demo and selected recovery/NAS work remain
paused. No date is promised for deferred product or exploratory work.

## Existing issue owners

| Issue | Delivered baseline | Remaining acceptance / status |
| --- | --- | --- |
| [#117](https://github.com/Alan-Huangzy233/secagent-riskops/issues/117) | Configurable evaluator and frozen three-model manual-pilot comparison | Broader independent/held-out and reviewed pilot qualification; synthetic agreement is not production accuracy |
| [#118](https://github.com/Alan-Huangzy233/secagent-riskops/issues/118) | Durable SSH manual AI summaries/jobs/budgets/results and limited pilot | Live HTTP adapter, new typed inputs, ongoing operational acceptance and formal AgentContract integration |
| [#10](https://github.com/Alan-Huangzy233/secagent-riskops/issues/10) | Typed schema/evidence and unsafe-dismissal validation | New network/joint types and independent semantic acceptance; no mandatory second paid model |
| [#119](https://github.com/Alan-Huangzy233/secagent-riskops/issues/119) | HTTP collection, cases, scoring, notifications/briefings and isolated HTTPS/workload/recovery | Blocked on real business source and source-specific format/proxy/TLS/resource/recovery acceptance |
| [#120](https://github.com/Alan-Huangzy233/secagent-riskops/issues/120) | Reviewed initial passive network enrollment, TCP findings and limited UDP observation path | Sustained operation, coverage, capacity/receipt governance and change-specific recovery checks |
| [#121](https://github.com/Alan-Huangzy233/secagent-riskops/issues/121) | SSH coverage and a [synthetic Linux group membership parser](defensive-quality.md) | Verify actor, target, operation and outcome on an authorized source and label normal changes |
| [#73](https://github.com/Alan-Huangzy233/secagent-riskops/issues/73) | Single-operator controls and [isolated two-person approvals](team-collaboration.md) | Product routing, identity governance and production review. A decision has no automatic executor |
| [#105](https://github.com/Alan-Huangzy233/secagent-riskops/issues/105) | Runnable synthetic demo baseline | Paused: recording, release tag/notes and independent timed walkthrough |

## Next investigation increments

[HTTP incident lookup](http-search.md) adds exact connection-IP filtering to
retained analyzed cases, with source/service scope and explicit address provenance.
The grouped #146 view includes analyzed cases only. Raw HTTP lookup remains open.

| Issue | Work | Stage |
| --- | --- | --- |
| [#145](https://github.com/Alan-Huangzy233/secagent-riskops/issues/145) | Make IP search visible and pivot from network findings to SSH evidence | deployed |
| [#146](https://github.com/Alan-Huangzy233/secagent-riskops/issues/146) | Add scoped IP lookup across network, HTTP and SSH records | [grouped SSH, HTTP case and network lookup](investigation.md) passed offline. Raw HTTP and sustained index upkeep remain |
| [#147](https://github.com/Alan-Huangzy233/secagent-riskops/issues/147) | Correlate SSH and network evidence into traceable investigation cases | foundation, readers, derived observations, explicit discovery/recovery, console and optional bounded refresh implemented |
| [#148](https://github.com/Alan-Huangzy233/secagent-riskops/issues/148) | Extend manual AI review to network and correlated SSH evidence | [dossier contract and local preview](joint-ai-contract.md), [offline manual jobs/history and recording adapter](joint-ai-workflow.md), [synthetic replay](joint-ai-replay.md), [shared-budget queue foundation](joint-ai-budget.md), and [HTTP transport](joint-ai-transport.md) and separately approved manual API integration implemented; outgoing-field approval, live provider qualification, explanation review and explicit pilot approval remain |

## Detection, AI and operational follow-ups

| Issue | Work | Stage |
| --- | --- | --- |
| [#151](https://github.com/Alan-Huangzy233/secagent-riskops/issues/151) | Expand network detections using verified source coverage and baselines | [held-out defensive signal replay](defensive-quality.md) passed locally. Real baselines and staffing remain unmeasured. [Recognising scans and attempts to get in](scan-detection.md): the first of four stages and the program of the second are implemented |
| [#149](https://github.com/Alan-Huangzy233/secagent-riskops/issues/149) | Qualify optional automatic AI analysis with bounded cost and throughput | [scheduled job reliability and recovery](reliability-review.md) tested offline. Real cost and throughput still need approval |
| [#152](https://github.com/Alan-Huangzy233/secagent-riskops/issues/152) | Bound telemetry receipt growth and validate long-term capacity | [incremental counts, reconciliation and forecast](collection-performance.md) passed offline. [Old receipts of login lines](production-stability.md#bounded-maintenance-and-merge-work) and of network records leave after their events. Review sustained growth and write cost |
| [#153](https://github.com/Alan-Huangzy233/secagent-riskops/issues/153) | Complete deferred recovery, remote backup and key-lifecycle acceptance | [same-copy component recovery](offline-recovery.md) exercised. Remote backup, rebuild and key rotation deferred |
| [#154](https://github.com/Alan-Huangzy233/secagent-riskops/issues/154) | Add reviewed external notification transports and delivery operations | deferred |
| [#155](https://github.com/Alan-Huangzy233/secagent-riskops/issues/155) | Extend SOC briefings with priority groups, evidence links and export | [case links and review timeline](investigation.md) available offline. Briefing priority groups and export remain |
| [#169](https://github.com/Alan-Huangzy233/secagent-riskops/issues/169) | Maintain capability documentation, dependency health and repository hygiene | ongoing |

### Parts added on 2026-12-28

| Issue | Work | Stage |
| --- | --- | --- |
| [#197](https://github.com/Alan-Huangzy233/secagent-riskops/issues/197) | Recognise scans, stage 1: one row and one notice for every scan | [implemented](scan-detection.md) |
| [#213](https://github.com/Alan-Huangzy233/secagent-riskops/issues/213) | Recognise scans, stage 2: a log-only firewall rule with a limit for each sender | [program and document](scan-log-rule.md) implemented. Two measurements are open |
| [#214](https://github.com/Alan-Huangzy233/secagent-riskops/issues/214) | Recognise scans, stage 3: every kind of source, and the private network | [one row per visitor and rules for private networks](scan-detection.md) implemented. Other firewall layouts and a local source are planned |
| [#215](https://github.com/Alan-Huangzy233/secagent-riskops/issues/215) | Show refused logins of offered services from their own logs | planned |
| [#201](https://github.com/Alan-Huangzy233/secagent-riskops/issues/201) | Recognise scans, stage 4: returning visitors, known survey scanners, tuning | [returning visitors, known surveys and forged senders](scan-detection.md) implemented. Tuning is open |
| [#226](https://github.com/Alan-Huangzy233/secagent-riskops/issues/226) | Sum up the scans of a day in one notice | [implemented](scan-detection.md) |
| [#202](https://github.com/Alan-Huangzy233/secagent-riskops/issues/202) | Keep length, TTL, window, ID and DF of a packet in network records | later |
| [#203](https://github.com/Alan-Huangzy233/secagent-riskops/issues/203) | Find one address in the network log without reading the whole time range | [implemented](network-search.md) |
| [#204](https://github.com/Alan-Huangzy233/secagent-riskops/issues/204) | Bound the lasting evidence of network cases | planned |
| [#205](https://github.com/Alan-Huangzy233/secagent-riskops/issues/205) | Repeat the notice about an ongoing SSH incident only when something has changed | [implemented](console-notifications.md) |
| [#225](https://github.com/Alan-Huangzy233/secagent-riskops/issues/225) | Show unread notices in the navigation and in the title of the tab | [implemented](console-notifications.md) |
| [#206](https://github.com/Alan-Huangzy233/secagent-riskops/issues/206) | Open incidents with more than 10,000 lines in the investigation view | [implemented](investigation.md) |
| [#207](https://github.com/Alan-Huangzy233/secagent-riskops/issues/207) | Joint cases: read only the network cases that have changed | [implemented](joint-refresh.md#one-round-a-look-then-the-reading) |
| [#208](https://github.com/Alan-Huangzy233/secagent-riskops/issues/208) | A rule for old recovery packages on the backup node | [implemented](offline-recovery.md#old-packages-on-the-backup-node) |
| [#209](https://github.com/Alan-Huangzy233/secagent-riskops/issues/209) | Open the management socket again after its private interface was restarted | [implemented](../deploy/README.md#a-private-interface-for-the-console) |
| [#211](https://github.com/Alan-Huangzy233/secagent-riskops/issues/211) | Measure the batch writer again before any change of the default | later |
| [#212](https://github.com/Alan-Huangzy233/secagent-riskops/issues/212) | Hold the two-person blind review with real reviewers | planned |

## Formal product foundations

| Issue | Work | Stage |
| --- | --- | --- |
| [#156](https://github.com/Alan-Huangzy233/secagent-riskops/issues/156) | Persist the product workflow, evidence and audit runtime | [SQLite workflow and audit trail](team-api.md) exercised in isolation. Product storage and externally witnessed anchors remain |
| [#157](https://github.com/Alan-Huangzy233/secagent-riskops/issues/157) | Integrate live telemetry and agent contracts into the product SOC workflow | Synthetic SSH evidence and archived AI references integrated. Production intake and agent contract acceptance remain |
| [#158](https://github.com/Alan-Huangzy233/secagent-riskops/issues/158) | Implement product sessions, roles and approval-service prerequisites | [standalone sessions, roles and independent decisions](team-collaboration.md) exercised offline. Production identity controls remain |
| [#159](https://github.com/Alan-Huangzy233/secagent-riskops/issues/159) | Build the formal multi-user SOC and approval console | Separate investigation and collaboration views tested at three widths. Product-wide UI and operational rollout remain |

## Later evidence, GRC and response workflows

| Issue | Work | Stage |
| --- | --- | --- |
| [#160](https://github.com/Alan-Huangzy233/secagent-riskops/issues/160) | Implement a managed GRC control library, risk register and evidence reports | later |
| [#161](https://github.com/Alan-Huangzy233/secagent-riskops/issues/161) | Implement reviewed knowledge lifecycle and feedback-driven tuning | later |
| [#162](https://github.com/Alan-Huangzy233/secagent-riskops/issues/162) | Implement governed external-intelligence ingestion and enrichment | later |
| [#163](https://github.com/Alan-Huangzy233/secagent-riskops/issues/163) | Implement secure document intake and reviewed defensive knowledge extraction | later |
| [#164](https://github.com/Alan-Huangzy233/secagent-riskops/issues/164) | Complete assessment authorization and Rules of Engagement service | later |
| [#165](https://github.com/Alan-Huangzy233/secagent-riskops/issues/165) | Implement authorized service discovery, web checks and scanner orchestration | later |
| [#166](https://github.com/Alan-Huangzy233/secagent-riskops/issues/166) | Implement real typed remediation adapters with verification and recovery | later |
| [#150](https://github.com/Alan-Huangzy233/secagent-riskops/issues/150) | Design and qualify policy-controlled automatic response | Manual synthetic label simulation only. No unattended or real response added |
| [#167](https://github.com/Alan-Huangzy233/secagent-riskops/issues/167) | Validate the full production evidence-to-remediation-and-knowledge workflow | [Offline evidence through simulation and restore](team-migration.md) exercised. Real execution, reviewed knowledge and production acceptance remain |

## Long-term exploration

| Issue | Work | Stage |
| --- | --- | --- |
| [#168](https://github.com/Alan-Huangzy233/secagent-riskops/issues/168) | Explore training labs reconstructed from reviewed pentest findings | exploration |

## Scope and completion rules

- Previously closed demo/design issues remain historical evidence. New production
  follow-ups link back to their original scope; closure of a narrowed demo task
  is not completion of the full product. Completed cache/layout, ingestion,
  scoring, notifications, backup serialization and demo evaluations are reused.
- The small joint-case pilot reads existing durable source stores and keeps
  derived observations in a separate, explicitly created store. This derived
  store is not a collector ACK participant; finite registration does not imply
  whole-deployment coverage. The pilot does not wait for a PostgreSQL migration,
  formal multi-user console or complete product rewrite.
- The formal identity/frontend scope still defers SSO, public self-registration,
  password-reset flows, multitenancy, realtime push and a dedicated mobile
  product. These remain design options, not new delivery promises.
- Operational recovery work explicitly preserves the decisions to defer NAS
  troubleshooting, replacement-host RPO/RTO exercises and an optional second
  offline encryption recipient. Old cleanup inventories are not current
  authorization to delete artifacts.
- A general model workflow does not automatically permit new outgoing fields,
  providers or spending. Automatic analysis, disposition and execution have
  separate activation boundaries; current advice never grants itself approval.
- Finding-derived labs start with reviewed synthetic internal reconstruction,
  then possibly reusable templates and isolated learner instances. Training is
  not production retest or compliance evidence by itself.
- Review implementation and deployment separately. Each code increment gets a
  focused PR, relevant local checks before upload and maintainer review before merge/release.
  This documentation sync changes no production service or model configuration.

See [production plan](production-plan.md), [implementation status](implementation-status.md)
and [roadmap](../ROADMAP.md). Refresh this inventory when a task completes, splits,
is explicitly deferred or gains a new verified prerequisite.
