"""Bounded network analysis and crash-safe delivery to the local console."""
from collections import Counter
from datetime import datetime, timezone
import json
import logging
import threading
import time

from . import capacity, network_incidents, network_scans, network_trim, notifications

logger = logging.getLogger(__name__)
CAPACITY_STEPS = (70, 80, 90, 95, 100)  # Percent.
CAPACITY_END = 65  # An open problem ends below this: usage may settle around the first step.
REPORT_AFTER = 900  # Seconds after midnight (UTC). The last steps of the day before are done by then.
SCAN_SECONDS = 1.0  # Steps of the scan detection in a row. The first start has the lines of weeks to look at.


def publish(store, console, now, *, limit=50, after_import=None):
    """Import revisions once, without holding locks on both SQLite databases."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("Invalid network notification limit")
    with store.connection() as db:
        rows = [dict(row) for row in db.execute(
            "SELECT * FROM network_notice_outbox WHERE pending=1 ORDER BY topic LIMIT ?", (limit,))]
    for row in rows:
        with console._connection(write=True) as db:
            key = "network-import:" + row["topic"]
            previous = notifications._get(db, key, 0)
            if row["revision"] > previous:
                payload = json.loads(row["payload_json"])
                if "scans" in payload:
                    notifications.enqueue(db, row["topic"], "network_scan", payload, now, priority=1)
                else:
                    # The notice about the scan covers its cases, however many hours it goes on.
                    db.execute("UPDATE notification_outbox SET state='cancelled' "
                               "WHERE topic=? AND state='pending'", (row["topic"],))
                notifications._set(db, key, row["revision"])
        if after_import:
            after_import()
        with store.connection(write=True) as db:
            db.execute("UPDATE network_notice_outbox SET pending=0 WHERE topic=? AND revision=?",
                       (row["topic"], row["revision"]))
    return len(rows)


def lasting_reason(before, failure):
    """The word in the notice about a silent source. Another word would be another notice, so it has to hold for an hour."""
    known = before.get("reason")  # The notice that a problem is over never has one.
    if failure and (known is None or failure["last"] - failure["since"] >= 3600):
        return failure["detail"] or failure["code"]
    return known


def source_health(store, console, sources, heartbeat_timeout, now, failures=None):
    """Current source health is separate from attack candidates and scores."""
    rows = {row["source_id"]: row for row in store.sources()}
    conditions = []
    for source in sources:
        row = rows.get(source.id)
        codes = []
        if row is None:
            codes.append("never_seen")
        else:
            last = row["last_report"]
            if now * 1_000_000 - last["collected_at_us"] > heartbeat_timeout * 1_000_000:
                codes.append("delayed")
            # A page is collected some seconds before it is received. Without the 30 seconds a source that falls silent
            # could first be "delayed", without a reason, and "stale" only in a second notice an hour later.
            if now * 1_000_000 - row["received_at_us"] > (heartbeat_timeout - (30 if codes else 0)) * 1_000_000:
                codes.append("stale")
            if not last["caught_up"]:
                codes.append("catching_up")
            codes.extend(code for code in last["reports"] if code != "coverage_start")
            if any(result["code"] is not None for result in last["results"]):
                codes.append("rejected_records")
        conditions.append((source.id, sorted(set(codes))))
    with console._connection(write=True) as db:
        for source_id, codes in conditions:
            topic, newest = "network-source:" + source_id, None
            if source_id in rows:
                row = rows[source_id]
                newest = (row["last_event_at_us"] or row["first_received_at_us"]) / 1_000_000
                if row["last_event_at_us"] is None and row["accepted_total"]:  # Its last line has expired.
                    newest = max(newest, now - store.retention_days * 86400)
                if notifications.is_quiet(db, topic, newest, codes, now):
                    codes.insert(0, "no_recent_records")  # First, for the reason of a lost connection stands behind the last.
            payload = {"title": "网络采集异常" if codes else "网络采集已恢复",
                       "source_id": source_id, "conditions": codes,
                       "note": "采集状态与安全事件分别展示；历史缺口仍保留在网络检测状态中。"}
            if {"stale", "never_seen"} & set(codes):
                failure = failures.get(source_id) if failures else None
                # An old failure: its collector does not run any more, and the old reason says nothing about that.
                if not failure or now - failure["last"] <= heartbeat_timeout:
                    reason = lasting_reason(notifications.last_payload(db, topic), failure)
                    if reason:
                        payload["reason"] = reason
                        if source_id in rows:  # "since" can belong to another problem that began earlier.
                            payload["received_at"] = rows[source_id]["received_at_us"] // 1_000_000
            notifications._condition(db, topic, "network_collection", bool(codes), payload, now,
                                     seen=newest if codes == ["no_recent_records"] else None)


def capacity_health(store, console, now):
    """Warn before the store fills. Only network_trim decides which records may go."""
    status = store.status()
    ratios = {name: status["counts"][name] / status["limits"][name]
              for name in ("events", "receipts", "batches")}
    ratios["storage"] = status["storage_bytes"] / status["limits"]["storage_bytes"]
    # The database's write budget reserves room for its WAL and SHM files. Rounded: with less than
    # 0.05% left a full batch and its analysis no longer fit.
    ratios["database_pages"] = round(status["page_count"] / status["page_limit"], 3)
    usage = max(ratios.values())
    with console._connection(write=True) as db:
        before = notifications.last_payload(db, "network-capacity")
        start, step = CAPACITY_STEPS[0], 0
        if before.get("active") and usage < start / 100:
            start = CAPACITY_END
        nearing = {"capacity_" + name for name, ratio in ratios.items() if ratio >= start / 100}
        if nearing:
            step = max((step for step in CAPACITY_STEPS if usage >= step / 100), default=CAPACITY_STEPS[0])
            # Exact figures, or a limit or step that goes away at once, would send a notice each time usage
            # moves. Both are kept until usage is ten points lower; then the notice shows the present state.
            if usage > (before.get("step", 0) - 10) / 100:
                step = max(step, before.get("step", 0))
                nearing.update(name for name in before.get("conditions", ())
                               if ratios.get(name.removeprefix("capacity_"), 0) > .6)
            else:   # The nearest step: usage may go on moving around it.
                step = min(CAPACITY_STEPS, key=lambda step: abs(step / 100 - usage))
        payload = {"title": "网络采集容量已达上限" if step == 100 else "网络采集容量接近上限" if nearing else "网络采集容量已恢复",
                   "conditions": sorted(nearing), "step": step}
        if nearing:
            payload["note"] = "达到配额后会保留待发送数据并停止新增写入；请先处理容量，勿删除采集游标或去重记录。"
        notifications._condition(db, "network-capacity", "network_collection", bool(nearing), payload, now)
    return status


def _reported(db, topic, today):
    """Whether the day before has its report. One from before its end, by a clock that was ahead, does not count."""
    made = db.execute("SELECT updated_at FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    return made is not None and made[0] >= today


def _troubled(db, start, end, sources, now):
    """Who could not see everything on that day: this hub, if it has stood still, and the servers whose collection had a notice."""
    found = {}
    for topic, payload, at in db.execute("SELECT topic,payload_json,delivered_at FROM notification_inbox WHERE topic>='network-source:' "
                                         "AND topic<'network-source;' AND delivered_at<? ORDER BY id", (end,)):
        found[topic] = bool(json.loads(payload).get("conditions")) or at >= start     # The end of a problem says that there was one.
    hub = notifications._looking_since(db, now) > start
    return ["中控"] * hub + [source for source in sources if found.get("network-source:" + source)]


def daily_report(store, console, now, *, protected=lambda address: False, sources=()):
    """One notice about the scans that were found yesterday, because nobody adds up all the notices. It waits until the lines
    that have come in by then have been looked at. Days that this hub has missed are only in the list."""
    today = now // 86400 * 86400
    date = datetime.fromtimestamp(today - 86400, timezone.utc).date().isoformat()
    topic = "briefing:scans:" + date
    with console._connection(write=True) as db:     # What a clock that was ahead has reported is reported again when its day is over.
        db.execute("UPDATE notification_outbox SET updated_at=0 WHERE topic>='briefing:scans:' AND topic<'briefing:scans;' AND updated_at>?", (now + 60,))
        if now - today < REPORT_AFTER or _reported(db, topic, today):
            return False
    waiting = network_scans.oldest_waiting(store)
    if waiting is not None and waiting < today + REPORT_AFTER:
        return False
    with store.connection() as db:
        found, before = (network_scans.day(db, today - back * 86400, protected=protected) for back in (1, 2))
    with console._connection(write=True) as db:
        if _reported(db, topic, today):     # Another worker was faster.
            return False
        logins = Counter(json.loads(row[0]).get("news") for row in db.execute(
            "SELECT payload_json FROM notification_inbox WHERE kind='access' AND delivered_at>=? AND delivered_at<?", (today - 86400, today)))
        # Every release shows the title, so it holds the number.
        notifications.enqueue(db, topic, "briefing", {
            "title": f"{date} 扫描日报（UTC）：{found['scans']} 次", "report_type": "scan_daily", "date": date, "generated_at": now, **found,
            "before": before["scans"], "logins": logins["login"], "access": sum(logins.values()),
            "troubled": _troubled(db, today - 86400, today, sources, now)}, now, cooldown=0)
    return True


class NetworkWorker:
    def __init__(self, store, console, *, sources=(), heartbeat_timeout=180,
                 notify=True, interval=5, failures=None, protected=lambda address: False):
        self.store, self.console, self.failures, self.protected = store, console, failures, protected
        self.sources, self.heartbeat_timeout = sources, heartbeat_timeout
        self.notify, self.interval = notify, interval
        self.last_sample = self.last_trim = self.last_report = None
        self.logged = {}
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, name="network-analysis", daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread.ident is not None:
            self.thread.join(timeout=15)

    def _log(self, step, error):
        """The page only says that a step is tried again. The journal gets the reason, the same one once an hour."""
        sqlite = getattr(error, "sqlite_errorname", None) or getattr(error.__context__, "sqlite_errorname", None)
        reason = step, getattr(error, "code", type(error).__name__), sqlite
        now = time.monotonic()
        if now - self.logged.get(reason, -3600) >= 3600:
            self.logged[reason] = now
            logger.warning("network_worker step=%s error=%s sqlite=%s", *reason)

    def tick(self, now=None):
        with self.lock:
            moment = time.time() if now is None else now
            capacity_error = None
            status = None
            if self.notify:
                # Full network storage must still report through the console.
                # A broken notice destination must not prevent local analysis.
                try:
                    status = capacity_health(self.store, self.console, moment)
                except Exception as error:
                    self._log("capacity_notice", error)
                    capacity_error = "网络容量通知暂时失败，将自动重试"
            if self.console is not None and (self.last_sample is None or moment < self.last_sample
                                             or moment - self.last_sample >= capacity.INTERVAL):
                try:
                    capacity.sample(self.console, status or self.store.status(), moment)
                    self.last_sample = moment
                except Exception as error:
                    self._log("capacity_sample", error)
                    capacity_error = capacity_error or "网络容量采样暂时失败，将自动重试"
            if self.last_trim is None or not 0 <= moment - self.last_trim < network_trim.INTERVAL:
                # A transaction of its own, before analysis: a full file needs the room first.
                try:
                    network_trim.trim(self.store, moment)
                    self.last_trim = moment
                except Exception as error:
                    self._log("trim", error)
                    capacity_error = capacity_error or "过期投递记录清理暂时失败，将自动重试"
            result = network_incidents.process(self.store, moment)
            try:
                until = time.monotonic() + SCAN_SECONDS
                while (behind := network_scans.advance(self.store, moment, protected=self.protected)) and time.monotonic() < until:
                    if self.stop.wait(.1):      # A delivery that waits looks every tenth of a second whether it can go on.
                        break
                result["caught_up"] = not behind and result["caught_up"]
            except Exception as error:   # The cases are saved already.
                result["caught_up"] = False
                self._log("scans", error)
                capacity_error = capacity_error or "扫描名单暂时无法更新，将自动重试"
            if self.notify:
                try:
                    publish(self.store, self.console, moment)
                    source_health(self.store, self.console, self.sources, self.heartbeat_timeout, moment, self.failures)
                    if self.last_report is None or not 0 <= moment - self.last_report < 600:
                        self.last_report = moment
                        daily_report(self.store, self.console, moment, protected=self.protected, sources=[source.id for source in self.sources])
                except Exception as error:   # Detection itself is done.
                    self._log("notices", error)
                    capacity_error = capacity_error or "网络通知暂时失败，将自动重试"
            if capacity_error:
                with self.store.write_connection() as db:
                    network_incidents.set_meta(db, "last_error", capacity_error)
            return result

    def _run(self):
        while not self.stop.is_set():
            delay = self.interval
            try:
                if not self.tick()["caught_up"]:
                    delay = 1
            except Exception as error:
                self._log("detection", error)
                # A full database may also reject this metadata write. The
                # unchanged last_run and receipt backlog remain observable.
                try:
                    with self.store.connection(write=True) as db:
                        network_incidents.set_meta(db, "last_error", "网络检测暂时失败，将自动重试")
                except Exception:
                    pass
            self.stop.wait(delay)
