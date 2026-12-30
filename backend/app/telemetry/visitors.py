"""Who tries to get in: strangers and first logins at SSH, the trail that a scanner's scripts leave there, and wrong
passwords at this console.

Runs beside the notices and looks at each new login line once. Stored are the place where to go on, the notices, and one
small row about who has logged in and which private addresses came, because they are remembered longer than their lines are
kept. For everybody else the kept lines are the memory.
"""
from contextlib import contextmanager
from datetime import datetime
from functools import partial
import ipaddress
import json
import logging
import re

from . import notifications

logger = logging.getLogger(__name__)
STATE = "visitors"
LINES = 5000            # in one step
AHEAD = 900             # The store takes lines up to ten minutes ahead. A line further ahead came while this clock was wrong.
BEFORE = 3600           # An older line has to be older than this, so that the first visit does not make itself known.
AGAIN = 14 * 86400      # The same news about an address comes again after this time at the earliest.
KNOWN = "visitors_known"        # {"login" or "new" and the device, or the address and its server: the latest time, to the hour}
REMEMBER, MANY = 400 * 86400, 1000
PAUSE = AGAIN           # Who has been away for so long is told as a return: by then the address can belong to somebody else.
KEY_TYPES, KEY_SECONDS = 3, 10
USERS, USER_LETTERS = 10, 64
SCAN_AGAIN = 6 * 3600   # as long as the pause that ends a scan in network_scans
LOOK_AGAIN = 86400
ADDRESSES = 2000        # different addresses that the first look at a server goes through
WRONG = 5               # different wrong logins at the console within ten minutes, see OperatorVerifier
LOGIN = re.compile(r"Accepted \S+ for (?:invalid user )?(.*?) from (\S*) port ")     # Without the rest, so that a long line costs no time.
OFFER = re.compile(r"Unable to negotiate with \S+ port \d+: no matching host key type found\. Their offer: ([a-z0-9@.-]+)(?: \[preauth\])?")


@contextmanager
def _one():
    """Everybody who can write to the log of a server can write strange lines. One of them must not stop the look at the others."""
    try:
        yield
    except (ValueError, TypeError, KeyError, IndexError) as error:
        logger.warning("visitors: one line or address left out, error=%s", type(error).__name__)


def _device(address):
    """A name for who logs in from this address, and how the lines write it. The second half of a public IPv6 address changes
    all the time, so there it is the /64."""
    value = ipaddress.ip_address(address)
    if value.version == 4 or value.ipv4_mapped or not value.is_global:
        return address, "src_ip=?", [(address,)]
    groups = [format(int(group, 16), "x") for group in value.exploded.split(":")[:4]]
    whole = ":".join(groups) + ":"
    while groups and groups[-1] == "0":
        groups.pop()
    short = ":".join(groups) + "::"     # The same network if the zeros go on. "~" follows everything that an address can hold.
    return whole + ":/64", "src_ip BETWEEN ? AND ?", [(whole, whole + "~"), (short, short + "~")]


def _kept(db, looked, begins, where, texts, before):
    """When the kept lines show this for the last time before ``before``, 0 if never. A line that this step or a later one looks
    at is news itself and says nothing here. What a server had logged before its first contact is no news, so that counts,
    too, if it is too old for this visit. The plus keeps the search in the index of the address."""
    return max((db.execute(f"SELECT coalesce(max(+event_ts),0) FROM events WHERE source_id=? AND {where} AND event_ts<? AND (rowid<=? OR event_ts<?)",
                           (source, *text, before, looked, min(begun, before - BEFORE))).fetchone()[0] for source, begun in begins.items() for text in texts), default=0)


def _known(db, now):
    """What is remembered. Nothing, if this row cannot be read. A time to come was written while this clock was ahead."""
    try:
        return {name: last for name, last in notifications._get(db, KNOWN, {}).items() if 0 <= last <= now + AHEAD}
    except (ValueError, TypeError, AttributeError):
        return {}


def _remember(db, known, now):
    """Those who only knocked go first. That is easy, and must not make room for a login that nobody notices."""
    kept = sorted((item for item in known.items() if now - item[1] < REMEMBER), key=lambda item: (item[0].startswith("login "), item[1]), reverse=True)
    notifications._set(db, KNOWN, dict(kept[:MANY]))


def _away(known, name, at, until, kept):
    """When it was here the last time, 0 if never. None: that was not long ago, so this visit is no news. Remembers the visit,
    which began ``at`` this time and went on ``until`` then."""
    last = known.get(name, 0)
    if at - last >= PAUSE:      # The kept lines can know more: from before this was remembered, or while an earlier release ran.
        last = max(last, kept())
    known[name] = until if until - last >= 3600 else last
    return last if at - last >= PAUSE else None


def _open(db, source, before, protected):
    """Whether the kept lines show that strangers from the Internet reached this server already, as they do at most servers."""
    address = ""
    for _ in range(ADDRESSES):      # One or two seeks in the index for each address.
        address, = db.execute("SELECT min(src_ip) FROM events WHERE source_id=? AND src_ip>?", (source, address)).fetchone()
        if address is None:
            return False
        if ipaddress.ip_address(address).is_global and not protected(address) and db.execute(
                "SELECT 1 FROM events WHERE src_ip=? AND event_ts<? AND source_id=? LIMIT 1", (address, before, source)).fetchone():
            return True
    return True         # So many addresses are no private network.


def _plain(text):
    """Some signs turn the direction of everything that follows, also of our own words behind this."""
    return "".join(letter if letter.isprintable() else "?" for letter in text[:USER_LETTERS])


def _offer(row):
    """The only kind of host key that this client wanted, if the server has none of that kind."""
    found = OFFER.fullmatch(json.loads(row["record_json"])["message"].strip())
    return found and found[1]


def _kinds(offers):
    """The largest number of different kinds within KEY_SECONDS. ``offers`` are (time, kind) in the order of time."""
    kinds, left, most = {}, 0, 0
    for at, kind in offers:
        kinds[kind] = kinds.get(kind, 0) + 1
        while at - offers[left][0] > KEY_SECONDS:
            kinds[offers[left][1]] -= 1
            if not kinds[offers[left][1]]:
                del kinds[offers[left][1]]
            left += 1
        most = max(most, len(kinds))
    return most


def _tell(db, topic, title, payload, now, priority, again=AGAIN):
    row = db.execute("SELECT updated_at FROM notification_outbox WHERE topic=?", (topic,)).fetchone()
    if row is None or not 0 <= now - row[0] < again:
        notifications.enqueue(db, topic, "access", {"title": title, "at": now, **payload}, now, priority=priority)


def _state(db, top):
    """Where to go on. None: this is the first look, or the place cannot be used any more."""
    try:
        state = notifications._get(db, STATE)
        if type(state["row"]) is int and 0 <= state["row"] <= top and isinstance(state["open"], dict):
            return state
    except (ValueError, TypeError, KeyError):
        pass
    return None


def _note(row, visits, offers, begins, now):
    """Add one line to what its address has done. Some addresses mean something on one server only: its own one, behind which
    a tunnel or a proxy can be, and what sshd writes otherwise, like fe80::5%eth0 or UNKNOWN. Of these only a login counts."""
    source, address, at, user, here = row["source_id"], row["src_ip"], row["event_ts"], row["ssh_user"], None
    if not begins.get(source, now) <= at <= now + AHEAD:
        return
    login = row["event_type"] == "auth_success"
    if row["event_type"] == "other" and (found := LOGIN.match(json.loads(row["record_json"])["message"].strip())):
        login, user, address, here = True, found[1], _plain(found[2]), (source, "unclear")
    elif address is None:
        return
    elif ipaddress.ip_address(address).is_loopback:
        if not login:
            return
        here = source, "itself"
    visit = visits.setdefault((address, here), {"first": {}, "logins": {}, "until": at, "login": 0})
    visit["first"][source] = min(visit["first"].get(source, at), at)
    visit["until"] = max(visit["until"], at)
    if login:
        there = visit["logins"].setdefault(source, {"at": at, "users": []})
        there["at"], visit["login"] = min(there["at"], at), max(visit["login"], at)
        user = user and _plain(user)
        if user not in there["users"] and len(there["users"]) < USERS:      # Everybody who can write to a log could send a book.
            there["users"].append(user)
    if row["event_type"] == "probe" and _offer(row):
        offers.setdefault((address, source), []).append(at)


def _begun(visit):
    """When it logged in first, or came first."""
    return min([login["at"] for login in visit["logins"].values()] or visit["first"].values())


def _here(db, address, here, visit, now, known, kept):
    """Tell a first login with an address that means something on this server only."""
    (server, origin), begun = here, _begun(visit)
    last = _away(known, f"login {address} {server}", begun, visit["login"], lambda: kept("src_ip=? AND event_type='auth_success'", [(address,)], begun))
    if last is not None:        # The kept lines cannot be asked for an address that is none.
        how = f"隔了 {int((begun - last) / 86400)} 天又" if last else "第一次" if origin == "itself" else ""
        _tell(db, f"ssh-login:{server}:{address}", f"{how}有人从{f' {server} 本机' if origin == 'itself' else '不明地址'}（{address}）登录 {server}",
              {"ip": address, "protected": False, "news": "login", "logins": visit["logins"], "last": last or None, "from": origin}, now, 3, again=0)


def _visitor(db, address, visit, now, protected, known, kept):
    """Tell a first login, or a private address that nobody has seen. Returns whether this is a stranger from the Internet."""
    public, own, first = ipaddress.ip_address(address).is_global, bool(protected(address)), min(visit["first"].values())
    about, logins = {"ip": address, "protected": own}, dict(sorted(visit["logins"].items(), key=lambda item: item[1]["at"]))
    came = None if public else _away(known, "new " + address, first, visit["until"], lambda: kept("src_ip=?", [(address,)], first))
    if logins:
        begun, (device, where, texts) = _begun(visit), _device(address)
        last = _away(known, "login " + device, begun, visit["login"], lambda: kept(where + " AND event_type='auth_success'", texts, begun))
        if last is not None:
            how = f"{'所在的网段' if device != address else ''}隔了 {int((begun - last) / 86400)} 天又登录成功，这次是" if last else "第一次登录"
            _tell(db, "ssh-login:" + device, f"{'管理白名单里的 ' if own else ''}{address} {how} {'、'.join(logins)}",
                  {**about, "news": "login", "logins": logins, "last": last or None}, now, 3, again=0)
            return public and not own
    if came is not None:
        what = ("管理白名单里" if own else "") + ("很久没来的地址" if came else "的新地址" if own else "没有见过的地址")
        _tell(db, "ssh-new:" + address, f"{what} {address} 连到了 SSH",
              {**about, "news": "new", "servers": sorted(visit["first"]), "seen_at": first, "last": came or None}, now, 2, again=0)
    return public and not own


def _look(db, address, source, times, now, protected):
    """Tell the trail that the scripts of a scanner leave."""
    # The lines of one look can come in two deliveries.
    near = sorted((row["event_ts"], kind) for row in db.execute(
        "SELECT event_ts,record_json FROM events WHERE source_id=? AND src_ip=? AND event_type='probe' AND event_ts BETWEEN ? AND ?",
        (source, address, min(times) - KEY_SECONDS, max(times) + KEY_SECONDS)) if (kind := _offer(row)))
    if _kinds(near) >= KEY_TYPES:
        own = bool(protected(address))
        _tell(db, f"ssh-scan:{source}:{_device(address)[0]}", f"{'管理白名单里的 ' if own else ''}{address} 像扫描工具那样检查了 {source} 的 SSH",
              {"ip": address, "protected": own, "inside": not ipaddress.ip_address(address).is_global, "news": "scan", "servers": [source],
               "seen_at": near[0][0]}, now, 2, again=SCAN_AGAIN)


def tick(db, now, *, protected=lambda address: False, wrong_logins=0):
    if wrong_logins >= WRONG:
        _tell(db, "console-password", "有人多次登录控制台失败", {"news": "console", "attempts": wrong_logins, "seen_at": now}, now, 3, again=3600)
    top = db.execute("SELECT coalesce(max(rowid),0) FROM events").fetchone()[0]
    state = _state(db, top)
    if state is None:           # No look back, so that an update does not send a pile of old news.
        notifications._set(db, STATE, {"row": top, "open": {}})
        return 0
    rows = db.execute("SELECT rowid,source_id,event_ts,event_type,src_ip,ssh_user,record_json FROM events WHERE rowid>? ORDER BY rowid LIMIT ?",
                      (state["row"], LINES)).fetchall()
    # What a server had logged before this console first heard from it is history. Lines that an outage held up are news.
    begins = {source: datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp() for source, at in db.execute("SELECT source_id,first_seen FROM sources").fetchall()}
    visits, offers, strangers, known = {}, {}, {}, _known(db, now)
    before = dict(known)
    for row in rows:
        with _one():
            _note(row, visits, offers, begins, now)
    # One device can come with several addresses. Its first login is the one to tell.
    for (address, here), visit in sorted(visits.items(), key=lambda item: _begun(item[1])):
        with _one():
            if here:
                _here(db, address, here, visit, now, known, partial(_kept, db, state["row"], {here[0]: begins.get(here[0], now)}))
            elif _visitor(db, address, visit, now, protected, known, partial(_kept, db, state["row"], begins)):
                for source, at in visit["first"].items():
                    strangers.setdefault(source, []).append((at, address))
    for source, came in sorted(strangers.items()):
        at, address = min(came)
        # Looked up once a day at most. After two weeks without any, the first one is news again.
        if not 0 <= now - state["open"].get(source, -LOOK_AGAIN) < LOOK_AGAIN and not _open(db, source, at - BEFORE, protected):
            _tell(db, "ssh-open:" + source, f"公网地址 {address} 连到了 {source} 的 SSH",
                  {"ip": address, "protected": False, "news": "open", "servers": [source], "addresses": len(came), "seen_at": at}, now, 2)
        state["open"][source] = now
    for (address, source), times in sorted(offers.items()):
        with _one():
            _look(db, address, source, times, now, protected)
    if known != before:
        _remember(db, known, now)
    if rows:
        state["row"] = rows[-1]["rowid"]
        notifications._set(db, STATE, state)
    return len(rows)
