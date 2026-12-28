"""Who tries to get in: strangers and first logins at SSH, the trail that a scanner's scripts leave there, and wrong
passwords at this console.

Runs beside the notices and looks at each new login line once. Nothing is stored but the place where to go on and the
notices. The kept lines are the memory: an address is known as long as one of its older lines is still there.
"""
from contextlib import contextmanager
from datetime import datetime
import ipaddress
import json
import logging
import re

from . import notifications

logger = logging.getLogger(__name__)
STATE = "visitors"
LINES = 5000            # in one step
AHEAD = 300             # A line further ahead of the clock is no news.
BEFORE = 3600           # An older line has to be older than this, so that the first visit does not make itself known.
AGAIN = 14 * 86400      # The same news about an address comes again after this time at the earliest.
KEY_TYPES, KEY_SECONDS = 3, 10
USERS, USER_LETTERS = 10, 64
SCAN_AGAIN = 6 * 3600   # as long as the pause that ends a scan in network_scans
LOOK_AGAIN = 86400
ADDRESSES = 2000        # different addresses that the first look at a server goes through
WRONG = 5               # different wrong logins at the console within ten minutes, see OperatorVerifier
OFFER = re.compile(r"Unable to negotiate with \S+ port \d+: no matching host key type found\. Their offer: ([a-z0-9@.-]+)(?: \[preauth\])?")


@contextmanager
def _one():
    """Everybody who can write to the log of a server can write strange lines. One of them must not stop the look at the others."""
    try:
        yield
    except (ValueError, TypeError, KeyError, IndexError) as error:
        logger.warning("visitors: one line or address left out, error=%s", type(error).__name__)


def _seen(db, address, before):
    return db.execute("SELECT 1 FROM events WHERE src_ip=? AND event_ts<? LIMIT 1", (address, before)).fetchone() is not None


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


def _logged_in(db, address, before):
    _, where, texts = _device(address)
    return any(db.execute(f"SELECT 1 FROM events WHERE source_id=? AND {where} AND event_type='auth_success' AND event_ts<? LIMIT 1", (source, *text, before)).fetchone()
               for source, in db.execute("SELECT source_id FROM sources").fetchall() for text in texts)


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
    """Add one line to what its address has done."""
    source, address, at = row["source_id"], row["src_ip"], row["event_ts"]
    if address is None or not begins.get(source, now) <= at <= now + AHEAD or ipaddress.ip_address(address).is_loopback:
        return
    visit = visits.setdefault(address, {"first": {}, "logins": {}})
    visit["first"][source] = min(visit["first"].get(source, at), at)
    if row["event_type"] == "auth_success":
        login = visit["logins"].setdefault(source, {"at": at, "users": []})
        user = row["ssh_user"] and row["ssh_user"][:USER_LETTERS]
        if user not in login["users"] and len(login["users"]) < USERS:      # Everybody who can write to a log could send a book.
            login["users"].append(user)
    if row["event_type"] == "probe" and _offer(row):
        offers.setdefault((address, source), []).append(at)


def _visitor(db, address, visit, now, protected):
    """Tell a first login, or a private address that nobody has seen. Returns whether this is a stranger from the Internet."""
    public, own, first = ipaddress.ip_address(address).is_global, bool(protected(address)), min(visit["first"].values())
    about, logins = {"ip": address, "protected": own}, dict(sorted(visit["logins"].items(), key=lambda item: item[1]["at"]))
    if logins and not _logged_in(db, address, min(login["at"] for login in logins.values()) - BEFORE):
        _tell(db, "ssh-login:" + _device(address)[0], f"{'管理白名单里的 ' if own else ''}{address} 第一次登录 {'、'.join(logins)}", {**about, "news": "login", "logins": logins}, now, 3)
    elif not public and not _seen(db, address, first - BEFORE):
        _tell(db, "ssh-new:" + address, f"{'管理白名单里的新地址' if own else '没有见过的地址'} {address} 连到了 SSH",
              {**about, "news": "new", "servers": sorted(visit["first"]), "seen_at": first}, now, 2)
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
    visits, offers, strangers = {}, {}, {}
    for row in rows:
        with _one():
            _note(row, visits, offers, begins, now)
    for address, visit in sorted(visits.items()):
        with _one():
            if _visitor(db, address, visit, now, protected):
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
    if rows:
        state["row"] = rows[-1]["rowid"]
        notifications._set(db, STATE, state)
    return len(rows)
