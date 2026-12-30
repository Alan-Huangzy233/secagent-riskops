"""Who scans the servers: one record and one notice for each scan, however long it goes on.

A scan is what one address does on all servers until it has asked for nothing new for ``PAUSE_US``. Every retained line is
looked at once, in the order in which it came in, so it does not matter in which portions the lines arrive. The records are
rows of network_analysis_meta, so an earlier release simply leaves them alone. The lines stay the evidence: a record only
sums them up and counts what was logged, never what was sent.
"""
from collections import Counter, defaultdict
import ipaddress
import json

from .network_detection import SCAN_LABELS
from .network_incidents import meta, set_meta
from .survey_scanners import surveyor

STATE = "scans"                 # The row that says how far we are.
FIRST, BEHIND = "scan|", "scan}"    # Names of the records: scan|address|time. "}" follows "|" in the alphabet.
LINES = 200                     # new lines in one step
LOOK_BACK = 300                 # earlier lines of one address on one server that a decision sees
PAUSE_US = 6 * 3_600_000_000
# A firewall with one limit for all senders logs a small part of the packets. So few ports in the lines are many on the wire.
FAST_PORTS, FAST_US = 4, 600_000_000
WIDE_PORTS, WIDE_US = 6, 86_400_000_000
ODD_LINES, ODD_US = 3, 900_000_000
INSIDE_PORTS, INSIDE_US = 3, 600_000_000
INSIDE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")))
NMAP_LOOKS, NMAP_KNOWN, NMAP_US = 12, 11, 3_600_000_000
# The TCP ports that nmap asks for before all others, whatever else it is told to scan.
NMAP_FIRST = frozenset({21, 22, 23, 25, 53, 80, 110, 111, 113, 135, 139, 143, 199, 256, 443, 445, 554, 587, 993, 995, 1025, 1720,
                        1723, 3306, 3389, 5900, 8080, 8888})
PORTS, BEYOND = 256, 32         # different ports of one server that a record keeps, and the latest ones beyond them
KEEP_US = 90 * 86_400_000_000
MOST = 20_000                   # records; the oldest go first
WAIT = 120                      # seconds: most scans are over by then, so the notice can say how many ports it was
APART = 600                     # seconds between two notices; scans that begin meanwhile share the next one
NAMED, ROUND = 20, 5            # scans that one notice names, and notices at a time
TOGETHER, TOGETHER_US, SAME_PORTS = 3, 30_000_000, 3
FLOOD = 1000                    # scans that wait for their notice. Only forged senders make more, and those are counted.
SKIPPED = 7                     # ports of a sender that the log rule with the label leaves out
STILL_US = 6 * 3_600_000_000    # A log that has been silent for so long is no log, see notifications.QUIET_SECONDS


def _inside(address):
    return any(ipaddress.ip_address(address) in network for network in INSIDE)


def _meant(event):
    """Whether the packet was meant for the server itself. A VPN has an interface of its own, which is not the enrolled one."""
    return event["direction"] == "local_input" or (event["ingress_interface"] is not None and event["egress_interface"] is None
                                                   and "incomplete_interfaces" not in event["coverage"] and _inside(event["src_ip"]))


def _line(row):
    """What a line says about a scan, or None."""
    event = json.loads(row["event_json"])
    if event["transport"] != "kernel" or event["protocol"] != "TCP" or event["dst_port"] is None:
        return None
    sensor = event["log_label"] in SCAN_LABELS
    if not sensor and not (event["rejection_related"] and _meant(event)):
        return None
    flags = event["tcp_flags"]
    if flags is None:
        return None
    flags = frozenset(flags) - {"ECE", "CWR"}
    # No TCP program sends such a packet.
    odd = not flags or len(flags & {"SYN", "FIN", "RST"}) > 1 or "FIN" in flags and "ACK" not in flags
    if not odd and ("SYN" not in flags or "ACK" in flags):
        return None
    return {"seq": row["receipt_seq"], "at": event["journal_realtime_us"], "source": event["source_id"], "port": event["dst_port"],
            "sensor": sensor, "odd": " ".join(sorted(flags)) if odd else None}


def _most(lines, span):
    """The largest number of different ports within so much time. ``lines`` are in the order of time."""
    ports, left, most = defaultdict(int), 0, 0
    for line in lines:
        ports[line["port"]] += 1
        while line["at"] - lines[left]["at"] > span:
            ports[lines[left]["port"]] -= 1
            if not ports[lines[left]["port"]]:
                del ports[lines[left]["port"]]
            left += 1
        most = max(most, len(ports))
    return most


def _apart(lines, pause):
    """The same lines, cut wherever nothing came for longer than ``pause``."""
    parts = []
    for line in lines:
        if parts and line["at"] - parts[-1][-1]["at"] <= pause:
            parts[-1].append(line)
        else:
            parts.append([line])
    return parts


def _signs(address, lines):
    """Why these lines of one address are a scan. An empty set: they are none."""
    lines = sorted(lines, key=lambda line: (line["at"], line["seq"]))
    asked, odd = [line for line in lines if line["odd"] is None], [line for line in lines if line["odd"] is not None]
    signs = set()
    servers = defaultdict(list)
    for line in asked:
        servers[line["source"]].append(line)
    if any(line["sensor"] for line in lines) or any(_most(some, FAST_US) >= FAST_PORTS for some in servers.values()):
        signs.add("fast")
    if _most(asked, WIDE_US) >= WIDE_PORTS:
        signs.add("wide")
    if any(odd[i + ODD_LINES - 1]["at"] - odd[i]["at"] <= ODD_US for i in range(len(odd) - ODD_LINES + 1)):
        signs.add("odd")
        if {"", "FIN PSH SYN URG"} <= {line["odd"] for line in odd}:
            signs.add("os")
    for some in servers.values():
        for run in _apart([line for line in some if line["sensor"]], NMAP_US):
            first = list(dict.fromkeys(line["port"] for line in run))[:NMAP_LOOKS]
            if sum(port in NMAP_FIRST for port in first) >= NMAP_KNOWN:
                signs.add("nmap")
    if _inside(address) and (signs or _most(asked, INSIDE_US) >= INSIDE_PORTS):
        signs.add("inside")
    return signs


def _add(scan, line):
    server = scan["servers"].setdefault(line["source"], {"first": line["at"], "last": line["at"], "lines": 0, "odd": 0, "sensor": 0,
                                                         "ports": [], "beyond": [], "rule": [], "more": False})
    server["lines"] += 1
    server["odd"] += line["odd"] is not None
    server["sensor"] += line["sensor"]
    if line["sensor"] and line["port"] not in server["rule"] and len(server["rule"]) < PORTS:
        server["rule"].append(line["port"])
    new = line["sensor"] or line["odd"] is not None
    if line["odd"] is None and line["port"] not in server["ports"] and line["port"] not in server["beyond"]:
        new = True
        if len(server["ports"]) < PORTS:
            server["ports"].append(line["port"])
        else:
            server["more"], server["beyond"] = True, [*server["beyond"][1 - BEYOND:], line["port"]]
    if new:     # Knocking at the same port again and again does not make a scan go on.
        for part in (scan, server):
            part["first"], part["last"] = min(part["first"], line["at"]), max(part["last"], line["at"])


def _fitting(stored, at):
    """The name of the scan that was going on at this time."""
    near = [name for name, scan in stored.items() if scan["first"] - PAUSE_US <= at <= scan["last"] + PAUSE_US]
    return min(near, key=lambda name: (max(stored[name]["first"] - at, at - stored[name]["last"], 0), name), default=None)


def _history(db, address, origins, upto, since):
    """The latest lines of one address on every server, in the order in which they came in."""
    found = []
    for source, boot, revision, target, _ in origins:
        # At the first start everything is there already. What comes after this portion must not push out what came before.
        # The plus keeps the search in the index of the address.
        for row in db.execute("SELECT receipt_seq,event_json FROM network_context WHERE source_id=? AND boot_id=? AND source_profile_revision=? "
                              "AND src_ip=? AND dst_ip=? AND +receipt_seq<=? ORDER BY monotonic_us DESC,receipt_seq DESC LIMIT ?",
                              (source, boot, revision, address, target, upto, LOOK_BACK + LINES)):
            line = _line(row)
            if line and line["at"] < since:
                break           # Reading the lines takes most of the time, and older ones decide nothing.
            if line:
                found.append(line)
    return sorted(found, key=lambda line: line["seq"])


def _without_knocks(address, part, signs):
    """Who knocks at one port all day has not been scanning all day. The scan begins where nothing is asked for again later."""
    def what(line):
        return line["source"], line["port"], line["odd"]
    latest = {what(line): place for place, line in enumerate(part)}
    low, high = 0, next(place for place, line in enumerate(part) if latest[what(line)] == place)
    while low < high:       # Halving, because fewer lines never speak more for a scan.
        middle = (low + high + 1) // 2
        if _signs(address, part[middle:]) == signs:
            low = middle
        else:
            high = middle - 1
    return part[low:]


def _ends(part):
    """When these lines have asked for something new for the last time."""
    new = {}
    for line in part:
        new.setdefault((line["source"], line["port"]) if line["odd"] is None and not line["sensor"] else line["seq"], line["at"])
    return max(new.values())


def _begins(address, line, earlier):
    """The lines with which a scan has begun when this one came in, and what speaks for it."""
    near = sorted([other for other in earlier if abs(line["at"] - other["at"]) <= WIDE_US] + [line], key=lambda other: (other["at"], other["seq"]))
    if not line["sensor"] and line["odd"] is None and len({other["port"] for other in near}) < min(FAST_PORTS, INSIDE_PORTS):
        return [], set()        # Most of the everyday noise ends here.
    for part in _apart(near, PAUSE_US):
        if line in part and (signs := _signs(address, part)):
            return _without_knocks(address, part, signs), signs
    signs = _signs(address, near)
    return (_without_knocks(address, near, signs), signs) if signs else ([], set())


def _follow(db, address, new, origins, upto, now_us, before):
    """Add the new lines of one address to its scans, or find that they make a new one. Returns those that have to be told."""
    stored = {name: json.loads(value) for name, value in db.execute(
        "SELECT name,value FROM network_analysis_meta WHERE name>=? AND name<?", (f"{FIRST}{address}|", f"{FIRST}{address}" + "}"))}
    lines, names, touched = _history(db, address, origins, upto, min(line["at"] for line in new) - 2 * WIDE_US), [], set()
    numbers = {line["seq"] for line in new}
    for place, line in enumerate(lines):
        if line["seq"] not in numbers:
            continue
        name = _fitting(stored, line["at"])
        if name is None:
            earlier = [other for other in lines[max(0, place - LOOK_BACK):place] if _fitting(stored, other["at"]) is None]
            part, signs = _begins(address, line, earlier)
            if not signs:
                continue
            name = f"{FIRST}{address}|{part[0]['at']:017d}"
            # Lines from before the first start: the time at which they would have shown the scan.
            stored[name] = {"ip": address, "first": line["at"], "last": line["at"], "found": now_us if line["seq"] > before else line["at"],
                            "servers": {}, "signs": sorted(signs), "told": 0 if line["seq"] > before else now_us}
            last = _ends(part) + PAUSE_US       # A late line can begin a scan long before knocks that are here already.
            for other in part:
                if other["at"] <= last:
                    _add(stored[name], other)
            if line["seq"] > before:
                names.append(name)
        else:
            _add(stored[name], line)
        touched.add(name)
    for name in touched:
        scan = stored[name]
        near = [line for line in lines if scan["first"] <= line["at"] <= scan["last"]]
        scan["signs"] = sorted({*scan["signs"], *_signs(address, near)})
        set_meta(db, name, scan)
    return names


def _due(state, now):
    # A clock that was set back must not hold up anything.
    return bool(state["waiting"]) and not 0 <= now - state["waiting_since"] < WAIT and not 0 <= now - state["noticed"] < APART


def asked(server):
    """At least so many different ports. The log rule leaves out the first ones, which UFW's own lines may name all the same."""
    return max(len(server["ports"]), len(server["rule"]) + SKIPPED if server["rule"] else 0)


def _survey(scan):
    """The name of a known survey, if this scan is like one. Who also does something else than asking for ports stays in view."""
    return None if {"inside", "nmap", "odd", "os"} & set(scan["signs"]) else surveyor(scan["ip"])


def _rank(scan, protected):
    """Own devices and scans from inside come first, then those that somebody has started by hand, and known surveys last."""
    return not protected(scan["ip"]), "inside" not in scan["signs"], not {"nmap", "os"} & set(scan["signs"]), _survey(scan) is not None


def _earlier(db, name):
    """How many scans of the same address are recorded before this one, and when the first of them began. None: there are none."""
    _, address, begun = name.split("|")
    before = [other for other in _names(db, f"{FIRST}{address}|", f"{FIRST}{address}" + "}") if int(other.rsplit("|", 1)[1]) < int(begun)]
    first = meta(db, before[-1]) if before else None        # Late lines can have moved its beginning.
    return {"scans": len(before), "first": first["first"]} if first else None


def _wait(db, state, names, now, now_us, protected):
    """Put the new scans of a portion in the row for the next notice."""
    if names and not state["waiting"]:
        state["waiting_since"] = now
    row = state["waiting"] + names
    if len(row) > FLOOD:        # The first by rank keep a place, and among equals those that came first. The others are only counted.
        scans = [meta(db, name) for name in row]
        order = sorted((place for place, scan in enumerate(scans) if scan), key=lambda place: (_rank(scans[place], protected), place))
        for place in order[FLOOD:]:
            set_meta(db, row[place], {**scans[place], "told": now_us})
        state["counted"] += len(order[FLOOD:])
        row = [row[place] for place in sorted(order[:FLOOD])]
    state["waiting"] = row


def _alike(one, other):
    """Whether both came to one server at the same time and asked it for mostly the same ports."""
    for source in one.keys() & other.keys():
        (first, ports), (second, others) = one[source], other[source]
        if abs(first - second) <= TOGETHER_US and len(ports & others) >= max(SAME_PORTS, len(ports) / 2, len(others) / 2):
            return True
    return False


def _together(scans):
    """For each scan the size of the group that looks like one and the same, or 0. nmap can send forged senders beside the own
    one, and several machines can do the same at once. Then no address of them says who it was. The log leaves out lines, so
    not every two of a group are alike, but everybody in it gets the same number."""
    came = [{source: (server["first"], {*server["ports"], *server["rule"]}) for source, server in scan["servers"].items()} for scan in scans]
    groups = [[place] for place in range(len(scans))]
    for place, one in enumerate(came):
        for other in range(place):
            if groups[place] is not groups[other] and _alike(one, came[other]):
                groups[place] += groups[other]
                for member in groups[other]:
                    groups[member] = groups[place]
    return [len(group) if len(group) >= TOGETHER else 0 for group in groups]


def _tell(db, state, now, protected):
    """Name every scan that has not been told yet, NAMED in a notice. What does not fit into this round waits for the next one."""
    now_us, scans = int(now * 1_000_000), []
    for name in state["waiting"]:
        scan = meta(db, name)
        if scan is not None:
            scans.append((name, scan, bool(protected(scan["ip"]))))
    scans.sort(key=lambda item: (_rank(item[1], protected), item[1]["first"], item[1]["ip"]))
    ready = scans[:NAMED * ROUND]
    ready = [(*item, together) for item, together in zip(ready, _together([scan for _, scan, _ in ready]))]
    for start in range(0, len(ready), NAMED):
        part = ready[start:start + NAMED]
        for name, scan, _, together in part:
            set_meta(db, name, {**scan, "told": now_us, "together": together})
        named = [{"ip": scan["ip"], "first": scan["first"], "last": scan["last"], "signs": scan["signs"], "protected": own,
                  "survey": surveyor(scan["ip"]), "earlier": _earlier(db, name), "together": together,
                  "servers": {source: {"asked": asked(server), "more": server["more"], "some": server["ports"][:12], "odd": server["odd"],
                                       "blocked": server["lines"] > server["sensor"]}
                              for source, server in scan["servers"].items()}} for name, scan, own, together in part]
        more, state["counted"], state["number"] = state["counted"], 0, state["number"] + 1
        topic = "network:" + meta(db, "producer_id") + f":scan:{int(now)}-{state['number']}"
        # An earlier release would show this row as a case. The last fields are only there for it.
        payload = {"title": _title(named, more), "scans": named, "more": more, "found_at": now,
                   "incident_id": topic, "revision": 1, "src_ip": named[0]["ip"], "dst_ip": "", "source_id": next(iter(named[0]["servers"])),
                   "evidence_count": len(named), "stale": False, "assessment": {"score": 0}}
        db.execute("INSERT INTO network_notice_outbox VALUES(?,1,0,?,1)", (topic, json.dumps(payload, sort_keys=True, separators=(",", ":"))))
    state.update(waiting=[name for name, _, _ in scans[NAMED * ROUND:]], noticed=now)


def _title(named, more):
    """The address stands here, because every release shows the title. After an outage one can have two scans in a notice."""
    sources = len({scan["ip"] for scan in named}) + more
    if sources > 1:
        own, inside = any(scan["protected"] for scan in named), any("inside" in scan["signs"] for scan in named)
        return f"{sources} 个来源扫描了服务器" + ("，其中有管理白名单里的地址" if own else "，其中有内部网络的地址" if inside
                                                   else "，地址都在公开普查公布的范围里" if not more and all(scan["survey"] for scan in named) else "")
    scan, signs = named[0], {sign for scan in named for sign in scan["signs"]}
    who = ("管理白名单里的 " if scan["protected"] else "内部网络里的 " if "inside" in signs else "") + scan["ip"]
    how = ["方式像 nmap"] * bool({"nmap", "os"} & signs) + [f"{scan['survey']} 公布的扫描地址"] * bool(scan["survey"])
    return f"{who} 扫描了 {'、'.join(dict.fromkeys(server for scan in named for server in scan['servers']))}" + (f"（{'，'.join(how)}）" if how else "")


def _names(db, low=FIRST, high=BEHIND):
    """The names of the records, the latest beginning first."""
    return sorted((name for name, in db.execute("SELECT name FROM network_analysis_meta WHERE name>=? AND name<?", (low, high))),
                  key=lambda name: name.split("|")[::-1], reverse=True)


def _trim(db, now_us, waiting, step=200):
    """Forget old records in small steps. Returns whether that was all. A scan that goes on is as young as its latest line."""
    waiting = set(waiting)
    names = [name for name in reversed(_names(db)) if name not in waiting]
    over, gone = len(names) + len(waiting) - MOST, []
    for name in names[:5000]:
        if over <= len(gone) and int(name.rsplit("|", 1)[1]) >= now_us - KEEP_US or len(gone) == step:
            break
        scan = meta(db, name)
        if max(scan["last"], scan["found"]) < now_us - (PAUSE_US if over > len(gone) else KEEP_US):
            gone.append(name)
    if over > len(gone):        # Nothing but scans that go on. Then the oldest of them go all the same.
        ended = set(gone)
        gone += [name for name in names[:2 * step] if name not in ended][:min(over, step) - len(gone)]
    db.executemany("DELETE FROM network_analysis_meta WHERE name=?", [(name,) for name in gone])
    return len(gone) < step and over <= len(gone)


def advance(store, now, *, limit=LINES, protected=lambda address: False):
    """Look at the next new lines and tell what has been found. Returns whether more lines are waiting."""
    with store.connection() as db:
        state = meta(db, STATE)
        newest = db.execute("SELECT coalesce(max(receipt_seq),0) FROM network_context").fetchone()[0]
        if state and state.get("dated") and newest <= state["cursor"] and not _due(state, now):
            return False
    now_us = int(now * 1_000_000)
    with store.write_connection() as db:
        # What was there before this was installed fills the list, and nobody gets a notice about it.
        state = meta(db, STATE) or {"cursor": 0, "quiet": newest, "origins": [], "waiting": [], "waiting_since": 0, "counted": 0,
                                    "noticed": 0, "number": 0, "trimmed": 0, "dated": True}
        if not state.get("dated"):      # An earlier release gave each of them the time of its own first start.
            db.execute("UPDATE network_analysis_meta SET value=json_set(value,'$.found',min(json_extract(value,'$.found'),json_extract(value,'$.last'))) "
                       "WHERE name>=? AND name<? AND json_extract(value,'$.found')=json_extract(value,'$.told')", (FIRST, BEHIND))
            state["dated"] = True
        rows = db.execute("SELECT receipt_seq,source_id,boot_id,source_profile_revision,src_ip,dst_ip,received_at_us,event_json FROM network_context "
                          "WHERE receipt_seq>? ORDER BY receipt_seq LIMIT ?", (state["cursor"], limit)).fetchall()
        origins, here = {tuple(origin[:4]): origin[4] for origin in state["origins"]}, set()
        addresses = defaultdict(list)
        for row in rows:
            line = _line(row)
            if line:
                origin = row["source_id"], row["boot_id"], row["source_profile_revision"], row["dst_ip"]
                origins[origin] = row["received_at_us"]
                here.add(origin)
                addresses[row["src_ip"]].append(line)
        keep = now_us - store.retention_days * 86_400_000_000
        # Where lines can be found. What is in this portion always counts.
        state["origins"] = sorted(([*origin, newest_at] for origin, newest_at in origins.items() if origin in here or newest_at >= keep),
                                  key=lambda origin: (tuple(origin[:4]) not in here, -origin[4]))[:200]
        if rows:
            upto = rows[-1]["receipt_seq"]
            found = [name for address, new in addresses.items() for name in _follow(db, address, new, state["origins"], upto, now_us, state["quiet"])]
            _wait(db, state, found, now, now_us, protected)
            state["cursor"] = upto
        if _due(state, now):
            _tell(db, state, now, protected)
        if not 0 <= now - state["trimmed"] < 3600 and _trim(db, now_us, state["waiting"]):
            state["trimmed"] = now
        set_meta(db, STATE, state)
    return len(rows) == limit


def day(db, start, *, protected=lambda address: False):
    """The scans that were found on the day (UTC) that begins at ``start``, in seconds, in a few numbers. Not those that began on
    it: a slow one is only known hours later, and late lines move the beginning, so some would be in no report at all."""
    low, high = int(start * 1_000_000), int((start + 86400) * 1_000_000)
    scans, servers, ports = [], Counter(), Counter()
    for name, in db.execute("SELECT name FROM network_analysis_meta WHERE name>=? AND name<? AND json_extract(value,'$.found')>=? "
                            "AND json_extract(value,'$.found')<?", (FIRST, BEHIND, low, high)).fetchall():
        if scan := meta(db, name):
            scans.append(scan)
            servers.update(scan["servers"].keys())
            ports.update({port for server in scan["servers"].values() for port in (*server["ports"], *server["rule"])})
    widest = max(scans, key=lambda scan: (max(map(asked, scan["servers"].values())), scan["ip"]), default=None)
    return {"scans": len(scans), "addresses": len({scan["ip"] for scan in scans}),
            "surveys": sum(_survey(scan) is not None and not protected(scan["ip"]) for scan in scans),
            "by_tool": sum(bool({"nmap", "os"} & set(scan["signs"])) for scan in scans),
            "own": sum("inside" in scan["signs"] or bool(protected(scan["ip"])) for scan in scans),
            "servers": dict(sorted(servers.items())),
            # What only one scan has asked for says nothing about the others.
            "ports": sorted((item for item in ports.items() if item[1] > 1), key=lambda item: (-item[1], item[0]))[:5],
            "widest": {"ip": widest["ip"], "asked": max(map(asked, widest["servers"].values()))} if widest else None}


def pending(db):
    """Whether lines are waiting that the scan detection has not looked at yet."""
    state = meta(db, STATE)
    newest = db.execute("SELECT coalesce(max(receipt_seq),0) FROM network_context").fetchone()[0]
    return state is None or newest > state["cursor"]


def listing(db, *, page=1, limit=50, source_id=None, address=None, surveys=True, protected=lambda address: False):
    """Without ``surveys`` those that are like a known survey are only counted, but never an own device."""
    if type(page) is not int or not 1 <= page <= 1_000_000 or type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("invalid_network_scan_page")
    # Several short reads, because a long one holds up deliveries. So the worker can remove an old record in between.
    # The latest beginning first: scans that go on for days would hide a short one from today.
    names = _names(db) if address is None else _names(db, f"{FIRST}{address}|", f"{FIRST}{address}" + "}")
    if source_id is not None:
        names = [name for name in names if source_id in (meta(db, name) or {"servers": ()})["servers"]]
    publish = {ip for ip in {name.split("|")[1] for name in names} if surveyor(ip) and not protected(ip)}
    known = {name: who for name in names if name.split("|")[1] in publish and (scan := meta(db, name)) and (who := _survey(scan))}
    if not surveys:
        names = [name for name in names if name not in known]
    pages = max(1, (len(names) + limit - 1) // limit)
    page = min(page, pages)
    items = [{**scan, "survey": surveyor(scan["ip"]), "earlier": _earlier(db, name), "servers": {source: {**{key: value for key, value in server.items() if key not in ("rule", "beyond")}, "asked": asked(server)}
                                  for source, server in scan["servers"].items()}} for name in names[(page - 1) * limit:page * limit] for scan in [meta(db, name)] if scan]
    return {"items": items, "page": page, "total_pages": pages, "total": len(names), "surveys": len(known),
            "surveyors": sorted(set(known.values())), "pending": pending(db)}


def oldest_waiting(store):
    """When the first of the lines came in that nobody has looked at yet, in seconds. None: there are no such lines."""
    with store.connection() as db:
        cursor = (meta(db, STATE) or {"cursor": 0})["cursor"]
        found = [db.execute("SELECT received_at_us FROM network_context WHERE receipt_seq>? ORDER BY receipt_seq LIMIT 1", (cursor,)).fetchone(),
                 db.execute("SELECT received_at_us FROM network_receipts WHERE rowid>? ORDER BY rowid LIMIT 1", (meta(db, "cursor", 0),)).fetchone()]
    return min((row[0] / 1_000_000 for row in found if row), default=None)


def sight(source, status):
    """What the log of one server can show about scans, for the page. A log that does not come is never the same as peace."""
    found = {"source_id": source.id, "hostname": source.hostname}
    if status["status"] == "never_seen":
        return {**found, "state": "never", "since": None}
    # A collector that finds other rules than the enrolled ones still answers, but it does not read the log.
    still = status["last_event_at_us"] is not None and status["received_at_us"] - status["last_event_at_us"] > STILL_US
    if status["status"] == "stale" or status["quiet_since"] or still or "profile_drift" in status["last_report"]["reports"]:
        since = min(filter(None, (status["received_at_us"], status["last_event_at_us"])))
        return {**found, "state": "stopped", "since": since // 1000}
    try:
        profile = source.profile_for(status["profile_revision"])
    except ValueError:      # Its registration has been removed from the configuration.
        return {**found, "state": "none", "since": None}
    if SCAN_LABELS & set(profile.log_labels):
        state = "sensor"
    elif not set(profile.rejection_labels) & set(profile.local_input_labels):
        state = "none"
    else:
        state = "open" if profile.logging_limit == "unlimited" else "limited"
    return {**found, "state": state, "since": None}
