#!/usr/bin/env python3
"""One log rule for a host with UFW: who asks for many closed TCP ports?

UFW writes a few lines a minute for all senders together, so a short scan can pass without a trace. This rule has a limit
for each sender. It only writes, and it is the first one of ``ufw-after-input``: a packet gets there after everything that
lets packets in, so what is accepted and what is dropped stays the same. See docs/scan-log-rule.md.

    scan_log_rule.py rule      print the rule
    scan_log_rule.py check     look whether it can be put in, or whether it is there and right
    scan_log_rule.py apply     put it in, after one question
    scan_log_rule.py remove    take it out, after one question

All but ``rule`` need root. Exit codes: 0 done, 1 failed and undone, 2 refused, 3 a person has to look.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import select
import shlex
import signal
import subprocess
import sys
import time

CHAIN, TRIAL = "ufw-after-input", "scan-rule-trial"
LABEL = "[SCAN] "
FILE, CONFIG, POLICIES = "etc/ufw/after.rules", "etc/ufw/ufw.conf", "etc/default/ufw"
LOCK, COPIES, TABLES = "run/ufw.lock", "var/backups", "proc/net/ipt_hashlimit"
ANCHOR = "# End required lines"
MARK = "# One line for an address that asks for many closed ports: made by scan_log_rule.py, which also takes it out"
# A packet has to pass every part, from the left to the right. The kernel keeps a table under its name as long as a rule uses
# it. So whoever changes a number gives the tables new names, and keeps these parts in EARLIER, so that they can be taken out.
PARTS = (
    # An address's first 150 packets, then one a minute until it is silent for two. And a brake for all together: a flood
    # cannot fill the tables behind.
    ("-m hashlimit --hashlimit-upto 1/min --hashlimit-burst 150 --hashlimit-mode srcip --hashlimit-name scan-look "
     "--hashlimit-htable-max 65536 --hashlimit-htable-expire 120000"),
    "-m limit --limit 12/sec --limit-burst 2000",
    # Each port of an address counts once an hour.
    ("-m hashlimit --hashlimit-upto 1/hour --hashlimit-burst 1 --hashlimit-mode srcip,dstport --hashlimit-name scan-port "
     "--hashlimit-htable-max 65536 --hashlimit-htable-expire 3600000"),
    # The first seven of them are left out, then six an hour: who tries a few ports again and again stays silent.
    ("-m hashlimit --hashlimit-above 6/hour --hashlimit-burst 7 --hashlimit-mode srcip --hashlimit-name scan-few "
     "--hashlimit-htable-max 65536 --hashlimit-htable-expire 4200000"),
    # 15 lines for a /24 network, then 12 a day: who sweeps all day long must not use up what is there for all.
    ("-m hashlimit --hashlimit-upto 12/day --hashlimit-burst 15 --hashlimit-mode srcip --hashlimit-srcmask 24 --hashlimit-name scan-lines "
     "--hashlimit-htable-max 65536 --hashlimit-htable-expire 21600000"),
    # Two lines a minute for everything, with 300 in reserve.
    "-m limit --limit 2/min --limit-burst 300",
)
EARLIER = ()
DEFAULT_EXPIRE = {"sec": "1000", "min": "60000", "hour": "3600000", "day": "86400000"}      # iptables does not list these.
HARMLESS = ("LOG", "NFLOG", "DROP", "RETURN")
LISTS = {"recent", "hashlimit"}     # Modules that remember senders under a name, also for rules at other places.
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
QUESTION_SECONDS = 180


class Refused(Exception):
    """A condition is not met. Nothing was changed."""


class Failed(Exception):
    """Something went wrong on the way."""


# ---- the rule -----------------------------------------------------------------------------------------------------
def ports(text):
    """What multiport takes: at most 15 numbers, and a range counts twice."""
    found = text.split(",") if text else []
    for item in found:
        low, _, high = item.partition(":")
        if not re.fullmatch(r"[1-9][0-9]{0,4}(:[1-9][0-9]{0,4})?", item) or not int(low) <= int(high or low) <= 65535 or high == low:
            raise argparse.ArgumentTypeError(f"not a port or a range like 9000:9100: {item!r}")
    if sum(1 + (":" in item) for item in found) > 15:
        raise argparse.ArgumentTypeError("at most 15 ports, and a range counts twice")
    return tuple(found)


def rule(leave_out=(), kind=PARTS):
    """The rule as iptables takes it, in words."""
    some = [f"-m multiport ! --dports {','.join(leave_out)}"] if leave_out else []
    return [*shlex.split(" ".join(["-p tcp --syn", *some, *kind])), "-j", "LOG", "--log-prefix", LABEL]


def line(words):
    """One line of a rules file. Only the label needs quotes, and iptables-restore wants them double."""
    return " ".join(["-A", CHAIN, *(f'"{word}"' if " " in word else word for word in words)])


def left_out(words):
    """The ports that a rule leaves out."""
    return ports(words[words.index("--dports") + 1]) if "--dports" in words else ()


def names(kind=PARTS):
    return re.findall(r"--hashlimit-name (\S+)", " ".join(kind))


def parts(words):
    """The same rule in a form that does not depend on how a version of iptables lists it."""
    found, words = [["-", {}]], list(words)
    while words:
        word = words.pop(0)
        turned = word == "!"
        word = words.pop(0) if turned else word
        no = "! " if turned else ""
        if word == "-m":
            found.append([words.pop(0), {}])
        elif word == "--syn":
            found[-1][1][no + "--tcp-flags"] = "FIN,SYN,RST,ACK SYN"
        elif word == "--tcp-flags":
            found[-1][1][no + word] = words.pop(0) + " " + words.pop(0)
        elif word.startswith("-"):
            found[-1][1][no + word] = words.pop(0) if words and not words[0].startswith("-") and words[0] != "!" else ""
        else:
            raise Failed(f"cannot read a rule: {word}")
    first = found[0][1]
    for name, options in found[1:]:
        if name == "tcp":       # iptables writes the same without the module or with it.
            first.update(options)
        rate = options.get("--hashlimit-upto") or options.get("--hashlimit-above") or ""
        if options.get("--hashlimit-htable-expire", "") == DEFAULT_EXPIRE.get(rate.rpartition("/")[2]):
            del options["--hashlimit-htable-expire"]
    last = found[-1][1]
    for option in ("-j", "--log-prefix"):       # They belong to no module, but stand behind the last one.
        if option in last:
            first[option] = last.pop(option)
    return [part for part in found if part[0] != "tcp"]


def made_here(words):
    """Whether this program has made the rule in these words, now or in an earlier version."""
    try:
        return any(parts(words) == parts(rule(left_out(words), kind)) for kind in (PARTS, *EARLIER))
    except (Failed, IndexError, argparse.ArgumentTypeError):
        return False


def for_tcp(words):
    """Whether TCP packets can match the rule in these words. iptables lists the protocol before everything that belongs to a module."""
    head = words[:min([words.index(word) for word in ("-m", "-j", "-g") if word in words], default=0)]
    if "-p" not in head[:-1]:
        return True
    place = head.index("-p")
    return (head[place + 1] in ("tcp", "6", "all", "0")) != (head[max(0, place - 1)] == "!")


def target(words):
    return next((words[words.index(jump) + 1] for jump in ("-j", "-g") if jump in words[:-1]), "")


# ---- this host ----------------------------------------------------------------------------------------------------
class Host:
    """This host: its files below ``root`` and the programs of its firewall."""

    def __init__(self, root="/"):
        self.root = Path(root)

    def run(self, *words, given=None):
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
        held = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)    # A signal waits for its end: a command was run, or it was not.
        try:
            done = subprocess.run(words, input=given, capture_output=True, encoding="utf-8", errors="backslashreplace", timeout=30, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Failed(f"{words[0]} cannot be run: {type(error).__name__}") from None
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        if done.returncode:
            why = [text for text in (done.stderr or done.stdout).splitlines() if text.strip() and not text.startswith("Try `")]
            raise Failed(f"{' '.join(words[:6])}: {' | '.join(why[-3:]) or done.returncode}")
        return done.stdout

    def iptables(self, *words):
        return self.run("iptables", "-w", "5", *words)

    def rules(self, whole=True):
        """Policies and rules of the table filter, each as a list of words, without counters. ``whole``: refuse a table with
        chains that only the program nft can show. To take our rule out nobody needs to know them."""
        found, begun = [], ""
        for text in self.iptables("-S").splitlines():
            if text.startswith("#") and not begun:
                if whole:
                    raise Refused(f"iptables does not show the whole table: {text.strip('# .')}")
                continue
            begun += text       # A comment can go over several lines.
            try:
                found.append(shlex.split(begun))
                begun = ""
            except ValueError:
                begun += " "
        if begun:
            raise Failed("the listing of iptables cannot be read")
        return found

    def takes(self, text):
        """Whether the next start would load the file with this text. Nothing is loaded here."""
        try:
            self.run("iptables-restore", "-w", "5", "--noflush", "--test", given=text)
        except Failed as error:
            raise Refused(f"/{FILE} would not be loaded: {error}") from None

    @contextmanager
    def alone(self):
        """UFW takes the same lock for every change."""
        with open(self.root/LOCK, "a", encoding="ascii") as file:
            try:
                fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Refused("UFW is just being changed. Try again in a moment.") from None
            yield

    def beside(self):
        return (self.root/FILE).with_name("after.rules.scan-new")


def read(path):
    """The text with its own line ends. A lone carriage return ends no line for iptables-restore, so nothing may turn it into one."""
    with open(path, encoding="utf-8", newline="") as file:
        return file.read()


def setting(path, name):
    """What a file like ufw.conf says, read as a shell does: the last line counts."""
    found = re.findall(rf"(?m)^[ \t]*{name}=(.*)$", read(path))
    try:
        return (shlex.split(found[-1], comments=True) or [""])[0] if found else ""
    except ValueError:
        return ""


def split(text):
    """The rules file without our lines, and the words of our rule or None."""
    lines = text.split("\n")
    marks = [place for place, content in enumerate(lines) if content == MARK]
    if not marks:
        if LABEL.strip() in text:
            raise Refused(f"/{FILE} has a rule with the label {LABEL.strip()} that is not ours")
        return text, None
    place = marks[0]
    try:
        words = shlex.split(lines[place + 1])
        if len(marks) > 1 or words[:2] != ["-A", CHAIN] or lines[place + 2] or not any(
                words[2:] == rule(left_out(words), kind) for kind in (PARTS, *EARLIER)):
            raise ValueError
    except (IndexError, ValueError, argparse.ArgumentTypeError):
        raise Refused(f"our lines in /{FILE} were changed by hand. Take them out there, then remove the rule with this program.") from None
    rest = "\n".join(lines[:place] + lines[place + 3:])
    if LABEL.strip() in rest:
        raise Refused(f"/{FILE} has two rules with the label {LABEL.strip()}")
    return rest, words[2:]


def joined(rest, words):
    """The rules file with our lines right behind the names of the chains."""
    return rest.replace(f"\n{ANCHOR}\n\n", f"\n{ANCHOR}\n\n{MARK}\n{line(words)}\n\n", 1)


class Look:
    """What is there now."""

    def __init__(self, host, whole=True):
        self.host = host
        path = host.root/FILE
        facts = path.lstat()
        if not path.is_file() or path.is_symlink() or facts.st_uid != 0 and host.root == Path("/") or facts.st_mode & 0o022:
            raise Refused(f"/{FILE} is not an ordinary file that only root can change")
        self.text, self.facts = read(path), facts
        self.rest, self.saved = split(self.text)
        everything = host.rules(whole)
        self.rules = [words for words in everything if words[1] != TRIAL]
        self.live = [words for words in self.rules if any(LABEL.strip() in word for word in words)]
        self.trial = ["-N", TRIAL] in everything
        # What a run that was killed has left behind.
        self.left = [f"the chain {TRIAL}"] * self.trial + [f"the file {host.beside().name}"] * host.beside().exists()

    def chain(self, name):
        return [words[2:] for words in self.rules if words[:2] == ["-A", name]]

    def there(self):
        """The rule in the file and the one in the firewall. A rule with our label that is not ours is none of our business."""
        for words in self.live:
            if words[:2] != ["-A", CHAIN] or not made_here(words[2:]):
                raise Refused(f"the firewall has a rule with the label {LABEL.strip()} that is not ours: {shlex.join(words)}")
        return self.saved, self.live[0][2:] if self.live else None

    def right(self, words):
        """Whether the firewall has the rule in these words: once, and at its place."""
        saved, live = self.there()
        return len(self.live) == 1 and parts(live) == parts(words) and self.chain(CHAIN)[0] == live

    def usable(self):
        """The conditions under which the rule cannot change what is accepted or dropped, now and after the next start."""
        if setting(self.host.root/CONFIG, "ENABLED") not in ("yes", "YES"):
            raise Refused("UFW is not switched on")
        if ["-P", "INPUT", "DROP"] not in self.rules or setting(self.host.root/POLICIES, "DEFAULT_INPUT_POLICY") != "DROP":
            raise Refused("incoming packets are not dropped by default: there the rule would not be behind everything that lets packets in")
        entry = self.chain("INPUT")
        jumps = [words for words in self.rules if words[0] == "-A" and target(words) == CHAIN]
        try:
            before, here = entry.index(["-j", "ufw-before-input"]), entry.index(["-j", CHAIN])
        except ValueError:
            before, here = 1, 0
        if before > here or len(jumps) != 1 or ["-j", "ufw-user-input"] not in self.chain("ufw-before-input"):
            raise Refused(f"{CHAIN} is not where UFW puts it: behind the rules that let packets in, and nowhere else")
        chains = {words[1] for words in self.rules if words[0] == "-N"}
        self.harmless([*self.chain(CHAIN), *entry[here + 1:]], self.chain, chains, "the firewall")
        declared, own = self.contents()
        for words in own:
            if target(words) == CHAIN or set(names()) & set(words):
                raise Refused(f"/{FILE}, for the next start, has a rule that leads to {CHAIN} or uses a table of ours: {shlex.join(words)}")

        def later(name):
            """A chain after the next start. Those that the file declares begin empty."""
            return ([] if name in declared else self.chain(name)) + [words[2:] for words in own if words[1] == name]
        entered = [words[2:] for words in own if words[1] == "INPUT"]
        self.harmless([*later(CHAIN), *entry[here + 1:], *entered], later, chains | declared, f"/{FILE}, for the next start,")
        for words in self.rules:
            if LABEL.strip() not in " ".join(words) and set(names()) & set(words):
                raise Refused(f"another rule uses a table of ours: {shlex.join(words)}")
        for _ in range(10):     # The kernel takes a table away some moments after its rule.
            used = [name for name in names() if not self.live and not self.trial and (self.host.root/TABLES/name).exists()]
            if not used:
                return
            time.sleep(.2)
        raise Refused(f"another rule uses the table {used[0]}")

    def contents(self):
        """The chains that the file declares, and its rules. iptables-restore takes more than UFW ever writes: that is refused."""
        lines = self.rest.split("\n")
        if lines.count("COMMIT") != 1 or lines.count("*filter") != 1 or f"\n{ANCHOR}\n\n" not in self.rest:
            raise Refused(f"/{FILE} is not built as UFW makes it: one part *filter, one COMMIT, and an empty line behind {ANCHOR!r}")
        declared, own = set(), []
        for text in lines:
            if not text or text[0] == "#" or text in ("*filter", "COMMIT"):
                continue
            try:
                words = shlex.split(text)
            except ValueError:
                raise Refused(f"/{FILE} has a line that cannot be read: {text}") from None
            if text[0] == ":" and words[1:2] == ["-"]:
                declared.add(words[0][1:])
            elif text.startswith("-A ") and len(words) > 1:
                own.append(words)
            else:
                raise Refused(f"/{FILE} has a line that UFW would not write like this: {text}")
        return declared, own

    def harmless(self, waiting, chain, chains, where):
        """If a table is full, the kernel drops the packet. That is no difference only if nothing accepts, answers or remembers it later."""
        seen = set()
        while waiting:
            words = waiting.pop()
            if any(LABEL.strip() in word for word in words) or not for_tcp(words):      # Our rule never sees any other protocol.
                continue
            to = target(words)
            if to not in HARMLESS and to not in chains or LISTS & set(words):
                raise Refused(f"{where} has a rule behind the place of ours that could treat a packet in another way: {shlex.join(words)}")
            if to not in HARMLESS and to not in seen:
                seen.add(to)
                waiting += chain(to)


# ---- the change ---------------------------------------------------------------------------------------------------
def write(path, text, mode=0o600, owner=None):
    """A new file, complete on the disk or not there."""
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as file:
            file.write(text)
            file.flush()
            if owner:
                os.fchown(file.fileno(), *owner)
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def replace(host, look, text):
    """The new content takes the place of the old one in one moment, with the same owner and rights."""
    path, new = host.root/FILE, host.beside()
    new.unlink(missing_ok=True)
    write(new, text, look.facts.st_mode & 0o7777, (look.facts.st_uid, look.facts.st_gid) if host.root == Path("/") else None)
    if read(path) != look.text:         # Editors do not know the lock of UFW.
        new.unlink()
        raise Failed(f"somebody else has changed /{FILE} meanwhile")
    os.replace(new, path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def ours(host):
    """Our rule in the running firewall. If UFW was started while it was put in, which asks for no lock, it can be there twice."""
    return [words for words in host.rules(whole=False) if words[:2] == ["-A", CHAIN] and made_here(words[2:])]


def clean(host):
    """Take away what a run that was killed has left behind."""
    host.beside().unlink(missing_ok=True)
    if ["-N", TRIAL] in host.rules(whole=False):
        host.iptables("-F", TRIAL)
        host.iptables("-X", TRIAL)


def trial(host, words):
    """The same rule in a chain that nothing leads to: does this kernel have every part, and how does it list them?"""
    clean(host)
    try:
        host.iptables("-N", TRIAL)
        host.iptables("-A", TRIAL, *words)
        listed = [found[2:] for found in host.rules() if found[:2] == ["-A", TRIAL]]
        if len(listed) != 1 or parts(listed[0]) != parts(words):
            raise Failed("this kernel lists the rule in another way than expected")
    finally:
        clean(host)


def put_in(host, words, say):
    clean(host)
    look = Look(host)
    look.usable()
    saved, live = look.there()
    text = look.text if saved else joined(look.rest, words)
    if split(text) != (look.rest, words):
        raise Refused(f"/{FILE} is not built as UFW makes it")
    trial(host, words)
    host.takes(text)
    if saved:
        say("  1/3  the file has the rule already")
    else:
        copy = host.root/COPIES/f"after.rules.{datetime.now(timezone.utc):%Y%m%dT%H%M%S.%fZ}"
        write(copy, look.text)
        say(f"  1/3  the old file is kept as {copy}")
        replace(host, look, text)
    say("  2/3  the rule is in the file, for the next start")
    before = host.rules()
    if not live:
        host.iptables("-I", CHAIN, "1", *words)
    now = Look(host)
    if not now.right(words) or now.saved != words:
        raise Failed("the rule is not listed as it was given")
    if [some for some in now.rules if some not in now.live] != [some for some in before if some not in now.live]:
        raise Failed("somebody else has changed the firewall meanwhile")
    say("  3/3  the rule is live, and nothing else has changed")


def take_out(host, say, keep=(False, False)):
    """Only our rule goes, and it is named by its text, never by its number. Whatever else was changed in the file since then
    stays. ``keep``: what was in the file and in the firewall before a run that failed."""
    for words in ours(host)[keep[1]:]:      # First, and without the file: so it stops whatever the file or the disk is like.
        host.iptables("-D", *words[1:])
    say("  1/2  the firewall has no such rule")
    clean(host)
    look = Look(host, whole=False)
    if look.saved and not keep[0]:
        replace(host, look, look.rest)
    say("  2/2  the file has no such rule")
    now = split(read(host.root/FILE))[1] is not None, bool(ours(host))
    if now != keep:
        raise Failed("the rule is still there" if now > keep else "the half that was there before is gone, and not by this program")


# ---- talking to the operator --------------------------------------------------------------------------------------
def ask(text):
    print(text, end=" ", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], QUESTION_SECONDS)
    if not ready or sys.stdin.readline().strip() != "yes":
        raise Refused("there was no yes")


def without(words):
    return f"It leaves out the ports {','.join(left_out(words))}." if left_out(words) else "It leaves out no port."


STRANGE = (Refused, OSError, ValueError)       # What a look can find: another form, no file, no text.


def check(host, leave_out, say):
    try:
        look = Look(host)
        saved, live = look.there()
    except STRANGE as error:
        if not ours(host):
            raise
        say(f"The rule is in the firewall, but {reason(error)}. \"remove\" takes it out all the same.")
        return 3
    if look.left:
        say(f"A run that was cut off has left {' and '.join(look.left)}. \"apply\" or \"remove\" takes it away.")
    if saved is None and live is None:
        words = rule(leave_out or ())
        look.usable()
        host.takes(joined(look.rest, words))
        say("The rule is not there, and it can be put in:")
        say("  " + line(words))
        return 3 if look.left else 0
    say(without(saved or live))
    if saved is None or live is None:
        say(f"Only half of it is there: {'the file has the rule, the firewall has not' if saved else 'the firewall has the rule, the file has not'}.")
        if saved and setting(host.root/CONFIG, "ENABLED") not in ("yes", "YES"):
            say("UFW is switched off. The rule comes back with it, if this kernel still has xt_hashlimit.")
            return 3
    if saved:
        try:
            host.takes(look.text)
        except Refused as error:
            say(f"The next start will fail: {error}. If this kernel has no xt_hashlimit, take the rule out with \"remove\".")
            return 3
    if live and not look.right(saved or live):
        say("The rule in the firewall is not the one in the file, it is there more than once, or it is not the first of its chain. "
            "Run \"remove\" and then \"apply\".")
        return 3
    try:
        look.usable()
    except Refused as error:
        say(f"The rule should not be there: {error}. Take it out with \"remove\".")
        return 3
    if leave_out is not None and leave_out != left_out(saved or live):
        say("These are not the ports that were asked for. Run \"remove\" and then \"apply\".")
        return 3
    if saved is None or live is None:
        say("\"apply\" completes it, \"remove\" takes it out.")
        return 3
    seen = host.iptables("-L", CHAIN, "1", "-v", "-x", "-n").split()
    say(f"The rule is there, in the file and in the firewall. It has written {seen[0]} lines since the firewall was loaded.")
    return 3 if look.left else 0


def plan(host, mode, leave_out):
    """Look, and decide what the change would do. Returns the words of the rule, or None if there is nothing to do."""
    if mode == "remove":
        try:
            look = Look(host, whole=False)
            saved, live = look.there()
            return saved or live or (rule() if look.left else None)
        except STRANGE:
            running = ours(host)
            if not running:
                raise
            return running[0][2:]       # It can go whatever the file is like. What is wrong with that comes afterwards.
    look = Look(host)
    saved, live = look.there()
    if leave_out is None:
        leave_out = left_out(saved or live) if saved or live else ()
    words = rule(leave_out)
    if saved and saved != words or live and not look.right(words):
        raise Refused("the rule is there with other ports, from another version, more than once or at another place. Run \"remove\" first.")
    look.usable()
    return None if saved and live and not look.left else words


def change(host, mode, words, before, say):
    """The change, and its undo if it fails: both while UFW has to wait."""
    try:
        try:
            if mode == "apply":
                put_in(host, words, say)
            else:
                take_out(host, say)
            silence()
        except Exception as error:
            silence()
            return undo(host, mode, before, say, error)
    except KeyboardInterrupt as error:      # It comes only once, at any line above: stop() has silenced the signals.
        return undo(host, mode, before, say, error)
    say("Done.")
    return 0


def undo(host, mode, before, say, error):
    say(f"Stopped: {reason(error)}.")
    try:
        if mode == "apply":
            take_out(host, lambda text: None, before)
            say("Everything is as it was before.")
            return 1
        try:
            saved = split(read(host.root/FILE))[1] is not None
            file = "the file still has the rule and brings it back at the next start" if saved else "the file has no such rule"
        except STRANGE:
            saved, file = False, "the file could not be looked through"
        live = bool(ours(host))
        say(f"Now {file}, and {'the firewall still has it' if live else 'the firewall has it no more'}."
            + (" Run \"remove\" again. The rule only writes log lines." if saved or live else ""))
    except Exception as another:
        say(f"It could not be undone: {reason(another)}. \"check\" says what is there now, \"remove\" takes it out.")
    return 3


def reason(error):
    return str(error).rstrip(".") or type(error).__name__


def silence():
    """From here on no signal gets through: a line that is cut sends several, and an undo has to come to its end."""
    for number in SIGNALS:
        signal.signal(number, signal.SIG_IGN)


def stop(number, frame):
    silence()       # Only the first one counts.
    raise KeyboardInterrupt("a signal came, or the line was cut")


def main(argv=None, *, host=None, say=print, question=ask):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], epilog="See docs/scan-log-rule.md.")
    parser.add_argument("mode", choices=("rule", "check", "apply", "remove"))
    parser.add_argument("--leave-out", type=ports, metavar="PORTS",
                        help="TCP ports that this host passes on or offers although UFW never lets them in, like 8080,9000:9100")
    args = parser.parse_args(argv)
    host = host or Host()

    def tell(text):
        try:
            say(text)
        except (OSError, ValueError):
            pass        # Nobody listens any more. What was begun has to be ended all the same.
    if args.mode == "rule":
        tell(line(rule(args.leave_out or ())))
        return 0
    if host.root == Path("/") and os.geteuid() != 0:
        tell("Refused: this needs root.")
        return 2
    try:
        for number in SIGNALS:      # For the rest of this process. Once a change is over, nothing may turn its words into wrong ones.
            signal.signal(number, stop)
        with host.alone():
            if args.mode == "check":
                return check(host, args.leave_out, tell)
            words = plan(host, args.mode, args.leave_out)
        if words is None:
            tell("The rule is there already. Nothing was changed." if args.mode == "apply" else "The rule is not there. Nothing was changed.")
            return 0
        if args.mode == "apply":
            tell("This puts one rule into the firewall that only writes log lines:")
            tell("  " + line(words))
        # Nobody else has to wait for the answer. So everything is looked at once more afterwards.
        question("Put it in? Type yes:" if args.mode == "apply" else "Take the scan rule out of the file and of the firewall? Type yes:")
        with host.alone():
            if plan(host, args.mode, args.leave_out) != words:
                raise Refused("something has changed meanwhile")
            before = tuple(map(bool, Look(host).there())) if args.mode == "apply" else ()
            return change(host, args.mode, words, before, tell)
    except Refused as error:
        tell(f"Refused: {reason(error)}. Nothing was changed.")
        return 2
    except (Exception, KeyboardInterrupt) as error:
        tell(f"Stopped: {reason(error)}. Nothing was changed.")
        return 1


if __name__ == "__main__":
    code = main()
    try:
        sys.stdout.flush()
    except (AttributeError, OSError, ValueError):       # Nobody listens any more. Python itself would end with 120.
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    raise SystemExit(code)
