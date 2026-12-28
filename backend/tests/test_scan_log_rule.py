"""The program for the log rule, with a pretended firewall and a file tree of its own. Nothing here touches a real one."""
import os
from pathlib import Path
import shlex
import signal
import stat
import subprocess
import sys
import time

import pytest

SCRIPTS = Path(__file__).resolve().parents[2]/"scripts"
sys.path.insert(0, str(SCRIPTS))
import scan_log_rule as program  # noqa: E402

AFTER = """#
# rules.input-after
#
# Rules that should be run after the ufw command line added rules.

# Don't delete these required lines, otherwise there will be errors
*filter
:ufw-after-input - [0:0]
:ufw-after-output - [0:0]
:ufw-after-forward - [0:0]
# End required lines

# don't log noisy services by default
-A ufw-after-input -p udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input

# don't log noisy broadcast
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input

# don't delete the 'COMMIT' line or these rules won't be processed
COMMIT
"""
RULES = """-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N f2b-sshd
-N ufw-after-input
-N ufw-after-logging-input
-N ufw-before-input
-N ufw-before-logging-input
-N ufw-reject-input
-N ufw-skip-to-policy-input
-N ufw-track-input
-N ufw-user-input
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A f2b-sshd -j RETURN
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-skip-to-policy-input -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
"""


def listed(words):
    """How iptables lists what was given: the module of the protocol, the long form of --syn, the usual lifetimes left out."""
    text = " ".join(f'"{word}"' if " " in word else word for word in words)
    text = text.replace("-p tcp --syn", "-p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN").replace(" --hashlimit-htable-expire 3600000", "")
    return shlex.split(text.replace(" --hashlimit-srcmask 24", "").replace("--hashlimit-htable-expire 21600000", "--hashlimit-htable-expire 21600000 --hashlimit-srcmask 24"))


class Pretended(program.Host):
    """A firewall made of lists, and a kernel that has a table as long as a rule names it. ``before`` is called before each
    command and can break it or change something."""

    def __init__(self, root, rules=RULES, after=AFTER):
        super().__init__(root)
        for name in ("etc/ufw", "etc/default", "run", "var/backups", program.TABLES):
            (root/name).mkdir(parents=True)
        (root/program.CONFIG).write_text("ENABLED=yes\nLOGLEVEL=low\n")
        (root/program.POLICIES).write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        (root/program.FILE).write_bytes(after.encode())
        (root/program.FILE).chmod(0o640)
        self.lines, self.done, self.before = [shlex.split(line) for line in rules.splitlines()], [], lambda words: None

    def run(self, *words, given=None):
        self.before(words)
        self.done.append(words)
        try:
            return self.answer(words, given)
        finally:
            self.tables()

    def tables(self):
        folder = self.root/program.TABLES
        for path in folder.iterdir():
            path.unlink()
        for line in self.lines:
            for place, word in enumerate(line):
                if word == "--hashlimit-name":
                    (folder/line[place + 1]).touch()

    def answer(self, words, given):
        if words[0] == "iptables-restore":
            assert "--test" in words and "--noflush" in words
            if "COMMIT" not in given:
                raise program.Failed("iptables-restore: no COMMIT")
            return ""
        assert words[:3] == ("iptables", "-w", "5")
        command, *rest = words[3:]
        if command == "-S":
            return "\n".join(shlex.join(line) for line in self.lines)
        if command == "-N":
            self.lines.insert(3, ["-N", rest[0]])
        elif command == "-A":
            self.lines.append(["-A", rest[0], *listed(rest[1:])])
        elif command == "-I":
            assert rest[1] == "1"
            place = next(number for number, line in enumerate(self.lines) if line[:2] == ["-A", rest[0]])
            self.lines.insert(place, ["-A", rest[0], *listed(rest[2:])])
        elif command == "-D":
            self.lines.remove(["-A", *rest])        # By its text. A wrong one is an error, as with the real program.
        elif command == "-F":
            self.lines = [line for line in self.lines if line[:2] != ["-A", rest[0]]]
        elif command == "-X":
            assert ["-A", rest[0]] not in [line[:2] for line in self.lines]
            self.lines.remove(["-N", rest[0]])
        elif command == "-L":
            return "      17     1020 LOG        tcp  --  *      *       0.0.0.0/0            0.0.0.0/0"
        else:
            raise AssertionError(words)
        return ""


@pytest.fixture(autouse=True)
def signals():
    """The program keeps them for the rest of its process. This one goes on."""
    old = {number: signal.getsignal(number) for number in program.SIGNALS}
    yield
    for number, handler in old.items():
        signal.signal(number, handler)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, program.SIGNALS)


@pytest.fixture
def host(tmp_path):
    return Pretended(tmp_path)


def go(host, *words, answer="yes"):
    """Run the program. Returns the exit code and everything it said."""
    said = []

    def question(text):
        said.append(text)
        if answer != "yes":
            raise program.Refused("no yes.")
    code = program.main(list(words), host=host, say=said.append, question=question)
    return code, "\n".join(said)


def state(host):
    path = host.root/program.FILE
    return path.read_bytes().decode(), stat.S_IMODE(path.stat().st_mode), list(host.lines)


LEAVE_OUT = ("--leave-out", "8080,9000:9100")


def test_put_in_look_and_take_out_again(host):
    before = state(host)
    assert go(host, "check")[0] == 0 and state(host) == before
    code, said = go(host, "apply", *LEAVE_OUT)
    assert code == 0, said
    text, mode, rules = state(host)
    line = program.line(program.rule(("8080", "9000:9100")))
    assert text == AFTER.replace("# End required lines\n\n", f"# End required lines\n\n{program.MARK}\n{line}\n\n") and mode == 0o640
    own = [rule for rule in rules if rule[:2] == ["-A", program.CHAIN]]
    assert program.LABEL in own[0] and [rule for rule in rules if program.LABEL not in rule] == before[2]
    copy, = (host.root/program.COPIES).iterdir()
    assert copy.read_text() == AFTER and stat.S_IMODE(copy.stat().st_mode) == 0o600
    code, said = go(host, "check")
    assert code == 0 and "written 17 lines" in said
    assert go(host, "apply", *LEAVE_OUT)[1].endswith("The rule is there already. Nothing was changed.")
    assert go(host, "remove")[0] == 0 and state(host) == before
    assert go(host, "remove")[1] == "The rule is not there. Nothing was changed."


def test_without_a_yes_nothing_happens(host):
    before = state(host)
    for mode in ("apply", "remove"):
        assert go(host, mode, answer="no")[0] == (2 if mode == "apply" else 0) and state(host) == before
    held = []

    def question(text):         # Nobody else has to wait for the answer.
        with host.alone():
            held.append(text)
    assert program.main(["apply"], host=host, say=lambda text: None, question=question) == 0 and len(held) == 1
    go(host, "remove")
    go(host, "apply")
    there = state(host)
    assert go(host, "remove", answer="no")[0] == 2 and state(host) == there


@pytest.mark.parametrize("how", ["error", "interrupt"])
def test_every_step_that_fails_is_undone(tmp_path, how):
    number = 0
    while True:
        number += 1
        (tmp_path/str(number)).mkdir()
        host = Pretended(tmp_path/str(number))
        before, calls = state(host), []

        def stop(words):
            calls.append(words)
            if len(calls) == number:
                raise KeyboardInterrupt if how == "interrupt" else program.Failed("made up")
        host.before = stop
        code, said = go(host, "apply")
        if code == 0:
            break
        assert code == 1 and state(host) == before and program.TRIAL not in str(host.lines), (number, said)
    assert number > 12


@pytest.mark.parametrize("mode", ["apply", "remove"])
def test_a_line_that_is_cut_leaves_nothing_half_done(tmp_path, mode):
    """The terminal is gone, so every word fails, and more than one signal comes."""
    for number in range(1, 40):
        (tmp_path/str(number)).mkdir()
        host = Pretended(tmp_path/str(number))
        if mode == "remove":
            assert go(host, "apply")[0] == 0
        before, calls, gone = state(host), [], []

        def cut(words):
            calls.append(words)
            if len(calls) == number:
                gone.append(True)
                for kind in (signal.SIGHUP, signal.SIGQUIT, signal.SIGHUP):
                    os.kill(os.getpid(), kind)

        def say(text):
            if gone:
                raise OSError(5, "Input/output error")
        host.before = cut
        code = program.main([mode], host=host, say=say, question=lambda text: None)
        if not gone:
            assert code == 0
            break
        if mode == "apply":
            assert code == 1 and state(host) == before, number
        else:       # The rule only writes, so what is out already stays out, and a second run ends it.
            host.before = lambda words: None
            assert code in (1, 3) and go(host, "remove")[0] == 0 and state(host)[0] == AFTER and program.LABEL not in str(host.lines)
    assert number > (9 if mode == "apply" else 5)


@pytest.mark.parametrize("half", ["file", "firewall"])
def test_a_completion_that_fails_leaves_the_half_that_was_there(host, half):
    go(host, "apply")
    text, _, rules = state(host)
    if half == "file":
        host.lines = [line for line in rules if program.LABEL not in line]
    else:
        (host.root/program.FILE).write_text(AFTER)
    before = state(host)
    assert go(host, "check")[0] == 3

    def stop(words):
        if words[0] == "iptables-restore":
            raise program.Failed("made up")
    host.before = stop
    assert go(host, "apply")[0] == 1 and state(host) == before
    host.before = lambda words: None
    assert go(host, "apply")[0] == 0 and state(host)[0] == text and go(host, "check")[0] == 0


@pytest.mark.parametrize("mode,fails", [("apply", None), ("apply", "-I"), ("remove", None), ("remove", "-D")])
def test_a_signal_at_any_line_never_makes_a_wrong_sentence(tmp_path, mode, fails):
    """Also between the last command and the last word, and while the undo is just beginning."""
    watched = {"main", "change", "undo", "silence", "stop", "put_in", "take_out"}
    for number in range(1, 400):
        (tmp_path/str(number)).mkdir()
        host = Pretended(tmp_path/str(number))
        if mode == "remove":
            assert go(host, "apply")[0] == 0
        before, steps = state(host), []

        def trace(frame, event, argument):
            if frame.f_code.co_filename != program.__file__ or frame.f_code.co_name not in watched:
                return None
            if event == "line":
                steps.append(frame.f_lineno)
                if len(steps) == number and signal.getsignal(signal.SIGTERM) in (program.stop, signal.SIG_IGN):
                    os.kill(os.getpid(), signal.SIGTERM)
            return trace

        def stop(words):
            if words[3:4] == (fails,):
                raise program.Failed("made up")
        host.before = stop
        host.rules = lambda whole=True: [list(line) for line in host.lines]        # Quicker than the listing and its words.
        said = []
        sys.settrace(trace)
        try:
            code = program.main([mode], host=host, say=said.append, question=lambda text: None)
        except KeyboardInterrupt:       # Outside of everything: before the first look or after the last word.
            code = None
        finally:
            sys.settrace(None)
        words, now = "\n".join(said), state(host)
        host.before = lambda words: None
        both = program.MARK in now[0], program.LABEL in str(now[2])
        if "Nothing was changed" in words or "as it was before" in words:
            assert now == before and code in (1, None), (number, words)
        elif "Done." in words:
            assert both == (mode == "apply",) * 2 and code == 0 and fails is None, (number, words)
        elif code is not None:
            assert mode == "remove" and code == 3 and ("the file has no such rule" in words) != both[0] and ("has it no more" in words) != both[1], (number, words)
        if len(steps) < number:
            break
    assert 40 < number < 399


def test_a_signal_waits_for_the_end_of_a_command(tmp_path):
    """Else the command could change something behind the back of the undo."""
    text = f"""
import signal, sys
sys.path.insert(0, {str(SCRIPTS)!r})
import scan_log_rule as program
signal.signal(signal.SIGTERM, program.stop)
print("begun", flush=True)
try:
    program.Host({str(tmp_path)!r}).run("/bin/sh", "-c", "sleep 0.5; echo over > {tmp_path}/over")
except KeyboardInterrupt as error:
    print("stopped", open({str(tmp_path/"over")!r}).read().strip(), error, flush=True)
"""
    with subprocess.Popen([sys.executable, "-B", "-c", text], stdout=subprocess.PIPE, text=True) as child:
        assert child.stdout.readline() == "begun\n"
        time.sleep(.1)
        child.send_signal(signal.SIGTERM)
        assert child.stdout.readline() == "stopped over a signal came, or the line was cut\n"


def test_nobody_listens_any_more(tmp_path):
    """The exit code says what has happened, not that the last words could not be written."""
    unread, end = os.pipe()
    os.close(unread)
    try:
        done = subprocess.run([sys.executable, "-B", SCRIPTS/"scan_log_rule.py", "rule"], stdout=end, stderr=subprocess.PIPE, check=False)
    finally:
        os.close(end)
    assert done.returncode == 0 and done.stderr == b""


def test_nothing_is_left_beside_the_file(host):
    host.beside().write_text("half")
    assert go(host, "remove")[0] == 0 and not host.beside().exists()
    go(host, "apply")
    host.beside().write_text("half")
    code, said = go(host, "check")
    assert code == 3 and "after.rules.scan-new" in said
    assert go(host, "apply")[0] == 0 and not host.beside().exists() and go(host, "check")[0] == 0


def test_a_run_that_was_killed_can_be_completed_or_taken_out(tmp_path):
    """Killed, that is without any undo: at every command, and none comes after it."""
    class Killed(BaseException):
        pass
    for killed in ("apply", "remove"):
        for mode in ("apply", "remove"):
            for number in range(1, 40):
                (tmp_path/f"{killed}{mode}{number}").mkdir()
                host = Pretended(tmp_path/f"{killed}{mode}{number}")
                before, calls = state(host), []
                if killed == "remove":
                    go(host, "apply")

                def stop(words):
                    calls.append(words)
                    if len(calls) >= number:
                        raise Killed
                host.before = stop
                try:
                    code, _ = go(host, killed)
                except Killed:
                    host.before = lambda words: None
                    code, said = go(host, "check")
                    assert code in (0, 3) and "Refused" not in said, (number, said)
                    code, said = go(host, mode)
                    assert code == 0, (number, said)
                    assert (go(host, "check")[0] == 0 and program.LABEL in str(host.lines)) if mode == "apply" else state(host) == before
                    assert program.TRIAL not in str(host.lines) and not host.beside().exists()
                else:
                    assert code == 0
                    break
            assert number > 6


def test_a_start_of_ufw_meanwhile_can_make_two_rules_of_one(host):
    """A start asks for no lock. It loads the new file, and then our own insertion comes."""
    def start(words):
        if words[3:5] == ("-I", program.CHAIN):
            place = next(place for place, line in enumerate(host.lines) if line[:2] == ["-A", program.CHAIN])
            host.lines.insert(place, ["-A", program.CHAIN, *listed(words[6:])])
    before = state(host)
    host.before = start
    assert go(host, "apply")[0] == 1 and state(host) == before
    host.before = lambda words: None
    go(host, "apply")
    place = next(place for place, line in enumerate(host.lines) if program.LABEL in line)
    host.lines.insert(place, host.lines[place])
    code, said = go(host, "check")
    assert code == 3 and "more than once" in said and "more than once" in go(host, "apply")[1]
    assert go(host, "remove")[0] == 0 and state(host) == before


def test_the_rule_stops_also_when_the_file_cannot_be_used_any_more(host):
    path = host.root/program.FILE

    def change(words):
        if words[3:5] == ("-I", program.CHAIN):
            path.chmod(0o666)
    host.before = change
    code, said = go(host, "apply")
    assert code == 3 and "could not be undone" in said and "only root can change" in said
    assert program.LABEL not in str(host.lines) and program.MARK in path.read_text()
    path.chmod(0o640)
    assert go(host, "remove")[0] == 0 and path.read_text() == AFTER


@pytest.mark.parametrize("change,word", [
    (("-P INPUT DROP", "-P INPUT ACCEPT"), "not dropped by default"),
    (("-A INPUT -j ufw-after-input\n", ""), "is not where UFW puts it"),
    (("-A INPUT -j ufw-before-input\n-A INPUT -j ufw-after-input\n", "-A INPUT -j ufw-after-input\n-A INPUT -j ufw-before-input\n"), "is not where UFW puts it"),
    (("-A f2b-sshd -j RETURN", "-A f2b-sshd -j ufw-after-input"), "is not where UFW puts it"),
    (("-A ufw-before-input -j ufw-user-input\n", ""), "is not where UFW puts it"),
    (("-A ufw-skip-to-policy-input -j DROP", "-A ufw-skip-to-policy-input -j REJECT --reject-with icmp-port-unreachable"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input -p tcp -m conntrack --ctstate NEW -j ACCEPT\n"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN", "-A f2b-sshd -s 192.0.2.0/24 -g ufw-after-input"), "is not where UFW puts it"),
    (("-A f2b-sshd -j RETURN\n", '-A f2b-sshd -j LOG --log-prefix "[SCAN] "\n'), "that is not ours"),
    (("-A f2b-sshd -j RETURN\n", '-A f2b-sshd -j LOG --log-prefix "[SCAN]"\n'), "that is not ours"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -m hashlimit --hashlimit-upto 1/min --hashlimit-name scan-few -j RETURN\n"), "another rule uses a table of ours"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input -m recent --set --name later -j RETURN\n"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input -p tcp\n"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input ! -p udp -j ACCEPT\n"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input -m comment --comment -p -j ACCEPT\n"), "could treat a packet in another way"),
    (("-A f2b-sshd -j RETURN\n", "-A f2b-sshd -j RETURN\n-A ufw-track-input -m hashlimit --hashlimit-upto 1/min --hashlimit-name other -j LOG\n"), "could treat a packet in another way"),
])
def test_a_firewall_in_which_the_rule_could_change_something_is_refused(tmp_path, change, word):
    assert change[0] in RULES
    host = Pretended(tmp_path, rules=RULES.replace(*change))
    before = state(host)
    code, said = go(host, "apply")
    assert code == 2 and word in said and state(host) == before


@pytest.mark.parametrize("change,word", [
    (("# End required lines\n", ""), "is not built as UFW makes it"),
    (("# End required lines\n\n", "# End required lines\n"), "an empty line behind"),
    (("COMMIT\n", "COMMIT\n*nat\nCOMMIT\n"), "one COMMIT"),
    (("COMMIT\n", "COMMIT\r\n"), "one COMMIT"),
    (("COMMIT\n", "-A ufw-after-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "for the next start, has a rule"),
    (("COMMIT\n", "-I ufw-after-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "UFW would not write like this"),
    (("COMMIT\n", "--append ufw-after-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "UFW would not write like this"),
    (("COMMIT\n", " -A ufw-after-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "UFW would not write like this"),
    (("COMMIT\n", "[0:0] -A ufw-after-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "UFW would not write like this"),
    (("COMMIT\n", "-A INPUT -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "for the next start, has a rule"),
    (("COMMIT\n", "-A ufw-after-logging-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "for the next start, has a rule"),
    (("COMMIT\n", "-A ufw-skip-to-policy-input -p tcp --dport 8443 -j ACCEPT\nCOMMIT\n"), "for the next start, has a rule"),
    ((":ufw-after-output - [0:0]\n", ":ufw-after-output - [0:0]\n:INPUT ACCEPT [0:0]\n"), "UFW would not write like this"),
    ((":ufw-after-output - [0:0]\n", ":ufw-after-output - [0:0]\n:mine - [0:0]\n-A mine -j ACCEPT\n-A INPUT -j mine\n"), "for the next start, has a rule"),
    (("COMMIT\n", "-A ufw-after-output -j ufw-after-input\nCOMMIT\n"), "leads to ufw-after-input"),
    (("COMMIT\n", "-A ufw-after-forward -m hashlimit --hashlimit-upto 1/min --hashlimit-name scan-few -j DROP\nCOMMIT\n"), "uses a table of ours"),
    (("COMMIT\n", '-A ufw-after-input -m comment --comment "open -j DROP\nCOMMIT\n'), "cannot be read"),
    (("COMMIT\n", '-A ufw-after-input -j LOG --log-prefix "[SCAN] "\nCOMMIT\n'), "that is not ours"),
])
def test_a_file_that_was_built_in_another_way_is_refused(tmp_path, change, word):
    assert change[0] in AFTER
    text = AFTER[:AFTER.rindex(change[0])] + change[1] + AFTER[AFTER.rindex(change[0]) + len(change[0]):]
    host = Pretended(tmp_path, after=text)
    before = state(host)
    code, said = go(host, "apply")
    assert code == 2 and word in said and state(host) == before


def test_rules_of_the_file_that_change_nothing_are_accepted(tmp_path):
    more = (":mine - [0:0]\n-A mine -p tcp --dport 8443 -j LOG\n-A ufw-after-input -p udp --dport 5353 -j ACCEPT\n-A ufw-after-input -j mine\n-A ufw-after-input -j DROP\n"
            "-A ufw-after-output -j ACCEPT\n-A FORWARD -i lo -j ACCEPT\n-A INPUT -p tcp -j mine\n")
    host = Pretended(tmp_path, after=AFTER.replace("COMMIT\n", more + "COMMIT\n"))
    before = state(host)
    code, said = go(host, "apply")
    assert code == 0, said
    assert go(host, "check")[0] == 0 and go(host, "remove")[0] == 0 and state(host) == before


@pytest.mark.parametrize("text,on", [("ENABLED=yes", True), ('ENABLED="yes"', True), ("ENABLED='YES' # since May", True), ("ENABLED=no\n  ENABLED=yes", True),
                                     ("ENABLED=yes\nENABLED=no", False), ("#ENABLED=yes", False), ('ENABLED="yes', False), ("ENABLED=", False), ("", False)])
def test_the_files_of_ufw_are_read_as_a_shell_reads_them(host, text, on):
    (host.root/program.CONFIG).write_text(f"# a comment\n{text}\nLOGLEVEL=low\n")
    (host.root/program.POLICIES).write_text("IPV6=yes\nDEFAULT_INPUT_POLICY='DROP'  # not ACCEPT\n")
    code, said = go(host, "check")
    assert code == (0 if on else 2) and ("not switched on" in said) != on


def test_a_file_that_others_can_change_and_ufw_switched_off_are_refused(host):
    path = host.root/program.FILE
    path.chmod(0o664)
    assert go(host, "apply")[0] == 2
    path.chmod(0o640)
    (host.root/program.CONFIG).write_text("ENABLED=no\n")
    assert "not switched on" in go(host, "apply")[1]
    (host.root/program.CONFIG).write_text("ENABLED=yes\n")
    for waiting in ('DEFAULT_INPUT_POLICY="ACCEPT"', 'DEFAULT_INPUT_POLICY="REJECT"', ""):       # It comes with the next start.
        (host.root/program.POLICIES).write_text(waiting + "\n")
        assert "not dropped by default" in go(host, "apply")[1]
    text = path.read_text()
    path.unlink()
    (host.root/"elsewhere").write_text(text)
    path.symlink_to(host.root/"elsewhere")
    assert go(host, "apply")[0] == 2


def test_what_somebody_else_changes_meanwhile_stays(host):
    def change(words):
        if words[3:5] == ("-I", program.CHAIN):
            host.lines.append(["-A", "ufw-user-input", "-s", "192.0.2.9", "-j", "ACCEPT"])
    host.before = change
    code, said = go(host, "apply")
    assert code == 1 and "somebody else has changed the firewall" in said
    assert (host.root/program.FILE).read_text() == AFTER and program.LABEL not in str(host.lines) and "192.0.2.9" in str(host.lines)


def test_a_file_that_an_editor_saves_meanwhile_is_not_lost(host):
    path = host.root/program.FILE

    def save(words):
        if words[0] == "iptables-restore":
            path.write_text(AFTER.replace("COMMIT\n", "# my own line\nCOMMIT\n"))
    host.before = save
    code, said = go(host, "apply")
    assert code == 1 and "has changed /etc/ufw/after.rules meanwhile" in said
    assert "# my own line" in path.read_text() and program.LABEL not in path.read_text() + str(host.lines)


def test_only_the_rule_of_this_program_is_taken_out(host):
    """Somebody else's rule can carry the same label, or come first in the chain while we work."""
    own = ["-A", program.CHAIN, "-p", "tcp", "-m", "tcp", "--tcp-flags", "FIN,SYN,RST,ACK", "SYN", "-m", "limit", "--limit", "3/min", "-j", "LOG", "--log-prefix", program.LABEL]
    host.lines.insert(16, own)
    for mode in ("check", "apply", "remove"):
        code, said = go(host, mode)
        assert code == 2 and "that is not ours" in said and own in host.lines
    host.lines.remove(own)
    go(host, "apply")
    theirs = ["-A", program.CHAIN, "-s", "192.0.2.9", "-j", "DROP"]

    def insert(words):
        if words[3:4] == ("-D",) and theirs not in host.lines:
            host.lines.insert(next(place for place, line in enumerate(host.lines) if line[:2] == ["-A", program.CHAIN]), theirs)
    host.before = insert
    assert go(host, "remove")[0] == 0 and theirs in host.lines and program.LABEL not in str(host.lines)


def test_no_line_end_of_the_file_is_changed(tmp_path):
    """A carriage return ends no line for iptables-restore. Turned into one it would make a rule of the end of this comment."""
    text = AFTER.replace("# don't log noisy broadcast\n", "# not wanted any more: \r-A ufw-after-input -p tcp --dport 8443 -j ACCEPT\n")
    host = Pretended(tmp_path, after=text)
    assert go(host, "apply")[0] == 0 and b"any more: \r-A" in (host.root/program.FILE).read_bytes()
    assert go(host, "remove")[0] == 0 and state(host)[0] == text


def test_a_full_disk(host, monkeypatch):
    real = os.fsync

    def full(handle):
        raise OSError(28, "No space left on device")
    before = state(host)
    monkeypatch.setattr(os, "fsync", full)
    code, said = go(host, "apply")
    assert code == 1 and state(host) == before and not list((host.root/program.COPIES).iterdir()), said     # No half copy either.
    monkeypatch.setattr(os, "fsync", real)
    go(host, "apply")
    monkeypatch.setattr(os, "fsync", full)
    code, said = go(host, "remove")
    assert code == 3 and "brings it back at the next start" in said and program.LABEL not in str(host.lines) and not host.beside().exists()
    monkeypatch.setattr(os, "fsync", real)
    assert go(host, "check")[0] == 3 and go(host, "remove")[0] == 0 and state(host) == before


def test_a_firewall_that_changes_later_is_noticed(host):
    go(host, "apply")
    host.lines[0] = ["-P", "INPUT", "ACCEPT"]
    code, said = go(host, "check")
    assert code == 3 and "should not be there" in said and "\"remove\"" in said
    assert go(host, "remove")[0] == 0


def test_ufw_that_was_switched_off_brings_the_rule_back(host):
    go(host, "apply")
    (host.root/program.CONFIG).write_text("ENABLED=no\n")
    host.lines = [line for line in host.lines if "ufw" not in str(line)]
    code, said = go(host, "check")
    assert code == 3 and "UFW is switched off. The rule comes back with it" in said and "completes" not in said


def test_half_of_it_at_a_wrong_place_is_not_called_completable(host):
    go(host, "apply")
    (host.root/program.FILE).write_text(AFTER)
    place = next(place for place, line in enumerate(host.lines) if program.LABEL in line)
    host.lines.insert(place, ["-A", program.CHAIN, "-p", "udp", "-j", "DROP"])
    code, said = go(host, "check")
    assert code == 3 and "completes" not in said and "Run \"remove\" and then" in said and go(host, "apply")[0] == 2
    assert go(host, "remove")[0] == 0 and go(host, "check")[0] == 0


def test_a_kernel_that_does_not_have_what_the_rule_needs(host):
    """Then UFW would refuse the whole file at its next start, and reload would leave it switched off."""
    go(host, "apply")

    def missing(words):
        if words[0] == "iptables-restore" or "hashlimit" in words:
            raise program.Failed("missing kernel module?")
    host.before = missing
    code, said = go(host, "check")
    assert code == 3 and "after.rules would not be loaded: missing kernel module?" in said and "take the rule out" in said
    host.lines = [line for line in host.lines if program.LABEL not in line]     # So it is after such a start.
    code, said = go(host, "check")
    assert code == 3 and "missing kernel module?" in said and "completes" not in said
    assert go(host, "remove")[0] == 0
    before = state(host)
    assert go(host, "check")[0] == 2 and go(host, "apply")[0] == 1 and state(host) == before


def test_a_comment_in_another_encoding_is_no_obstacle(tmp_path):
    host = program.Host(tmp_path)
    assert host.run("/bin/sh", "-c", "printf '%b' '-A mine -m comment --comment \"caf\\0351\" -j DROP'") == '-A mine -m comment --comment "caf\\xe9" -j DROP'


def test_the_reason_of_a_command_is_not_its_hint(tmp_path):
    text = "echo 'Warning: Extension hashlimit revision 0 not supported, missing kernel module?' >&2; echo 'Try `iptables -h` for more information.' >&2; exit 2"
    with pytest.raises(program.Failed, match="missing kernel module.$"):
        program.Host(tmp_path).run("/bin/sh", "-c", text)


@pytest.mark.parametrize("how,word", [("gone", "No such file"), ("not text", "decode"), ("open to all", "only root can change"), ("ours changed", "changed by hand")])
def test_the_running_rule_can_go_whatever_the_file_is_like(host, how, word):
    before = state(host)
    go(host, "apply")
    path = host.root/program.FILE
    text = path.read_text()
    if how == "gone":
        path.unlink()
    elif how == "not text":
        path.write_bytes(text.encode().replace(b"# don't log noisy broadcast", b"# caf\xe9"))
    elif how == "open to all":
        path.chmod(0o666)
    else:
        path.write_text(text.replace("--limit 2/min", "--limit 4/min"))
    code, said = go(host, "check")
    assert code == 3 and word in said and "takes it out all the same" in said
    code, said = go(host, "remove")
    assert code == 3 and word in said and "the firewall has it no more" in said and program.LABEL not in str(host.lines)
    assert go(host, "remove")[0] in (1, 2)      # Now only the file is left, and that is for a person.
    path.unlink(missing_ok=True)
    path.write_text(text)
    path.chmod(0o640)
    assert go(host, "remove")[0] == 0 and state(host) == before


def test_what_a_cut_off_run_has_left_is_named_and_taken_away(host):
    host.lines.insert(3, ["-N", program.TRIAL])
    host.beside().write_text("half")
    code, said = go(host, "check")
    assert code == 3 and program.TRIAL in said and "after.rules.scan-new" in said
    assert go(host, "remove")[0] == 0 and program.TRIAL not in str(host.lines) and not host.beside().exists()
    assert go(host, "check")[0] == 0


def test_a_table_that_somebody_else_uses_is_refused(host, monkeypatch):
    monkeypatch.setattr(program.time, "sleep", lambda seconds: None)
    real = host.tables

    def tables():       # A rule of another table of iptables has it. The listing does not show that.
        real()
        (host.root/program.TABLES/"scan-port").touch()
    host.tables = tables
    before = state(host)
    assert go(host, "apply")[0] == 2 and "another rule uses the table scan-port" in go(host, "check")[1] and state(host) == before
    host.lines[3:3] = [["-N", program.TRIAL]]       # Now it could also be what a cut off run has left. That turns out later.
    code, said = go(host, "apply")
    assert code == 1 and "another rule uses the table scan-port" in said and state(host) == before


def test_chains_that_iptables_cannot_show_are_refused(host):
    real = host.answer
    host.answer = lambda words, given: real(words, given) + ("\n# Table `filter' contains incompatible base-chains, use 'nft' tool to list them." if "-S" in words else "")
    code, said = go(host, "apply")
    assert code == 2 and "incompatible base-chains" in said
    host.answer = real
    before = state(host)
    go(host, "apply")
    host.answer = lambda words, given: real(words, given) + ("\n# Table `filter' contains incompatible base-chains, use 'nft' tool to list them." if "-S" in words else "")
    code, said = go(host, "check")
    assert code == 3 and "takes it out all the same" in said and go(host, "remove")[0] == 0 and state(host) == before


def test_words_about_what_is_left(host):
    """The half that was there can go while we work, and a removal can fail after its last step."""
    go(host, "apply")
    (host.root/program.FILE).write_text(AFTER)

    def load(words):        # UFW is started, which asks for no lock, and our insertion is not in its file yet.
        if words[0] == "iptables-restore" and any(program.TRIAL in line for line in host.done[-1]):
            host.lines = [line for line in host.lines if program.LABEL not in line]
    host.before = load
    code, said = go(host, "apply")
    assert code == 3 and "is gone, and not by this program" in said and program.MARK not in (host.root/program.FILE).read_text()
    host.before = lambda words: None
    go(host, "apply")

    def last(words):
        if program.LABEL not in str(host.lines) and program.MARK not in (host.root/program.FILE).read_text():
            host.before = lambda words: None
            raise program.Failed("made up")
    host.before = last
    code, said = go(host, "remove")
    assert code == 3 and said.endswith("Now the file has no such rule, and the firewall has it no more.")


def test_strange_listings_end_with_a_reason(tmp_path):
    rules = RULES.replace("-A f2b-sshd -j RETURN\n", '-A f2b-sshd -m comment --comment "one\ntwo" -j RETURN\n-A f2b-sshd -m comment --comment -j\n')
    host = Pretended(tmp_path, rules="")
    host.lines = [shlex.split(line) for line in RULES.splitlines()] + [["-A", "f2b-sshd", "-m", "comment", "--comment", "one\ntwo", "-j", "RETURN"], ["-A", "f2b-sshd", "-m", "comment", "--comment", "-j"]]
    assert "\ntwo" in rules and go(host, "apply")[0] == 0 and go(host, "remove")[0] == 0


def test_remove_leaves_later_changes_of_the_file_alone(host):
    go(host, "apply")
    path = host.root/program.FILE
    path.write_text(path.read_text().replace("COMMIT\n", "# my own line\nCOMMIT\n"))
    assert go(host, "remove")[0] == 0 and path.read_text() == AFTER.replace("COMMIT\n", "# my own line\nCOMMIT\n")


def test_a_rule_that_was_changed_or_moved_is_noticed(host):
    go(host, "apply")
    place = next(number for number, line in enumerate(host.lines) if program.LABEL in line)
    host.lines.insert(place, ["-A", program.CHAIN, "-p", "udp", "-j", "DROP"])
    assert go(host, "check")[0] == 3
    del host.lines[place]
    assert go(host, "check")[0] == 0
    host.lines[place] = [word.replace("2/min", "3/min") for word in host.lines[place]]
    code, said = go(host, "check")
    assert code == 2 and "that is not ours" in said and "3/min" in said     # The operator sees which rule is meant.
    path = host.root/program.FILE
    path.write_text(path.read_text().replace("--limit 2/min", "--limit 3/min"))
    assert "changed by hand" in go(host, "check")[1]


def test_a_rule_for_everything_but_first_packets_is_not_ours(host):
    go(host, "apply")
    place = next(number for number, line in enumerate(host.lines) if program.LABEL in line)
    host.lines[place].insert(host.lines[place].index("--tcp-flags"), "!")
    assert go(host, "check")[0] == 2


def test_other_ports_need_a_new_rule(host):
    go(host, "apply", *LEAVE_OUT)
    before = state(host)
    code, said = go(host, "apply", "--leave-out", "8080")
    assert code == 2 and "Run \"remove\" first" in said and state(host) == before
    assert go(host, "check", "--leave-out", "8080")[0] == 3 and go(host, "check", *LEAVE_OUT)[0] == 0
    code, said = go(host, "check")
    assert code == 0 and "It leaves out the ports 8080,9000:9100." in said
    host.lines = [line for line in host.lines if program.LABEL not in line]     # The half that is there says which ports.
    assert go(host, "apply")[0] == 0 and state(host) == before


@pytest.mark.parametrize("text", ["0", "65536", "80:79", "80:80", "a", "80,,81", " 80", "80 81", "-1", "1:2:3", "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16"])
def test_only_ports_that_multiport_takes(text):
    with pytest.raises(program.argparse.ArgumentTypeError):
        program.ports(text)
    assert program.ports("8080,9000:9100") == ("8080", "9000:9100") and program.ports("") == ()


def test_ufw_is_not_changed_while_somebody_else_does(host):
    import fcntl
    pid = os.fork()     # A lock of the same process would not count.
    if pid == 0:
        with open(host.root/program.LOCK, "w") as file:
            fcntl.lockf(file, fcntl.LOCK_EX)
            (host.root/"locked").touch()
            while not (host.root/"over").exists():
                pass
        os._exit(0)
    while not (host.root/"locked").exists():
        pass
    try:
        assert go(host, "apply")[0] == 2 and host.done == []
    finally:
        (host.root/"over").touch()
        os.waitpid(pid, 0)
    assert go(host, "apply")[0] == 0
