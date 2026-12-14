"""Deterministic operator-view benchmark from labeled synthetic kernel messages.

Expected labels are deliberately independent of the production lookup tables.
Run with PYTHONPATH=backend python -m app.evaluation.network_protocols.
"""
from __future__ import annotations

from dataclasses import dataclass
import json

from app.telemetry.network_classify import CLASSIFIER_VERSION, classify_event
from app.telemetry.network_parse import SourceProfile, parse_ufw
from app.telemetry.network_protocol import event_to_dict


@dataclass(frozen=True)
class Case:
    family: int
    text: str
    transport: str
    hint: str | None = None


_CASES = (
    Case(4, "TCP SPT=41000 DPT=22 WINDOW=200 RES=0x00 SYN URGP=0", "TCP", "SSH"),
    Case(6, "TCP SPT=41100 DPT=443 WINDOW=200 RES=0x00 SYN ECE CWR URGP=0", "TCP", "HTTPS"),
    Case(4, "TCP SPT=45000 DPT=53 WINDOW=200 RES=0x00 SYN URGP=0", "TCP", "DNS"),
    Case(6, "TCP SPT=22 DPT=443 WINDOW=200 RES=0x00 SYN ACK URGP=0", "TCP"),
    Case(4, "TCP SPT=22 DPT=80 WINDOW=200 RES=0x00 SYN FIN URGP=0", "TCP"),
    Case(6, "TCP SPT=443 DPT=22 WINDOW=200 RES=0x00 RST URGP=0", "TCP"),
    Case(4, "TCP SPT=41200 DPT=80 WINDOW=200 RES=0x00 SYN URGP=0 MF", "TCP"),
    Case(4, "TCP SPT=41100 DPT=80 WINDOW=200 RES=0x00 SYN URGP=0 INCOMPLETE", "TCP"),
    Case(6, "TCP SPT=41100 DPT=80 WINDOW=200 RES=0x00 SYN URGP=0 OPT=8", "TCP"),
    Case(4, "TCP DPT=22 WINDOW=200 RES=0x00 SYN URGP=0", "TCP"),
    Case(4, "6 SPT=40000 DPT=22", "TCP"),
    Case(6, "tcp SPT=40000 DPT=22", "TCP"),
    Case(4, "UDP SPT=44000 DPT=53 LEN=40", "UDP", "DNS"),
    Case(6, "UDP SPT=40000 DPT=123 LEN=40", "UDP", "NTP"),
    Case(6, "UDP SPT=546 DPT=547 LEN=40", "UDP", "DHCPv6"),
    Case(4, "UDP SPT=546 DPT=547 LEN=40", "UDP"),
    Case(4, "UDP SPT=53 DPT=54001 LEN=40", "UDP"),
    Case(6, "17 SPT=123 DPT=22", "UDP"),
    Case(4, "17 SPT=55000 DPT=53", "UDP", "DNS"),
    Case(6, "udp SPT=33333 DPT=443", "UDP", "HTTPS over UDP"),
    Case(4, "UDP DPT=53", "UDP"),
    Case(6, "17 DPT=53", "UDP"),
    Case(4, "ICMP TYPE=8 CODE=0", "ICMP"),
    Case(4, "1", "ICMP"),
    Case(6, "ICMPv6 TYPE=128 CODE=0", "ICMPv6"),
    Case(6, "IPv6-ICMP TYPE=1 CODE=4", "ICMPv6"),
    Case(6, "58", "ICMPv6"),
    Case(4, "2", "IGMP"),
    Case(4, "4", "IPv4"),
    Case(6, "0", "HOPOPT"),
    Case(4, "41", "IPv6"),
    Case(6, "43", "IPv6-Route"),
    Case(6, "44", "IPv6-Frag"),
    Case(6, "59", "IPv6-NoNxt"),
    Case(6, "60", "IPv6-Opts"),
    Case(4, "47", "GRE"),
    Case(6, "GRE", "GRE"),
    Case(6, "50 SPI=0x00112233", "ESP"),
    Case(4, "IPSEC-AH", "AH"),
    Case(4, "33 SPT=40001 DPT=443", "DCCP"),
    Case(6, "132 SPT=40002 DPT=80", "SCTP"),
    Case(4, "136 SPT=40003 DPT=53", "UDPLite"),
    Case(4, "89", "OSPF"),
    Case(6, "103", "PIM"),
    Case(6, "112", "VRRP"),
    Case(4, "ICMPv6", "unknown"),
    Case(6, "1", "unknown"),
    Case(4, "58", "unknown"),
    Case(4, "0", "unknown"),
    Case(4, "006 SPT=44000 DPT=22", "unknown"),
    Case(6, "253 SPT=44000 DPT=443", "unknown"),
    Case(4, "256", "unknown"),
    Case(4, "PROTO_TCP", "unknown"),
    Case(4, "OTHER", "unknown"),
)


def _event(index: int, case: Case):
    src, dst = ("198.51.100.12", "192.0.2.1") if case.family == 4 else ("2001:db8::10", "2001:db8::20")
    return parse_ufw({
        "_TRANSPORT": "kernel", "_BOOT_ID": "2" * 32, "__CURSOR": f"synthetic-{index}",
        "__REALTIME_TIMESTAMP": str(1_767_225_600_000_000 + index), "__MONOTONIC_TIMESTAMP": str(1000 + index),
        "MESSAGE": f"[UFW BLOCK] IN=eth0 OUT= SRC={src} DST={dst} LEN=60 PROTO={case.text}",
    }, profile=SourceProfile(source_id="synthetic", ruleset_sha256="a" * 64, log_labels=("[UFW BLOCK]",)))


def evaluate():
    baseline_hits = recognized = hits = right_hints = wrong_hints = 0
    failures = []
    for index, case in enumerate(_CASES):
        event = _event(index, case)
        label = classify_event(event_to_dict(event))
        guess, hint = label["transport"], label["service_hint"]
        baseline_hits += int(event.protocol == case.transport)
        recognized += int(guess != "unknown")
        hits += int(guess == case.transport and guess != "unknown")
        right_hints += int(hint is not None and hint == case.hint)
        wrong_hints += int(hint is not None and hint != case.hint)
        if (guess, hint) != (case.transport, case.hint):
            failures.append(index)
    known = sum(case.transport != "unknown" for case in _CASES)
    return {
        "dataset": "synthetic-kernel-protocol-v1", "classifier": CLASSIFIER_VERSION,
        "total": len(_CASES), "known": known, "expected_hints": sum(case.hint is not None for case in _CASES),
        "baseline_recognized_correct": baseline_hits, "baseline_recall": baseline_hits / known,
        "recognized": recognized, "recognized_correct": hits,
        "precision": hits / recognized if recognized else None, "recall": hits / known,
        "correct_hints": right_hints, "incorrect_hints": wrong_hints, "failure_indices": failures,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), sort_keys=True, indent=2))
