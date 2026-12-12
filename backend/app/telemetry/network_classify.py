"""Operator projections of retained PROTO tokens, independent of hashed event fields.

Names/numbers follow the IANA protocol registry. A destination-port hint is
neither identification of an application nor evidence of a listening service.
Keep this module pure so lookups on bounded search pages require no I/O.
"""
from __future__ import annotations

from collections.abc import Mapping

CLASSIFIER_VERSION = "net-proto-v1"

_NUMBERS = {
    0: "HOPOPT", 1: "ICMP", 2: "IGMP", 4: "IPv4", 6: "TCP", 17: "UDP",
    33: "DCCP", 41: "IPv6", 43: "IPv6-Route", 44: "IPv6-Frag", 47: "GRE",
    50: "ESP", 51: "AH", 58: "ICMPv6", 59: "IPv6-NoNxt", 60: "IPv6-Opts",
    89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP", 136: "UDPLite",
}
_NAMES = {name.upper(): name for name in _NUMBERS.values()}
_NAMES.update({
    "ICMPV4": "ICMP", "ICMP6": "ICMPv6", "IPV6-ICMP": "ICMPv6",
    "IPSEC-ESP": "ESP", "IPSEC-AH": "AH", "OSPFIGP": "OSPF", "UDP-LITE": "UDPLite",
})
PROTOCOL_FILTERS = ("TCP", "UDP", "ICMP", "ICMPv6",
                    *sorted(set(_NUMBERS.values()) - {"TCP", "UDP", "ICMP", "ICMPv6"}), "unknown")
_FAMILY = {
    "ICMP": 4, "IGMP": 4, "ICMPv6": 6, "HOPOPT": 6, "IPv6-Route": 6,
    "IPv6-Frag": 6, "IPv6-NoNxt": 6, "IPv6-Opts": 6,
}
_SERVICES = {
    "TCP": {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
        110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 587: "SMTP submission",
        636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
        3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP alternate",
    },
    "UDP": {
        53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 161: "SNMP",
        162: "SNMP trap", 443: "HTTPS over UDP", 500: "IKE", 514: "Syslog",
        546: "DHCPv6", 547: "DHCPv6", 4500: "IPsec NAT-T", 5353: "mDNS",
    },
}
_UNCERTAIN = frozenset({"fragmented_packet", "truncated_transport_header", "missing_transport_ports",
                        "ipv6_extension_headers", "tcp_flags_unavailable"})


def _identify(protocol, ip_version):
    if type(protocol) is int:
        name, basis = _NUMBERS.get(protocol), "number"
    elif type(protocol) is str and 1 <= len(protocol) <= 16 and protocol.isascii():
        if protocol.isdecimal() and len(protocol) <= 3 and str(int(protocol)) == protocol:
            name, basis = _NUMBERS.get(int(protocol)), "number"
        else:
            name, basis = _NAMES.get(protocol.upper()), "observed"
    else:
        return "unknown", "unknown", "unsupported"
    if not name:
        return "unknown", "unknown", "unsupported"
    if ip_version is not None and (
        type(ip_version) is not int or ip_version not in (4, 6) or _FAMILY.get(name, ip_version) != ip_version
    ):
        return "unknown", "unknown", "family_mismatch"
    return name, basis, None


def _tcp_signal(flags):
    if not isinstance(flags, (list, tuple, set, frozenset)):
        return "unavailable"
    bits = set(flags)
    if len(bits & {"FIN", "RST", "SYN"}) > 1:
        return "conflicting"
    if "SYN" in bits:
        return "syn_ack" if "ACK" in bits else "syn"
    if "RST" in bits:
        return "reset"
    if "FIN" in bits:
        return "finish"
    if not bits:
        return "empty"
    return "other"


def classify_protocol(protocol, destination_port=None, *, ip_version=None, coverage=(), tcp_flags=None):
    """Classify only the observed IP header value. An absent TCP header cannot imply a request."""
    transport, basis, reason = _identify(protocol, ip_version)
    limitations = _UNCERTAIN.intersection(coverage)
    signal = None
    if transport == "TCP":
        # A missing port prevents service inference, but the exporter may
        # still have explicitly observed the complete TCP flags.
        signal = "unavailable" if limitations - {"missing_transport_ports"} else _tcp_signal(tcp_flags)
    hint = None
    if transport in _SERVICES:
        if limitations or type(destination_port) is not int or not 1 <= destination_port <= 65535:
            reason = "insufficient_header"
        elif transport == "TCP" and signal != "syn":
            reason = "no_initial_syn"
        elif transport == "UDP" and (
            (destination_port in (67, 68) and ip_version != 4)
            or (destination_port in (546, 547) and ip_version != 6)
        ):
            reason = "service_family_mismatch"
        else:
            hint = _SERVICES[transport].get(destination_port)
    return {"transport": transport, "basis": basis, "tcp_signal": signal,
            "service_hint": hint, "hint_basis": "destination_port" if hint else None,
            "reason": reason}


def classify_event(event: Mapping) -> dict:
    # Older exporters store noncanonical PROTO aliases under OTHER and may
    # omit the missing_transport_ports marker for them. Check the ports here.
    coverage = event.get("coverage", ())
    if event.get("src_port") is None:
        coverage = (*coverage, "missing_transport_ports")
    return classify_protocol(event.get("observed_protocol", event.get("protocol")), event.get("dst_port"),
                             ip_version=event.get("ip_family"), coverage=coverage, tcp_flags=event.get("tcp_flags"))


def with_protocols(page: dict) -> dict:
    """Keep the hash-checked event objects intact, including in historical evidence revisions."""
    return {**page, "classifier_version": CLASSIFIER_VERSION,
            "protocols": {event["event_id"]: classify_event(event) for event in page["items"]}}
