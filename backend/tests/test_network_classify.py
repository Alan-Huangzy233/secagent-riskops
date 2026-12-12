"""Protocol labels are a read-only interpretation and never replace evidence."""
import json

import pytest

from app.evaluation.network_protocols import evaluate
from app.telemetry.network_classify import PROTOCOL_FILTERS, classify_event, classify_protocol, with_protocols
from app.telemetry.network_protocol import event_from_dict, event_to_dict
from test_network_detection import event


def test_labeled_kernel_regression_and_baseline():
    result = evaluate()
    assert (result["total"], result["known"], result["expected_hints"]) == (54, 45, 8)
    assert result["baseline_recognized_correct"] == 16
    assert result["recognized_correct"] == result["recognized"] == result["known"]
    assert result["precision"] == result["recall"] == 1
    assert result["incorrect_hints"] == 0 and result["correct_hints"] == result["expected_hints"]
    assert result["failure_indices"] == []


@pytest.mark.parametrize("token", [None, True, False, -1, 256, 255, 6.0, "１７", "00", "06", " 6",
                                    "6 ", "0x6", "İCMP", "６", "K", "IPIP", 254, "TCP\x00", "1"*5000])
def test_malformed_ambiguous_and_unrecognized_protocols_cannot_infer_services(token):
    result = classify_protocol(token, 22, ip_version=4, tcp_flags=["SYN"])
    assert result["transport"] == result["basis"] == "unknown"
    assert result["service_hint"] is None and result["hint_basis"] is None


def test_number_registry_and_filter_options_agree():
    assert len(PROTOCOL_FILTERS) == len(set(PROTOCOL_FILTERS)) == 22
    assert {classify_protocol(number)["transport"] for number in range(256)} == set(PROTOCOL_FILTERS)
    for number in range(256):
        assert classify_protocol(number) == classify_protocol(str(number))
    assert classify_protocol("ipv6-ICMP", ip_version=6)["basis"] == "observed"
    assert classify_protocol("58", ip_version=6)["basis"] == "number"
    assert classify_protocol("58", ip_version=4)["reason"] == "family_mismatch"
    assert classify_protocol("TCP", ip_version=True)["transport"] == "unknown"


@pytest.mark.parametrize("port", [0, -1, None, 22.0, "22", 65536, True])
def test_invalid_destination_port_is_not_a_service(port):
    result = classify_protocol("TCP", port, tcp_flags=["SYN"])
    assert result["transport"] == "TCP" and result["service_hint"] is None


@pytest.mark.parametrize("flags,signal", [
    (None, "unavailable"), ([], "empty"), (["SYN", "RST"], "conflicting"), (["ACK"], "other"),
    (["SYN", "ACK"], "syn_ack"), (["RST", "ACK"], "reset"), (["FIN", "ACK"], "finish"),
])
def test_absent_or_noninitial_tcp_flags_never_imply_a_service(flags, signal):
    result = classify_protocol("TCP", 443, tcp_flags=flags)
    assert result["tcp_signal"] == signal and result["service_hint"] is None


def test_historical_mapping_stays_verifiable_without_an_in_place_migration():
    original = event(1, protocol="17", dst_port=53)
    raw = event_to_dict(original)
    assert raw["protocol"] == "OTHER" and "unsupported_protocol" in raw["coverage"]
    source = {"items": [raw]}
    snapshot = json.dumps(source, sort_keys=True)
    result = with_protocols(source)
    assert result["protocols"][raw["event_id"]] == {
        "basis": "number", "transport": "UDP", "service_hint": "DNS",
        "hint_basis": "destination_port", "tcp_signal": None, "reason": None,
    }
    assert json.dumps(source, sort_keys=True) == snapshot
    assert event_from_dict(result["items"][0]) == original


def test_never_apply_service_labels_across_transport_or_uncertain_headers():
    assert classify_protocol("TCP", 123, tcp_flags=["SYN"])["service_hint"] is None
    assert classify_protocol("udp", 123)["service_hint"] == "NTP"
    for reason in ("fragmented_packet", "truncated_transport_header", "missing_transport_ports",
                   "ipv6_extension_headers", "tcp_flags_unavailable"):
        assert classify_protocol("TCP", 443, coverage=[reason], tcp_flags=["SYN"])["service_hint"] is None
    assert classify_event({"observed_protocol": "17", "dst_port": 53})["service_hint"] is None
    incomplete = classify_event(event_to_dict(event(1, src_port=None, dst_port=22)))
    assert incomplete["tcp_signal"] == "syn" and incomplete["service_hint"] is None
