"""The standalone Chromium run and its matching cases in full JUnit must agree."""

from __future__ import annotations

import ast
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from scripts import browser_acceptance as gate


def test_gate_includes_each_browser_entrypoint_and_all_three_widths():
    expected = gate.REQUIRED + gate.ADDITIONAL
    assert len(expected) == len(set(expected)) and len(gate.REQUIRED) == 18
    discovered = set()
    for file in Path(__file__).parent.glob("test_r2_*_browser.py"):
        for node in ast.parse(file.read_text()).body:
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("test_"):
                widths = any(p.arg == "width" for p in node.args.args)
                for suffix in ("[1440]", "[390]", "[320]") if widths else ("",):
                    discovered.add((file.stem, node.name + suffix))
    assert len(discovered) >= 18
    assert discovered == set(gate.ADDITIONAL)


@pytest.mark.parametrize(
    "problem",
    [
        "excess",
        "suite_failure",
        "suite_skip",
        "count",
        "duplicate_plan",
        "duplicate_actual",
    ],
)
def test_gate_rejects_partial_or_contradictory_browser_results(tmp_path, problem):
    path = tmp_path / "result.xml"
    tests = list(gate.REQUIRED + gate.ADDITIONAL)
    row = ET.Element(
        "testsuite", tests=str(len(tests)), skipped="0", failures="0", errors="0"
    )
    for name, entry in tests:
        ET.SubElement(row, "testcase", classname="backend.tests." + name, name=entry)
    ET.ElementTree(row).write(path)
    gate.verify(path, required=tests, standalone=True)
    if problem == "excess":
        ET.SubElement(
            row,
            "testcase",
            classname="backend.tests.test_example",
            name="test_unrelated",
        )
        row.set("tests", str(len(tests) + 1))
        ET.ElementTree(row).write(path)
        gate.verify(path, required=tests)
    elif problem == "duplicate_plan":
        tests.append(tests[-1])
    elif problem == "duplicate_actual":
        row.append(row[-1])
        row.set("tests", str(len(tests) + 1))
    elif problem == "suite_failure":
        row.set("failures", "1")
    elif problem == "suite_skip":
        row.set("skipped", "1")
    else:
        row.set("tests", str(len(tests) - 1))
    ET.ElementTree(row).write(path)
    with pytest.raises(ValueError):
        gate.verify(path, required=tests, standalone=True)
