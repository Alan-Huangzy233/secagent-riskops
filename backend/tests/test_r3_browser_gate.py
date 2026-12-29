"""Require each new browser flow in addition to the previous 39 distinct cases."""

import ast
from pathlib import Path
from xml.etree import ElementTree as XML

import pytest

from scripts import browser_acceptance as gate


def test_all_new_browser_workflows_have_explicit_unique_entries():
    current = set()
    for src in Path(__file__).parent.glob("test_r3_*_browser.py"):
        for node in ast.parse(src.read_text()).body:
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("test_"):
                sizes = any(arg.arg == "width" for arg in node.args.args)
                for suffix in ("[1440]", "[390]", "[320]") if sizes else ("",):
                    current.add((src.stem, node.name + suffix))
    earlier = gate.REQUIRED + gate.ADDITIONAL
    assert len(earlier) == len(set(earlier)) == 39
    assert current == set(gate.PLANNING) and len(current) >= 7
    assert gate.ALL_CASES == earlier + gate.PLANNING + gate.LARGE
    assert len(gate.ALL_CASES) == len(set(gate.ALL_CASES))


@pytest.mark.parametrize(
    "damage", ["skip", "omit", "duplicate", "wrong_width", "legacy"]
)
def test_old_and_new_cases_are_mandatory(tmp_path, damage):
    path = tmp_path / "test.xml"
    entries = list(gate.ALL_CASES)
    page = XML.Element("testsuite")
    for module, name in entries:
        XML.SubElement(page, "testcase", classname="backend.tests." + module, name=name)
    XML.ElementTree(page).write(path)
    gate.verify(path, required=gate.ALL_CASES, standalone=True)
    if damage == "skip":
        XML.SubElement(page[-1], "skipped")
    elif damage == "omit":
        page.remove(page[-2])
    elif damage == "duplicate":
        page.append(page[-1])
    elif damage == "wrong_width":
        row = next(c for c in page if c.get("name").endswith("[320]"))
        row.set("name", row.get("name").removesuffix("[320]") + "[412]")
    else:
        page.remove(page[0])
    XML.ElementTree(page).write(path)
    with pytest.raises(ValueError):
        gate.verify(path, required=gate.ALL_CASES, standalone=True)


@pytest.mark.parametrize(
    ("target", "case"),
    [(module, name) for module, name in gate.PLANNING if name.endswith("]")],
)
def test_each_planned_width_must_match(tmp_path, target, case):
    assert case.endswith(("[320]", "[390]", "[1440]"))
    page = XML.Element("testsuite")
    for module, name in gate.ALL_CASES:
        if (module, name) == (target, case):
            name = case.rsplit("[", 1)[0] + "[412]"
            assert name != case
        XML.SubElement(page, "testcase", classname="backend.tests." + module, name=name)
    path = tmp_path / "wrong-width.xml"
    XML.ElementTree(page).write(path)
    with pytest.raises(ValueError):
        gate.verify(path, required=gate.ALL_CASES, standalone=True)
