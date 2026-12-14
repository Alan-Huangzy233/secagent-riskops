"""A skipped, absent or duplicated acceptance result must fail the gate."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from xml.etree import ElementTree as XML

import pytest

spec = spec_from_file_location(
    "browser_acceptance",
    Path(__file__).parents[2] / "scripts" / "browser_acceptance.py",
)
browser = module_from_spec(spec)
spec.loader.exec_module(browser)


@pytest.mark.parametrize(
    "problem", ["skipped", "failure", "error", "missing", "duplicate", "wrong_module"]
)
def test_browser_acceptance_requires_actual_execution(tmp_path, problem):
    assert len(browser.LEGACY) == 12 and any(
        k == "test_console_ai_settings" for k in browser.LEGACY
    )
    assert len(set(browser.REQUIRED)) == 18
    for width in (1440, 390, 320):
        assert (
            "test_soc_browser",
            f"test_soc_browser_investigation[{width}]",
        ) in browser.REQUIRED
        assert (
            "test_team_browser",
            f"test_team_browser_collaboration[{width}]",
        ) in browser.REQUIRED
    root = XML.Element("testsuite")
    for module, test in browser.REQUIRED:
        case = XML.SubElement(
            root, "testcase", classname="backend.tests." + module, name=test
        )
    path = tmp_path / "report.xml"
    XML.ElementTree(root).write(path)
    browser.verify(path)
    if problem == "missing":
        root.remove(case)
    elif problem == "duplicate":
        root.append(case)
    elif problem == "wrong_module":
        case.set("classname", "other")
    else:
        XML.SubElement(case, problem)
    XML.ElementTree(root).write(path)
    with pytest.raises(ValueError):
        browser.verify(path)
