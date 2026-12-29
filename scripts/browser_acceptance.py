"""Prove that every required Chromium case ran exactly once, with no skips."""

from __future__ import annotations

import argparse
from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree

# Keep an explicit list: discovery by substring could silently omit settings or
# make deletion of a mandatory case appear to pass.
LEGACY = {
    "test_console_ai_settings": "test_optional_browser_settings_discovery_save_rotate_and_reload",
    "test_console_theme": "test_optional_real_browser_workspace_navigation_and_reflow",
    "test_http_search_browser": "test_optional_real_browser_http_search",
    "test_ip_search_browser": "test_optional_real_browser_ip_search_and_network_pivots",
    "test_joint_ai_history_dashboard": "test_optional_real_browser_offline_history",
    "test_joint_ai_live_dashboard": "test_optional_real_browser_api_confirmation_and_paused_history",
    "test_joint_ai_recorded_dashboard": "test_optional_real_browser_recorded_history_and_boundaries",
    "test_joint_dashboard": "test_optional_real_browser_joint_workspace",
    "test_joint_preview_dashboard": "test_optional_real_browser_joint_preview",
    "test_network_dashboard": "test_optional_real_browser_network_workspace",
    "test_network_search_browser": "test_optional_real_browser_network_search",
    "test_traffic_dashboard": "test_optional_real_browser_traffic_map",
}
REQUIRED = [
    *LEGACY.items(),
    *(
        ("test_soc_browser", f"test_soc_browser_investigation[{width}]")
        for width in (1440, 390, 320)
    ),
    *(
        ("test_team_browser", f"test_team_browser_collaboration[{width}]")
        for width in (1440, 390, 320)
    ),
]
ADDITIONAL = (
    [
        (
            "test_r2_soc_browser",
            f"test_investigation_continuation_clocks_and_export[{width}]",
        )
        for width in (1440, 390, 320)
    ]
    + [
        (
            "test_r2_shifts_browser",
            f"test_two_analysts_late_evidence_and_scope[{width}]",
        )
        for width in (1440, 390, 320)
    ]
    + [
        (
            "test_r2_weekly_browser",
            f"test_weekly_blocked_preview_investigation[{width}]",
        )
        for width in (1440, 390, 320)
    ]
    + [
        (
            "test_r2_briefs_browser",
            f"test_local_brief_links_files_and_downgrade[{width}]",
        )
        for width in (1440, 390, 320)
    ]
    + [
        ("test_r2_weekly_browser", "test_weekly_signed_archive_in_team"),
    ]
    + [
        ("test_r2_blind_browser", f"test_blind_signed_transfer_and_reveal[{width}]")
        for width in (1440, 390, 320)
    ]
    + [
        ("test_r2_reading_browser", f"test_paired_navigation_and_decisions[{width}]")
        for width in (1440, 390, 320)
    ]
    + [
        ("test_r2_reading_browser", "test_split_and_reauthorize_across_evidence_pages"),
        (
            "test_r2_reading_browser",
            "test_relocate_after_individual_decision_on_later_page",
        ),
    ]
)
PLANNING = [
    *(
        (
            "test_r3_planning_browser",
            f"test_personal_projection_page_boundary_and_revocation[{width}]",
        )
        for width in (1440, 390, 320)
    ),
    (
        "test_r3_planning_browser",
        "test_ungrouped_planning_filters_offline_and_clock_expiry",
    ),
    *(
        (
            "test_r3_exchange_browser",
            f"test_personal_deadline_exchange_is_only_a_comparison[{width}]",
        )
        for width in (1440, 390, 320)
    ),
    *(
        (
            "test_r3_assist_browser",
            f"test_assistance_is_read_only_and_expires_by_slot[{width}]",
        )
        for width in (1440, 390, 320)
    ),
]
LARGE = [
    ("test_large_cases_browser", f"test_both_ends_both_directions_and_a_review[{width}]")
    for width in (1440, 390, 320)
]
ALL_CASES = REQUIRED + ADDITIONAL + PLANNING + LARGE
VERSION = """
const library=process.env.RISKOPS_PLAYWRIGHT_MODULE;
const assert=require('node:assert/strict');
assert.equal(require(library+'/package.json').version,'1.56.1');
(async()=>{
 const browser=await require(library).chromium.launch({
     headless:true,executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE});
 try{assert.equal(browser.version(),'141.0.7390.37');console.log('Playwright 1.56.1, Chromium '+browser.version())}
 finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
"""


def verify(report, *, required=REQUIRED, standalone=False):
    """Also allow checking a full-suite report that contains the mandatory subset."""
    if not required or len(set(required)) != len(required):
        raise ValueError("empty or duplicate browser plan")
    root = ElementTree.parse(report)
    for suite in root.iter():
        if suite.tag not in ("testsuite", "testsuites"):
            continue
        if any(int(suite.get(k, "0")) != 0 for k in ("skipped", "errors", "failures")):
            raise ValueError("suite reports incomplete execution")
        if "tests" in suite.attrib and int(suite.get("tests")) != sum(
            1 for _ in suite.iter("testcase")
        ):
            raise ValueError("suite case count disagrees with report")
    seen = Counter()
    failures = []
    for test in root.iter("testcase"):
        cls, name = test.attrib["classname"], test.attrib["name"]
        pair = (cls.removeprefix("backend.tests."), name)
        seen[pair] += 1
        if any(child.tag in {"failure", "error", "skipped"} for child in test):
            failures.append(pair)
    missing = [pair for pair in required if seen[pair] != 1]
    extra = set(seen).difference(required) if standalone else set()
    if failures or missing or extra:
        raise ValueError(
            f"failed/skipped={failures}, missing/duplicated={missing}, "
            f"unexpected={sorted(extra)}"
        )
    print(
        f"Confirmed {len(LEGACY)} original and {len(required) - len(LEGACY)} additional browser cases."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if not args.check_only:
        if not os.environ.get("RISKOPS_PLAYWRIGHT_MODULE"):
            parser.error("Set RISKOPS_PLAYWRIGHT_MODULE to the pinned module first.")
        subprocess.run(["node", "-e", VERSION], check=True, timeout=60)
        ids = [f"backend/tests/{module}.py::{test}" for module, test in ALL_CASES]
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "--tb=short",
                "-rs",
                "--junitxml",
                str(args.junit),
                *ids,
            ]
        )
        if result.returncode:
            return result.returncode
    verify(args.junit, required=ALL_CASES, standalone=not args.check_only)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
