"""Exercise publication, replay and diagnostic isolation using tiny fake loads."""

from copy import deepcopy
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import r3_capacity as cli

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    def rows(split):
        for key in cli.inputs.PROFILES:
            times = [0] * 12 if split == "development" else [1] * 17
            yield key + "-14", key + "-14-1", times, None

    monkeypatch.setattr(cli, "_study", rows)
    tmp_path.chmod(0o700)
    return tmp_path / "dev", tmp_path / "held"


def test_must_recompute_development_before_new_partition(fixture):
    d, h = fixture
    before = cli.study(d, "development")
    assert before["primary"]["met"] and before["jobs"] == 36
    assert cli.study(d, "development", verify=True) == before
    after = cli.study(h, "holdout", development=d)
    assert after["jobs"] == 51 and after["seal"] != before["seal"]
    assert cli.study(h, "holdout", development=d, verify=True) == after
    seal = json.loads((h / "seal.json").read_bytes())
    assert seal["development"] == before["seal"]
    assert seal["policies"] == 18
    assert all(
        p.stat().st_mode & 0o077 == 0 for p in [d, h, *d.iterdir(), *h.iterdir()]
    )
    with pytest.raises(FileExistsError):
        cli.study(d, "development")
    assert cli.study(d, "development", verify=True) == before


@pytest.mark.parametrize("where", ["series.json.gz", "report.json", "seal.json"])
def test_no_hidden_changes_before_the_second_split(fixture, where):
    d, h = fixture
    cli.study(d, "development")
    p = d / where
    body = json.loads(cli._read(p))
    if where == "series.json.gz":
        body["buffered-14-1"]["rosters"]["2+2"]["starts"][1] += 1
        data = gzip.compress(cli._wire(body))
    else:
        body["other"] = 1
        data = cli._wire(body)
    p.write_bytes(data)
    with pytest.raises(ValueError, match="record_changed"):
        cli.study(h, "holdout", development=d)
    assert not h.exists()


@pytest.mark.parametrize(
    "name,earlier", [("development", True), ("holdout", False), ("other", True)]
)
def test_enforce_partition_order(fixture, name, earlier):
    d, h = fixture
    with pytest.raises(ValueError, match="partition"):
        cli.study(h, name, development=d if earlier else None)
    assert not h.exists()


def test_changed_sources_or_unexpected_files_need_a_new_study(fixture, monkeypatch):
    dev, h = fixture
    cli.study(dev, "development")
    prior = cli._sources()
    with monkeypatch.context() as m:
        m.setattr(cli, "_sources", lambda: dict(prior, new="a" * 64))
        with pytest.raises(ValueError, match="changed"):
            cli.study(h, "holdout", development=dev)
    (dev / "extra").touch()
    with pytest.raises(ValueError, match="unexpected"):
        cli.study(h, "holdout", development=dev)
    assert not h.exists()


@pytest.mark.parametrize(
    "mode", ["symlink", "hardlink", "group", "parent", "directory", "oversized", "fifo"]
)
def test_material_must_be_single_private_files(tmp_path, monkeypatch, mode):
    tmp_path.chmod(0o700)
    a = tmp_path / "plain"
    a.write_bytes(b"a" * 90)
    a.chmod(0o600)
    target = a
    if mode == "symlink":
        target = tmp_path / "link"
        target.symlink_to(a)
    elif mode == "hardlink":
        (tmp_path / "second").hardlink_to(a)
    elif mode == "group":
        a.chmod(0o640)
    elif mode == "parent":
        tmp_path.chmod(0o750)
    elif mode == "directory":
        target = tmp_path / "dir"
        target.mkdir(mode=0o700)
    elif mode == "fifo":
        target = tmp_path / "pipe"
        os.mkfifo(target, 0o600)
    else:
        monkeypatch.setattr(cli, "LIMIT", 50)
    with pytest.raises(ValueError, match="capacity"):
        cli._read(target)


def test_uncompressed_limit_and_unknown_forecast_rejected_before_parsing(
    tmp_path, monkeypatch
):
    tmp_path.chmod(0o700)
    fake = tmp_path / "fake.json.gz"
    fake.write_bytes(gzip.compress(b"X" * 300))
    fake.chmod(0o600)
    with pytest.raises(ValueError, match="unrecognized_synthetic"):
        cli.backcheck(tmp_path / "results", fake)
    monkeypatch.setattr(cli, "LIMIT", 50)
    with pytest.raises(ValueError, match="capacity_file_changed"):
        cli.backcheck(tmp_path / "results", fake)
    assert not (tmp_path / "results").exists()


def test_rebuild_starts_on_relative_clock_and_require_existing_comparators(
    tmp_path, monkeypatch
):
    times = [10, 10, 43199, 86400, 230005]
    origin = 86400 * 10
    schedules = cli.model.schedules(times)
    case = dict(
        percent=5,
        first=origin,
        jobs=[["stream", str(i), t + origin] for i, t in enumerate(times)],
        plans={
            label: dict(
                starts=[t + origin for t in schedules[k].starts],
                reviewers=list(schedules[k].workers),
            )
            for k, label in (("fixed", "fixed"), ("flex", "flex"), ("1+1", "split"))
        },
    )
    obj = dict(individual={"test": dict(primary=case, expanded=case)}, combined=case)
    serialized = cli._wire(obj)
    monkeypatch.setattr(
        cli, "FORECASTS", {sha256(serialized).hexdigest(): "development"}
    )
    tmp_path.chmod(0o700)
    file = tmp_path / "test.json.gz"
    file.write_bytes(gzip.compress(serialized))
    file.chmod(0o600)
    output = tmp_path / "out"
    result = cli.backcheck(output, file)
    assert result["source"] == "v4" and result["primary"] is None
    assert result["jobs"] == 15 and cli.backcheck(output, file, verify=True) == result
    for key in ("fixed", "flex", "split"):
        copy = deepcopy(case)
        copy["plans"][key]["starts"][0] += 1
        with pytest.raises(ValueError, match="comparator"):
            cli._unchanged(schedules, copy)


def test_source_and_input_guards(monkeypatch, tmp_path):
    file = tmp_path / "manifest"
    file.write_text("{}")
    monkeypatch.setattr(cli.inputs, "PLAN", file)
    with pytest.raises(ValueError, match="manifest"):
        list(cli._study("development"))
    with pytest.raises(ValueError, match="staffing"):
        cli.demo("uniform", 7, 0, 1)


def test_no_external_imports_or_local_artifacts_in_demo(tmp_path):
    command = [
        sys.executable,
        "-ISB",
        str(ROOT / "scripts" / "r3_capacity.py"),
        "demo",
        "--daily",
        "3",
        "--profile",
        "buffered",
    ]

    def run(*extra):
        return subprocess.run(
            [*command, *extra],
            cwd=tmp_path,
            env={"HOME": str(tmp_path), "LANG": "C.UTF-8"},
            check=False,
            capture_output=True,
            timeout=20,
        )

    human = run()
    assert human.returncode == 0 and "合成到达" in human.stdout.decode()
    sample = run("--morning", "4", "--afternoon", "1", "--json")
    assert sample.returncode == 0
    value = json.loads(sample.stdout)
    assert value["selected"] == "4+1" and value["policies"]["flex"]["completed"] == 90
    assert run("--morning", "0").returncode != 0
    assert not list(tmp_path.iterdir())
