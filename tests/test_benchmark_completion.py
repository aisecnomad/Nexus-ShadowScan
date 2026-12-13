"""Coverage must be observed in the raw runner output, independent of fact scores."""

from __future__ import annotations

import json

import pytest

from tools import benchmark_completion as gate

OLD = sorted(gate.PREVIOUSLY_INCOMPLETE)[0]
POPULATION = {OLD, "positive", "control"}


def _run(repo, code=0):
    return {
        "repo": repo,
        "tool": "shadowscan",
        "status": "ok",
        "commands": [{"ok": True, "exit_code": code, "timed_out": False}],
        "detail": {"incomplete": code == 3},
    }


def test_absence_of_new_regressions_does_not_establish_target(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(gate, "_population", lambda: POPULATION)
    runs = tmp_path / "runs.json"
    runs.write_text(json.dumps({"results": [_run(OLD, 3), _run("positive"), _run("control")]}))
    assert gate.main([str(runs)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] == 2 and report["target_met"] is False
    assert report["newly_incomplete"] == []
    assert gate.main([str(runs), "--require-target"]) == 1
    runs.write_text(json.dumps({"results": [_run(OLD), _run("positive"), _run("control", 3)]}))
    assert gate.main([str(runs)]) == 1
    runs.write_text(json.dumps({"results": [_run(repo) for repo in POPULATION]}))
    assert gate.main([str(runs), "--require-target"]) == 0


def test_subset_cannot_qualify_or_hide_missing_controls():
    runs = {"results": [_run("positive")]}
    result = gate.evaluate(runs, POPULATION, "positive")
    assert result["target_met"] is None and result["full_corpus"] is False
    for selection in ("", "positive,control", "positive,positive", "absent", " , "):
        with pytest.raises(ValueError):
            gate.evaluate(runs, POPULATION, selection)


@pytest.mark.parametrize(
    "update",
    [
        {"status": "failed"},
        {"tool": "other"},
        {"error": "failed"},
        {"detail": {}},
        {"detail": {"incomplete": 0}},
        {"detail": {"incomplete": True}},
        {"commands": []},
        {"commands": [{"ok": True, "exit_code": False, "timed_out": False}]},
        {"commands": [{"ok": True, "exit_code": 0, "timed_out": True}]},
    ],
)
def test_unusable_rows_fail_closed(update):
    row = _run("control")
    row.update(update)
    with pytest.raises((KeyError, ValueError)):
        gate.evaluate({"results": [row]}, POPULATION, "control")


def test_untrusted_or_duplicate_results(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "_population", lambda: POPULATION)
    runs = tmp_path / "runs.json"
    runs.write_text('{"results":[],"results":[]}')
    assert gate.main([str(runs)]) == 2
    runs.write_text(json.dumps({"results": [_run("positive"), _run("positive"), _run(OLD)]}))
    assert gate.main([str(runs)]) == 2
