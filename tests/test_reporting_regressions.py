"""Regression tests for the CLI, store, report, prove, evaluate and poc helpers.

Each test pins a behaviour that was measured as wrong on the pre-change tree.
"""

from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace

import pytest

from vulnhound import report, store
from vulnhound.models import Finding, Location, Severity, Step

# --------------------------------------------------------------- report / store / CLI


def test_finding_ids_differ_by_column():
    loc = Location("app.py", 10, 4)
    same = report.finding_id("sqli", loc, loc)
    assert same != report.finding_id("sqli", Location("app.py", 10, 30), loc)


def _finding(path="app.py", line=3, rule="cmdi", col=4):
    loc = Location(path, line, col)
    return Finding(
        id=report.finding_id(rule, loc, loc),
        rule=rule,
        cwe="CWE-78",
        severity=Severity.CRITICAL,
        confidence=0.9,
        message="request.args → os.system (OS command injection)",
        source=loc,
        sink=loc,
        function="app.a",
        path=[Step(loc, "os.system(c)", "sink: os.system(...)")],
    )


def test_sarif_artifact_uri_is_percent_encoded():
    doc = json.loads(report.to_sarif([_finding("dir name/üml#aut%.py")], {"version": "0"}))
    result = doc["runs"][0]["results"][0]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "dir%20name/%C3%BCml%23aut%25.py"


def test_report_rejects_a_missing_root(tmp_path, capsys):
    from vulnhound.cli import main

    assert main(["report", "--root", str(tmp_path / "nope"), "--format", "markdown"]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_report_output_error_is_a_usage_error(tmp_path, capsys):
    from vulnhound.cli import main

    assert main(["report", "--root", str(tmp_path), "-o", str(tmp_path)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_report_output_creates_missing_parents(tmp_path):
    from vulnhound.cli import main

    out = tmp_path / "sub" / "dir" / "report.json"
    assert main(["report", "--root", str(tmp_path), "--format", "json", "-o", str(out)]) == 0
    assert out.is_file()


def test_slice_reports_a_corrupt_store_without_a_traceback(tmp_path, capsys):
    from vulnhound.cli import main

    (tmp_path / ".vulnhound").mkdir()
    (tmp_path / ".vulnhound" / "last.json").write_text('{"findings": {"oops": 1}}')
    assert main(["slice", "VH-000000", "--root", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "could not read stored findings" in err


def test_store_rejects_a_malformed_document(tmp_path):
    (tmp_path / ".vulnhound").mkdir()
    (tmp_path / ".vulnhound" / "last.json").write_text('{"findings": [{"id": "x"}]}')
    with pytest.raises((ValueError, KeyError)):
        store.load_findings(tmp_path)


def test_piping_into_a_closed_pipe_exits_cleanly(tmp_path, monkeypatch):
    """`vulnhound analyze . | head -1` must not traceback (and must not look like EXIT_FINDINGS)."""
    (tmp_path / "a.py").write_text(
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/a')\ndef a():\n    os.system(request.args['c'])\n"
    )

    class _ClosedPipe:
        def write(self, _text):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            pass

        def isatty(self):
            return False

        def fileno(self):
            return os.open(os.devnull, os.O_WRONLY)

    from vulnhound.cli import main

    monkeypatch.setattr(sys, "stdout", _ClosedPipe())
    assert main(["analyze", str(tmp_path)]) == 0


def test_prove_timeout_must_be_positive(capsys):
    from vulnhound.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["prove", "VH-1", "--poc", "p.py", "--timeout", "0"])
    assert exc.value.code == 2


# --------------------------------------------------------------- prove / evaluate / poc


def test_proven_marker_on_stderr_is_not_reported_safe():
    from vulnhound.prove import _verdict

    res = SimpleNamespace(
        available=True,
        killed=False,
        timed_out=False,
        reason="",
        stdout="",
        stderr="VULNHOUND-PROVEN: read /etc/passwd\n",
        exit_code=0,
        backend="unshare",
        duration_s=0.1,
    )
    verdict, detail, code = _verdict(res)
    assert (verdict, detail, code) == ("PROVEN", "read /etc/passwd", 0)


def test_marker_inside_traceback_text_is_not_proven():
    from vulnhound.prove import _verdict

    res = SimpleNamespace(
        available=True,
        killed=False,
        timed_out=False,
        reason="",
        stdout="Traceback: ValueError: 'VULNHOUND-PROVEN: hi'\n",
        stderr="",
        exit_code=1,
        backend="unshare",
        duration_s=0.1,
    )
    assert _verdict(res)[0] == "UNVERIFIED"


def test_recall_is_zero_without_labelled_positives():
    from vulnhound.evaluate import EvalResult

    r = EvalResult()
    assert r.recall == 0.0
    assert r.precision == 1.0


def test_expectations_ignore_vendored_directories(tmp_path):
    from vulnhound.evaluate import load_expectations

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("x = 1  # VH-EXPECT: cmdi\n")
    (tmp_path / "venv" / "lib").mkdir(parents=True)
    (tmp_path / "venv" / "lib" / "b.py").write_text("y = 1  # VH-EXPECT: cmdi\n")
    assert load_expectations(tmp_path) == {("app/a.py", 1, "cmdi")}


def test_canary_path_outside_prove_is_a_clear_error(monkeypatch):
    from vulnhound.poc import canary_path

    monkeypatch.delenv("VULNHOUND_CANARY", raising=False)
    with pytest.raises(RuntimeError, match="only available under"):
        canary_path()
