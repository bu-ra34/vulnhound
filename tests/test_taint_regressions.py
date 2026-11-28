"""Regression tests for the taint engine and index resolution.

Each test pins a behaviour that was measured as wrong on the pre-change tree.
"""

from __future__ import annotations

import textwrap

FLASK = "from flask import Flask, request, abort\napp = Flask(__name__)\n"


def run(tmp_path, files: dict[str, str], **kw):
    from vulnhound.index import build_index
    from vulnhound.taint.engine import analyze

    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body))
    return analyze(build_index(tmp_path, use_cache=False), **kw)


def rules(findings):
    return sorted(f.rule for f in findings)


# --------------------------------------------------------------- false negatives


def test_sqli_whole_query_from_request_is_flagged(tmp_path):
    """`execute(request.args["sql"])` is the plainest SQLi there is."""
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
import sqlite3
@app.route("/a")
def a():
    c = sqlite3.connect("x").cursor()
    c.execute(request.args["sql"])            # SINK
    c.executescript(request.args["script"])   # SINK
"""
        },
    )
    assert rules(fs) == ["sqli", "sqli"]
    assert all(f.confidence <= 0.5 for f in fs)


def test_sqli_parameterized_still_safe(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
import sqlite3
@app.route("/a")
def a():
    c = sqlite3.connect("x").cursor()
    c.execute("select * from t where n = ?", (request.args["n"],))
    c.execute("select * from t where n = %(n)s", {"n": request.args["n"]})
"""
        },
    )
    assert fs == []


def test_dunder_kwargs_dict_literal_keep_taint(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
import requests
@app.route("/a")
def a():
    open(**{"file": request.args["f"]})                 # SINK
    requests.get(**{"url": request.args["u"]})          # SINK
"""
        },
    )
    assert rules(fs) == ["path-traversal", "ssrf"]


def test_starred_literal_argument_reaches_project_function(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
def rd(p):
    return open(p)

@app.route("/a")
def a():
    rd(*[request.args["f"]])   # SINK
"""
        },
    )
    assert rules(fs) == ["path-traversal"]


def test_lambda_body_is_analyzed(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
@app.route("/a")
def a():
    f = lambda: open(request.args["f"])   # SINK
    return f()
"""
        },
    )
    assert rules(fs) == ["path-traversal"]


def test_str_replace_counts_as_a_built_query(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
import sqlite3
@app.route("/a")
def a():
    c = sqlite3.connect("x").cursor()
    c.execute("select * from t where n = 'X'".replace("X", request.args["n"]))
"""
        },
    )
    assert rules(fs) == ["sqli"]


def test_django_extra_keyword_arguments_are_sinks(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
@app.route("/a")
def a():
    qs = Model.objects.all()
    qs.extra(where=["n = '%s'" % request.args["n"]])
"""
        },
    )
    assert rules(fs) == ["sqli"]


def test_container_mutation_on_self_field_keeps_taint(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
class Svc:
    def __init__(self):
        self.items = []
    def add(self, v):
        self.items.append(v)
    def read(self):
        return open(self.items[0])

@app.route("/a")
def a():
    s = Svc()
    s.add(request.args["f"])
    return s.read()
"""
        },
    )
    assert rules(fs) == ["path-traversal"]


# --------------------------------------------------------------- false positives


def test_urlparse_hostname_stored_in_variable_is_a_guard(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
from urllib.parse import urlparse
import requests
ALLOWED = {"good.example"}
@app.route("/a")
def a():
    u = request.args["url"]
    host = urlparse(u).hostname
    if host not in ALLOWED:
        abort(400)
    return requests.get(u).text
"""
        },
    )
    assert fs == []


# --------------------------------------------------------------- identities / index


def test_two_sinks_on_one_line_produce_two_findings(tmp_path):
    fs = run(
        tmp_path,
        {
            "a.py": FLASK
            + """
import os, subprocess
@app.route("/a")
def a():
    os.system(request.args["a"]); subprocess.run(request.args["b"], shell=True)  # SINK SINK
"""
        },
    )
    assert len(fs) == 2
    assert len({f.id for f in fs}) == 2


def test_generic_base_class_is_recorded_and_resolved(tmp_path):
    from vulnhound.index import build_index

    (tmp_path / "m.py").write_text("class Base:\n    pass\nclass User(Base[int]):\n    pass\n")
    idx = build_index(tmp_path, use_cache=False)
    # The subscript used to be discarded with the whole base name, losing the hierarchy.
    assert idx._classes["m.User"] == ("m", ["Base"])


def test_generic_base_class_method_reaches_a_sink(tmp_path):
    fs = run(
        tmp_path,
        {
            "m.py": FLASK
            + """
class Repo:
    def go(self, c):
        return open(c)

class UserRepo(Repo[int]):
    pass

@app.route("/a")
def a():
    u = UserRepo()
    return u.go(request.args["f"])   # SINK
"""
        },
    )
    assert rules(fs) == ["path-traversal"]


def test_duplicate_module_names_do_not_drop_a_file(tmp_path):
    """`src/shop/views.py` and `shop/views.py` both claim `shop.views`."""
    body = """import os
from flask import Flask, request
app = Flask(__name__)
@app.route("/%s")
def %s():
    os.system(request.args["c"])   # SINK
"""
    fs = run(
        tmp_path,
        {
            "src/shop/views.py": body % ("a", "a"),
            "shop/views.py": body % ("b", "b"),
        },
    )
    assert sorted(f.sink.path for f in fs) == ["shop/views.py", "src/shop/views.py"]
