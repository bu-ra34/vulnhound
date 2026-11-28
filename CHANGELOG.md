# Changelog

## 0.1.1 - 2026-11-28

New in this release:

- **XSS detection** now fires. The `xss` rule had sanitizers but no sinks, so it
  never reported. It now flags the unambiguous bypasses: `markupsafe.Markup` /
  `flask.Markup` / `jinja2.Markup`, Django `mark_safe` / `SafeString` /
  `SafeText`, and `HTMLResponse` (Starlette/FastAPI). Escaping the value first
  (`html.escape`, `markupsafe.escape`, Django `escape`, `bleach.clean`) clears
  the taint, so `mark_safe(escape(x))` is correctly not reported.
- **`vulnhound analyze --fail-on SEVERITY`**: exit non-zero only when a finding
  at or above SEVERITY remains, so CI stays green on low/medium noise while
  still failing on high/critical. Findings are still displayed.
- **`vulnhound analyze --baseline FILE`**: suppress findings whose id appears in
  FILE (create with `analyze --json --no-group > baseline.json`), to adopt
  vulnhound on a codebase with existing findings and fail only on new ones.
- `CONTRIBUTING.md`, plus README sections for a GitHub Action (SARIF upload to
  code scanning) and a pre-commit hook.

Also included (merged via #2):

Detection (false negatives closed, each pinned by a test):

- `cursor.execute(request.args["sql"])` is reported: a wholly attacker-supplied query string is
  SQL injection even when it was not built by formatting (reported at `medium` confidence).
- `**{"file": tainted}` / `**{"url": tainted}` keyword dicts keep their taint, and `*[a, b]`
  literals are spliced into the callee's positional parameters.
- Lambda bodies are analyzed; a directly invoked lambda binds its arguments first.
- `str.replace()` on a query string counts as building it (so `.replace("X", tainted)` reaches
  the sql-injection sink).
- `self.items.append(tainted)` records the taint on the field, so later `self.items[0]` reads it.
- Django `QuerySet.extra(where=/select=/tables=/order_by=)` keyword arguments are sinks
  (`params=` stays bound and is not flagged).
- Class bases with a generic subscript (`class Repo(Base[int])`) keep their base, and calls to
  inherited methods on a typed receiver resolve through the MRO.
- Two files that map to one module name (`src/pkg/x.py` and `pkg/x.py`) are both analyzed.

Identity and output:

- Finding ids include the column and use 12 hex chars; two sinks on one source line (or 4k+
  findings in one project) no longer collapse into one finding.
- SARIF `artifactLocation.uri` is percent-encoded, so paths with spaces, `#`, `?`, `%` or
  non-ASCII characters point at a real artifact.

Guards:

- `host = urlparse(u).hostname` followed by an allow-list check on `host` now also clears `u`
  (it was reported as SSRF).

CLI / store:

- `report --root <missing>` is a usage error instead of an empty report with exit 0.
- `report -o` reports an unwritable path as a usage error and creates missing parent directories.
- A corrupt `.vulnhound/last.json` is reported by `slice`/`report` (exit 2) instead of a traceback.
- `vulnhound analyze . | head` exits cleanly instead of dying with `BrokenPipeError` (exit 1).
- `prove --timeout` must be positive.

Evaluation:

- Recall is `0.00` (reported as `n/a`) when a fixture set has no labelled findings, instead of a
  free 1.00 pass; expectation scanning uses the analyzer's own file discovery, so labels inside
  `venv/`/`node_modules/` are no longer permanent false negatives.

## 0.1.0 - 2026-11-18

- Project skeleton: CLI (`version`, `estimate`), Claude Code plugin and skill, CI.
- `vulnhound prove <id> --poc FILE`: run a PoC in a sandbox (network off, resource-limited) and report PROVEN / SAFE / UNVERIFIED; `vulnhound.poc` helper (`proven`, `safe`, `canary_path`).
