# Contributing to vulnhound

Thanks for your interest in improving vulnhound. Bug reports, new detection
rules, and reduced false positives are all welcome.

## Development setup

```bash
git clone https://github.com/bu-ra34/vulnhound
cd vulnhound
pip install -e ".[dev]"
```

## Before you open a pull request

```bash
ruff check src tests      # lint (must pass; this is what CI runs)
ruff format src tests     # keep formatting consistent
pytest                    # full test suite
```

CI runs `ruff check src tests` and `pytest` on Python 3.10–3.13. Please make
sure both pass locally first.

## Adding or changing a detection rule

The engine is data-driven: most rule work is editing
[`src/vulnhound/taint/specs.py`](src/vulnhound/taint/specs.py), which declares
sources (tainted inputs), sinks (dangerous calls), and sanitizers. No analysis
logic lives there — the taint engine is generic over the data.

Every rule change must come with fixtures, because they are also the honesty
check:

- A **true positive** goes in `tests/fixtures/vuln/` with a `# VH-EXPECT: <rule>`
  comment on the sink line.
- A **true negative** (the safe way to write the same thing) goes in
  `tests/fixtures/safe/`. Safe fixtures must produce **zero** findings.

`tests/test_eval.py::test_fixture_quality` enforces both: recall on the vuln
corpus and no false positives on the safe corpus. vulnhound's value is low
noise, so a new sink that fires on common safe code is worse than no sink at
all — add the safe fixture that proves it doesn't.

If you have a reference project or CVE, `benchmarks/` holds the real-world
evaluation harness and [`benchmarks/PERF_NOTES.md`](benchmarks/PERF_NOTES.md)
records past rounds.

## Reporting a vulnerability in a scanned project

vulnhound is a finder, not a disclosure channel. If vulnhound helped you find a
real vulnerability in someone else's software, report it responsibly to that
project's maintainers, not here.

## Reporting a vulnerability in vulnhound itself

See [SECURITY.md](SECURITY.md).
