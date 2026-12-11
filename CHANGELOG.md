# Changelog

## 2.0.0 — full version released free on GitHub (2026-12-11)

The full version, formerly sold separately, is now free and MIT-licensed in this repository.

### Earlier notes for 2.0.0
First release of Secret Map. Built on the Secret Map 1.0.4 engine (`engine/secret_map.py`, unchanged).

- Baseline: `--baseline` accepts the current findings; later scans show what is new, known and gone. The baseline
  keeps file, line, kind, setting name and - for long random values only - 6 characters of a value hash. No value.
- Allow list `.secretmap-allow` by path and kind. Entries that are too wide are refused, reported, and allow nothing.
- `--format html`: one self-contained page with where and what kind; no value, no scripts, no network.
- Only new findings decide the exit code.
- pre-commit hook: lines to paste in the README; nothing is installed.
- `examples/make_sample.py` builds a made-up project to try it on; its fake secrets are put together at run time.
- 31 tests.
