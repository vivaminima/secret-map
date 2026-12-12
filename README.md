# Secret Map

*Part of the [Vivaminima tools](https://github.com/vivaminima) for Claude Code users.*

<img src="https://raw.githubusercontent.com/vivaminima/vivaminima/main/img/run/secret-map.png" width="760" alt="secret-map: real output on a made-up sample">

**Install in Claude Code:** `/plugin install secret-map --marketplace vivaminima/vivaminima`

See where API keys and passwords sit in a folder. Scans show only what is new since your baseline, an allow list refuses to be too wide, and one HTML page says where and what kind - never the value.

**Now the full version, free and MIT-licensed.**

## New to this? Start here

**Who it is for.** You work in a project folder with Claude Code (or any agent, or by hand) and you want to know
where keys and passwords are sitting before you share the folder.

**The problem.** The first scan lists everything, including old findings you have looked at and decided to
live with. After that, every scan lists the same things again, and the one key that was pasted in *today* is
line 14 of 30. You stop reading. Secret Map remembers what you accepted and shows only what came after.

**Four steps in the Claude desktop app, Code tab.**

1. Download this repository (green **Code** button → **Download ZIP**) and unzip it. In the Code tab, choose the unzipped folder as the working folder.
2. Type the sentence below.
3. Claude asks to run a few `python` commands. Allow them. (Python 3.8 or newer must be installed; nothing else.)
4. Claude tells you what is new since the baseline, and where.

**Say this to Claude.**

> Run `examples/make_sample.py`, scan `examples/sample-site` with `engine/secret_map_pro.py`, save a baseline with `--baseline`, run `examples/make_sample.py --add`, scan again, and tell me what is new.

**What you get back.** The sample is a made-up web shop for "Acme Studio"; its secrets are fake strings glued
together when the script runs. This is what the last scan printed:

```
Secret Map Pro 2.0.0 (engine 1.0.4)
Scanned: sample-site - 7 files (0 skipped)
Baseline: .secretmap-baseline.json, 4 findings, saved 2026-11-13
New: 1   known: 4   gone since baseline: 0   allowed: 1

NEW
MEDIUM deploy/notes.md:7  secret-assignment: Secret-like value assigned to a secret-named variable [backup_token]  id 4e6bc2

Allow entries that were refused (1) - they allow nothing:
  line 3  **/*  - too wide: a pattern needs at least 3 letters or digits

Values are never shown or stored. A clean result does not prove the folder is free of secrets.
Treat this report as sensitive: it tells a reader where your secrets are.
```

Four findings were already in the baseline, one test file is on the allow list, and one line is new: someone
pasted a token into the deploy notes. The value itself appears nowhere. What Claude says about it is Claude's
own wording; the lines above are the tool's.

## What it does

- **Scan**: provider key patterns, secret-named settings, key and `.env` files; offline, values never shown.
- **Baseline**: accept the current findings; later scans show only what is new, what is known and what is gone.
- **Allow list** by path and kind, with too-wide patterns refused.
- **HTML report**: one file, where and what kind, no value.
- **pre-commit hook**: lines to paste, below.

## Commands

Run them from the unpacked folder (`python3` on macOS and Linux).

```
python engine/secret_map_pro.py FOLDER                    scan; with a baseline, list only what is new
python engine/secret_map_pro.py FOLDER --baseline         accept the current findings as the baseline
python engine/secret_map_pro.py FOLDER --all              also list what the baseline already knows
python engine/secret_map_pro.py FOLDER --format html      one HTML page, opened in the browser
python engine/secret_map_pro.py FOLDER --format json      the same as JSON
```

```
--baseline-file FILE   another place for the baseline (default: .secretmap-baseline.json in the folder)
--allow-file FILE      another allow list (default: .secretmap-allow in the folder)
--out FILE             write the report here; an existing file is not replaced unless --force
--no-open              with --format html: do not open the browser
--fail-on LEVEL        low | medium | high - the lowest severity of a NEW finding that gives exit code 1
--show-paths           show the full path of the scanned folder (default: its name only)
--max-size BYTES       skip larger files (default 2 MiB)
```

Exit codes: `0` nothing new at or above the level, `1` something new, `2` bad path, broken baseline, or
nothing was scanned. Only new findings decide the exit code - that is what makes it usable in a hook.

Without `--out`, HTML reports go to `~/.secret-map/reports/`, a new file each run.

## The baseline

`--baseline` writes `.secretmap-baseline.json` into the scanned folder. For each finding it keeps:

- the file and the line,
- the kind (rule id) and the setting's name, for example `db_password`,
- for **long random values only**, the first **6 characters** of a SHA-256 of the value.

It keeps no value, and for short or guessable values (a human-chosen password) it keeps no hash at all - a
hash of a guessable value can be reversed with a word list, so none is made.

On later scans a finding is **known** when file, kind, name and those 6 characters agree; the line may have
moved. A changed value in the same place is **new** (and the old one is counted as **gone**). A second copy
of a known secret in the same file is new.

Commit the baseline or keep it local - it is yours to decide. It lists where your secrets are, so treat it
like the report. To start over, delete the file and run `--baseline` again.

## The allow list

`.secretmap-allow` in the scanned folder, one entry per line:

```
# test data only
tests/fixtures/
docs/example.env
*.md secret-assignment        # an extension pattern must name the kind it is for
```

An entry is a path, a folder (ending in `/`) or a pattern with `*` and `?`, optionally followed by one or more
rule ids separated by commas. Findings it covers are counted as *allowed* and left out of the baseline.

**Entries that are too wide are refused, said out loud, and allow nothing:**

| Refused | Why |
|---|---|
| `*`, `**`, `**/*`, `*/*`, `*.*`, `a*` | fewer than 3 letters or digits in the pattern (2 are enough when a rule id is given, as in `*.md secret-assignment`) |
| `*.py`, `*.env` with no rule id | covers every folder; add the kind it is for |
| any pattern that covers more than 80% of the files in the folder (5 files or more) | it would switch the scan off |
| an entry with a rule id that does not exist | a typo would otherwise allow nothing silently - or everything |

The refusal is printed in every scan and listed in the HTML report, so a widened allow list cannot go unnoticed.

`.secretmapignore` and `secretmap:ignore` comments work too; those are applied by the scan engine.

## The HTML report

Cards (new, known, gone, allowed, files scanned), the new findings with severity, place, kind, setting name
and the 6-character id, the known ones (listed with `--all`), and the allow list with what was refused and why.
One file, no scripts, no links, nothing loaded from the network. No full path unless `--show-paths`.

The page holds no value. It does say where your secrets are - do not post it publicly.

## pre-commit hook (optional - lines to paste, nothing is installed)

This package does not install a hook and does not touch `.git`. If you want a commit to stop when something
new shows up, save this as `.git/hooks/pre-commit` in your repository and make it executable:

```
#!/bin/sh
# Stops the commit when Secret Map finds something that is not in the baseline.
python3 /full/path/to/secret-map/engine/secret_map_pro.py . --fail-on medium
status=$?
if [ "$status" -eq 1 ]; then
  echo "Commit stopped: new secret-like findings above. Remove them, or accept them with --baseline."
  exit 1
fi
exit 0
```

On Windows, Git runs hooks with its own `sh`; use `python` in place of `python3` if that is the name on your
PATH. The hook scans the working folder, not only the staged changes. Exit code `2` (for example a broken
baseline) lets the commit through on purpose: a scanner that cannot run should not lock you out of your own
repository - but look at its message.

## Limits

- It finds what it knows. A clean result does not prove a folder is free of
  secrets, and a baseline does not make the known ones safe.
- Short, guessable values have no id. Two different weak passwords under the same name in the same file look
  the same to the baseline; only their number is compared.
- 6 characters of a hash can collide. Two different long values in the same place with the same 6 characters
  would be taken for one - unlikely, not impossible.
- The allow list checks patterns, not intent. A narrow entry can still be the wrong one.
- The hook scans the folder as it is on disk, including files you did not stage.

## What we ran it on

Windows 11, Python 3.10.11: 31 tests (1 skipped inside the ZIP), including cp949 and ASCII console runs and the
sample run above. Run the tests with `python -m unittest discover -s tests`.

`engine/secret_map.py` is the scan engine (1.0.4); `engine/secret_map_pro.py` adds the baseline, allow list and reports. MIT licence, see LICENSE. Changes: CHANGELOG.md.

## More from Vivaminima

- **Token Audit Kit ($19)** — see how many tokens your CLAUDE.md and its @imports cost before your first prompt, and a step-by-step guide to split it. Free script: https://github.com/vivaminima/context-file-audit · Paid kit: https://vivastory4.gumroad.com
- **Pro - Everything ($49)**: all 16 Pro tools in one bundle, one payment: https://vivastory4.gumroad.com/l/pro-everything?utm_source=github-readme&utm_campaign=bundle
- Free tools: [skill-audit-kit](https://github.com/vivaminima/skill-audit-kit) · [secret-map](https://github.com/vivaminima/secret-map) · [inbox-ledger](https://github.com/vivaminima/inbox-ledger) · [release-gate](https://github.com/vivaminima/release-gate) · [release-diff](https://github.com/vivaminima/release-diff) · [skill-install-gate](https://github.com/vivaminima/skill-install-gate) · [console-safe](https://github.com/vivaminima/console-safe) · [checklist-stop](https://github.com/vivaminima/checklist-stop) · [handoff-check](https://github.com/vivaminima/handoff-check) · [llm-budget-router-lite](https://github.com/vivaminima/llm-budget-router-lite) · [go-no-go-verdict-skill](https://github.com/vivaminima/go-no-go-verdict-skill) · [ai-company-starter-kit](https://github.com/vivaminima/ai-company-starter-kit) · [beginner-readme-section](https://github.com/vivaminima/beginner-readme-section)

Vivaminima is not affiliated with, endorsed by or sponsored by Anthropic.
