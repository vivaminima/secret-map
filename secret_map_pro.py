#!/usr/bin/env python3
"""Secret Map Pro - a baseline, so that only what is new shows up; an allow list that refuses to
be too wide; and one HTML page that says where and what kind, never what.

  secret_map_pro.py FOLDER                      scan; with a baseline, show only what is new since it
  secret_map_pro.py FOLDER --baseline           accept the current findings as the baseline
  secret_map_pro.py FOLDER --all                also list what the baseline already knows
  secret_map_pro.py FOLDER --format html        one self-contained page (opens in the browser)

Built on the Secret Map engine (secret_map.py, next to this file): the same rules find the same
things. No value is ever stored or shown - not in the report, not in the baseline, not in a log.
A baseline keeps the file, the line, the kind and, for long random values only, the first 6
characters of a hash. Read-only for the scanned folder except for the baseline file you ask for.
Standard library only. No network.
"""
from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import os
import re
import sys
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import secret_map as core  # noqa: E402
import secret_report  # noqa: E402

VERSION = "2.0.0"
TOOL = "Secret Map Pro"
BASELINE_FILE = ".secretmap-baseline.json"
ALLOW_FILE = ".secretmap-allow"
HASH_CHARS = 6
RULE_IDS = sorted({r[0] for r in core.PROVIDER_RULES} | {"secret-assignment", "sensitive-file"})
WIDE_SHARE = 0.8                      # an allow pattern that covers more than this share of all files is refused
WIDE_MIN_FILES = 5


class ProError(Exception):
    pass


# --------------------------------------------------------------------------- findings without values

def slim(finding):
    """What Pro keeps of a finding: where, what kind, and at most 6 characters of a value hash."""
    mark = finding.get("fingerprint")
    return {"file": finding["file"], "line": finding["line"], "rule": finding["rule"], "severity": finding["severity"],
            "description": finding["description"], "name": finding.get("name"),
            "vhash": mark[:HASH_CHARS] if mark else None, "example_like": bool(finding.get("example_like"))}


def key_of(entry):
    return (entry["file"], entry["rule"], entry.get("name") or "", entry.get("vhash") or "")


def all_files(root):
    """Relative paths of every file the engine would look at (same folders skipped)."""
    out = []
    for base, dirs, names in os.walk(str(root), followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in core.SKIP_DIRS)
        for name in names:
            out.append((Path(base) / name).relative_to(root).as_posix())
    return out


# --------------------------------------------------------------------------- allow list

def too_wide(pattern, rules, files):
    """Why an allow entry is refused, or None. An allow list that covers everything is how a scanner
    gets switched off without anyone deciding to."""
    letters = re.sub(r"[^0-9A-Za-zÀ-￿]", "", pattern)
    if len(letters) < (2 if rules else 3):
        return "too wide: a pattern needs at least 3 letters or digits"
    if "/" not in pattern.strip("/") and pattern.startswith("*") and not rules:
        return "too wide: a pattern like *.ext covers every folder - add the rule id it is for"
    if len(files) >= WIDE_MIN_FILES:
        hits = sum(1 for f in files if path_matches(f, pattern))
        if hits > len(files) * WIDE_SHARE:
            return "too wide: it covers %d of the %d files in this folder" % (hits, len(files))
    return None


def path_matches(rel, pattern):
    pattern = pattern.replace("\\", "/")
    bare = pattern.rstrip("/")
    if rel == bare or rel.startswith(bare + "/"):
        return True
    return fnmatch.fnmatch(rel, pattern) or ("/" not in pattern and fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pattern))


def load_allow(path, files):
    """Read an allow file. Each line: PATTERN, or PATTERN RULE[,RULE]. Returns (accepted, refused)."""
    accepted, refused = [], []
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        return accepted, refused
    for number, raw in enumerate(lines, 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        pattern, rules = entry, None
        head, _, tail = entry.rpartition(" ")
        if head.strip() and all(r in RULE_IDS for r in tail.split(",") if r) and tail.strip(","):
            pattern, rules = head.strip(), [r for r in tail.split(",") if r]
        elif head.strip() and re.fullmatch(r"[a-z0-9,\-]+", tail) and "-" in tail and "/" not in tail and "." not in tail:
            refused.append({"line": number, "pattern": entry, "why": "unknown rule id %r (known: %s)"
                            % (tail, ", ".join(RULE_IDS))})
            continue
        why = too_wide(pattern, rules, files)
        if why:
            refused.append({"line": number, "pattern": entry, "why": why})
        else:
            accepted.append({"line": number, "pattern": pattern, "rules": rules, "used": 0})
    return accepted, refused


def allowed_by(entry, allow):
    for rule in allow:
        if path_matches(entry["file"], rule["pattern"]) and (rule["rules"] is None or entry["rule"] in rule["rules"]):
            return rule
    return None


# --------------------------------------------------------------------------- baseline

def load_baseline(path):
    """Entries of a baseline file, or None when there is none. A broken file is an error, not "no baseline"."""
    path = Path(path)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data["entries"]
        if not isinstance(entries, list) or not all(isinstance(e, dict) and "file" in e and "rule" in e for e in entries):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise ProError("%s cannot be read as a baseline; fix or delete it, then run --baseline again" % path.name)
    return {"entries": entries, "created": str(data.get("created", "?"))}


def save_baseline(path, findings):
    entries = [{"file": f["file"], "line": f["line"], "rule": f["rule"], "name": f["name"], "vhash": f["vhash"]}
               for f in findings]
    data = {"tool": TOOL, "version": VERSION, "created": datetime.date.today().isoformat(),
            "note": "No values are stored here: file, line, kind and at most %d characters of a value hash." % HASH_CHARS,
            "entries": entries}
    path = Path(path)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(str(temp), str(path))
    return len(entries)


def diff(current, baseline_entries):
    """Split the current findings into new and known, and count what is gone.

    Two findings are the same when file, kind, variable name and value hash agree - the line may
    move. When there are more of them now than in the baseline, the extra ones are new."""
    base = {}
    for e in baseline_entries:
        base.setdefault(key_of(e), []).append(e.get("line", 0))
    groups = {}
    for f in current:
        groups.setdefault(key_of(f), []).append(f)
    new, known = [], []
    for key, items in groups.items():
        lines = base.get(key, [])
        extra = max(0, len(items) - len(lines))
        items.sort(key=lambda f: f["line"])
        fresh = [f for f in items if f["line"] not in lines][-extra:] if extra else []
        while len(fresh) < extra:
            fresh.append([f for f in reversed(items) if f not in fresh][0])
        for f in items:
            (new if any(f is x for x in fresh) else known).append(f)
    gone = sum(max(0, len(lines) - len(groups.get(key, []))) for key, lines in base.items())
    order = lambda f: (f["file"], f["line"], f["rule"])
    return sorted(new, key=order), sorted(known, key=order), gone


# --------------------------------------------------------------------------- one run

def run(folder, baseline_file=None, allow_file=None, max_size=core.MAX_FILE_BYTES, show_paths=False):
    """Scan and sort the findings into new / known / allowed. Nothing is written."""
    root = Path(folder).resolve()
    report = core.scan(root, max_size, show_fingerprints=True)
    baseline_path = Path(baseline_file) if baseline_file else root / BASELINE_FILE
    allow_path = Path(allow_file) if allow_file else root / ALLOW_FILE
    own = {p.relative_to(root).as_posix() for p in (baseline_path, allow_path) if _inside(p, root)}
    findings = [slim(f) for f in report["findings"] if f["file"] not in own]
    files = [f for f in all_files(root) if f not in own]
    allow, refused = load_allow(allow_path, files) if allow_path.is_file() else ([], [])
    kept, allowed = [], []
    for f in findings:
        rule = allowed_by(f, allow)
        if rule:
            rule["used"] += 1
            allowed.append(f)
        else:
            kept.append(f)
    baseline = load_baseline(baseline_path)
    if baseline is None:
        new, known, gone = kept, [], 0
    else:
        new, known, gone = diff(kept, baseline["entries"])
    return {"tool": TOOL, "version": VERSION, "engine_version": core.VERSION,
            "generated": datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M"),
            "scanned": str(root) if show_paths else (root.name or "."), "stats": report["stats"],
            "baseline": None if baseline is None else {"file": baseline_path.name, "entries": len(baseline["entries"]),
                                                       "created": baseline["created"]},
            "new": new, "known": known, "gone": gone, "allowed": allowed, "allow": allow, "refused": refused,
            "current": kept, "baseline_path": baseline_path,
            "counts": {level: sum(1 for f in new if f["severity"] == level) for level in core.LEVELS}}


def _inside(path, root):
    try:
        Path(os.path.abspath(str(path))).relative_to(os.path.abspath(str(root)))
        return True
    except ValueError:
        return False


def as_json(result):
    clean = {k: v for k, v in result.items() if k not in ("baseline_path", "current")}
    return clean


def line_of(f):
    where = "%s:%d" % (f["file"], f["line"]) if f["line"] else f["file"]
    detail = f["description"] + (" [%s]" % f["name"] if f["name"] else "")
    return "%-6s %s  %s: %s%s%s" % (f["severity"].upper(), where, f["rule"], detail,
                                    "  id %s" % f["vhash"] if f["vhash"] else "",
                                    " - looks like a documentation example" if f["example_like"] else "")


def render_text(result, show_all=False):
    stats = result["stats"]
    skipped = stats["skipped_binary"] + stats["skipped_large"] + stats["skipped_unreadable"] + stats["skipped_ignored"]
    lines = ["%s %s (engine %s)" % (TOOL, VERSION, result["engine_version"]),
             "Scanned: %s - %d files (%d skipped)" % (result["scanned"], stats["files_scanned"], skipped)]
    b = result["baseline"]
    if b is None:
        lines.append("Baseline: none yet. Everything below counts as new. To accept the current state, run again "
                     "with --baseline.")
    else:
        lines.append("Baseline: %s, %d finding%s, saved %s" % (b["file"], b["entries"], "" if b["entries"] == 1 else "s",
                                                             b["created"]))
    lines += ["New: %d   known: %d   gone since baseline: %d   allowed: %d" % (
        len(result["new"]), len(result["known"]), result["gone"], len(result["allowed"])), ""]
    if result["new"]:
        lines.append("NEW")
        lines += [line_of(f) for f in result["new"]]
    else:
        lines.append("Nothing new." if b is not None else "No known secret pattern matched.")
    if show_all and result["known"]:
        lines += ["", "KNOWN (in the baseline)"] + [line_of(f) for f in result["known"]]
    if result["refused"]:
        lines += ["", "Allow entries that were refused (%d) - they allow nothing:" % len(result["refused"])]
        lines += ["  line %d  %s  - %s" % (r["line"], r["pattern"], r["why"]) for r in result["refused"]]
    if stats["files_scanned"] == 0:
        lines.append("WARNING: nothing was scanned. Check the path.")
    lines += ["", "Values are never shown or stored. A clean result does not prove the folder is free of secrets.",
              "Treat this report as sensitive: it tells a reader where your secrets are."]
    return "\n".join(lines)


# --------------------------------------------------------------------------- cli

def write_new(path, text, force=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w" if force else "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def write_unique(path, text):
    """A default report name never replaces an earlier report: -2, -3 ... are added."""
    path = Path(path)
    for n in range(1, 1000):
        candidate = path if n == 1 else path.with_name("%s-%d%s" % (path.stem, n, path.suffix))
        try:
            return write_new(candidate, text)
        except FileExistsError:
            continue
    raise FileExistsError(str(path))


def open_in_browser(path):
    try:
        return bool(webbrowser.open(Path(path).resolve().as_uri()))
    except Exception:                                   # no browser is not an error; the path is printed
        return False


def tilde(path):
    """A path under the home folder as ~/...: enough to find the file, without the user name in it."""
    try:
        return "~/" + Path(path).resolve().relative_to(Path.home().resolve()).as_posix()
    except ValueError:
        return Path(path).name


def default_report_path():
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path.home() / ".secret-map" / "reports" / ("secret-map-%s.html" % stamp)


def main(argv=None):
    core.safe_stdio()
    parser = argparse.ArgumentParser(prog="secret_map_pro",
                                     description="Secret scan with a baseline, an allow list and an HTML report.")
    parser.add_argument("folder")
    parser.add_argument("--baseline", action="store_true", help="accept the current findings as the baseline")
    parser.add_argument("--baseline-file", help="baseline file (default: %s in the folder)" % BASELINE_FILE)
    parser.add_argument("--allow-file", help="allow list (default: %s in the folder)" % ALLOW_FILE)
    parser.add_argument("--all", action="store_true", help="also list findings the baseline already knows")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    parser.add_argument("--out", help="write the report to this file")
    parser.add_argument("--force", action="store_true", help="allow --out to replace an existing file")
    parser.add_argument("--no-open", action="store_true", help="with --format html: do not open the browser")
    parser.add_argument("--fail-on", choices=core.LEVELS, default="medium",
                        help="lowest severity of a NEW finding that makes the exit code 1 (default: medium)")
    parser.add_argument("--max-size", type=int, default=core.MAX_FILE_BYTES, help="skip files larger than this many bytes")
    parser.add_argument("--show-paths", action="store_true", help="show the full path of the scanned folder")
    parser.add_argument("--version", action="version", version="%s %s" % (TOOL, VERSION))
    args = parser.parse_args(argv)

    def out(text, stream=None):
        try:
            print(text, file=stream or sys.stdout)
        except UnicodeEncodeError:
            (stream or sys.stdout).buffer.write((text + "\n").encode("utf-8", "replace"))

    try:
        result = run(args.folder, args.baseline_file, args.allow_file, args.max_size, args.show_paths)
        if result["stats"]["files_scanned"] == 0:
            out(render_text(result))
            return 2
        if args.baseline:
            count = save_baseline(result["baseline_path"], result["current"])
            out("Baseline saved: %s, %d finding%s (%d allowed ones left out). No values are in it."
                % (result["baseline_path"].name, count, "" if count == 1 else "s", len(result["allowed"])))
            for r in result["refused"]:
                out("Refused allow entry, line %d: %s - %s" % (r["line"], r["pattern"], r["why"]), sys.stderr)
            return 0
        if args.format == "html":
            page = secret_report.render(result, args.all)
            if args.out:
                try:
                    target = write_new(args.out, page, args.force)
                except FileExistsError:
                    raise ProError("%s already exists (use --force to replace it)" % Path(args.out).name)
            else:
                target = write_unique(default_report_path(), page)
            out(render_text(result, args.all))
            out("")
            out("Report: %s" % (target if args.show_paths else tilde(target) if not args.out else target.name))
            if not args.no_open:
                open_in_browser(target)
        else:
            rendered = json.dumps(as_json(result), ensure_ascii=False, indent=2) if args.format == "json" \
                else render_text(result, args.all)
            if args.out:
                try:
                    write_new(args.out, rendered + "\n", args.force)
                except FileExistsError:
                    raise ProError("%s already exists (use --force to replace it)" % Path(args.out).name)
            else:
                out(rendered)
    except ProError as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    threshold = core.LEVELS.index(args.fail_on)
    return 1 if any(core.LEVELS.index(f["severity"]) >= threshold for f in result["new"]) else 0


if __name__ == "__main__":
    sys.exit(main())
