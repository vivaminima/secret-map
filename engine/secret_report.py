"""One self-contained HTML page for a Secret Map Pro run.

The page says where a finding is and what kind it is. It never holds a value: the data it is
built from has none (see secret_map_pro.slim). No external files, fonts, scripts or requests:
the page carries a Content-Security-Policy that forbids loading anything.
"""
from __future__ import annotations

from html import escape

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--sub:#5f6368;--line:#e3e3df;--ok:#1a7f37;--okbg:#e6f4ea;
--warn:#8a5a00;--warnbg:#fdf3d8;--bad:#c62828;--badbg:#fdecea;--muted:#5f6368;--mutedbg:#eeeeec;
--mono:ui-monospace,"Cascadia Mono",Consolas,Menlo,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--card:#1e1f22;--ink:#ececec;--sub:#a0a4ab;--line:#33353a;
--ok:#5cc87a;--okbg:#18301f;--warn:#e7b54a;--warnbg:#352b12;--bad:#ff7b72;--badbg:#3a1c1b;--muted:#a0a4ab;
--mutedbg:#2a2b2f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,"Segoe UI",Roboto,"Malgun Gothic",
"Apple SD Gothic Neo",sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 16px 60px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:34px 0 10px}
.sub{color:var(--sub);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--sub);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:28px;font-weight:650;margin-top:2px}
.chip{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;white-space:nowrap}
.high{color:var(--bad);background:var(--badbg)}.medium{color:var(--warn);background:var(--warnbg)}
.low{color:var(--muted);background:var(--mutedbg)}.ok{color:var(--ok);background:var(--okbg)}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--sub);font-weight:600}
tr:last-child td{border-bottom:0}
td.m,code{font-family:var(--mono);font-size:12.5px;overflow-wrap:anywhere}
td.r,th.r{text-align:right;font-variant-numeric:tabular-nums}
.note{background:var(--warnbg);color:var(--warn);border-radius:8px;padding:8px 12px;margin:10px 0;font-size:13.5px}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:6px 0;padding:6px 12px}
summary{cursor:pointer;font-size:13.5px}
footer{margin-top:40px;color:var(--sub);font-size:12px}
@media print{body{background:#fff}details{break-inside:avoid}}
"""


def chip(text, kind):
    return '<span class="chip %s">%s</span>' % (kind, escape(str(text)))


def table(head, rows, right=()):
    cells = "".join("<th%s>%s</th>" % (" class=r" if i in right else "", escape(h)) for i, h in enumerate(head))
    body = "".join("<tr>%s</tr>" % "".join('<td class="%s">%s</td>' % ("r" if i in right else "m" if i == 1 else "", c)
                                           for i, c in enumerate(row)) for row in rows)
    return "<div class=wrap><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>" % (cells, body)


def finding_rows(findings):
    rows = []
    for f in findings:
        where = "%s:%d" % (f["file"], f["line"]) if f["line"] else f["file"]
        what = escape(f["description"]) + (" <code>%s</code>" % escape(f["name"]) if f["name"] else "")
        if f["example_like"]:
            what += ' <span class=sub>looks like a documentation example</span>'
        rows.append([chip(f["severity"].upper(), f["severity"]), escape(where), "<code>%s</code>" % escape(f["rule"]), what,
                     "<code>%s</code>" % escape(f["vhash"]) if f["vhash"] else '<span class=sub>-</span>'])
    return rows


HEAD = ["Severity", "Where", "Kind", "What", "Id"]


def render(result, show_all=False):
    stats, b = result["stats"], result["baseline"]
    skipped = stats["skipped_binary"] + stats["skipped_large"] + stats["skipped_unreadable"] + stats["skipped_ignored"]
    cards = [("New", len(result["new"]), "since the baseline" if b else "no baseline yet"),
             ("Known", len(result["known"]), "already in the baseline"),
             ("Gone", result["gone"], "in the baseline, not found now"),
             ("Allowed", len(result["allowed"]), "covered by the allow list"),
             ("Files scanned", stats["files_scanned"], "%d skipped" % skipped)]
    card_html = "".join('<div class=card><div class=k>%s</div><div class=v>%d</div><div class=sub>%s</div></div>'
                        % (escape(k), v, escape(s)) for k, v, s in cards)
    notes = []
    if b is None:
        notes.append("There is no baseline yet, so every finding counts as new. Run again with <code>--baseline</code> "
                     "to accept the current state; after that this page shows only what appears later.")
    if result["refused"]:
        notes.append("%d allow entr%s refused for being too wide. They allow nothing - see section 3."
                     % (len(result["refused"]), "y was" if len(result["refused"]) == 1 else "ies were"))
    sections = ['<h2 id="new">1. New findings</h2>%s' % (
        table(HEAD, finding_rows(result["new"])) if result["new"] else
        "<p class=sub>%s</p>" % ("Nothing new since the baseline." if b else "No known secret pattern matched."))]
    if result["known"]:
        by_rule = {}
        for f in result["known"]:
            by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
        summary = ", ".join("%s %d" % (escape(r), n) for r, n in sorted(by_rule.items()))
        body = table(HEAD, finding_rows(result["known"])) if show_all else \
            "<p class=sub>Run with <code>--all</code> to list them here.</p>"
        sections.append('<h2 id="known">2. Known - in the baseline</h2><p class=sub>%d finding%s (%s). Baseline %s, '
                        'saved %s.</p>%s' % (len(result["known"]), "" if len(result["known"]) == 1 else "s", summary,
                                             escape(b["file"]), escape(b["created"]), body))
    else:
        sections.append('<h2 id="known">2. Known - in the baseline</h2><p class=sub>%s</p>'
                        % ("Nothing from the baseline is still here." if b else "No baseline yet."))
    allow_rows = [[chip("accepted", "ok"), escape(a["pattern"]), escape(", ".join(a["rules"]) if a["rules"] else "any kind"),
                   "%d finding%s" % (a["used"], "" if a["used"] == 1 else "s")] for a in result["allow"]]
    allow_rows += [[chip("REFUSED", "high"), escape(r["pattern"]), "-", escape(r["why"])] for r in result["refused"]]
    sections.append('<h2 id="allow">3. Allow list</h2>%s' % (
        table(["", "Pattern", "Kinds", "Effect"], allow_rows) if allow_rows else
        "<p class=sub>No <code>.secretmap-allow</code> file.</p>"))
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Secret map report</title><style>%s</style></head><body><main>
<h1>Secret map report</h1>
<div class=sub>%s &middot; scanned %s &middot; %s %s</div>
%s<div class=cards>%s</div>%s
<footer>Made offline by %s %s (engine %s). This page holds no secret value: it lists the file, the line and the
kind, and for long random values an id of %d characters taken from a hash. It still tells a reader where your
secrets are - do not post it publicly. A clean page does not prove the folder is free of secrets.</footer>
</main></body></html>
""" % (CSS, escape(result["generated"]), escape(result["scanned"]), escape(result["tool"]), escape(result["version"]),
       "".join("<div class=note>%s</div>" % n for n in notes), card_html, "".join(sections),
       escape(result["tool"]), escape(result["version"]), escape(result["engine_version"]), 6)
