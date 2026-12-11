#!/usr/bin/env python3
"""Create a small made-up project with made-up secrets, to try Secret Map Pro on.

  python examples/make_sample.py          writes examples/sample-site/  (a fake web shop for "Acme Studio")
  python examples/make_sample.py --add    adds one more fake secret to it, as if someone had just committed it

Every "secret" here is glued together from harmless pieces when you run this, so that this
package does not ship anything that looks like a key. Nothing in the sample is real.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SITE = HERE / "sample-site"
EQ = " = "


def fake(n):
    """A long random-looking string that opens nothing."""
    pieces = ["Hq7", "Vn2", "Kd9", "Rw4", "Mb6", "Tz3", "Yc8", "Lf5"]
    return "".join(pieces[(i + n) % len(pieces)] for i in range(8)) + "%02d" % n


def setting(name_parts, n):
    return "".join(name_parts) + EQ + '"' + fake(n) + '"\n'


def write(rel, text):
    path = SITE / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def build():
    write("README.md", "# Acme Studio web shop (sample)\n\nA made-up project for trying Secret Map Pro.\n")
    write("app/config.ini", "[database]\nhost = db.internal.example\n" + setting(["db_", "pass", "word"], 1)
          + "\n[payments]\n" + setting(["payment_", "api_", "key"], 2))
    write("app/.env", setting(["SESSION_", "SEC", "RET"], 3))
    write("deploy/notes.md", "# Deploy notes\n\nThe staging box is restarted every night.\n")
    write("tests/fixtures/fake.env", "# test data, not a real credential\n" + setting(["TEST_", "TOK", "EN"], 4))
    write(".secretmap-allow", "# Findings we have looked at and accept.\n"
                              "tests/fixtures/            # test data only\n"
                              "**/*                       # (this one is refused: far too wide)\n")
    print("Sample written to %s" % SITE.relative_to(HERE.parent).as_posix())


def add():
    if not SITE.is_dir():
        sys.exit("Run without --add first.")
    with open(SITE / "deploy" / "notes.md", "a", encoding="utf-8", newline="\n") as handle:
        handle.write("\nQuick fix for tonight (remove later):\n\n    " + setting(["backup_", "tok", "en"], 5))
    print("One more fake secret added to sample-site/deploy/notes.md")


if __name__ == "__main__":
    add() if "--add" in sys.argv[1:] else build()
