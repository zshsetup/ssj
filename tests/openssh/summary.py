"""Writes the summary of a run of tests/openssh/regress.sh as Markdown."""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

ORDER = ["pass", "fail", "unsupported", "timeout", "passed-on", "not-client", "skipped"]
NOT_SSJ = ("passed-on", "not-client", "skipped")
MEANING = {
    "pass": "passed with ssj as ssh",
    "fail": "failed, and ssj took every option it was given",
    "unsupported": "failed after ssj refused an option of ssh",
    "timeout": "did not end in time",
    "passed-on": "passed, with ssh run only with -s, which ssj passes to the real ssh",
    "not-client": "never ran ssh (about sshd, ssh-keygen, ssh-agent, ...)",
    "skipped": "skipped itself (no sudo, no PKCS#11 library, ...)",
}


def main() -> None:
    """Prints the counts, the share of the tests that ran ssh, and the tests of each kind."""
    with Path(sys.argv[1]).open() as results:
        rows = list(csv.DictReader(results, delimiter="\t"))
    tag = sys.argv[2]
    counts = Counter(row["result"] for row in rows)
    client = sum(n for result, n in counts.items() if result not in NOT_SSJ)
    print(f"# OpenSSH {tag} regress tests with ssj as ssh\n")
    print("| Result | Tests | Share of the tests that ran ssj | Meaning |")
    print("| --- | ---: | ---: | --- |")
    for result in ORDER:
        n = counts.get(result, 0)
        share = "" if result in NOT_SSJ or not client else f"{100 * n / client:.0f}%"
        print(f"| {result} | {n} | {share} | {MEANING[result]} |")
    print(f"| all | {len(rows)} | | |\n")
    print(
        "Every test runs `ssh -Q` to set up, which ssj passes to the real ssh. The queries"
        " (`-Q`, `-G`, and the `-V` with which ssj tells itself from the real ssh) are not counted"
        " as calls, so a test that only asks them is not-client. Calls with `-s` go to the real"
        " ssh too, and a test that passes with only those is passed-on.\n"
    )
    for result in ORDER[1:]:
        names = [row["test"] for row in rows if row["result"] == result]
        if names:
            print(f"**{result}**: {', '.join(names)}\n")


if __name__ == "__main__":
    main()
