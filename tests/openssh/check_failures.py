"""Fails a run of tests/openssh/regress.sh with a test that fails and is not a known failure."""

from __future__ import annotations

import csv
import sys
from pathlib import Path


def known(path: Path) -> set[str]:
    """Returns the names of the tests in the file of known failures."""
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return {line for line in lines if line}


def main() -> int:
    results, failures = Path(sys.argv[1]), known(Path(sys.argv[2]))
    with results.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    failed = {row["test"] for row in rows if row["result"] in ("fail", "timeout")}
    for test in sorted(failed - failures):
        print(f"{test} failed, and it is not a known failure")
    # a known failure that passes now is good news, and the list should lose it.
    for test in sorted(failures - failed):
        print(f"{test} is a known failure, and it did not fail: remove it from {sys.argv[2]}")
    return 1 if failed - failures else 0


if __name__ == "__main__":
    sys.exit(main())
