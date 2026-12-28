#!/usr/bin/env python3
"""The test files of one shard of the backend suite: ``test-shards.py <shard> <of>`` (shards count from 1).

CI runs the backend tests in several jobs at once. Every ``tests/test_*.py`` is in exactly one shard, and a new
file needs no line here: the files are dealt out by size, the largest first, each to the shard that holds the least
so far, which keeps the shards about as long as one another. Within a shard the files run in the order of their
names, as they do in the whole suite.

Run from ``backend/``. Prints the files of the shard on one line, for ``pytest $(…)``; ``--list`` prints every shard
with its weight, to see how they balance.
"""

from __future__ import annotations

import sys
from pathlib import Path


def shards(count: int, folder: Path = Path("tests")) -> list[list[Path]]:
    files = sorted(folder.glob("test_*.py"))
    if not files:
        raise SystemExit(f"No test file under {folder.resolve()}: run this from backend/")
    held: list[list[Path]] = [[] for _ in range(count)]
    weight = [0] * count
    # Largest first, name second: the same deal on every machine.
    for path in sorted(files, key=lambda item: (-item.stat().st_size, item.name)):
        lightest = min(range(count), key=lambda index: (weight[index], index))
        held[lightest].append(path)
        weight[lightest] += path.stat().st_size
    dealt = sorted(path for group in held for path in group)
    if dealt != files:  # every file once, none twice
        raise SystemExit("The shards do not hold every test file exactly once")
    return [sorted(group) for group in held]


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--list":
        for number, group in enumerate(shards(int(argv[2])), 1):
            size = sum(path.stat().st_size for path in group)
            print(f"shard {number}: {len(group)} files, {size // 1024} KiB")
            for path in group:
                print(f"  {path.as_posix()}")
        return 0
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 64
    shard, count = int(argv[1]), int(argv[2])
    if not 1 <= shard <= count:
        raise SystemExit(f"shard must be between 1 and {count}")
    print(" ".join(path.as_posix() for path in shards(count)[shard - 1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
