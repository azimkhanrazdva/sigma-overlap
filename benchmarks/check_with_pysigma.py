"""Check the overlaps with another program: pySigma turns both rules into SQL, and SQLite runs them on example events.

    pip install pysigma-backend-sqlite
    python benchmarks/check_with_pysigma.py SIGMA_CHECKOUT/rules [MORE FOLDERS]

An event that the inner rule catches and the outer one does not would show that a proof is wrong.
"""

from __future__ import annotations

import re
import sqlite3
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma_shift.logic import atoms, simplify
from sigma_shift.solve import GaveUp, Solver
from sigma_shift.sources import from_path

from sigma_overlap import Overlap, find

MOST = 40


def queries(text: str) -> list[str]:
    return [str(query) for query in sqliteBackend().convert(SigmaCollection.from_yaml(text))]


def caught(sql: list[str], event: dict[str, str]) -> bool:
    """Whether a query finds the event in a table that has nothing else. As in Sigma, capital letters do not matter."""
    base = sqlite3.connect(":memory:")
    base.create_function("REGEXP", 2, lambda pattern, value: value is not None and bool(re.search(pattern, str(value))))
    names = {name.lower(): name for name in event}
    while True:
        columns = ", ".join(f'"{name}" TEXT COLLATE NOCASE' for name in names.values())
        base.execute("DROP TABLE IF EXISTS logs")
        base.execute(f"CREATE TABLE logs ({columns})")
        places = ", ".join("?" * len(names))
        base.execute(f"INSERT INTO logs VALUES ({places})", [event.get(name) for name in names.values()])  # noqa: S608
        try:
            return any(base.execute(query.replace("<TABLE_NAME>", "logs")).fetchall() for query in sql)
        except sqlite3.OperationalError as error:
            missing = re.match(r"no such column: (.+)", str(error))
            if not missing or missing[1].strip('"`').lower() in names:
                raise
            names[missing[1].strip('"`').lower()] = missing[1].strip('"`')


def events(overlap: Overlap) -> list[dict[str, str]]:
    """Events of the inner rule in which the tests of both rules are true and false in turn."""
    inner = simplify(overlap.inner.detection)
    solver = Solver(inner)
    tests = [*dict.fromkeys([*atoms(simplify(overlap.outer.detection)), *atoms(inner)])]
    found = {}
    for number, given in enumerate([{}, *({atom: wanted} for atom in tests for wanted in (False, True))]):
        try:
            event = solver.solve(given)
        except GaveUp:
            continue
        if event:
            found.setdefault(tuple(sorted(event.items())), event)
        if len(found) >= MOST or number > 6 * MOST:
            break
    return list(found.values())


def check(job: tuple[Overlap, str, str]) -> tuple[Counter[str], list[str]]:
    overlap, inner_text, outer_text = job
    count: Counter[str] = Counter()
    wrong = []
    try:
        inner, outer = queries(inner_text), queries(outer_text)
        for event in events(overlap):
            if not caught(inner, event):
                count["events that pySigma does not see in the inner rule"] += 1
            elif caught(outer, event):
                count["events caught by both"] += 1
            else:
                count["WRONG"] += 1
                wrong.append(f"{overlap.inner.path} | {overlap.outer.path} | {event}")
    except Exception as error:  # noqa: BLE001
        count["pairs that pySigma cannot convert"] += 1
        wrong.append(f"not converted: {overlap.inner.path} | {overlap.outer.path}: {str(error)[:90]}")
    return count, wrong[:2]


def main() -> None:
    rules, texts = [], {}
    for root in map(Path, sys.argv[1:]):
        found = from_path(root).rules
        rules += found
        texts |= {rule.path: (root / rule.path).read_text(encoding="utf-8") for rule in found}
    jobs = [(overlap, texts[overlap.inner.path], texts[overlap.outer.path]) for overlap in find(rules).overlaps]
    total: Counter[str] = Counter(pairs=len(jobs))
    with Pool(4) as pool:
        for count, wrong in pool.imap_unordered(check, jobs):
            total += count
            total["pairs with events"] += bool(count["events caught by both"])
            for line in wrong:
                print(line)
    for name, number in total.items():
        print(f"{number:6} {name}")


if __name__ == "__main__":
    main()
