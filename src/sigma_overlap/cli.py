"""Find Sigma rules that are completely inside another rule: each of their events raises two alerts."""

from __future__ import annotations

import argparse
import io
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from sigma_shift import Rule, RuleError
from sigma_shift.sources import Rules, from_path

from sigma_overlap import __version__
from sigma_overlap.overlap import RAISES, REDUNDANT, SAME, Result, find

TITLES = {
    SAME: "Two rules for exactly the same events",
    REDUNDANT: "Inside another rule with the same or a higher level: the alert says nothing new",
    RAISES: "Inside another rule with a lower level: a second alert that raises the level",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-overlap",
        description=__doc__,
        epilog="exit codes: 0 done; 1 --check found a rule that says nothing new; 2 there are no readable rules",
    )
    parser.add_argument("rules", type=Path, nargs="+", help="folders or files with Sigma rules")
    parser.add_argument(
        "--new", type=Path, action="append", default=[], metavar="PATH", help="compare only these rules"
    )
    parser.add_argument("--check", action="store_true", help="exit with 1 if a rule says nothing new")
    parser.add_argument("--json", action="store_true", help="print JSON with an example event for each pair")
    parser.add_argument("--markdown", action="store_true", help="print tables, such as for a pull request")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _load(paths: list[Path]) -> Rules:
    every = Rules()
    for path in paths:
        found = from_path(path)
        every.rules += found.rules
        every.errors += found.errors
    return every


def _name(rule: Rule) -> str:
    return f"{rule.title or rule.path} [{rule.level or 'no level'}]"


def to_text(result: Result) -> str:
    lines = []
    for kind, title in TITLES.items():
        pairs = [overlap for overlap in result.overlaps if overlap.kind == kind]
        if pairs:
            lines += [f"{title} ({len(pairs)})", ""]
            for overlap in pairs:
                link = "is the same as" if kind == SAME else "is inside"
                lines += [f"  {_name(overlap.inner)}", f"    {overlap.inner.path}"]
                lines += [f"  {link} {_name(overlap.outer)}", f"    {overlap.outer.path}", ""]
    return "\n".join([*lines, _summary(result)])


def to_markdown(result: Result) -> str:
    def cell(rule: Rule) -> str:
        return f"{rule.title} ({rule.level})<br>`{rule.path}`".replace("|", "\\|")

    lines = []
    for kind, title in TITLES.items():
        pairs = [overlap for overlap in result.overlaps if overlap.kind == kind]
        if pairs:
            heads = "| Rule | The same rule |" if kind == SAME else "| Rule | Is inside |"
            lines += [f"**{title}** ({len(pairs)})", "", heads, "|---|---|"]
            lines += [f"| {cell(overlap.inner)} | {cell(overlap.outer)} |" for overlap in pairs] + [""]
    return "\n".join([*lines, _summary(result)])


def _summary(result: Result) -> str:
    text = f"{len(result.overlaps)} of {result.compared} compared pairs overlap completely."
    if result.undecided:
        text += f" {len(result.undecided)} could not be decided."
    if result.impossible:
        text += f" For {len(result.impossible)} rules no example event was found."
    return text


def to_json(result: Result) -> str:
    def rule(one: Rule) -> dict[str, str]:
        return {"path": one.path, "id": one.rule_id, "title": one.title, "level": one.level}

    data = {
        "compared": result.compared,
        "overlaps": [
            {"kind": o.kind, "inner": rule(o.inner), "outer": rule(o.outer), "example": dict(o.example)}
            for o in result.overlaps
        ],
        "undecided": [{"inner": rule(one), "outer": rule(two)} for one, two in result.undecided],
        "no_example": [rule(one) for one in result.impossible],
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")  # Windows consoles cannot show every character
    try:
        known, new = _load(args.rules), _load(args.new)
    except (OSError, RuleError) as error:
        print(f"sigma-overlap: {error}", file=sys.stderr)
        return 2
    for text in known.errors + new.errors:
        print(f"left out: {text}", file=sys.stderr)
    if not known.rules or args.new and not new.rules:
        print("sigma-overlap: no rules found", file=sys.stderr)
        return 2
    result = find(known.rules, new.rules)
    print(to_json(result) if args.json else to_markdown(result) if args.markdown else to_text(result))
    return int(args.check and any(overlap.kind != RAISES for overlap in result.overlaps))
