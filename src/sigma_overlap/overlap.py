"""Compare every rule with every other rule for the same logs."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from sigma_shift import Rule
from sigma_shift.logic import Atom, Node, Tree, atoms, holds, simplify, test
from sigma_shift.solve import GaveUp, Solver

from sigma_overlap.proof import proves

LEVELS = ("informational", "low", "medium", "high", "critical")
SAME, REDUNDANT, RAISES = "same", "redundant", "raises"


@dataclass(frozen=True)
class Overlap:
    """Every event of `inner` is also an event of `outer`."""

    inner: Rule
    outer: Rule
    kind: str
    """same: also the other way round. redundant: the outer rule has at least the same level. raises: it has a lower
    level, so the inner rule says more."""
    example: tuple[tuple[str, str], ...]
    """An event that both catch."""


@dataclass
class Result:
    overlaps: list[Overlap] = field(default_factory=list)
    undecided: list[tuple[Rule, Rule]] = field(default_factory=list)
    """Neither a proof nor a counterexample."""
    impossible: list[Rule] = field(default_factory=list)
    """No event was found that the rule catches."""
    compared: int = 0


def find(rules: Iterable[Rule], new: Iterable[Rule] = ()) -> Result:
    """Look for rules inside other rules. With `new`, only for pairs with one of these rules."""
    fresh = list(new)
    known = [rule for rule in rules if not any(_is_same_rule(rule, other) for other in fresh)]
    result = Result()
    sources: dict[frozenset[str], list[tuple[Rule, Tree]]] = defaultdict(list)
    for rule in [*known, *fresh]:
        sources[frozenset(rule.logsource.split(", "))].append((rule, simplify(rule.detection)))
    marked = {id(rule) for rule in fresh}
    inside: dict[tuple[int, int], tuple[Rule, Rule, dict[str, str]]] = {}
    for source, inner_rules in sources.items():
        # A rule for "product windows" also sees the events of "product windows, category process_creation".
        wider = [pair for other, pairs in sources.items() if other <= source or other == {""} for pair in pairs]
        for inner, detection in inner_rules:
            others = [
                pair for pair in wider if pair[0] is not inner and (not marked or {id(inner), id(pair[0])} & marked)
            ]
            if not others:
                continue
            samples = _samples(detection)
            if not samples:
                result.impossible.append(inner)
                continue
            result.compared += len(others)
            seen: list[dict[Atom, bool]] = [{} for _ in samples]
            for outer, condition in others:
                if not all(_holds(condition, event, memory) for event, memory in zip(samples, seen, strict=True)):
                    continue
                verdict = _is_inside(detection, condition)
                if verdict:
                    inside[id(inner), id(outer)] = inner, outer, samples[0]
                elif verdict is None:
                    result.undecided.append((inner, outer))
    for (one, two), (inner, outer, event) in inside.items():
        example = tuple(sorted(event.items()))
        if (two, one) in inside:
            if inner.logsource != outer.logsource:
                continue
            if (inner.path, inner.title) <= (outer.path, outer.title):
                result.overlaps.append(Overlap(inner, outer, SAME, example))
        else:
            kind = REDUNDANT if _level(outer) >= _level(inner) else RAISES
            result.overlaps.append(Overlap(inner, outer, kind, example))
    order = (SAME, REDUNDANT, RAISES)
    result.overlaps.sort(key=lambda o: (order.index(o.kind), o.inner.path, o.outer.path))
    return result


def _is_same_rule(one: Rule, two: Rule) -> bool:
    return bool(one.rule_id) and one.rule_id == two.rule_id


def _level(rule: Rule) -> int:
    return LEVELS.index(rule.level) if rule.level in LEVELS else 0


def _is_inside(inner: Tree, outer: Tree) -> bool | None:
    """True with a proof, False with a counterexample, and None without either."""
    if proves(inner, outer):
        return True
    try:
        event = Solver(simplify(Node("and", (inner, Node("not", (outer,)))))).solve()
    except GaveUp:
        return None
    return None if event is None else not (holds(inner, event) and not holds(outer, event))


def _samples(tree: Tree, most: int = 6) -> list[dict[str, str]]:
    """Different events that the rule catches."""
    solver = Solver(tree)
    found: dict[tuple[tuple[str, str], ...], dict[str, str]] = {}
    choices = list(dict.fromkeys(atoms(tree)))
    step = max(1, len(choices) // 12)
    for given in ({}, *({atom: True} for atom in choices[::-step][:12])):
        try:
            event = solver.solve(given)
        except GaveUp:
            continue
        if event is not None and holds(tree, event):
            found.setdefault(tuple(sorted(event.items())), event)
        if len(found) == most:
            break
    return list(found.values())


def _holds(tree: Tree, event: dict[str, str], memory: dict[Atom, bool]) -> bool:
    """Like `holds`, but each test runs only once for an event."""
    if isinstance(tree, Atom):
        if tree not in memory:
            memory[tree] = test(tree, event)
        return memory[tree]
    if tree.kind == "not":
        return not _holds(tree.parts[0], event, memory)
    return (all if tree.kind == "and" else any)(_holds(part, event, memory) for part in tree.parts)
