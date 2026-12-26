"""Prove that every event with some properties also has another one.

A proof is certain. That there is no proof means nothing, because this knows only simple steps.
"""

from __future__ import annotations

from functools import lru_cache

from sigma_shift.logic import Atom, Node, Tree, matches

_ANY_TEXT, _ANY_CHARACTER = "\ue000", "\ue001"


class Budget:
    """The number of steps that a proof may take."""

    def __init__(self, steps: int = 20_000) -> None:
        self.left = steps

    def spend(self) -> bool:
        self.left -= 1
        return self.left >= 0


def proves(fact: Tree, goal: Tree, budget: Budget | None = None) -> bool:
    """Whether the goal follows from the fact. Both must be simplified: "not" stands only in front of a test."""
    return _follows(_parts(fact), goal, budget or Budget())


def _parts(tree: Tree) -> frozenset[Tree]:
    return frozenset(tree.parts) if isinstance(tree, Node) and tree.kind == "and" else frozenset((tree,))


def _follows(facts: frozenset[Tree], goal: Tree, budget: Budget) -> bool:
    if not budget.spend():
        return False
    if isinstance(goal, Node) and goal.kind == "and":
        return all(_follows(facts, part, budget) for part in goal.parts)
    if _at_once(facts, goal):
        return True
    # One of the choices in the facts is true. If the goal follows from each of them, it is true.
    choices = [fact for fact in facts if isinstance(fact, Node) and fact.kind == "or"]
    for choice in sorted(choices, key=lambda choice: len(choice.parts)):
        rest = facts - {choice}
        if all(_follows(rest | _parts(part), goal, budget) for part in choice.parts):
            return True
        if budget.left < 0:
            return False
    return False


def _at_once(facts: frozenset[Tree], goal: Tree) -> bool:
    if goal in facts:
        return True
    if isinstance(goal, Node) and goal.kind == "or":
        return any(_at_once(facts, part) for part in goal.parts)
    if isinstance(goal, Node) and goal.kind == "and":
        return all(_at_once(facts, part) for part in goal.parts)
    return any(_step(fact, goal) for fact in facts)


@lru_cache(maxsize=500_000)
def _step(fact: Tree, goal: Tree) -> bool:
    """From one test to another one."""
    if isinstance(fact, Node):
        if fact.kind != "not" or not isinstance(goal, Node):
            return False
        return _step(goal.parts[0], fact.parts[0])  # not a, so not b: if b would mean a
    if isinstance(goal, Atom):
        return _implies(fact, goal)
    refused = goal.parts[0]
    return isinstance(refused, Atom) and _excludes(fact, refused)


def _implies(fact: Atom, goal: Atom) -> bool:
    if fact == goal:
        return True
    if goal.op == "exists":
        return fact.field == goal.field and _has_field(fact)
    if fact.field != goal.field and goal.field:  # a test without a field looks at all values
        return False
    if fact.op != "like" or not fact.field and goal.field:
        return False
    if goal.op == "like":
        return _inside(fact, goal)
    if goal.op in ("cidr", "lt", "lte", "gt", "gte") and len(fact.value) == 1:
        return matches(goal, fact.value[0] or "")
    return False


def _excludes(fact: Atom, refused: Atom) -> bool:
    """Whether an event with the first property cannot have the second one."""
    if not fact.field or fact.field != refused.field:
        return False
    if refused.op == "null":
        return _has_field(fact)
    if fact.op == "null":
        return refused.op != "other"
    return fact.op == refused.op == "like" and _apart(fact, refused)


def _has_field(atom: Atom) -> bool:
    return bool(atom.field) and atom.op not in ("null", "other")


def _inside(fact: Atom, goal: Atom) -> bool:
    """Whether every text that fits the first pattern fits the second one."""
    if goal.cased and not fact.cased:
        return False
    text = "".join(
        (piece or "") if number % 2 == 0 else _ANY_TEXT if piece is None else _ANY_CHARACTER
        for number, piece in enumerate(fact.value)
    )
    return _fits(text if goal.cased else text.lower(), goal.value)


def _fits(text: str, pieces: tuple[str | None, ...]) -> bool:
    """Match a pattern with a pattern: only "*" covers "*", and only "*" or "?" cover "?"."""
    reachable = {0}
    for number, piece in enumerate(pieces):
        if number % 2 == 0:
            literal = piece or ""
            reachable = {place + len(literal) for place in reachable if text.startswith(literal, place)}
        elif piece is None:
            reachable = set(range(min(reachable), len(text) + 1))
        else:
            reachable = {place + 1 for place in reachable if place < len(text) and text[place] != _ANY_TEXT}
        if not reachable:
            return False
    return len(text) in reachable


def _apart(one: Atom, two: Atom) -> bool:
    """Whether no text fits both patterns, judged by their fixed beginnings and ends."""
    first, second = (tuple(piece and piece.lower() for piece in atom.value) for atom in (one, two))
    if len(first) == 1:
        return not _fits(first[0] or "", second)
    if len(second) == 1:
        return not _fits(second[0] or "", first)
    start, other_start = first[0] or "", second[0] or ""
    end, other_end = first[-1] or "", second[-1] or ""
    size = min(len(start), len(other_start))
    if start[:size] != other_start[:size]:
        return True
    size = min(len(end), len(other_end))
    return size > 0 and end[-size:] != other_end[-size:]
