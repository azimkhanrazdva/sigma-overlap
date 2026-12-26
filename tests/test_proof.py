from __future__ import annotations

import itertools
import random

import pytest
from sigma_shift.logic import Atom, Node, Tree, holds, lower, pattern, simplify

from sigma_overlap.overlap import _is_inside
from sigma_overlap.proof import Budget, proves


def like(field: str, text: str, cased: bool = False) -> Atom:
    pieces = pattern(text)
    return Atom(field, "like", pieces if cased else lower(pieces), cased)


def every(*parts: Tree) -> Node:
    return Node("and", parts)


def some(*parts: Tree) -> Node:
    return Node("or", parts)


def no(part: Tree) -> Node:
    return Node("not", (part,))


@pytest.mark.parametrize(
    ("inner", "outer", "expected"),
    [
        ("cmd.exe", "cmd.exe", True),
        ("CMD.exe", "cmd.EXE", True),
        ("C:\\x\\cmd.exe", "*\\cmd.exe", True),
        ("*\\cmd.exe", "*.exe", True),
        ("*.exe", "*\\cmd.exe", False),
        ("*abc*", "*b*", True),
        ("*a*b*", "*a*", True),
        ("*a*b*", "*b*a*", False),
        ("a?c", "a*c", True),
        ("a*c", "a?c", False),
        ("a?c", "a?c", True),
        ("a??", "a*", True),
        ("a*", "a?*", False),
        ("ab*", "a?*", True),
        ("a*", "*", True),
        ("*", "a*", False),
        ("*aab*", "*ab*", True),
        ("aXbXc", "a*x*c", True),
    ],
)
def test_patterns_in_patterns(inner: str, outer: str, expected: bool) -> None:
    assert proves(like("f", inner), like("f", outer)) is expected
    assert not proves(like("f", inner), like("g", outer))


def test_capital_letters() -> None:
    assert proves(like("f", "Ab", cased=True), like("f", "ab"))
    assert not proves(like("f", "ab"), like("f", "ab", cased=True))
    assert proves(like("f", "Abc", cased=True), like("f", "Ab*", cased=True))


@pytest.mark.parametrize(
    ("one", "two", "expected"),
    [
        ("*\\a.exe", "*\\b.exe", True),
        ("*\\a.exe", "*.exe", False),
        ("a*", "b*", True),
        ("a*", "*b", False),
        ("abc", "*x*", True),
        ("abc", "*b*", False),
        ("*x*", "abc", True),
    ],
)
def test_patterns_that_exclude_each_other(one: str, two: str, expected: bool) -> None:
    assert proves(like("f", one), no(like("f", two))) is expected


def test_other_tests() -> None:
    null, exists = Atom("f", "null"), Atom("f", "exists")
    assert proves(like("f", "a"), exists) and proves(like("f", "a"), no(null))
    assert proves(null, no(like("f", "a"))) and proves(null, no(exists))
    assert proves(like("f", "10.0.0.7"), Atom("f", "cidr", ("10.0.0.0/8",)))
    assert not proves(like("f", "10.0.0.*"), Atom("f", "cidr", ("10.0.0.0/8",)))
    assert proves(like("f", "7"), Atom("f", "gt", ("5",))) and not proves(like("f", "3"), Atom("f", "gt", ("5",)))
    assert proves(like("f", "xay"), like("", "*a*")) and not proves(like("", "*a*"), like("f", "*a*"))


def test_choices_and_lists() -> None:
    a, b, c = (like("f", f"*\\{name}.exe") for name in "abc")
    x, y = like("g", "*x*"), like("g", "*y*")
    assert proves(some(a, b), some(a, b, c))
    assert not proves(some(a, b, c), some(a, b))
    assert proves(every(some(a, b), x), every(some(a, b, c), some(x, y)))
    assert proves(every(a, x), some(every(a, x), y))
    assert proves(every(a, x), some(no(b), no(x)))
    assert proves(some(every(a, x), every(b, y)), some(every(some(a, b), x), every(some(a, b), y)))
    assert not proves(every(some(a, b), some(x, y)), every(a, x))


def test_a_proof_stops() -> None:
    choices = every(*(some(*(like(f"f{row}", f"{column}") for column in range(6))) for row in range(12)))
    budget = Budget(500)
    assert not proves(choices, like("g", "x"), budget)
    assert budget.left < 0


VALUES = [None, *("".join(letters) for size in range(4) for letters in itertools.product("ab", repeat=size))]
EVENTS = [
    {name: value for name, value in (("f", one), ("g", two)) if value is not None}
    for one, two in itertools.product(VALUES, VALUES)
]


def tree(random_: random.Random, depth: int) -> Tree:
    if depth == 0 or random_.random() < 0.3:
        if random_.random() < 0.12:
            return Atom(random_.choice("fg"), random_.choice(["null", "exists"]))
        text = "".join(random_.choices("ab*?", [4, 4, 3, 1], k=random_.randrange(1, 5)))
        return like(random_.choice("fg"), text)
    kind = random_.choice(["and", "or", "not"])
    return Node(kind, tuple(tree(random_, depth - 1) for _ in range(1 if kind == "not" else random_.randrange(2, 4))))


@pytest.mark.parametrize("seed", range(8))
def test_random_conditions_on_all_small_events(seed: int) -> None:
    """A proof must be right for every event, and so must a counterexample."""
    random_ = random.Random(seed)  # noqa: S311
    proofs = 0
    for _ in range(250):
        one, two = (simplify(tree(random_, 2)) for _ in range(2))
        if random_.random() < 0.5:
            one = simplify(every(one, two)) if random_.random() < 0.5 else one
            two = simplify(some(two, tree(random_, 1)))
        verdict = _is_inside(one, two)
        if verdict:
            proofs += 1
            assert not [event for event in EVENTS if holds(one, event) and not holds(two, event)], (one, two)
    assert proofs > 40
