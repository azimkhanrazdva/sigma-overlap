from __future__ import annotations

import json
from pathlib import Path

import pytest
from sigma_shift import Rule, read_rules
from sigma_shift.logic import holds

from sigma_overlap import find
from sigma_overlap.cli import main
from sigma_overlap.overlap import RAISES, REDUNDANT, SAME

EXAMPLES = Path(__file__).parent.parent / "examples" / "rules"


def rule(name: str, detection: str, level: str = "medium", source: str = "process_creation", rule_id: str = "") -> Rule:
    text = f"title: {name}\nid: {rule_id or name}\nlevel: {level}\nlogsource:\n  product: windows\n"
    text += (f"  category: {source}\n" if source else "") + f"detection:\n  s:\n    {detection}\n  condition: s\n"
    return next(read_rules(text, f"{name}.yml"))


def kinds(*rules: Rule) -> list[tuple[str, str, str]]:
    return [(overlap.inner.title, overlap.outer.title, overlap.kind) for overlap in find(rules).overlaps]


CMD = "Image|endswith: '\\cmd.exe'"
SHELLS = "Image|endswith: ['\\powershell.exe', '\\cmd.exe']"


def test_levels() -> None:
    assert kinds(rule("cmd", CMD), rule("shells", SHELLS)) == [("cmd", "shells", REDUNDANT)]
    assert kinds(rule("cmd", CMD, "low"), rule("shells", SHELLS, "high")) == [("cmd", "shells", REDUNDANT)]
    assert kinds(rule("cmd", CMD, "high"), rule("shells", SHELLS)) == [("cmd", "shells", RAISES)]


def test_the_same_rule_twice_is_one_result() -> None:
    other = "Image|endswith: ['\\CMD.exe', '\\cmd.exe']"
    assert kinds(rule("b", CMD), rule("a", other)) == [("a", "b", SAME)]


def test_rules_for_other_logs_are_not_compared() -> None:
    assert kinds(rule("cmd", CMD), rule("shells", SHELLS, source="image_load")) == []


def test_a_rule_for_all_logs_of_a_product_sees_more() -> None:
    wide = rule("wide", SHELLS, source="")
    assert kinds(rule("cmd", CMD), wide) == [("cmd", "wide", REDUNDANT)]
    assert kinds(rule("shells", SHELLS), rule("cmd", CMD, source="")) == []
    assert kinds(rule("a", CMD), rule("b", CMD, source="")) == [("a", "b", REDUNDANT)]


def test_new_rules() -> None:
    known = [rule("cmd", CMD), rule("shells", SHELLS), rule("old", "Image: 'x'", rule_id="1")]
    result = find(known, [rule("new", "Image: 'C:\\cmd.exe'", rule_id="1")])
    assert [(o.inner.title, o.outer.title) for o in result.overlaps] == [("new", "cmd"), ("new", "shells")]
    assert len(find(known).overlaps) == 1


def test_the_example_is_caught_by_both() -> None:
    result = find([rule("cmd", CMD + "\n    User: 'x'"), rule("shells", SHELLS)])
    (overlap,) = result.overlaps
    event = dict(overlap.example)
    assert holds(overlap.inner.detection, event) and holds(overlap.outer.detection, event)


def test_an_impossible_rule_is_named() -> None:
    text = "title: never\nlogsource: {product: windows, category: process_creation}\n"
    text += "detection:\n  a: {Image: x}\n  b: {Image: x}\n  condition: a and not b\n"
    never = next(read_rules(text, "never.yml"))
    result = find([never, rule("cmd", CMD)])
    assert [one.title for one in result.impossible] == ["never"]
    assert not result.overlaps


def test_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLES)]) == 0
    text = capsys.readouterr().out
    assert "is inside Unsigned helper.dll loaded [high]" in text and "is the same as" in text
    assert main([str(EXAMPLES), "--check", "--markdown"]) == 1
    assert "| Rule | Is inside |" in capsys.readouterr().out
    assert main([str(EXAMPLES), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {overlap["kind"] for overlap in data["overlaps"]} == {SAME, REDUNDANT, RAISES}
    assert all(overlap["example"] for overlap in data["overlaps"])


def test_command_with_new_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    new = tmp_path / "new.yml"
    new.write_text(
        "title: Mine\nlevel: high\nlogsource: {product: windows, category: image_load}\n"
        "detection:\n  s: {ImageLoaded: 'C:\\Temp\\helper.dll'}\n  condition: s\n",
        encoding="utf-8",
    )
    assert main([str(EXAMPLES), "--new", str(new), "--check"]) == 1
    assert "Mine [high]" in capsys.readouterr().out
    new.write_text("title: [", encoding="utf-8")
    assert main([str(EXAMPLES), "--new", str(new)]) == 2
    assert "left out" in capsys.readouterr().err
    assert main([str(tmp_path / "nothing")]) == 2
