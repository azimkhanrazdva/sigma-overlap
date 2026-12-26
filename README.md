# sigma-overlap

[![CI](https://github.com/azimkhanrazdva/sigma-overlap/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/sigma-overlap/actions/workflows/ci.yml)

Finds [Sigma](https://github.com/SigmaHQ/sigma) rules that are completely inside another rule. Each of their events raises two
alerts, and an analyst reads both.

It compares what the rules mean, not how they are written, and needs no logs. Every answer has a proof or a counterexample.
Python 3.11+. [Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/sigma-overlap
$ sigma-overlap examples/rules
Two rules for exactly the same events (1)

  Office starts WMIC [high]
    office_wmic.yml
  is the same as WMIC with an Office parent [high]
    wmic_from_office.yml

Inside another rule with the same or a higher level: the alert says nothing new (1)

  Helper.dll loaded [medium]
    helper_dll.yml
  is inside Unsigned helper.dll loaded [high]
    helper_dll_unsigned.yml

Inside another rule with a lower level: a second alert that raises the level (2)
...
```

The second result also shows a mistake. A rule for unsigned files should catch less than the rule for all files. It catches more,
because its filter wants a known folder *and* a valid signature, so a signed file in another folder raises the alert too. The
example follows a real pair in SigmaHQ (`image_load_side_load_mfdetours.yml` and `..._mfdetours_unsigned.yml`).

## Before you add a rule

```bash
sigma-overlap rules/ --new my_rule.yml --check
```

This compares only the new rule with yours. The exit code is 1 if it says nothing new, or if it makes an old rule needless.
`--markdown` prints tables for a pull request, `--json` adds an example event that both rules catch.

What to do with a result is your decision:

- **The same, or a higher level outside**: remove the inner rule, or exclude its events from the outer one if its title or
  text helps the analyst.
- **A lower level outside**: usually on purpose. The narrow rule says that this case is worse. Group the two alerts in your SIEM.
- **It surprises you**: look at the filters first.

## How it works

1. Rules are compared if their log sources fit. A rule for all Windows logs is also compared with the rules for one category.
2. Example events are built from the inner rule. If the other rule misses one of them, that is the counterexample. This
   settles most pairs.
3. For the rest it looks for a proof: every way to fulfil the inner rule must fulfil the outer one. It knows that
   `*\wbem\wmic.exe` fits `*\wmic.exe`, and that a file that ends with `\a.exe` does not end with `\b.exe`.
4. Without a proof it searches for an event that only the inner rule catches. Pairs without either are counted as undecided
   and never reported as overlaps.

Rules are read and evaluated with [sigma-shift](https://github.com/azimkhanrazdva/sigma-shift), which compares two versions of
one rule.

## SigmaHQ

The public rules, the emerging threats and the hunting rules of 22 December 2026: 2.3 million pairs in 51 seconds on a laptop.

| Result | Pairs |
|---|---|
| Exactly the same events | 0 |
| Inside a rule with the same or a higher level | 58 |
| Inside a rule with a lower level | 128 |
| Undecided | 1 |

For example, *Start Windows Service Via Net.EXE* (low) is inside *Net.EXE Execution* (low), and *Suspicious WMIC Execution Via
Office Process* (high) is inside *Suspicious Microsoft Office Child Process* (high). Many of the 58 are old rules for one campaign
that a general rule has caught up with. The [full list](results/sigmahq-2026-12-22.md) has all pairs.

**Are the proofs right?** Two checks that do not use the prover:

- pySigma turned both rules into SQL and SQLite ran them on 1,783 example events of 183 pairs. No event contradicts a proof.
  pySigma could not convert the other three pairs
  ([check_with_pysigma.py](benchmarks/check_with_pysigma.py)).
- For 2,000 pairs of small random conditions the tests try all 256 possible events and find no exception to a proof.

## Limits

- Only complete overlaps. Two rules that share 99% of their events are not reported.
- It compares conditions, not your data. If your logs never have the field `OriginalFileName`, more rules overlap in practice.
- Regular expressions are compared only as text, so an overlap that depends on them can stay undecided.
- Correlation rules are left out.

## Related tools

- [sigma-review](https://github.com/azimkhanrazdva/sigma-review): sigma-shift, sigma-holes and sigma-overlap together as a GitHub Action
- [sigma-shift](https://github.com/azimkhanrazdva/sigma-shift): which events a changed Sigma rule no longer catches
- [sigma-holes](https://github.com/azimkhanrazdva/sigma-holes): exclusions in Sigma rules that an attacker can use

## Кратко по-русски

Находит Sigma-правила, которые целиком лежат внутри другого правила: каждое их событие даёт два алерта. Сравнивается смысл
условий, а не текст, логи не нужны. Каждый ответ подтверждён доказательством или примером события. На всём наборе SigmaHQ (2,3
млн пар, 51 секунда) нашлось 186 полных вложений, из них 58 внутри правила с таким же или более высоким уровнем. С ключом
`--new my_rule.yml --check` проверяет новое правило до добавления.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0
