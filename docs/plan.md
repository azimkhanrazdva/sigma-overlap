# Plan

**Goal:** know which rules only repeat another one, without logs and without guessing.

- [x] **1. Proofs** (`proof.py`): what follows from one test, from lists and from choices.
- [x] **2. Counterexamples** (`overlap.py`): events that the inner rule catches and the outer one does not.
- [x] **3. Levels**: the same, needless, or a second alert that raises the level.
- [x] **4. Command** (`cli.py`): a whole folder, or only a new rule; text, Markdown, JSON.
- [x] **5. Checks**: all small events for random conditions, and pySigma with SQLite for the public rules.

## Decisions

- No similarity score. "87% alike" does not tell anybody whether a rule can go.
- A pair with neither a proof nor a counterexample is undecided. It is counted and not reported as an overlap.
- The proof stops after a fixed number of steps, so that one strange rule cannot stop the run.

## Later

- A rule inside several other rules together.
- Regular expressions without special parts as ordinary patterns.
