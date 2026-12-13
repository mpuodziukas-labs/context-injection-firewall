# Spec

Goal: a scanner that reads text before it enters agent context and returns PASS, QUARANTINE or BLOCK, catching hidden-instruction classes (invisible Unicode, instruction override, exfil beacons, homoglyphs, encoded payloads) and failing closed on unreadable input.

Inputs: files or strings passed to `scanner.py`; the labeled attack cases in `cases.jsonl` and the benign corpus under `corpus/`.

Outputs: one JSON verdict per input with rule, byte offset and findings; the evaluator table of N/N counts per attack class; exit codes 0 for PASS, 1 for QUARANTINE, 2 for BLOCK.

Success: `make test` exits 0 (every labeled case gets its verdict and rule, benign files pass, pytest green) and `make mutants` exits 0 (every planted edit turns the tests red).

Limits: the English-only stage-2 classifier and unlisted encodings are known misses, and the stage-2 tests skip when the model weights are not downloaded. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| results table | `python3 evaluate.py` | each attack class is caught and the benign corpus passes |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted edit turns its tests red, exit 0 only when all are killed |
| readme sync | `make regen` | the README results block equals the evaluate.py output, a clean clone stays clean |
