PYTHON ?= python3

.PHONY: test mutants regen

# what CI runs: the results table, then the pytest suite
test:
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q

# plants each edit in a scratch copy; exit 0 only if every edit turns the tests red
mutants:
	$(PYTHON) mutants.py

# rewrites the README results block from evaluate.py output
regen:
	$(PYTHON) regen.py

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
