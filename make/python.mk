# ---------------------------------------------------------------------------
# python.mk — Python implementation of the lang-* target contract.
#
# Tools are resolved from .venv when present, otherwise from PATH, so the same
# commands work inside and outside an activated virtualenv.
# ---------------------------------------------------------------------------

VENV    ?= .venv
PYTHON  ?= $(shell if [ -x $(VENV)/bin/python ]; then echo $(VENV)/bin/python; else command -v python3 || echo python3; fi)
RUFF    ?= $(shell if [ -x $(VENV)/bin/ruff ]; then echo $(VENV)/bin/ruff; else command -v ruff || echo ruff; fi)
MYPY    ?= $(shell if [ -x $(VENV)/bin/mypy ]; then echo $(VENV)/bin/mypy; else command -v mypy || echo mypy; fi)

.PHONY: lang-setup lang-lint lang-format lang-test lang-test-integration lang-fuzz lang-audit lang-build lang-clean coverage publish-test publish

lang-setup:
	@echo "==> [$(PROJECT_SHORT)] Creating virtualenv in $(VENV)..."
	@test -d $(VENV) || python3 -m venv $(VENV)
	@$(VENV)/bin/pip install --upgrade pip
	@$(VENV)/bin/pip install -e ".[dev]"

lang-lint:
	@echo "==> [$(PROJECT_SHORT)] Ruff check..."
	@$(RUFF) check $(SRC_DIRS) $(TEST_DIRS)
	@echo "==> [$(PROJECT_SHORT)] Ruff format check..."
	@$(RUFF) format --check $(SRC_DIRS) $(TEST_DIRS)
	@echo "==> [$(PROJECT_SHORT)] mypy..."
	@$(MYPY) $(SRC_DIRS)

lang-format:
	@echo "==> [$(PROJECT_SHORT)] Auto-formatting..."
	@$(RUFF) format $(SRC_DIRS) $(TEST_DIRS)
	@$(RUFF) check --fix $(SRC_DIRS) $(TEST_DIRS)

lang-test:
	@echo "==> [$(PROJECT_SHORT)] Unit tests..."
	@$(PYTHON) -m pytest $(TEST_DIRS) -v

lang-test-integration:
	@echo "==> [$(PROJECT_SHORT)] Integration tests..."
	@$(PYTHON) -m pytest $(TEST_DIRS) -v -m integration

lang-fuzz:
	@echo "==> [$(PROJECT_SHORT)] Hypothesis fuzz tests..."
	@$(PYTHON) -m pytest fuzzing/ -v

lang-audit:
	@echo "==> [$(PROJECT_SHORT)] pip-audit..."
	@$(PYTHON) -m pip_audit .

lang-build:
	@echo "==> [$(PROJECT_SHORT)] Building sdist and wheel..."
	@$(PYTHON) -m build --outdir $(DIST_DIR)

lang-clean:
	@rm -rf .pytest_cache .ruff_cache .mypy_cache .hypothesis *.egg-info htmlcov .coverage mutants
	@find . -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true

##@ Python extras

# A floor, not a target: measured coverage is reported by the same run and is
# higher. Kept well under it so a branch that is hard to reach in a test does
# not block a fix.
# Floors from the baseline in #236 and #242, rounded down; see scripts/coverage_floor.py
# for the ratchet rule. COV_FAIL_UNDER counts lines and branches together.
COV_FAIL_UNDER ?= 90
BRANCH_FLOOR ?= 94
CRITICAL_BRANCH_FLOOR ?= 95
COV_CRITICAL ?= firewall/builder.py firewall/redirected.py firewall/emergency.py firewall/runner.py \
	firewall/verification.py watchdog/integrity.py watchdog/service.py watchdog/supervisor.py \
	runtime_records.py vpn_guard.py tor_config.py dns.py dns_policy.py notifications/

coverage: ## Run the test suite with a coverage report and enforce the floors
	@$(PYTHON) -m pytest $(TEST_DIRS) --cov=$(PROJECT_PKG) --cov-branch --cov-report=term-missing \
		--cov-report=html --cov-report=xml --cov-fail-under=$(COV_FAIL_UNDER)
	@$(PYTHON) scripts/coverage_floor.py coverage.xml $(BRANCH_FLOOR) $(CRITICAL_BRANCH_FLOOR) $(COV_CRITICAL)

# The critical modules of the quality plan (#236, #237). mutmut is in the ci
# lock; mutants go to the git-ignored mutants/. Weekly in CI: mutation.yml (#246).
MUTATE ?= ttp.firewall.builder* ttp.firewall.redirected* ttp.firewall.emergency* ttp.firewall.runner* \
	ttp.firewall.verification* ttp.watchdog.integrity* ttp.watchdog.service* ttp.watchdog.supervisor* \
	ttp.runtime_records* ttp.vpn_guard* ttp.tor_config* ttp.dns.* ttp.dns_policy* ttp.notifications*

mutation: ## Mutation-test the critical modules; check each one's floor (survivors in mutants/results.txt)
	@$(PYTHON) -m mutmut run $(foreach m,$(MUTATE),"$(m)")
	@$(PYTHON) -m mutmut results --all true > mutants/results.txt
	@$(PYTHON) scripts/mutation_floor.py mutants/results.txt

# Manual escape hatches only. Publication is normally performed by
# .github/workflows/release.yml on a tag push, which uploads the exact wheel and
# sdist that Sigstore signed. These targets rebuild from the working tree, so
# what they push does NOT correspond to any published signature - use them only
# to recover a failed release, and never for a routine one.
publish-test: build ## Upload a locally rebuilt distribution to TestPyPI (prefer the release workflow)
	@echo "==> [$(PROJECT_SHORT)] WARNING: uploading a local rebuild, not the signed release artifacts."
	@$(PYTHON) -m twine upload --repository testpypi $(DIST_DIR)/*

publish: build ## Upload a locally rebuilt distribution to PyPI (prefer the release workflow)
	@echo "==> [$(PROJECT_SHORT)] WARNING: uploading a local rebuild, not the signed release artifacts."
	@$(PYTHON) -m twine upload $(DIST_DIR)/*
