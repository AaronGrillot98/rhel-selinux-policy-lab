# SPDX-License-Identifier: MIT
#
# Convenience targets for the rhel-selinux-policy-lab project.
# Works on Linux and inside WSL. On bare Windows use the commands directly
# from the README or PowerShell guide.

.PHONY: help install test lint format typecheck security demo clean all

PYTHON ?= python
COV_MIN ?= 85

help:
	@echo "rhel-selinux-policy-lab — available targets"
	@echo ""
	@echo "  make install    Install the package with dev dependencies"
	@echo "  make test       Run pytest with coverage (fail under $(COV_MIN)%)"
	@echo "  make lint       Run ruff check"
	@echo "  make format     Run ruff format"
	@echo "  make typecheck  Run mypy --strict on selinux_lab"
	@echo "  make security   Run bandit and pip-audit"
	@echo "  make demo       Run the offline mock SELinux demo"
	@echo "  make clean      Remove build artifacts and caches"
	@echo "  make all        lint + typecheck + security + test"

install:
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --cov=selinux_lab --cov-report=term-missing --cov-fail-under=$(COV_MIN)

lint:
	$(PYTHON) -m ruff check selinux_lab tests

format:
	$(PYTHON) -m ruff format selinux_lab tests

typecheck:
	$(PYTHON) -m mypy --strict selinux_lab

security:
	$(PYTHON) -m bandit -r selinux_lab
	$(PYTHON) -m pip_audit --skip-editable

demo:
	$(PYTHON) -m selinux_lab.cli mock-demo

clean:
	rm -rf build/ dist/ *.egg-info
	rm -rf .pytest_cache/ .ruff_cache/ .mypy_cache/
	rm -rf htmlcov/ .coverage .coverage.*
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

all: lint typecheck security test
