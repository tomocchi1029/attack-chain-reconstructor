# Contributing to Attack Chain Reconstructor

Thank you for your interest in contributing! This document covers the basics.

## Development Setup

```bash
git clone https://github.com/tomocchi1029/attack-chain-reconstructor.git
cd attack-chain-reconstructor
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest -v
pytest --cov=attack_chain_reconstructor
```

## Linting

```bash
ruff check src tests
mypy src
```

## Adding a New Scanner Parser

1. Add a `parse_xxx()` function in `src/attack_chain_reconstructor/parsers.py`
2. Register it in the `PARSERS` dict
3. Add detection logic in `detect_format()`
4. Add tests in `tests/test_parsers.py`

## Adding a New Output Format

1. Add a `generate_xxx()` function in `src/attack_chain_reconstructor/reporters.py` (or a new module)
2. Wire it in `cli.py`'s `scan` command
3. Add tests

## Pull Request Process

1. Fork the repo and create a feature branch
2. Write tests for your changes
3. Ensure all tests pass and linting is clean
4. Open a PR with a clear description

## Code Style

- Python 3.10+
- Line length: 100 chars
- Use type hints everywhere
- Follow existing patterns
