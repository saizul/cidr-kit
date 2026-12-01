# Contributing to cidr-kit

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.11, 3.12 and 3.13. Tests never touch the network.

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the library dependency-free.

## Good first issues

- `--format aws` for security group JSON
- `--format cloudflare` IP list CSV
- Expand ranges to individual IPs with a safety limit
- `diff` command between two lists
- Read ranges from a URL with caching (opt-in)
- Shell completion
- IPv4-mapped IPv6 handling options
- pre-commit hook to keep allowlists merged
