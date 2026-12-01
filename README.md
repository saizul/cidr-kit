# cidr-kit

[![CI](https://github.com/saizul/cidr-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/cidr-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/cidr-kit?sort=semver)](https://github.com/saizul/cidr-kit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/cidr-kit?style=social)](https://github.com/saizul/cidr-kit/stargazers)

**Merge, subtract, split and check IP ranges from the command line or Python, for firewall rules, allowlists and cloud security groups.**

## Why

Allowlists grow by copy and paste: duplicates, ranges inside other ranges, overlaps between teams, a /16 that should exclude one /24. `cidr-kit` gives you the handful of set operations you need, with clean output you can paste into nginx, Cloudflare, AWS or ufw.

## Features

- `merge`: collapse duplicates, nested and adjacent ranges into the smallest list
- `subtract`: remove exclusions from ranges (`10.0.0.0/8` minus `10.1.0.0/16`)
- `overlaps`: report pairs of ranges that overlap, with line numbers
- `contains`: is this IP or range covered? exit code 0/1 for scripts
- `split`: split a network into a new prefix or into N equal subnets
- `diff`: address space added and removed between two lists (exit 1 when they differ)
- `info`: network, netmask, first/last address, size
- Reads arguments, files or stdin; ignores comments and blank lines; IPv4 and IPv6 mixed
- `--format nginx|ufw|aws|json|plain` output (aws gives `IpRanges`/`Ipv6Ranges` for security group rules)

## Quick start

```bash
cidr-kit merge allowlist.txt
cidr-kit subtract 10.0.0.0/8 --exclude 10.1.0.0/16 10.2.3.0/24
cidr-kit contains 203.0.113.7 --in allowlist.txt && echo allowed
cidr-kit split 10.0.0.0/22 --count 4
cidr-kit merge cloudflare-ips.txt --format nginx > /etc/nginx/conf.d/realip.conf
```

## Python API

```python
from cidr_kit import merge, subtract, overlaps, contains

merge(["10.0.0.0/25", "10.0.0.128/25"])  # ['10.0.0.0/24']
```

## FAQ

**Host bits set?** `10.0.0.5/24` is accepted and normalised to `10.0.0.0/24` with a warning unless `--strict`.

**Does it call any API?** No, everything is offline.

## Install

```bash
pip install git+https://github.com/saizul/cidr-kit@v0.1.0
```

Python 3.11+, no runtime dependencies. Wheels and an sdist are attached to each [GitHub release](https://github.com/saizul/cidr-kit/releases).

## Roadmap and good first issues

- `--format cloudflare` IP list CSV
- Expand ranges to individual IPs with a safety limit
- Read ranges from a URL with caching (opt-in)
- Shell completion
- IPv4-mapped IPv6 handling options
- pre-commit hook to keep allowlists merged

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT, Saizul Amin.
