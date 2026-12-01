"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import contains, diff, info, merge, overlaps, parse_networks, split, subtract


def _lines(sources: list[str]) -> list[str]:
    if not sources:
        return sys.stdin.read().splitlines()
    out: list[str] = []
    for s in sources:
        p = Path(s)
        if s == "-":
            out += sys.stdin.read().splitlines()
        elif p.is_file():
            out += p.read_text(encoding="utf-8").splitlines()
        else:
            out.append(s)
    return out


def _emit(nets: list[str], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(nets))
    elif fmt == "nginx":
        print("\n".join(f"set_real_ip_from {n};" for n in nets))
    elif fmt == "aws":
        v4 = [{"CidrIp": n} for n in nets if ":" not in n]
        v6 = [{"CidrIpv6": n} for n in nets if ":" in n]
        print(json.dumps({"IpRanges": v4, "Ipv6Ranges": v6}, indent=2))
    elif fmt == "ufw":
        print("\n".join(f"ufw allow from {n}" for n in nets))
    else:
        print("\n".join(nets))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cidr-kit", description="Set operations on IP ranges.")
    p.add_argument("--version", action="version", version=f"cidr-kit {__version__}")
    p.add_argument("--strict", action="store_true", help="reject ranges with host bits set")
    sub = p.add_subparsers(dest="cmd", required=True)
    fmt = ["plain", "json", "nginx", "ufw", "aws"]
    m = sub.add_parser("merge", help="collapse duplicate, nested and adjacent ranges")
    m.add_argument("inputs", nargs="*", help="ranges or files (default stdin)")
    m.add_argument("--format", choices=fmt, default="plain")
    s = sub.add_parser("subtract", help="remove exclusions from ranges")
    s.add_argument("inputs", nargs="+")
    s.add_argument("--exclude", nargs="+", required=True)
    s.add_argument("--format", choices=fmt, default="plain")
    o = sub.add_parser("overlaps", help="report overlapping ranges")
    o.add_argument("inputs", nargs="*")
    c = sub.add_parser("contains", help="exit 0 if the target is covered")
    c.add_argument("target")
    c.add_argument("--in", dest="ranges", nargs="+", required=True)
    sp = sub.add_parser("split", help="split a network")
    sp.add_argument("network")
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("--prefix", type=int)
    g.add_argument("--count", type=int)
    d = sub.add_parser("diff", help="address space added/removed between two lists")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--json", action="store_true")
    i = sub.add_parser("info", help="describe a range")
    i.add_argument("network")
    args = p.parse_args(argv)
    try:
        if args.cmd == "merge":
            parsed = parse_networks(_lines(args.inputs), strict=args.strict)
            for item in parsed:
                if item.had_host_bits:
                    print(
                        f"warning: line {item.line}: {item.source} -> {item.network}",
                        file=sys.stderr,
                    )
            _emit(merge(x.network for x in parsed), args.format)
        elif args.cmd == "subtract":
            base = parse_networks(_lines(args.inputs), strict=args.strict)
            ex = parse_networks(_lines(args.exclude), strict=args.strict)
            _emit(subtract([x.network for x in base], [x.network for x in ex]), args.format)
        elif args.cmd == "overlaps":
            pairs = overlaps(parse_networks(_lines(args.inputs), strict=args.strict))
            for a, b in pairs:
                print(f"line {a.line} {a.network} overlaps line {b.line} {b.network}")
            return 1 if pairs else 0
        elif args.cmd == "contains":
            nets = [x.network for x in parse_networks(_lines(args.ranges))]
            ok = contains(nets, args.target)
            print("covered" if ok else "not covered")
            return 0 if ok else 1
        elif args.cmd == "diff":
            old = [x.network for x in parse_networks(_lines([args.old]))]
            new = [x.network for x in parse_networks(_lines([args.new]))]
            result = diff(old, new)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                for n in result["added"]:
                    print(f"+ {n}")
                for n in result["removed"]:
                    print(f"- {n}")
            return 1 if result["added"] or result["removed"] else 0
        elif args.cmd == "split":
            print("\n".join(split(args.network, new_prefix=args.prefix, count=args.count)))
        else:
            print(json.dumps(info(args.network), indent=2))
    except ValueError as exc:
        print(f"cidr-kit: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
