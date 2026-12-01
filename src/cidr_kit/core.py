"""IP range operations built on the standard ipaddress module."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Parsed:
    network: Network
    line: int
    source: str
    had_host_bits: bool


def parse_networks(lines: Iterable[str], *, strict: bool = False) -> list[Parsed]:
    """Parse ranges or single IPs, one per line; '#' starts a comment."""
    out: list[Parsed] = []
    for no, raw in enumerate(lines, start=1):
        text = raw.split("#", 1)[0].strip().rstrip(";").removeprefix("allow ").strip()
        if not text:
            continue
        for token in text.replace(",", " ").split():
            try:
                net = ipaddress.ip_network(token, strict=True)
                host_bits = False
            except ValueError:
                if strict:
                    raise ValueError(
                        f"line {no}: invalid or non-canonical range {token!r}"
                    ) from None
                try:
                    net = ipaddress.ip_network(token, strict=False)
                except ValueError:
                    raise ValueError(f"line {no}: invalid range {token!r}") from None
                host_bits = True
            out.append(Parsed(net, no, token, host_bits))
    return out


def _nets(items: Iterable[str | Network]) -> list[Network]:
    nets: list[Network] = []
    for item in items:
        if isinstance(item, str):
            nets.append(ipaddress.ip_network(item, strict=False))
        else:
            nets.append(item)
    return nets


def _sorted(nets: Iterable[Network]) -> list[Network]:
    return sorted(nets, key=lambda n: (n.version, n.network_address, n.prefixlen))


def merge(items: Iterable[str | Network]) -> list[str]:
    """Collapse duplicates, nested and adjacent ranges. IPv4 first, then IPv6."""
    nets = _nets(items)
    v4 = [n for n in nets if isinstance(n, ipaddress.IPv4Network)]
    v6 = [n for n in nets if isinstance(n, ipaddress.IPv6Network)]
    merged: list[Network] = [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]
    return [str(n) for n in _sorted(merged)]


def subtract(items: Iterable[str | Network], excludes: Iterable[str | Network]) -> list[str]:
    """Remove every exclude range from the given ranges."""
    remaining = _nets(merge(items))
    for ex in _nets(excludes):
        nxt: list[Network] = []
        for net in remaining:
            if net.version != ex.version or not net.overlaps(ex):
                nxt.append(net)
            elif net.subnet_of(ex):  # type: ignore[arg-type]
                continue
            else:
                nxt.extend(net.address_exclude(ex))  # type: ignore[arg-type]
        remaining = nxt
    return merge(remaining)


def overlaps(parsed: list[Parsed]) -> list[tuple[Parsed, Parsed]]:
    """Return every pair of overlapping ranges (including exact duplicates)."""
    pairs: list[tuple[Parsed, Parsed]] = []
    ordered = sorted(parsed, key=lambda p: (p.network.version, p.network.network_address))
    for i, a in enumerate(ordered):
        for b in ordered[i + 1 :]:
            if b.network.version != a.network.version:
                break
            if int(b.network.network_address) > int(a.network.broadcast_address):
                break
            pairs.append((a, b))
    return pairs


def contains(ranges: Iterable[str | Network], target: str) -> bool:
    """True if the IP or range `target` is fully covered by the ranges."""
    want = ipaddress.ip_network(target, strict=False)
    left = subtract([want], ranges)
    return not left


def split(network: str, *, new_prefix: int | None = None, count: int | None = None) -> list[str]:
    """Split into subnets of `new_prefix`, or into `count` equal subnets (power of two)."""
    net = ipaddress.ip_network(network, strict=False)
    if (new_prefix is None) == (count is None):
        raise ValueError("give exactly one of new_prefix or count")
    if count is not None:
        if count < 1 or count & (count - 1):
            raise ValueError("count must be a power of two")
        new_prefix = net.prefixlen + count.bit_length() - 1
    assert new_prefix is not None
    if not net.prefixlen <= new_prefix <= net.max_prefixlen:
        raise ValueError(f"prefix /{new_prefix} is not valid for {net}")
    if 2 ** (new_prefix - net.prefixlen) > 65536:
        raise ValueError("refusing to produce more than 65536 subnets")
    return [str(s) for s in net.subnets(new_prefix=new_prefix)]


def info(network: str) -> dict[str, object]:
    """Describe a range: addresses, mask, size and usable hosts."""
    net = ipaddress.ip_network(network, strict=False)
    usable = net.num_addresses
    if net.version == 4 and net.prefixlen <= 30:
        usable -= 2
    return {
        "network": str(net),
        "version": net.version,
        "netmask": str(net.netmask),
        "first": str(net.network_address),
        "last": str(net.broadcast_address),
        "size": net.num_addresses,
        "usable_hosts": usable,
        "private": net.is_private,
    }


def diff(old: Iterable[str | Network], new: Iterable[str | Network]) -> dict[str, list[str]]:
    """Address space added and removed between two lists, as merged ranges."""
    old_m, new_m = merge(old), merge(new)
    return {"added": subtract(new_m, old_m), "removed": subtract(old_m, new_m)}
