import pytest

from cidr_kit import contains, diff, info, merge, overlaps, parse_networks, split, subtract


def test_merge_adjacent():
    assert merge(["10.0.0.0/25", "10.0.0.128/25"]) == ["10.0.0.0/24"]


def test_merge_nested_and_duplicates():
    assert merge(["10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8"]) == ["10.0.0.0/8"]


def test_merge_mixed_versions_sorted():
    assert merge(["2001:db8::/33", "192.168.0.0/24", "2001:db8:8000::/33"]) == [
        "192.168.0.0/24",
        "2001:db8::/32",
    ]


def test_merge_host_bits_normalised():
    assert merge(["10.0.0.5/24"]) == ["10.0.0.0/24"]


def test_subtract():
    out = subtract(["10.0.0.0/8"], ["10.1.0.0/16"])
    assert "10.1.0.0/16" not in out
    assert contains(out, "10.0.255.255")
    assert not contains(out, "10.1.2.3")
    assert contains(out, "10.2.0.0/15")


def test_subtract_whole():
    assert subtract(["10.0.0.0/24"], ["10.0.0.0/16"]) == []


def test_subtract_other_version_untouched():
    assert subtract(["10.0.0.0/24"], ["2001:db8::/32"]) == ["10.0.0.0/24"]


def test_subtract_multiple():
    out = subtract(["192.168.0.0/24"], ["192.168.0.0/26", "192.168.0.192/26"])
    assert out == ["192.168.0.64/26", "192.168.0.128/26"]


def test_contains_ip_and_range():
    nets = ["203.0.113.0/24", "198.51.100.0/24"]
    assert contains(nets, "203.0.113.7")
    assert contains(nets, "198.51.100.128/25")
    assert not contains(nets, "203.0.112.0/23")
    assert not contains(nets, "8.8.8.8")


def test_contains_spanning_two():
    assert contains(["10.0.0.0/25", "10.0.0.128/25"], "10.0.0.0/24")


def test_overlaps():
    parsed = parse_networks(["10.0.0.0/16", "10.0.5.0/24", "192.168.0.0/24", "10.0.0.0/16"])
    pairs = {(a.line, b.line) for a, b in overlaps(parsed)}
    assert {(1, 2), (1, 4), (2, 4)} <= pairs or {(1, 2), (4, 2), (1, 4)} & pairs
    assert all(3 not in pair for pair in pairs)


def test_no_overlaps():
    assert overlaps(parse_networks(["10.0.0.0/24", "10.0.1.0/24", "::1/128"])) == []


def test_parse_comments_and_separators():
    parsed = parse_networks(["# list", "", "10.0.0.0/24, 10.0.1.0/24  # office", "allow 1.2.3.4;"])
    assert [str(p.network) for p in parsed] == ["10.0.0.0/24", "10.0.1.0/24", "1.2.3.4/32"]
    assert parsed[0].line == 3


def test_parse_strict():
    with pytest.raises(ValueError, match="line 1"):
        parse_networks(["10.0.0.5/24"], strict=True)
    assert parse_networks(["10.0.0.5/24"])[0].had_host_bits


def test_parse_invalid():
    with pytest.raises(ValueError, match="line 2"):
        parse_networks(["10.0.0.0/24", "not-an-ip"])


def test_split_prefix():
    assert split("10.0.0.0/24", new_prefix=26) == [
        "10.0.0.0/26",
        "10.0.0.64/26",
        "10.0.0.128/26",
        "10.0.0.192/26",
    ]


def test_split_count():
    assert len(split("10.0.0.0/22", count=4)) == 4
    assert split("10.0.0.0/22", count=1) == ["10.0.0.0/22"]


@pytest.mark.parametrize(
    "kw", [{"count": 3}, {"count": 0}, {"new_prefix": 20}, {"new_prefix": 33}, {}]
)
def test_split_errors(kw):
    with pytest.raises(ValueError):
        split("10.0.0.0/22", **kw)


def test_split_limit():
    with pytest.raises(ValueError, match="65536"):
        split("10.0.0.0/8", new_prefix=30)


def test_info_v4():
    d = info("192.168.1.0/24")
    assert d["netmask"] == "255.255.255.0"
    assert d["last"] == "192.168.1.255"
    assert d["usable_hosts"] == 254
    assert d["private"] is True


def test_info_small_and_v6():
    assert info("10.0.0.0/31")["usable_hosts"] == 2
    assert info("2001:db8::/126")["size"] == 4


def test_diff():
    out = diff(["10.0.0.0/24", "10.0.1.0/24"], ["10.0.0.0/23", "10.0.2.0/24"])
    assert out == {"added": ["10.0.2.0/24"], "removed": []}
    assert diff(["10.0.0.0/23"], ["10.0.0.0/24"]) == {"added": [], "removed": ["10.0.1.0/24"]}
    assert diff(["10.0.0.0/25", "10.0.0.128/25"], ["10.0.0.0/24"]) == {"added": [], "removed": []}
