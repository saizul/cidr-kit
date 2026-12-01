import json

from cidr_kit.cli import main


def test_merge_args(capsys):
    assert main(["merge", "10.0.0.0/25", "10.0.0.128/25"]) == 0
    assert capsys.readouterr().out.strip() == "10.0.0.0/24"


def test_merge_file_nginx(tmp_path, capsys):
    f = tmp_path / "ips.txt"
    f.write_text("173.245.48.0/20\n# comment\n103.21.244.0/22\n")
    assert main(["merge", str(f), "--format", "nginx"]) == 0
    out = capsys.readouterr().out
    assert "set_real_ip_from 103.21.244.0/22;" in out


def test_merge_warning_host_bits(capsys):
    main(["merge", "10.0.0.9/24"])
    assert "warning" in capsys.readouterr().err


def test_merge_strict_fails():
    assert main(["--strict", "merge", "10.0.0.9/24"]) == 2


def test_merge_stdin(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("10.0.0.0/24\n10.0.1.0/24\n"))
    assert main(["merge", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out) == ["10.0.0.0/23"]


def test_subtract_ufw(capsys):
    assert main(["subtract", "10.0.0.0/23", "--exclude", "10.0.1.0/24", "--format", "ufw"]) == 0
    assert capsys.readouterr().out.strip() == "ufw allow from 10.0.0.0/24"


def test_overlaps_exit(capsys):
    assert main(["overlaps", "10.0.0.0/16", "10.0.1.0/24"]) == 1
    assert "overlaps" in capsys.readouterr().out
    assert main(["overlaps", "10.0.0.0/24", "10.0.1.0/24"]) == 0


def test_contains_exit():
    assert main(["contains", "10.0.0.5", "--in", "10.0.0.0/24"]) == 0
    assert main(["contains", "10.0.1.5", "--in", "10.0.0.0/24"]) == 1


def test_split_and_info(capsys):
    assert main(["split", "10.0.0.0/24", "--count", "2"]) == 0
    assert capsys.readouterr().out.split() == ["10.0.0.0/25", "10.0.0.128/25"]
    assert main(["info", "10.0.0.0/30"]) == 0
    assert json.loads(capsys.readouterr().out)["usable_hosts"] == 2


def test_bad_input():
    assert main(["merge", "999.1.1.1"]) == 2
    assert main(["split", "10.0.0.0/24", "--count", "3"]) == 2


def test_aws_format(capsys):
    assert main(["merge", "10.0.0.0/24", "2001:db8::/32", "--format", "aws"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "IpRanges": [{"CidrIp": "10.0.0.0/24"}],
        "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}],
    }


def test_diff_cli(tmp_path, capsys):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("10.0.0.0/24\n")
    b.write_text("10.0.0.0/24\n192.0.2.0/24\n")
    assert main(["diff", str(a), str(b)]) == 1
    assert capsys.readouterr().out.strip() == "+ 192.0.2.0/24"
    assert main(["diff", str(a), str(a), "--json"]) == 0
