import pytest

from shor_portero import cli, scanner
from shor_portero.model import ScanResult
from shor_portero.scanner import parse_target


def test_parse_target():
    assert parse_target("example.com", 443) == ("example.com", 443)
    assert parse_target("example.com:8443", 443) == ("example.com", 8443)
    assert parse_target("[2001:db8::1]:444", 443) == ("2001:db8::1", 444)
    assert parse_target("[2001:db8::1]", 443) == ("2001:db8::1", 443)


def test_cli_wires_arguments(monkeypatch, tmp_path, capsys):
    seen = {}

    def fake_scan(tls, ssh, **kw):
        seen.update(tls=tls, ssh=ssh, **kw)
        return ScanResult(
            tool="shor-portero", version="0", started_at="a", finished_at="b", targets=[]
        )

    monkeypatch.setattr(cli, "scan", fake_scan)
    out = tmp_path / "r.json"
    assert (
        cli.main(
            [
                "scan",
                "a.test",
                "b.test:8443",
                "--port",
                "444",
                "--ssh",
                "c.test",
                "--format",
                "json",
                "--out",
                str(out),
                "--owner",
                "ops",
                "--no-dns",
            ]
        )
        == 0
    )
    assert seen["tls"] == [("a.test", 444), ("b.test", 8443)]
    assert seen["ssh"] == [("c.test", 22)]
    assert seen["owner"] == "ops" and seen["dns"] is False
    assert '"tool": "shor-portero"' in out.read_text()


def test_cli_requires_a_target():
    with pytest.raises(SystemExit):
        cli.main(["scan"])


def test_scanner_module_exports():
    assert callable(scanner.scan)
