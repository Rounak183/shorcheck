import pytest

from shorcheck import cli, scanner
from shorcheck.model import ScanResult
from shorcheck.scanner import parse_target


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
            tool="shorcheck", version="0", started_at="a", finished_at="b", targets=[]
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
    assert '"tool": "shorcheck"' in out.read_text()


def test_cli_requires_a_target():
    with pytest.raises(SystemExit):
        cli.main(["scan"])


def test_scanner_module_exports():
    assert callable(scanner.scan)


# --- the simple form: shorcheck TARGET ---------------------------------------------------


def test_classify(tmp_path):
    assert cli.classify(str(tmp_path)) == ("code", str(tmp_path))
    assert cli.classify("https://github.com/org/repo") == ("code", "https://github.com/org/repo")
    assert cli.classify("https://example.com") == ("tls", "example.com")
    assert cli.classify("https://example.com:8443/") == ("tls", "example.com:8443")
    assert cli.classify("example.com") == ("tls", "example.com")
    assert cli.classify("api.example.com:8443") == ("tls", "api.example.com:8443")
    assert cli.classify("ssh://github.com") == ("ssh", "github.com")
    with pytest.raises(ValueError):
        cli.classify("no-such-folder")
    with pytest.raises(ValueError):
        cli.classify("http://github.com/org/repo")


def test_simple_code_writes_html_in_cwd(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "my-service"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    opened = []
    monkeypatch.delenv("SHORCHECK_NO_OPEN")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: opened.append(url))
    assert cli.main([str(repo)]) == 0
    out = work / "shorcheck-my-service.html"
    assert out.read_text().startswith("<!DOCTYPE html>")
    assert opened == [out.resolve().as_uri()]
    assert "wrote" in capsys.readouterr().err


def test_simple_no_open_and_out_extension(tmp_path, monkeypatch):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    monkeypatch.delenv("SHORCHECK_NO_OPEN")
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: pytest.fail("opened"))
    md = tmp_path / "r.md"
    assert cli.main([str(repo), "--out", str(md), "--no-open"]) == 0
    text = md.read_text()
    assert text.startswith("# shorcheck project report")
    assert "## Code: " in text and "| Live endpoints | skipped |" in text
    js = tmp_path / "r.json"
    assert cli.main(["code", str(repo), "--out", str(js)]) == 0
    assert '"tool": "shorcheck"' in js.read_text()


def test_simple_hostnames_go_to_the_endpoint_scan(monkeypatch, tmp_path):
    from shorcheck.model import ScanResult

    seen = {}

    def fake_scan(tls, ssh, **kw):
        seen["tls"], seen["ssh"] = tls, ssh
        return ScanResult("shorcheck", "0", "t0", "t1", [], {}, [], [])

    monkeypatch.setattr(cli, "scan", fake_scan)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["example.com", "ssh://github.com", "--no-dns"]) == 0
    assert seen == {"tls": [("example.com", 443)], "ssh": [("github.com", 22)]}
    assert (tmp_path / "shorcheck-example.com-and-1-more.html").exists()


def test_simple_bad_target_and_failed_scan(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        cli.main(["definitely-not-here"])
    monkeypatch.chdir(tmp_path)
    assert cli.main(["code", str(tmp_path / "missing")]) == 2
    assert not list(tmp_path.glob("shorcheck-*.html"))
