import json
import re

from shorcheck.baseline import compare, load_baseline
from shorcheck.cli import main
from shorcheck.codescan import scan_code
from shorcheck.htmlreport import _PAGE, build_view, render_html

from .test_report import make_result

HOSTILE = """import hashlib
banner = "</script><img src=x onerror=alert(1)><!--"
digest = hashlib.md5(b"</script><b>x</b>")
"""


def _data(html: str) -> dict:
    m = re.search(r'<script type="application/json" id="shorcheck-data">(.*?)</script>', html, re.S)
    assert m, "embedded data not found"
    return json.loads(m.group(1))


def _scan(tmp_path, text=HOSTILE):
    repo = tmp_path / "svc"
    repo.mkdir(exist_ok=True)
    (repo / "app.py").write_text(text)
    return scan_code([str(repo)])


def test_page_is_self_contained():
    # no external styles, scripts, images or fonts: it must open from disk, offline
    for needle in ("<link", " src=", "@import", "url("):
        assert needle not in _PAGE
    assert "Content-Security-Policy" in _PAGE and "default-src 'none'" in _PAGE


def test_code_report_embeds_data_and_cannot_be_broken_out_of(tmp_path):
    result = _scan(tmp_path)
    html = render_html(result)
    assert html.startswith("<!DOCTYPE html>")
    # exactly the two script elements we wrote, whatever the scanned code contains
    assert html.count("</script") == 2
    assert "<img" not in html and "<!--" not in html
    data = _data(html)
    assert data["scan_type"] == "code"
    md5 = [f for f in data["findings"] if f["algorithm"] == "MD5"]
    assert md5 and md5[0]["where"].startswith("app.py:")
    assert md5[0]["evidence"][0]["snippet"]
    assert data["counted"] == len([f for f in data["findings"] if not f["test"]])


def test_endpoint_view_has_the_matrix(make_tls_probe, make_evidence):
    view = build_view(make_result(make_tls_probe, make_evidence))
    rows = {r["name"]: r for r in view["endpoints"]}
    assert rows["good.test:443"]["pq"] == "supported"
    assert rows["bad.test:443"]["pq"] == "not_supported"
    assert rows["bad.test:443"]["tls10"] == "accepted"
    assert rows["bad.test:443"]["dnssec"] == "unsigned"
    assert view["crypto_mix"]["none"] >= 1


def test_baseline_shows_new_findings(tmp_path):
    base = _scan(tmp_path, "import hashlib\nhashlib.sha1(b'x')\n")
    path = tmp_path / "base.json"
    path.write_text(base.to_json())
    now = _scan(tmp_path, "import hashlib\nhashlib.sha1(b'x')\nhashlib.md5(b'y')\n")
    compare(now, load_baseline(path))
    view = build_view(now)
    assert view["baseline"]["new"] + view["baseline"]["updated"] >= 1
    assert any(f["baseline"] in ("new", "updated") for f in view["findings"])


def test_aws_view_lists_policies():
    from shorcheck.aws import scan_aws

    from .test_aws import FakeClient

    view = build_view(scan_aws(client=FakeClient(), owner="platform"))
    assert view["scan_type"] == "aws" and view["policies"]
    assert any(p["pq"] is False for p in view["policies"])
    assert "arn:aws" not in json.dumps(view["targets"])  # caller ARN never in the header


def test_cli_html(tmp_path, capsys):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    out = tmp_path / "r.html"
    assert main(["code", str(repo), "--format", "html", "--out", str(out)]) == 0
    assert _data(out.read_text())["findings"]


def _clean_repo(tmp_path):
    """No quantum-vulnerable crypto: HS256 JWT, a declared non-security MD5, SHA-1 in a test,
    plus a Claude Code worktree copy and a nested git worktree that must not be scanned."""
    repo = tmp_path / "svc"
    (repo / "core").mkdir(parents=True)
    (repo / "test").mkdir()
    (repo / "core" / "auth.py").write_text(
        "import jwt\ndef make(p, k):\n    return jwt.encode(p, k, algorithm='HS256')\n"
    )
    (repo / "core" / "img.py").write_text(
        "import hashlib\ndef key(b):\n    return hashlib.md5(b, usedforsecurity=False).hexdigest()\n"
    )
    (repo / "test" / "test_x.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    copy = repo / ".claude" / "worktrees" / "feature-x" / "core"
    copy.mkdir(parents=True)
    (copy / "auth.py").write_text((repo / "core" / "auth.py").read_text())
    (copy / "rsa.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    wt = repo / "other-checkout"
    wt.mkdir()
    (wt / ".git").write_text("gitdir: /somewhere/svc/.git/worktrees/other-checkout\n")
    (wt / "md5.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    return repo


def test_worktree_copies_are_not_scanned(tmp_path):
    result = scan_code([str(_clean_repo(tmp_path))])
    paths = {a.properties.get("path") for a in result.assets if a.type.value == "source-file"}
    assert not any(p.startswith((".claude/", "other-checkout/")) for p in paths)
    assert "core/auth.py" in paths


def test_all_clear_view_explains_inventory(tmp_path):
    result = scan_code([str(_clean_repo(tmp_path))])
    view = build_view(result)
    assert view["counted"] == 0 and view["tests_excluded"] == 1
    assert view["languages"].get("python") == 3
    reasons = {u[0]: u[2] for row in view["inventory"] for u in row["uses"]}
    assert "usedforsecurity=False" in reasons["MD5"]
    assert "symmetric" in reasons["JWT HS256 (HMAC)"]
    assert view["crypto_mix"] == {"high": 0, "medium": 0, "none": 0}
    html = render_html(result)
    assert "No findings" in html  # the all-clear card text is in the page script
