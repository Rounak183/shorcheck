"""Tests for the code scanner: detectors per language, redaction, walking, CLI."""

import json
import pathlib

import pytest

from shorcheck import cli
from shorcheck.codescan import detect_file, scan_code
from shorcheck.codescan import source as src
from shorcheck.codescan.hits import CIPHER, DB, HASH, JWT, KEX, PQ, SECRET, SIG, TLS
from shorcheck.codescan.python_detector import detect_python
from shorcheck.codescan.redact import redact
from shorcheck.codescan.regex_detectors import (
    detect_db_urls,
    detect_go,
    detect_js,
    detect_nginx,
    detect_private_keys,
    detect_sshd,
    detect_terraform,
)
from shorcheck.report import code_summary, render_code_markdown

SAMPLE = pathlib.Path(__file__).parent / "fixtures" / "code" / "sample_repo"
# Body lines of the fake key in sample_repo/keys/server.key: must never be printed.
FAKE_KEY_BODY = "TUlJRmFrZUtleUZvclNob3JjaGVja1Rlc3RzT25seU5vdEFSZWFsS2V5MDAwMDAw"


def rules_by_line(hits):
    return {(h.line, h.rule_id) for h in hits}


def read(rel):
    return (SAMPLE / rel).read_text()


# --- Python (ast) ----------------------------------------------------------------


def test_python_detector_finds_each_api():
    hits = detect_python(read("app/crypto_use.py"), "app/crypto_use.py")
    got = rules_by_line(hits)
    expected = {
        (20, SIG),  # rsa.generate_private_key
        (21, SIG),  # ec.generate_private_key
        (22, KEX),  # ec.ECDH
        (23, KEX),  # dh.generate_parameters
        (24, KEX),  # X25519PrivateKey.generate
        (25, KEX),  # padding.OAEP
        (26, SIG),  # PKCS1v15 inside .sign()
        (27, KEX),  # PKCS1v15 inside .encrypt()
        (32, SIG),  # PyCryptodome RSA.generate via alias
        (33, KEX),  # PKCS1_OAEP
        (34, CIPHER),  # DES3
        (39, SIG),  # paramiko.RSAKey
        (43, SIG),  # jwt RS256
        (45, JWT),  # algorithms=["none"]
        (46, JWT),  # verify_signature False
        (47, SIG),  # jose ES256
        (52, TLS),  # PROTOCOL_TLSv1
        (54, TLS),  # minimum_version TLSv1_1
        (61, PQ),  # oqs ML-KEM-768
    }
    assert expected <= got
    # TLS 1.2 minimum, comments and strings are not reported
    assert not {line for line, _ in got} & {56, 57, 66, 67}
    # HS256 is inventory only (no rule), but still recorded
    hs = [h for h in hits if h.line == 44]
    assert hs and hs[0].rule_id is None and "HS256" in hs[0].algorithm
    curve = next(h for h in hits if h.line == 21)
    assert curve.algorithm == "EC key (SECP256R1)"
    pq = next(h for h in hits if h.line == 61)
    assert pq.algorithm == "ML-KEM-768"


def test_python_hash_context():
    hits = {h.line: h for h in detect_python(read("app/hashes.py"))}
    assert hits[5].rule_id == HASH and not hits[5].non_security
    assert hits[9].non_security and "cache" in hits[9].note
    # explicit usedforsecurity=False: inventory only, never a finding
    assert hits[13].rule_id is None and hits[13].non_security
    assert "usedforsecurity=False" in hits[13].note
    assert 17 not in hits  # sha256 via hashlib.new


def test_usedforsecurity_false_is_not_a_finding(tmp_path):
    (tmp_path / "digest.py").write_text(
        "import hashlib\n"
        "def fingerprint(data):\n"
        "    return hashlib.sha1(data, usedforsecurity=False).hexdigest()\n"
    )
    result = scan_code([str(tmp_path)])
    assert result.findings == []
    uses = [u for a in result.assets for u in a.crypto_uses]
    assert any("SHA" in u.algorithm.upper() for u in uses)


def test_python_only_resolved_names():
    code = "import foo as rsa\nrsa.generate_private_key()\nec = object()\nec.ECDH()\n"
    assert detect_python(code) == []


def test_python_pyjwt_algorithm_none_value():
    code = "import jwt\njwt.encode({}, None, algorithm=None)\n"
    assert [h.rule_id for h in detect_python(code)] == [JWT]


def test_python_syntax_error_is_reported_not_raised():
    hits, err = detect_file("app/broken.py", read("app/broken.py"), "python")
    assert hits == [] and err.startswith("SyntaxError")


# --- JavaScript / TypeScript ----------------------------------------------------


def test_js_detector():
    got = rules_by_line(detect_js(read("web/server.js")))
    assert {
        (6, SIG),
        (7, KEX),
        (8, KEX),
        (9, SIG),
        (10, HASH),
        (12, CIPHER),
        (14, TLS),
        (15, TLS),
        (18, SIG),
        (19, JWT),
    } <= got
    lines = {line for line, _ in got}
    assert 11 not in lines  # sha256
    assert 16 not in lines  # minVersion TLSv1.2
    assert 20 not in lines  # comment


def test_ts_jose_and_webcrypto():
    got = rules_by_line(detect_js(read("web/token.ts")))
    assert {(4, SIG), (5, KEX), (6, JWT), (7, KEX)} <= got


# --- Go ----------------------------------------------------------------------------


def test_go_detector():
    got = rules_by_line(detect_go(read("svc/main.go")))
    assert {(4, SIG), (5, PQ), (6, SIG), (7, HASH), (14, TLS), (15, KEX), (20, PQ)} <= got
    assert 8 not in {line for line, _ in got}  # crypto/tls itself is fine
    assert 12 not in {line for line, _ in got}  # comment
    assert (20, KEX) not in got  # curve list that includes the hybrid


# --- config --------------------------------------------------------------------------


def test_nginx():
    got = rules_by_line(detect_nginx(read("deploy/nginx.conf")))
    assert got == {(3, TLS), (4, CIPHER), (5, KEX)}


def test_apache_sslprotocol_all_minus_sslv3_still_allows_tls10():
    hits = detect_nginx("SSLProtocol all -SSLv3\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n")
    assert [(h.line, h.rule_id) for h in hits] == [(1, TLS)]


def test_sshd():
    got = rules_by_line(detect_sshd(read("deploy/sshd_config")))
    assert got == {(2, KEX), (3, SIG), (4, CIPHER)}
    pq = detect_sshd("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
    assert [h.rule_id for h in pq] == [PQ]
    assert detect_sshd("KexAlgorithms +diffie-hellman-group14-sha256\n") == []


def test_terraform():
    got = rules_by_line(detect_terraform(read("deploy/lb.tf")))
    assert got == {(4, TLS), (3, CIPHER), (17, TLS), (23, PQ)}
    missing = detect_terraform('resource "google_compute_ssl_policy" "p" {\n  name = "p"\n}\n')
    assert {h.rule_id for h in missing} == {TLS, CIPHER}


def test_db_urls():
    got = rules_by_line(detect_db_urls(read("config/settings.yaml")))
    assert got == {(2, DB), (3, DB)}  # verify-full and prose are not reported
    assert detect_db_urls('conn = psycopg2.connect(host="db", sslmode="require")\n') == []
    assert len(detect_db_urls('conn = psycopg2.connect(host="db", sslmode="prefer")\n')) == 1
    assert len(detect_db_urls("jdbc:mysql://db:3306/app?useSSL=false\n")) == 1
    # a lookup table that only mentions the words is not a connection string
    assert detect_db_urls('    "disable": "sslmode=disable (no TLS)",\n') == []


# --- private keys and redaction ---------------------------------------------------


def test_private_key_reported_without_material():
    hits = detect_private_keys(read("keys/server.key"))
    assert len(hits) == 1
    h = hits[0]
    assert h.rule_id == SECRET and h.algorithm == "RSA private key"
    assert FAKE_KEY_BODY not in h.snippet and "not shown" in h.snippet


def test_pem_header_constant_is_not_a_key():
    assert detect_private_keys(read("app/pem_parser.py")) == []


def test_private_key_in_string_literal():
    text = 'KEY = "-----BEGIN EC PRIVATE KEY-----\\nMHcCAQEEIFakeFakeFakeFakeFakeFakeFakeFakeFake0123oAoGCCqGSM49\\n"\n'
    hits = detect_private_keys(text)
    assert [h.algorithm for h in hits] == ["EC private key"]
    assert "MHcC" not in hits[0].snippet


@pytest.mark.parametrize(
    "line, secret",
    [
        ('url = "postgresql://admin:S3cret@db:5432/app?sslmode=disable"', "S3cret"),
        ('API_KEY = "abc123"', "abc123"),
        ('jwt.encode(p, key="mysecret", algorithm="none")', "mysecret"),
        ('"password": "hunter2",', "hunter2"),
        ("t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk'", "eyJhbGci"),
        ('blob = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ"', "MIIEvQIB"),
        ('h = "d41d8cd98f00b204e9800998ecf8427e"', "d41d8cd9"),
    ],
)
def test_redact_removes_secrets(line, secret):
    out = redact(line)
    assert secret not in out


def test_redact_keeps_code_readable_and_truncates():
    assert (
        redact("c = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        == "c = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    )
    assert "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" in redact(
        'p = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"'
    )
    long = redact("x = f(" + "a, " * 100 + ")")
    assert len(long) == 120 and long.endswith("...")


# --- walking, tagging, owners --------------------------------------------------------


def test_code_kind():
    assert src.code_kind("tests/test_a.py") == "test"
    assert src.code_kind("pkg/foo_test.go") == "test"
    assert src.code_kind("web/app.spec.ts") == "test"
    assert src.code_kind("examples/demo.py") == "example"
    assert src.code_kind("README.md") == "example"
    assert src.code_kind("app/main.py") == "production"


def test_codeowners_last_match_wins():
    rules = [("*", ["@all"]), ("/app/", ["@app"]), ("*.go", ["@go"])]
    assert src.codeowners_for("README.md", rules) == ["@all"]
    assert src.codeowners_for("app/x/y.py", rules) == ["@app"]
    assert src.codeowners_for("app/main.go", rules) == ["@go"]
    assert src.codeowners_for("other/app/z.py", rules) == ["@all"]  # /app/ is anchored


def test_repo_name_and_git_url():
    assert src.is_git_url("https://github.com/org/repo.git")
    assert not src.is_git_url("git@github.com:org/repo.git")
    assert src.repo_name("https://github.com/org/repo.git") == "org/repo"
    assert src.repo_name("https://github.com/org/repo") == "org/repo"


def test_git_url_clone_is_shallow_and_cleaned_up(monkeypatch, tmp_path):
    calls = []

    def fake_git(*args, cwd=None, timeout=600):
        calls.append(args)
        if "clone" in args:
            dest = pathlib.Path(args[-1])
            dest.mkdir(parents=True)
            (dest / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
        return "deadbeef"

    monkeypatch.setattr(src, "_git", fake_git)
    with src.checkout("https://example.test/org/repo.git") as root:
        assert (root / "a.py").exists()
        seen = root
    assert not seen.exists()  # temp clone deleted
    clone = next(c for c in calls if "clone" in c)
    assert "--depth" in clone and "1" in clone and "--no-recurse-submodules" in clone


def test_scan_sample_repo():
    result = scan_code([str(SAMPLE)])
    repo = next(a for a in result.assets if a.type.value == "repository")
    paths = {f.properties["path"] for f in result.findings}
    # skipped: node_modules, vendor, minified
    assert not any(p.startswith(("node_modules", "vendor", "static")) for p in paths)
    assert repo.properties["skipped"]["minified"] == 1
    assert repo.properties["parse_error_count"] == 1
    # test code is tagged
    tagged = [f for f in result.findings if f.properties["path"] == "tests/test_tokens.py"]
    assert tagged and all(f.properties["test_code"] for f in tagged)
    # owners from CODEOWNERS
    by_path = {f.properties["path"]: f.owner.name for f in result.findings}
    assert by_path["app/hashes.py"] == "@org/crypto-team"
    assert by_path["svc/main.go"] == "@org/go-team"
    assert by_path["web/server.js"] == "@org/platform"
    # every finding has evidence with file:line and a detector
    for f in result.findings:
        for ev in f.evidence:
            assert ev.result["file"] == f.properties["path"] and ev.result["line"] >= 1
            assert ev.method == ev.result["detector"]
    # non-security hashes are downgraded to low
    low = [
        f
        for f in result.findings
        if f.properties["path"] == "app/hashes.py" and f.properties["likely_non_security"]
    ]
    assert low and low[0].severity.value == "low"

    s = code_summary(result, repo.id, include_tests=False)
    assert s["test_findings_excluded"] == 1
    s2 = code_summary(result, repo.id, include_tests=True)
    assert s2["findings"] == s["findings"] + 1


def test_no_secret_in_any_output():
    result = scan_code([str(SAMPLE)])
    md = render_code_markdown(result)
    js = result.to_json()
    for text in (md, js):
        assert FAKE_KEY_BODY not in text
        assert "hunter2" not in text and "S3cretPassw0rd" not in text
    assert "## Limitations" in md and "data-flow" in md


def test_owner_flag_overrides_codeowners():
    result = scan_code([str(SAMPLE)], owner="payments")
    assert {f.owner.name for f in result.findings} == {"payments"}


# --- CLI ------------------------------------------------------------------------------


def test_cli_code_json(tmp_path, capsys):
    out = tmp_path / "code.json"
    assert cli.main(["code", str(SAMPLE), "--format", "json", "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["environment"]["scan_type"] == "code"
    assert {f["rule_id"] for f in data["findings"]} >= {
        KEX,
        SIG,
        PQ,
        HASH,
        TLS,
        JWT,
        CIPHER,
        DB,
        SECRET,
    }
    assert "findings in 1 source" in capsys.readouterr().err


def test_cli_code_markdown_stdout(capsys):
    assert cli.main(["code", str(SAMPLE), "--include-tests", "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# shorcheck code report")
    assert "included in the counts" in out
    assert "HYG-SECRET-001" in out and FAKE_KEY_BODY not in out


def test_cli_code_bad_path(tmp_path, capsys):
    assert cli.main(["code", str(tmp_path / "missing")]) == 2
    assert "could not scan" in capsys.readouterr().err


# --- tuning from the corpus review (see REVIEW.md in the corpus results) -----------


def test_tuned_test_paths():
    assert src.code_kind("accounts/tests.py") == "test"
    assert src.code_kind("tap/fixtures.ts") == "test"
    assert src.code_kind("test-d/api.ts") == "test"
    assert src.code_kind("tag/internal/tagtest/tagtest.go") == "test"
    assert src.code_kind("pkg/testutil/keys.go") == "test"
    assert src.code_kind("releases/latest/main.go") == "production"
    assert src.code_kind("cookbook/jwe.mjs") == "example"


def test_js_create_sign_needs_node_crypto():
    assert detect_js("jws.createSign({ header, privateKey })\n") == []
    assert [h.rule_id for h in detect_js("const s = crypto.createSign('SHA256');\n")] == [SIG]


def test_python_digest_size_is_not_hashing():
    code = "from hashlib import sha1\nsalt = os.urandom(sha1().digest_size)\n"
    assert detect_python(code) == []


def test_python_hash_context_window():
    code = (
        "import hashlib\n"
        "def stats(user):\n"
        "    key = 'k:%s' % hashlib.md5(user).hexdigest()\n"
        "    return cache.get(key)\n"
    )
    (h,) = detect_python(code)
    assert h.non_security


def test_nginx_pq_group_is_positive():
    hits = detect_nginx("ssl_ecdh_curve X25519MLKEM768:X25519;\n")
    assert [h.rule_id for h in hits] == [PQ]


def test_go_jwt_signing_methods():
    code = (
        "t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)\n"
        "u := jwt.NewWithClaims(jwt.SigningMethodNone, c)\n"
        "v := jwt.NewWithClaims(jwt.SigningMethodHS256, c)\n"
    )
    assert [h.rule_id for h in detect_go(code)] == [SIG, JWT, None]


def test_hybrid_kex_is_downgraded(tmp_path):
    (tmp_path / "hybrid.go").write_text(
        'package x\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/mlkem"\n)\n'
    )
    (tmp_path / "classic.go").write_text('package x\n\nimport "crypto/ecdh"\n')
    result = scan_code([str(tmp_path)])
    kex = {f.properties["path"]: f for f in result.findings if f.rule_id == KEX}
    assert (
        kex["hybrid.go"].severity.value == "low" and kex["hybrid.go"].properties["possible_hybrid"]
    )
    assert kex["classic.go"].severity.value == "high"


def test_example_key_is_downgraded(tmp_path):
    (tmp_path / "docs").mkdir()
    body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2"
    (tmp_path / "docs" / "usage.md").write_text(
        f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
    )
    (f,) = scan_code([str(tmp_path)]).findings
    assert f.rule_id == SECRET and f.severity.value == "low"
    assert body not in scan_code([str(tmp_path)]).to_json()


def test_go_rsa_encryption_is_key_transport():
    hits = detect_go(
        "wrappedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pk, fileKey, label)\n"
    )
    assert [(h.rule_id, h.algorithm) for h in hits] == [(KEX, "RSA-OAEP")]


def test_one_line_with_several_algorithms_is_one_evidence_row(tmp_path):
    (tmp_path / "auth.py").write_text(
        "import jwt\n"
        "def check(token, key):\n"
        '    return jwt.decode(token, key, algorithms=["RS256", "ES256", "ES384"])\n'
    )
    result = scan_code([str(tmp_path)])
    (f,) = [f for f in result.findings if f.rule_id == SIG]
    assert "RS256" in f.title and "ES384" in f.title
    assert len(f.evidence) == 1
    assert f.properties["lines"] == [3]
